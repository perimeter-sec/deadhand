// DEADHAND Bosqich 4: Pure-Rust Recursive-Descent Compiler CST, Basic-Block CFG,
// Join-Point Phi-SSA & Statement Extractor for Rust, Kotlin, Ruby & C/C++ (ABI v1000)
// SPDX-License-Identifier: MIT
// Completes 12-Language SAST coverage (Python, JS, TS, TSX, Go, Java, PHP, C#, Rust, Kotlin, Ruby, C/C++)
// with zero external crate dependencies beyond vendored Cargo workspace, zero `.unwrap()` / `.expect()`,
// and 100% compatibility with `FileAstCfgSsaSummary` and `rust_declarative_sast_rules`.

use std::collections::{HashMap, HashSet};

use crate::rust_cst_const_container_dfa::{
    collect_ccpp_zero_arg_const_fns, eval_bool_cond, eval_int_expr, eval_str_expr,
    is_quoted_literal_no_interp, ConstFoldState,
};
use crate::rust_declarative_sast_rules::{ContainerWriteOp, ExtractedAstStmt};
use crate::rust_sast_ast_cfg_ssa::{
    CfgBasicBlock, CfgDominatorGuardKill, CfgPhiNode, CfgTerminator, FileAstCfgSsaSummary,
    IrCallSite, IrFunctionSummary, IrParam,
};
use crate::rust_sast_lexer_engine::{strip_comments_for_lang, SourceLang};

fn is_ident_ch(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn extract_vars_4lang(expr: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = expr.as_bytes();
    let mut i = 0usize;
    let mut in_sq = false;
    let mut in_dq = false;
    let mut in_bt = false;
    while i < bytes.len() {
        let b = bytes[i];
        if (in_sq || in_dq || in_bt) && b == b'\\' {
            i += 2;
            continue;
        }
        if b == b'\'' && !in_dq && !in_bt {
            // In Rust, `'a` lifetime is not a char quote unless closed by `'` within 2-3 chars
            let is_char = (i + 2 < bytes.len() && bytes[i + 2] == b'\'')
                || (i + 3 < bytes.len() && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'');
            if is_char {
                in_sq = !in_sq;
            }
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
        if in_dq || in_bt {
            // Ruby `#{expr}` or Kotlin `${expr}` / `$ident` or Rust format `{ident}`
            if (b == b'#' || b == b'$') && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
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
                    for sub in extract_vars_4lang(inner) {
                        if !out.contains(&sub) {
                            out.push(sub);
                        }
                    }
                }
                i = (k + 1).min(bytes.len());
                continue;
            }
            if b == b'$' && i + 1 < bytes.len() && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_') {
                let mut k = i + 1;
                while k < bytes.len() && is_ident_ch(bytes[k]) {
                    k += 1;
                }
                if let Ok(tok) = std::str::from_utf8(&bytes[(i + 1)..k]) {
                    let s = tok.to_string();
                    if !out.contains(&s) {
                        out.push(s);
                    }
                }
                i = k;
                continue;
            }
            if b == b'{' && i + 1 < bytes.len() && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_') {
                let mut k = i + 1;
                while k < bytes.len() && is_ident_ch(bytes[k]) {
                    k += 1;
                }
                if k < bytes.len() && (bytes[k] == b'}' || bytes[k] == b':') {
                    if let Ok(tok) = std::str::from_utf8(&bytes[(i + 1)..k]) {
                        let s = tok.to_string();
                        if !out.contains(&s) {
                            out.push(s);
                        }
                    }
                }
            }
            i += 1;
            continue;
        }
        if in_sq {
            i += 1;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && is_ident_ch(bytes[i]) {
                i += 1;
            }
            if let Ok(tok) = std::str::from_utf8(&bytes[start..i]) {
                if !is_keyword_4lang(tok) && !out.contains(&tok.to_string()) {
                    out.push(tok.to_string());
                }
            }
            continue;
        }
        i += 1;
    }
    out
}

fn is_keyword_4lang(tok: &str) -> bool {
    matches!(
        tok,
        "fn" | "let" | "mut" | "pub" | "crate" | "super" | "self" | "Self" | "match" | "if"
            | "else" | "while" | "for" | "in" | "loop" | "return" | "break" | "continue"
            | "unsafe" | "async" | "await" | "move" | "ref" | "true" | "false" | "Some" | "None"
            | "Ok" | "Err" | "fun" | "val" | "var" | "when" | "null" | "object" | "class"
            | "interface" | "override" | "private" | "protected" | "internal" | "suspend"
            | "def" | "end" | "elsif" | "unless" | "begin" | "rescue" | "ensure" | "nil"
            | "do" | "yield" | "module" | "require" | "include" | "int" | "char" | "void"
            | "const" | "static" | "struct" | "auto" | "size_t" | "uint8_t" | "uint32_t"
            | "uint64_t" | "bool" | "double" | "float" | "long" | "short" | "unsigned"
            | "signed" | "nullptr" | "NULL" | "std" | "string" | "String" | "str" | "Vec"
    )
}

fn split_balanced_top_level(s: &str, sep: u8) -> Vec<String> {
    let mut parts = Vec::new();
    let bytes = s.as_bytes();
    let mut depth_p = 0i32;
    let mut depth_b = 0i32;
    let mut depth_c = 0i32;
    let mut depth_a = 0i32;
    let mut in_q: u8 = 0;
    let mut start = 0usize;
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
        if b == b'"' || b == b'`' {
            in_q = b;
            i += 1;
            continue;
        }
        if b == b'\'' {
            let is_char = (i + 2 < bytes.len() && bytes[i + 2] == b'\'')
                || (i + 3 < bytes.len() && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'');
            if is_char {
                in_q = b'\'';
            }
            i += 1;
            continue;
        }
        match b {
            b'(' => depth_p += 1,
            b')' => depth_p = (depth_p - 1).max(0),
            b'[' => depth_b += 1,
            b']' => depth_b = (depth_b - 1).max(0),
            b'{' => depth_c += 1,
            b'}' => depth_c = (depth_c - 1).max(0),
            b'<' => {
                if sep == b',' {
                    depth_a += 1;
                }
            }
            b'>' => {
                if sep == b',' && depth_a > 0 && (i == 0 || bytes[i - 1] != b'-' && bytes[i - 1] != b'=') {
                    depth_a -= 1;
                }
            }
            _ => {}
        }
        if b == sep && depth_p == 0 && depth_b == 0 && depth_c == 0 && depth_a == 0 {
            if let Ok(seg) = std::str::from_utf8(&bytes[start..i]) {
                let t = seg.trim();
                if !t.is_empty() {
                    parts.push(t.to_string());
                }
            }
            start = i + 1;
        }
        i += 1;
    }
    if start <= bytes.len() {
        if let Ok(seg) = std::str::from_utf8(&bytes[start..]) {
            let t = seg.trim();
            if !t.is_empty() {
                parts.push(t.to_string());
            }
        }
    }
    parts
}

fn find_matching_delim(bytes: &[u8], open_idx: usize, open_ch: u8, close_ch: u8) -> Option<usize> {
    if open_idx >= bytes.len() || bytes[open_idx] != open_ch {
        return None;
    }
    let mut depth = 0i32;
    let mut in_q: u8 = 0;
    let mut i = open_idx;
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
        if b == b'"' || b == b'`' {
            in_q = b;
            i += 1;
            continue;
        }
        if b == b'\'' {
            let is_char = (i + 2 < bytes.len() && bytes[i + 2] == b'\'')
                || (i + 3 < bytes.len() && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'');
            if is_char {
                in_q = b'\'';
            }
            i += 1;
            continue;
        }
        if b == open_ch {
            depth += 1;
        } else if b == close_ch {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn line_of_offset(line_starts: &[usize], byte_off: usize) -> usize {
    match line_starts.binary_search(&byte_off) {
        Ok(idx) => idx + 1,
        Err(idx) => idx.max(1),
    }
}

fn compute_line_starts(src: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (idx, b) in src.bytes().enumerate() {
        if b == b'\n' {
            starts.push(idx + 1);
        }
    }
    starts
}

fn parse_param_list_4lang(raw_params: &str, lang: SourceLang, line: usize) -> Vec<IrParam> {
    let mut out = Vec::new();
    let segs = split_balanced_top_level(raw_params, b',');
    for seg in segs {
        let s = seg.trim();
        if s.is_empty() || s == "&self" || s == "&mut self" || s == "self" || s == "mut self" || s == "void" {
            continue;
        }
        let name = match lang {
            SourceLang::Rust | SourceLang::Kotlin => {
                let lhs = s.split(':').next().unwrap_or("").trim();
                lhs.trim_start_matches("mut ")
                    .trim_start_matches("val ")
                    .trim_start_matches("var ")
                    .trim_start_matches("ref ")
                    .split_whitespace()
                    .last()
                    .unwrap_or("")
                    .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            }
            SourceLang::Ruby => {
                let lhs = s.split('=').next().unwrap_or(s).split(':').next().unwrap_or(s).trim();
                lhs.trim_start_matches('*').trim_start_matches('&').trim()
            }
            _ => {
                // C / C++: `const char *user_cmd`, `std::string &query`, `char buf[64]`
                let lhs = s.split('=').next().unwrap_or(s).trim();
                let no_arr = lhs.split('[').next().unwrap_or(lhs).trim();
                no_arr
                    .rsplit(|c: char| c.is_ascii_whitespace() || c == '*' || c == '&')
                    .find(|tok| !tok.is_empty())
                    .unwrap_or("")
                    .trim()
            }
        };
        if !name.is_empty() && !is_keyword_4lang(name) && name.bytes().all(is_ident_ch) {
            let idx = out.len();
            out.push(IrParam {
                name: name.to_string(),
                index: idx,
                destructured_from: None,
                line,
            });
        }
    }
    out
}

fn find_ruby_end_line(lines: &[&str], def_idx: usize) -> usize {
    let mut depth = 0i32;
    for (idx, raw_ln) in lines.iter().enumerate().skip(def_idx) {
        let t = raw_ln.trim();
        if t.is_empty() {
            continue;
        }
        for tok in t.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
            if matches!(tok, "def" | "class" | "module" | "do" | "begin" | "case") {
                depth += 1;
            } else if matches!(tok, "if" | "unless" | "while" | "until") && t.starts_with(tok) {
                depth += 1;
            } else if tok == "end" {
                depth -= 1;
                if depth <= 0 {
                    return idx + 1;
                }
            }
        }
    }
    lines.len().max(def_idx + 1)
}

fn extract_functions_4lang(cleaned: &str, lang: SourceLang, file_path: &str) -> Vec<IrFunctionSummary> {
    let mut fns = Vec::new();
    let bytes = cleaned.as_bytes();
    let line_starts = compute_line_starts(cleaned);

    if lang == SourceLang::Ruby {
        let lines: Vec<&str> = cleaned.lines().collect();
        for (idx, &raw_ln) in lines.iter().enumerate() {
            let t = raw_ln.trim();
            if let Some(after_def) = t.strip_prefix("def ") {
                let rest = after_def.trim();
                let (fn_raw, params_raw) = if let Some(lp) = rest.find('(') {
                    let after_lp = &rest[lp + 1..];
                    let rp_rel = after_lp.rfind(')').unwrap_or(after_lp.len());
                    (&rest[..lp], &after_lp[..rp_rel])
                } else {
                    let mut sp = rest.splitn(2, char::is_whitespace);
                    (sp.next().unwrap_or(""), sp.next().unwrap_or(""))
                };
                let fn_name = fn_raw.trim().to_string();
                let start_line = idx + 1;
                let end_line = find_ruby_end_line(&lines, idx);
                let params = parse_param_list_4lang(params_raw, lang, start_line);
                if !fn_name.is_empty() {
                    fns.push(IrFunctionSummary {
                        file_path: file_path.to_string(),
                        fn_name,
                        start_line,
                        end_line,
                        params,
                        calls: Vec::new(),
                        return_vars: Vec::new(),
                        return_calls: Vec::new(),
                        param_to_return_mask: 0,
                        sanitized_param_mask: 0,
                        sink_param_mask: 0,
                        returns_taint_source: false,
                        scc_id: 0,
                    });
                }
            }
        }
        return fns;
    }

    // Brace-scoped languages: Rust (`fn `), Kotlin (`fun `), C/C++ (`type name(...) {`)
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'`' {
            let q = b;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if matches!(lang, SourceLang::Rust | SourceLang::Kotlin) {
            let kw = if lang == SourceLang::Rust { b"fn " as &[u8] } else { b"fun " as &[u8] };
            let left_ok = i == 0 || !is_ident_ch(bytes[i - 1]);
            if left_ok && bytes[i..].starts_with(kw) {
                let start_line = line_of_offset(&line_starts, i);
                let mut cur = i + kw.len();
                // Skip Kotlin receiver type `fun String.ext(...)` or generics `fun <T> name(...)`
                while cur < bytes.len() && bytes[cur].is_ascii_whitespace() {
                    cur += 1;
                }
                if cur < bytes.len() && bytes[cur] == b'<' {
                    if let Some(gt) = find_matching_delim(bytes, cur, b'<', b'>') {
                        cur = gt + 1;
                    }
                }
                let name_start = cur;
                while cur < bytes.len() && bytes[cur] != b'(' && bytes[cur] != b'{' && bytes[cur] != b';' && bytes[cur] != b'\n' {
                    cur += 1;
                }
                let raw_name = std::str::from_utf8(&bytes[name_start..cur]).unwrap_or("").trim();
                let fn_name = raw_name.split('<').next().unwrap_or(raw_name).trim().to_string();
                if cur < bytes.len() && bytes[cur] == b'(' {
                    if let Some(rp) = find_matching_delim(bytes, cur, b'(', b')') {
                        let params_str = std::str::from_utf8(&bytes[(cur + 1)..rp]).unwrap_or("");
                        let params = parse_param_list_4lang(params_str, lang, start_line);
                        let mut body_scan = rp + 1;
                        while body_scan < bytes.len()
                            && bytes[body_scan] != b'{'
                            && bytes[body_scan] != b';'
                            && !(lang == SourceLang::Kotlin && bytes[body_scan] == b'=')
                        {
                            body_scan += 1;
                        }
                        if body_scan < bytes.len() && bytes[body_scan] == b'{' {
                            if let Some(rb) = find_matching_delim(bytes, body_scan, b'{', b'}') {
                                let end_line = line_of_offset(&line_starts, rb);
                                if !fn_name.is_empty() {
                                    fns.push(IrFunctionSummary {
                                        file_path: file_path.to_string(),
                                        fn_name,
                                        start_line,
                                        end_line,
                                        params,
                                        calls: Vec::new(),
                                        return_vars: Vec::new(),
                                        return_calls: Vec::new(),
                                        param_to_return_mask: 0,
                                        sanitized_param_mask: 0,
                                        sink_param_mask: 0,
                                        returns_taint_source: false,
                                        scc_id: 0,
                                    });
                                }
                                i = rp + 1;
                                continue;
                            }
                        } else if lang == SourceLang::Kotlin && body_scan < bytes.len() && bytes[body_scan] == b'=' {
                            let mut eol = body_scan;
                            while eol < bytes.len() && bytes[eol] != b'\n' {
                                eol += 1;
                            }
                            let end_line = line_of_offset(&line_starts, eol);
                            if !fn_name.is_empty() {
                                fns.push(IrFunctionSummary {
                                    file_path: file_path.to_string(),
                                    fn_name,
                                    start_line,
                                    end_line,
                                    params,
                                    calls: Vec::new(),
                                    return_vars: Vec::new(),
                                    return_calls: Vec::new(),
                                    param_to_return_mask: 0,
                                    sanitized_param_mask: 0,
                                    sink_param_mask: 0,
                                    returns_taint_source: false,
                                    scc_id: 0,
                                });
                            }
                            i = eol;
                            continue;
                        }
                    }
                }
            }
        } else if lang == SourceLang::CCpp && b == b'(' && i > 1 {
            // Check C/C++ top-level/method definition `<ret_type> <name>(<params>) [const] {`
            if let Some(rp) = find_matching_delim(bytes, i, b'(', b')') {
                let mut after = rp + 1;
                while after < bytes.len() && bytes[after].is_ascii_whitespace() {
                    after += 1;
                }
                if bytes[after..].starts_with(b"const") {
                    after += 5;
                    while after < bytes.len() && bytes[after].is_ascii_whitespace() {
                        after += 1;
                    }
                }
                if bytes[after..].starts_with(b"noexcept") {
                    after += 8;
                    while after < bytes.len() && bytes[after].is_ascii_whitespace() {
                        after += 1;
                    }
                }
                if after < bytes.len() && bytes[after] == b'{' {
                    // Walk backward from `i` to extract function identifier and ensure there is a return type token
                    let mut ne = i;
                    while ne > 0 && bytes[ne - 1].is_ascii_whitespace() {
                        ne -= 1;
                    }
                    let mut ns = ne;
                    while ns > 0 && (is_ident_ch(bytes[ns - 1]) || bytes[ns - 1] == b':') {
                        ns -= 1;
                    }
                    let fn_cand = std::str::from_utf8(&bytes[ns..ne]).unwrap_or("").trim();
                    let short_cand = fn_cand.rsplit(':').next().unwrap_or(fn_cand);
                    if !short_cand.is_empty()
                        && !matches!(short_cand, "if" | "for" | "while" | "switch" | "catch" | "sizeof")
                    {
                        // Confirm preceding return type token on same/previous header
                        let mut ts = ns;
                        while ts > 0 && (bytes[ts - 1].is_ascii_whitespace() || matches!(bytes[ts - 1], b'*' | b'&')) {
                            ts -= 1;
                        }
                        if ts > 0 && (is_ident_ch(bytes[ts - 1]) || bytes[ts - 1] == b'>') {
                            if let Some(rb) = find_matching_delim(bytes, after, b'{', b'}') {
                                let start_line = line_of_offset(&line_starts, ns);
                                let end_line = line_of_offset(&line_starts, rb);
                                let params_str = std::str::from_utf8(&bytes[(i + 1)..rp]).unwrap_or("");
                                let params = parse_param_list_4lang(params_str, lang, start_line);
                                fns.push(IrFunctionSummary {
                                    file_path: file_path.to_string(),
                                    fn_name: fn_cand.to_string(),
                                    start_line,
                                    end_line,
                                    params,
                                    calls: Vec::new(),
                                    return_vars: Vec::new(),
                                    return_calls: Vec::new(),
                                    param_to_return_mask: 0,
                                    sanitized_param_mask: 0,
                                    sink_param_mask: 0,
                                    returns_taint_source: false,
                                    scc_id: 0,
                                });
                                i = rp + 1;
                                continue;
                            }
                        }
                    }
                }
            }
        }
        i += 1;
    }
    fns
}

fn extract_calls_in_expr_4lang(
    expr: &str,
    line: usize,
    cstate: &ConstFoldState,
    out: &mut Vec<ExtractedAstStmt>,
) {
    let bytes = expr.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut in_q: u8 = 0;

    while i < n {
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
        if b == b'"' {
            in_q = b'"';
            i += 1;
            continue;
        }
        // Ruby backtick command execution `` `ping #{host}` ``
        if b == b'`' {
            let start = i;
            i += 1;
            while i < n {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(n);
                    continue;
                }
                if bytes[i] == b'`' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            if let Ok(bt_lit) = std::str::from_utf8(&bytes[start..i.min(n)]) {
                let seq = out.len();
                out.push(ExtractedAstStmt {
                    line,
                    seq,
                    is_call: true,
                    full_callee: "ruby_backtick".to_string(),
                    short_callee: "ruby_backtick".to_string(),
                    args_text: vec![bt_lit.to_string()],
                    whole_call_text: bt_lit.to_string(),
                    ..Default::default()
                });
            }
            continue;
        }
        if b == b'\'' {
            let is_char = (i + 2 < n && bytes[i + 2] == b'\'')
                || (i + 3 < n && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'');
            if is_char {
                in_q = b'\'';
            }
            i += 1;
            continue;
        }

        if b == b'(' {
            if let Some(rp) = find_matching_delim(bytes, i, b'(', b')') {
                // Walk backward across callee identifier, `::`, `.`, `->`, `!` (Rust macro), and optional `<T>`
                let mut ce = i;
                while ce > 0 && bytes[ce - 1].is_ascii_whitespace() {
                    ce -= 1;
                }
                let mut is_macro = false;
                if ce > 0 && bytes[ce - 1] == b'!' {
                    is_macro = true;
                    ce -= 1;
                }
                // Skip generic turbofish `::<T>` or `<T>`
                if ce > 0 && bytes[ce - 1] == b'>' {
                    let mut d = 0i32;
                    let mut k = ce;
                    while k > 0 {
                        k -= 1;
                        if bytes[k] == b'>' {
                            d += 1;
                        } else if bytes[k] == b'<' {
                            d -= 1;
                            if d == 0 {
                                ce = k;
                                if ce >= 2 && bytes[ce - 1] == b':' && bytes[ce - 2] == b':' {
                                    ce -= 2;
                                }
                                break;
                            }
                        } else if bytes[k] == b';' || bytes[k] == b'{' {
                            break;
                        }
                    }
                }
                let mut cs = ce;
                while cs > 0 {
                    let ch = bytes[cs - 1];
                    if is_ident_ch(ch) || matches!(ch, b'.' | b':' | b'?' | b'@') {
                        cs -= 1;
                    } else if cs >= 2 && ch == b'>' && bytes[cs - 2] == b'-' {
                        cs -= 2;
                    } else if ch == b')' {
                        // Chained receiver call `Command::new("sh").arg(user_cmd)`
                        // Stop at `.` so we emit both `Command::new("sh")` and `.arg(user_cmd)` cleanly,
                        // while synthesizing receiver prefix if possible!
                        break;
                    } else {
                        break;
                    }
                }
                let raw_callee = std::str::from_utf8(&bytes[cs..ce]).unwrap_or("").trim();
                let mut full_c = raw_callee.trim_start_matches('.').to_string();
                if is_macro && !full_c.is_empty() {
                    full_c.push('!');
                }
                // Recover chained receiver prefix like `Command::new(...).arg(...)` -> `Command.arg`
                if raw_callee.starts_with('.') && cs > 0 && bytes[cs - 1] == b')' {
                    let prefix_str = std::str::from_utf8(&bytes[..cs]).unwrap_or("");
                    if prefix_str.contains("Command::new") || prefix_str.contains("ProcessBuilder") {
                        full_c = format!("Command.{}", full_c);
                    }
                }
                let short_c = full_c
                    .rsplit(|c| c == '.' || c == ':' || c == '>')
                    .next()
                    .unwrap_or(&full_c)
                    .trim_start_matches('-')
                    .to_string();

                if !short_c.is_empty()
                    && !matches!(
                        short_c.as_str(),
                        "if" | "while" | "for" | "match" | "when" | "switch" | "return"
                            | "unless" | "elsif" | "catch" | "sizeof" | "Ok" | "Some" | "Err"
                    )
                {
                    let args_slice = std::str::from_utf8(&bytes[(i + 1)..rp]).unwrap_or("");
                    let raw_args = split_balanced_top_level(args_slice, b',');
                    let mut whole_end = rp;
                    let mut blk_s = rp + 1;
                    while blk_s < n && (bytes[blk_s] == b' ' || bytes[blk_s] == b'\t') {
                        blk_s += 1;
                    }
                    if blk_s < n && bytes[blk_s] == b'{' {
                        if let Some(blk_rp) = find_matching_delim(bytes, blk_s, b'{', b'}') {
                            whole_end = blk_rp;
                        }
                    }
                    let mut whole_txt = std::str::from_utf8(&bytes[cs.min(i)..=whole_end])
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    let mut args_vec = Vec::with_capacity(raw_args.len());
                    for a in &raw_args {
                        if !is_quoted_literal_no_interp(a) {
                            if let Some(sv) = eval_str_expr(a, &cstate.strs, &cstate.ints) {
                                let q = format!("\"{}\"", sv);
                                whole_txt.push_str(" /*const:");
                                whole_txt.push_str(&q);
                                whole_txt.push_str("*/");
                                args_vec.push(q);
                                continue;
                            }
                        }
                        args_vec.push(a.clone());
                    }
                    let recv_v = full_c
                        .rsplit_once('.')
                        .or_else(|| full_c.rsplit_once("->"))
                        .map(|(r, _)| r.trim().to_string())
                        .unwrap_or_default();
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
                    // Recurse into nested call arguments
                    for a in &raw_args {
                        extract_calls_in_expr_4lang(a, line, cstate, out);
                    }
                    i = rp + 1;
                    continue;
                }
            }
        }
        // Ruby zero-arg bang method call inside expressions (`attrs = params.permit!`,
        // `attrs = params.require(:user).permit!`, `User.create(params.permit!)`)
        if b == b'!' && i > 0 && is_ident_ch(bytes[i - 1]) {
            let next_b = bytes.get(i + 1).copied().unwrap_or(0);
            if next_b != b'=' && next_b != b'(' {
                let mut ms = i;
                while ms > 0 && is_ident_ch(bytes[ms - 1]) {
                    ms -= 1;
                }
                if ms > 0 && bytes[ms - 1] == b'.' {
                    let m_ident = std::str::from_utf8(&bytes[ms..=i]).unwrap_or("");
                    let mut rs = ms - 1;
                    while rs > 0 && is_ident_ch(bytes[rs - 1]) {
                        rs -= 1;
                    }
                    let recv = if rs < ms - 1 {
                        std::str::from_utf8(&bytes[rs..(ms - 1)]).unwrap_or("")
                    } else {
                        let prefix = std::str::from_utf8(&bytes[..ms]).unwrap_or("");
                        prefix
                            .rsplit(|c: char| matches!(c, '(' | ',' | '=' | ' ' | '\t'))
                            .find_map(|seg| {
                                let head = seg.split('.').next()?;
                                (!head.is_empty() && head.bytes().all(is_ident_ch)).then_some(head)
                            })
                            .unwrap_or("")
                    };
                    if !m_ident.is_empty() {
                        let full_c = if recv.is_empty() {
                            m_ident.to_string()
                        } else {
                            format!("{recv}.{m_ident}")
                        };
                        let seq = out.len();
                        out.push(ExtractedAstStmt {
                            line,
                            seq,
                            is_call: true,
                            full_callee: full_c,
                            short_callee: m_ident.to_string(),
                            receiver_var: recv.to_string(),
                            whole_call_text: expr.trim().to_string(),
                            ..Default::default()
                        });
                    }
                }
            }
        }
        i += 1;
    }
}

fn find_assignment_eq_4lang(stmt: &str) -> Option<(usize, bool)> {
    let bytes = stmt.as_bytes();
    let mut depth_p = 0i32;
    let mut depth_b = 0i32;
    let mut depth_c = 0i32;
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
        if b == b'"' || b == b'`' {
            in_q = b;
            i += 1;
            continue;
        }
        match b {
            b'(' => depth_p += 1,
            b')' => depth_p = (depth_p - 1).max(0),
            b'[' => depth_b += 1,
            b']' => depth_b = (depth_b - 1).max(0),
            b'{' => depth_c += 1,
            b'}' => depth_c = (depth_c - 1).max(0),
            b'=' if depth_p == 0 && depth_b == 0 && depth_c == 0 => {
                let next = bytes.get(i + 1).copied().unwrap_or(0);
                if next == b'=' || next == b'>' || next == b'~' {
                    i += 2;
                    continue;
                }
                let prev = if i > 0 { bytes[i - 1] } else { 0 };
                if matches!(prev, b'!' | b'<' | b'>' | b'=') {
                    i += 1;
                    continue;
                }
                let is_aug = matches!(prev, b'+' | b'-' | b'*' | b'/' | b'|');
                let lhs_end = if is_aug { i - 1 } else { i };
                return Some((lhs_end, is_aug));
            }
            _ => {}
        }
        i += 1;
    }
    None
}

pub(crate) fn extract_4lang_cst_statements(
    raw_src: &str,
    lang_key: &str,
    lexer_lang: SourceLang,
) -> Vec<ExtractedAstStmt> {
    let empty_i = HashMap::new();
    let empty_s = HashMap::new();
    extract_4lang_cst_statements_with_consts(raw_src, lang_key, lexer_lang, &empty_i, &empty_s)
}

pub(crate) fn extract_4lang_cst_statements_with_consts(
    raw_src: &str,
    lang_key: &str,
    lexer_lang: SourceLang,
    base_ints: &HashMap<String, i64>,
    base_strs: &HashMap<String, String>,
) -> Vec<ExtractedAstStmt> {
    let cleaned_b = strip_comments_for_lang(raw_src.as_bytes(), lexer_lang);
    let cleaned = String::from_utf8(cleaned_b).unwrap_or_else(|_| raw_src.to_string());
    let mut out: Vec<ExtractedAstStmt> = Vec::new();
    let mut file_consts = ConstFoldState {
        ints: base_ints.clone(),
        strs: base_strs.clone(),
    };
    let mut macro_aliases: HashMap<String, String> = HashMap::new();
    let mut mutated_globals: HashSet<String> = HashSet::new();
    if lexer_lang == SourceLang::CCpp {
        let mut d = 0i32;
        for raw_ln in cleaned.lines() {
            let t = raw_ln.trim();
            if d > 0 {
                let st_c = t.trim_end_matches(';').trim();
                if let Some((le, is_aug)) = find_assignment_eq_4lang(st_c) {
                    let l_raw = st_c[..le].trim();
                    if is_aug || (!l_raw.contains(' ') && !l_raw.contains('[')) {
                        for id in extract_vars_4lang(l_raw) {
                            mutated_globals.insert(id);
                        }
                    }
                }
                if st_c.contains("++") || st_c.contains("--") {
                    for id in extract_vars_4lang(st_c) {
                        mutated_globals.insert(id);
                    }
                }
            }
            d = (d + t.bytes().filter(|&b| b == b'{').count() as i32
                - t.bytes().filter(|&b| b == b'}').count() as i32)
                .max(0);
        }
        let (fn_i, fn_s) = collect_ccpp_zero_arg_const_fns(&cleaned, true, &file_consts.ints, &file_consts.strs);
        file_consts.ints.extend(fn_i);
        file_consts.strs.extend(fn_s);
    }
    let mut cstate = file_consts.clone();
    let mut skip_dead_until_depth: Option<i32> = None;
    let mut awaiting_true_if_brace: Option<i32> = None;
    let mut true_if_depths: Vec<i32> = Vec::new();
    let mut just_closed_true_if_depth: Option<i32> = None;
    let mut brace_depth = 0i32;
    let mut in_cpp_preproc_cont = false;
    // POSIX preprocessor active-branch stack: `(parent_active, branch_active, flip_on_else)`
    let mut pp_stack: Vec<(bool, bool, bool)> = Vec::new();
    let mut fstream_vars: HashMap<String, &'static str> = HashMap::new();

    for (idx, raw_ln) in cleaned.lines().enumerate() {
        let line = idx + 1;
        let trimmed = raw_ln.trim();
        let pp_active = pp_stack.last().map(|&(p, b, _)| p && b).unwrap_or(true);
        if in_cpp_preproc_cont {
            in_cpp_preproc_cont = trimmed.ends_with('\\');
            continue;
        }
        if trimmed.is_empty() {
            continue;
        }
        if lexer_lang == SourceLang::CCpp && trimmed.starts_with('#') {
            let dir = trimmed.trim_start_matches('#').trim_start();
            if let Some(rest) = dir.strip_prefix("ifdef ") {
                let sym = rest.split_whitespace().next().unwrap_or("");
                let take = !matches!(sym, "_WIN32" | "WIN32" | "_WIN64" | "_MSC_VER");
                pp_stack.push((pp_active, take, take));
            } else if dir.starts_with("ifndef ") {
                pp_stack.push((pp_active, true, true));
            } else if let Some(rest) = dir.strip_prefix("if ") {
                let take = crate::rust_ccpp_buffer_bounds::eval_posix_pp_cond(rest);
                pp_stack.push((pp_active, take, take));
            } else if let Some(rest) = dir.strip_prefix("elif ") {
                if let Some(last) = pp_stack.last_mut() {
                    if last.2 {
                        last.1 = false;
                    } else {
                        let take = crate::rust_ccpp_buffer_bounds::eval_posix_pp_cond(rest);
                        last.1 = take;
                        last.2 = take;
                    }
                }
            } else if dir.starts_with("else") {
                if let Some(last) = pp_stack.last_mut() {
                    last.1 = !last.2;
                    last.2 = true;
                }
            } else if dir.starts_with("endif") {
                let _ = pp_stack.pop();
            } else if pp_active {
                if let Some(rest_def) = dir.strip_prefix("define ") {
                    let def_clean = rest_def.trim_end_matches('\\').trim();
                    let mut sp = def_clean.splitn(2, char::is_whitespace);
                    let m_name = sp.next().unwrap_or("").trim();
                    let m_val = sp.next().unwrap_or("").trim();
                    if !m_name.is_empty()
                        && !m_name.contains('(')
                        && m_name.bytes().all(is_ident_ch)
                        && !m_val.is_empty()
                    {
                        if let Some(iv) = eval_int_expr(m_val, &cstate.ints, 0) {
                            file_consts.ints.insert(m_name.to_string(), iv);
                            cstate.ints.insert(m_name.to_string(), iv);
                        } else if let Some(sv) = eval_str_expr(m_val, &cstate.strs, &cstate.ints) {
                            file_consts.strs.insert(m_name.to_string(), sv.clone());
                            cstate.strs.insert(m_name.to_string(), sv);
                        } else if m_val.bytes().all(|b| is_ident_ch(b) || b == b':') {
                            let resolved = macro_aliases
                                .get(m_val)
                                .cloned()
                                .unwrap_or_else(|| m_val.to_string());
                            macro_aliases.insert(m_name.to_string(), resolved);
                        }
                    }
                }
            }
            in_cpp_preproc_cont = trimmed.ends_with('\\');
            continue;
        }
        if !pp_active {
            continue;
        }
        if trimmed.starts_with("#include")
            || trimmed.starts_with("use ")
            || trimmed.starts_with("import ")
            || trimmed.starts_with("package ")
        {
            continue;
        }

        let opens = trimmed.bytes().filter(|&b| b == b'{').count() as i32;
        let closes = trimmed.bytes().filter(|&b| b == b'}').count() as i32;

        if let Some(dead_d) = skip_dead_until_depth {
            brace_depth = (brace_depth + opens - closes).max(0);
            if lexer_lang == SourceLang::Ruby {
                if trimmed == "end" || trimmed == "else" || trimmed.starts_with("elsif ") {
                    skip_dead_until_depth = None;
                }
            } else if brace_depth <= dead_d {
                skip_dead_until_depth = None;
            }
            continue;
        }

        if let Some(d_wait) = awaiting_true_if_brace.take() {
            if trimmed.starts_with('{') && opens > closes && brace_depth == d_wait {
                true_if_depths.push(d_wait);
            } else {
                just_closed_true_if_depth = Some(d_wait);
            }
        }
        if let Some(d_if) = just_closed_true_if_depth.take() {
            if brace_depth == d_if
                && (trimmed == "else"
                    || trimmed.starts_with("else ")
                    || trimmed.starts_with("else{")
                    || trimmed.starts_with("elsif "))
            {
                let new_depth = (brace_depth + opens - closes).max(0);
                let closed_inline = opens > 0 && new_depth <= d_if;
                if !closed_inline {
                    skip_dead_until_depth = Some(d_if);
                }
                brace_depth = new_depth;
                continue;
            }
        }
        if trimmed == "}" {
            brace_depth = (brace_depth - 1).max(0);
            if true_if_depths.last() == Some(&brace_depth) {
                true_if_depths.pop();
                just_closed_true_if_depth = Some(brace_depth);
            }
            continue;
        }
        if trimmed.starts_with("} else") || trimmed.starts_with("}else") {
            let d_after = (brace_depth - 1).max(0);
            if true_if_depths.last() == Some(&d_after) {
                true_if_depths.pop();
                let new_depth = (brace_depth + opens - closes).max(0);
                let after_kw = trimmed.trim_start_matches('}').trim().trim_start_matches("else").trim();
                let closed_inline = after_kw.contains('{') && new_depth <= d_after;
                if !closed_inline {
                    skip_dead_until_depth = Some(d_after);
                }
                brace_depth = new_depth;
                continue;
            }
        }

        // Reset function-local const-folding on new function header while preserving file/helper constants
        if (lexer_lang == SourceLang::Rust && (trimmed.starts_with("fn ") || trimmed.starts_with("pub fn ") || trimmed.starts_with("pub async fn ") || trimmed.starts_with("async fn ")))
            || (lexer_lang == SourceLang::Kotlin && (trimmed.starts_with("fun ") || trimmed.contains(" fun ")))
            || (lexer_lang == SourceLang::Ruby && trimmed.starts_with("def "))
            || (lexer_lang == SourceLang::CCpp && brace_depth == 0 && opens > closes && !trimmed.contains('='))
        {
            cstate = file_consts.clone();
            true_if_depths.clear();
            awaiting_true_if_brace = None;
            just_closed_true_if_depth = None;
            // Kotlin single-expression function `fun f(x: String) = sink(x)`
            if lexer_lang == SourceLang::Kotlin && !trimmed.contains('{') {
                if let Some(eq_idx) = trimmed.find('=') {
                    let expr_rhs = trimmed[eq_idx + 1..].trim();
                    extract_calls_in_expr_4lang(expr_rhs, line, &cstate, &mut out);
                }
                continue;
            }
            brace_depth = (brace_depth + opens - closes).max(0);
            continue;
        }

        // Dead-branch pruning on constant `if (...)` conditions
        if trimmed.starts_with("if ") || trimmed.starts_with("if(") {
            let after_if = trimmed.trim_start_matches("if").trim();
            let (cond_part, after_cond_tail) = if after_if.starts_with('(') {
                if let Some(rp) = find_matching_delim(after_if.as_bytes(), 0, b'(', b')') {
                    (
                        after_if.get(1..rp).unwrap_or(after_if).trim(),
                        after_if.get((rp + 1)..).unwrap_or("").trim(),
                    )
                } else {
                    (after_if, "")
                }
            } else {
                (
                    after_if
                        .trim_end_matches('{')
                        .trim_end_matches("then")
                        .trim(),
                    "",
                )
            };
            match eval_bool_cond(cond_part, &cstate.ints, &cstate.strs, 0) {
                Some(false) => {
                    let new_depth = (brace_depth + opens - closes).max(0);
                    let closed_inline = opens > 0 && new_depth <= brace_depth;
                    if !closed_inline {
                        skip_dead_until_depth = Some(brace_depth);
                    }
                    brace_depth = new_depth;
                    continue;
                }
                Some(true) => {
                    if opens > closes {
                        true_if_depths.push(brace_depth);
                    } else if opens == 0 {
                        if after_cond_tail.is_empty() {
                            awaiting_true_if_brace = Some(brace_depth);
                            continue;
                        }
                        just_closed_true_if_depth = Some(brace_depth);
                    } else {
                        just_closed_true_if_depth = Some(brace_depth);
                    }
                }
                None => {}
            }
        }

        let stmt_clean = trimmed.trim_end_matches(';').trim();

        // Ruby `iterable.each do |x|` / `iterable.map { |x| ... }` block parameter taint propagation
        if lang_key == "ruby" {
            if let Some(do_pos) = stmt_clean.find(" do |").or_else(|| stmt_clean.find("{ |")).or_else(|| stmt_clean.find("{|")) {
                let recv_part = stmt_clean[..do_pos].trim();
                let recv_expr = recv_part
                    .rsplit_once('.')
                    .map(|(r, _)| r.trim())
                    .unwrap_or(recv_part);
                let after_bar = &stmt_clean[do_pos..];
                if let Some(b1) = after_bar.find('|') {
                    let rest_b = &after_bar[b1 + 1..];
                    if let Some(b2) = rest_b.find('|') {
                        let raw_bparams = &rest_b[..b2];
                        let mut bp_names = Vec::new();
                        for bp in raw_bparams.split(',') {
                            let bn = bp.trim().trim_start_matches('*').trim_start_matches('&').trim();
                            if !bn.is_empty() && bn.bytes().all(is_ident_ch) {
                                bp_names.push(bn.to_string());
                            }
                        }
                        if !bp_names.is_empty() && !recv_expr.is_empty() {
                            let seq = out.len();
                            out.push(ExtractedAstStmt {
                                line,
                                seq,
                                is_assign: true,
                                lhs_vars: bp_names,
                                rhs_text: recv_expr.to_string(),
                                ..Default::default()
                            });
                            extract_calls_in_expr_4lang(recv_expr, line, &cstate, &mut out);
                            let body_tail = rest_b[b2 + 1..].trim().trim_end_matches('}').trim();
                            if !body_tail.is_empty() {
                                extract_calls_in_expr_4lang(body_tail, line, &cstate, &mut out);
                            }
                        }
                    }
                }
            }
        }

        // Kotlin trailing-lambda & scope-function (`expr?.let { p -> ... }` or implicit `it`) propagation
        if lexer_lang == SourceLang::Kotlin {
            for scope_kw in &[
                "?.let", ".let", "?.also", ".also", "?.run", ".run", "?.forEach", ".forEach", "?.map", ".map",
            ] {
                if let Some(sk_pos) = stmt_clean.find(scope_kw) {
                    let recv_expr = stmt_clean[..sk_pos].trim();
                    let after_kw = stmt_clean[sk_pos + scope_kw.len()..].trim();
                    if !recv_expr.is_empty() && after_kw.starts_with('{') {
                        let inner_l = after_kw[1..].trim();
                        let (lam_params, body_after) = if let Some(arr_pos) = inner_l.find("->") {
                            let cand_p = inner_l[..arr_pos].trim();
                            if !cand_p.contains('(') && !cand_p.contains('{') {
                                let p_vec: Vec<String> = cand_p
                                    .split(',')
                                    .map(|x| x.split(':').next().unwrap_or(x).trim().to_string())
                                    .filter(|x| !x.is_empty() && x.bytes().all(is_ident_ch))
                                    .collect();
                                (p_vec, inner_l[arr_pos + 2..].trim().trim_end_matches('}').trim())
                            } else {
                                (vec!["it".to_string()], inner_l.trim_end_matches('}').trim())
                            }
                        } else {
                            (vec!["it".to_string()], inner_l.trim_end_matches('}').trim())
                        };
                        if !lam_params.is_empty() {
                            let seq = out.len();
                            out.push(ExtractedAstStmt {
                                line,
                                seq,
                                is_assign: true,
                                lhs_vars: lam_params,
                                rhs_text: recv_expr.to_string(),
                                ..Default::default()
                            });
                            extract_calls_in_expr_4lang(recv_expr, line, &cstate, &mut out);
                            if !body_after.is_empty() {
                                extract_calls_in_expr_4lang(body_after, line, &cstate, &mut out);
                            }
                        }
                    }
                    break;
                }
            }
        }

        // Ruby parenthesized/chained bang or unparenthesized top-level command call:
        // e.g. `system "ping #{host}"`, `eval user_code`, `params.permit!`, `params.require(:u).permit!`
        if lang_key == "ruby" && !stmt_clean.contains('=') {
            if !stmt_clean.contains('(') {
                let mut sp = stmt_clean.splitn(2, char::is_whitespace);
                let head = sp.next().unwrap_or("").trim();
                let rest = sp.next().unwrap_or("").trim();
                let valid_head = !head.is_empty()
                    && !is_keyword_4lang(head)
                    && head
                        .bytes()
                        .all(|b| is_ident_ch(b) || matches!(b, b'.' | b':' | b'!' | b'?'));
                let has_call_shape = !rest.is_empty() || head.contains('.') || head.ends_with('!');
                if valid_head && has_call_shape {
                    let short_c = head.rsplit(|c| c == '.' || c == ':').next().unwrap_or(head).to_string();
                    let raw_args = if rest.is_empty() {
                        Vec::new()
                    } else {
                        split_balanced_top_level(rest, b',')
                    };
                    let seq = out.len();
                    out.push(ExtractedAstStmt {
                        line,
                        seq,
                        is_call: true,
                        full_callee: head.to_string(),
                        short_callee: short_c,
                        args_text: raw_args,
                        whole_call_text: stmt_clean.to_string(),
                        ..Default::default()
                    });
                }
            } else if stmt_clean.ends_with('!') {
                if let Some((_, tail_m)) = stmt_clean.rsplit_once(").") {
                    if !tail_m.is_empty() && tail_m.bytes().all(|b| is_ident_ch(b) || b == b'!') {
                        let recv = stmt_clean.split('.').next().unwrap_or("").trim();
                        let full_c = if !recv.is_empty() && recv.bytes().all(is_ident_ch) {
                            format!("{}.{}", recv, tail_m)
                        } else {
                            tail_m.to_string()
                        };
                        let seq = out.len();
                        out.push(ExtractedAstStmt {
                            line,
                            seq,
                            is_call: true,
                            full_callee: full_c,
                            short_callee: tail_m.to_string(),
                            whole_call_text: stmt_clean.to_string(),
                            ..Default::default()
                        });
                    }
                }
            }
        }

        // Return statement tracking
        if let Some(ret_e) = stmt_clean.strip_prefix("return ") {
            let r_trim = ret_e.trim();
            if !r_trim.is_empty() {
                let seq = out.len();
                out.push(ExtractedAstStmt {
                    line,
                    seq,
                    is_return: true,
                    rhs_text: r_trim.to_string(),
                    ..Default::default()
                });
            }
            extract_calls_in_expr_4lang(r_trim, line, &cstate, &mut out);
            brace_depth = (brace_depth + opens - closes).max(0);
            continue;
        }

        // Assignment & container write detection
        let is_fn_hdr = lexer_lang == SourceLang::CCpp
            && stmt_clean.ends_with('{')
            && stmt_clean.contains('(')
            && !stmt_clean.contains('=');
        if !is_fn_hdr {
            if let Some((lhs_end, is_aug)) = find_assignment_eq_4lang(stmt_clean) {
                let eq_pos = if is_aug { lhs_end + 1 } else { lhs_end };
                let raw_lhs = stmt_clean[..lhs_end].trim();
                let raw_rhs = stmt_clean.get(eq_pos + 1..).unwrap_or("").trim();

                // Map/array subscript write `m["k"] = val` or `buf[i - 1] = '\0'`
                if let Some(lb) = raw_lhs.find('[') {
                    if raw_lhs.ends_with(']') && !raw_lhs[..lb].trim().contains(' ') {
                        let base_v = raw_lhs[..lb].trim();
                        let key_e = raw_lhs[lb + 1..raw_lhs.len() - 1].trim();
                        if !base_v.is_empty() && !key_e.is_empty() {
                            let seq = out.len();
                            out.push(ExtractedAstStmt {
                                line,
                                seq,
                                container_write: ContainerWriteOp::MapSet {
                                    var: base_v.to_string(),
                                    key: key_e.to_string(),
                                    val_expr: raw_rhs.to_string(),
                                },
                                ..Default::default()
                            });
                            extract_calls_in_expr_4lang(raw_rhs, line, &cstate, &mut out);
                            brace_depth = (brace_depth + opens - closes).max(0);
                            continue;
                        }
                    }
                }

                // Extract clean LHS variable name (handling `let mut x: String = ...`, `val x: String = ...`, `const char *p = ...`)
                let lhs_before_colon = raw_lhs.split(':').next().unwrap_or(raw_lhs).trim();
                let lhs_no_arr = lhs_before_colon.split('[').next().unwrap_or(lhs_before_colon).trim();
                let lhs_tok = lhs_no_arr
                    .rsplit(|c: char| c.is_ascii_whitespace() || c == '*' || c == '&')
                    .find(|t| !t.is_empty() && !is_keyword_4lang(t))
                    .unwrap_or("");
                if !lhs_tok.is_empty() && !raw_rhs.is_empty() {
                    let clean_lhs = lhs_tok.trim_start_matches('@').to_string();
                    let mut rhs_expanded = raw_rhs.to_string();
                    if lexer_lang == SourceLang::CCpp && !macro_aliases.is_empty() {
                        for (m_k, m_v) in &macro_aliases {
                            let pat = format!("{}(", m_k);
                            if rhs_expanded.contains(&pat) {
                                rhs_expanded = rhs_expanded.replace(&pat, &format!("{}(", m_v));
                            }
                        }
                    }
                    let eff_rhs = if is_aug {
                        cstate.ints.remove(&clean_lhs);
                        cstate.strs.remove(&clean_lhs);
                        format!("{} + ({})", clean_lhs, rhs_expanded)
                    } else {
                        if brace_depth == 0 && mutated_globals.contains(&clean_lhs) {
                            cstate.ints.remove(&clean_lhs);
                            cstate.strs.remove(&clean_lhs);
                        } else if let Some(iv) = eval_int_expr(&rhs_expanded, &cstate.ints, 0) {
                            if brace_depth == 0 {
                                file_consts.ints.insert(clean_lhs.clone(), iv);
                            }
                            cstate.ints.insert(clean_lhs.clone(), iv);
                            cstate.strs.remove(&clean_lhs);
                        } else if let Some(sv) = eval_str_expr(&rhs_expanded, &cstate.strs, &cstate.ints) {
                            if brace_depth == 0 {
                                file_consts.strs.insert(clean_lhs.clone(), sv.clone());
                            }
                            cstate.strs.insert(clean_lhs.clone(), sv);
                            cstate.ints.remove(&clean_lhs);
                        } else {
                            cstate.ints.remove(&clean_lhs);
                            cstate.strs.remove(&clean_lhs);
                        }
                        rhs_expanded
                    };
                    let seq = out.len();
                    out.push(ExtractedAstStmt {
                        line,
                        seq,
                        is_assign: true,
                        lhs_vars: vec![clean_lhs],
                        rhs_text: eff_rhs,
                        ..Default::default()
                    });
                    let prev_rhs_calls = out.len();
                    extract_calls_in_expr_4lang(raw_rhs, line, &cstate, &mut out);
                    if lexer_lang == SourceLang::CCpp {
                        normalize_and_propagate_ccpp_calls(
                            &mut out,
                            prev_rhs_calls,
                            line,
                            &macro_aliases,
                            &fstream_vars,
                            &mut cstate,
                        );
                    }
                    brace_depth = (brace_depth + opens - closes).max(0);
                    continue;
                }
            }
        }

        if lexer_lang == SourceLang::CCpp && !stmt_clean.contains('(') && !stmt_clean.contains('=') {
            for (kw, tag) in [
                ("std::ifstream ", "ifstream.open"),
                ("ifstream ", "ifstream.open"),
                ("std::ofstream ", "ofstream.open"),
                ("ofstream ", "ofstream.open"),
                ("std::fstream ", "fstream.open"),
                ("fstream ", "fstream.open"),
            ] {
                if let Some(v_nm) = stmt_clean.strip_prefix(kw).map(str::trim) {
                    if !v_nm.is_empty() && v_nm.bytes().all(is_ident_ch) {
                        fstream_vars.insert(v_nm.to_string(), tag);
                    }
                }
            }
        }

        // C/C++ destination-buffer & out-parameter reader propagation
        let prev_call_idx = out.len();
        extract_calls_in_expr_4lang(stmt_clean, line, &cstate, &mut out);
        if lexer_lang == SourceLang::CCpp {
            normalize_and_propagate_ccpp_calls(
                &mut out,
                prev_call_idx,
                line,
                &macro_aliases,
                &fstream_vars,
                &mut cstate,
            );
        }
        brace_depth = (brace_depth + opens - closes).max(0);
    }
    out
}

fn normalize_ccpp_callee_name(raw: &str, macro_aliases: &HashMap<String, String>) -> String {
    let aliased = macro_aliases.get(raw).map(|s| s.as_str()).unwrap_or(raw);
    match aliased {
        "_popen" => "popen".to_string(),
        "_snprintf" => "snprintf".to_string(),
        "_vsnprintf" => "vsnprintf".to_string(),
        "_execl" => "execl".to_string(),
        "_execlp" => "execlp".to_string(),
        "_execle" => "execle".to_string(),
        "_execv" => "execv".to_string(),
        "_execvp" => "execvp".to_string(),
        "_spawnl" | "_spawnlp" | "_spawnle" | "_spawnv" | "_spawnvp" | "_spawnvpe" | "spawnl" | "spawnlp" | "spawnv" | "spawnvp" => {
            "execl".to_string()
        }
        "_open" | "_sopen" => "open".to_string(),
        "_unlink" => "unlink".to_string(),
        "_mktemp" => "mktemp".to_string(),
        _ => aliased.to_string(),
    }
}

fn expand_ccpp_arg_macro_tokens(arg: &str, macro_aliases: &HashMap<String, String>) -> String {
    if macro_aliases.is_empty() {
        return arg.to_string();
    }
    let bytes = arg.as_bytes();
    let mut out = String::with_capacity(arg.len() + 8);
    let mut i = 0usize;
    let mut in_q = 0u8;
    while i < bytes.len() {
        let Some(ch) = arg.get(i..).and_then(|s| s.chars().next()) else {
            break;
        };
        if in_q != 0 {
            out.push(ch);
            i += ch.len_utf8();
            if ch == '\\' {
                if let Some(esc) = arg.get(i..).and_then(|s| s.chars().next()) {
                    out.push(esc);
                    i += esc.len_utf8();
                }
                continue;
            }
            if ch.len_utf8() == 1 && (ch as u8) == in_q {
                in_q = 0;
            }
            continue;
        }
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            in_q = b;
            out.push(ch);
            i += 1;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let st = i;
            i += 1;
            while i < bytes.len() && is_ident_ch(bytes[i]) {
                i += 1;
            }
            let tok = arg.get(st..i).unwrap_or("");
            if let Some(al) = macro_aliases.get(tok) {
                out.push_str(al);
            } else {
                out.push_str(tok);
            }
            continue;
        }
        if b < 0x80 {
            out.push(b as char);
            i += 1;
        } else if let Some(ch) = arg.get(i..).and_then(|s| s.chars().next()) {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            i += 1;
        }
    }
    out
}

fn normalize_and_propagate_ccpp_calls(
    out: &mut Vec<ExtractedAstStmt>,
    start_idx: usize,
    line: usize,
    macro_aliases: &HashMap<String, String>,
    fstream_vars: &HashMap<String, &'static str>,
    cstate: &mut ConstFoldState,
) {
    let end_idx = out.len();
    let mut synth: Vec<ExtractedAstStmt> = Vec::new();
    for idx in start_idx..end_idx {
        if !out[idx].is_call {
            continue;
        }
        let norm_sc = normalize_ccpp_callee_name(&out[idx].short_callee, macro_aliases);
        if norm_sc != out[idx].short_callee {
            if out[idx].full_callee == out[idx].short_callee {
                out[idx].full_callee = norm_sc.clone();
            }
            out[idx].short_callee = norm_sc;
        }
        if out[idx].short_callee == "open" && !out[idx].receiver_var.is_empty() {
            if let Some(&fs_callee) = fstream_vars.get(out[idx].receiver_var.as_str()) {
                out[idx].full_callee = fs_callee.to_string();
            }
        }
        if !macro_aliases.is_empty() {
            for a_mut in &mut out[idx].args_text {
                *a_mut = expand_ccpp_arg_macro_tokens(a_mut, macro_aliases);
            }
        }
        let sc = out[idx].short_callee.as_str();
        let args = &out[idx].args_text;
        let out_arg_idx = match sc {
            "fgets" | "gets" | "fread" if !args.is_empty() => Some(0usize),
            "recv" | "recvfrom" | "read" | "scanf" if args.len() >= 2 => Some(1usize),
            "fscanf" if args.len() >= 3 => Some(2usize),
            _ => None,
        };
        if let Some(ai) = out_arg_idx {
            if let Some(dst_v) = extract_vars_4lang(&args[ai]).into_iter().next() {
                cstate.ints.remove(&dst_v);
                cstate.strs.remove(&dst_v);
                synth.push(ExtractedAstStmt {
                    line,
                    seq: end_idx + synth.len(),
                    is_assign: true,
                    lhs_vars: vec![dst_v],
                    rhs_text: "__deadhand_ext_input()".to_string(),
                    ..Default::default()
                });
            }
            continue;
        }
        if matches!(sc, "strcpy" | "strncpy" | "memcpy" | "memmove") && args.len() >= 2 {
            if let Some(dst_v) = extract_vars_4lang(&args[0]).into_iter().next() {
                let src_e = args[1].trim().to_string();
                if let Some(sv) = eval_str_expr(&src_e, &cstate.strs, &cstate.ints) {
                    cstate.strs.insert(dst_v.clone(), sv);
                    cstate.ints.remove(&dst_v);
                } else {
                    cstate.strs.remove(&dst_v);
                    cstate.ints.remove(&dst_v);
                }
                synth.push(ExtractedAstStmt {
                    line,
                    seq: end_idx + synth.len(),
                    is_assign: true,
                    lhs_vars: vec![dst_v],
                    rhs_text: src_e,
                    ..Default::default()
                });
            }
        } else if matches!(sc, "strcat" | "strncat") && args.len() >= 2 {
            if let Some(dst_v) = extract_vars_4lang(&args[0]).into_iter().next() {
                let src_e = args[1].trim();
                let comb = format!("{} + ({})", dst_v, src_e);
                if eval_str_expr(src_e, &cstate.strs, &cstate.ints).is_none() {
                    cstate.strs.remove(&dst_v);
                    cstate.ints.remove(&dst_v);
                }
                synth.push(ExtractedAstStmt {
                    line,
                    seq: end_idx + synth.len(),
                    is_assign: true,
                    lhs_vars: vec![dst_v],
                    rhs_text: comb,
                    ..Default::default()
                });
            }
        } else if sc == "sprintf" && args.len() >= 2 {
            if let Some(dst_v) = extract_vars_4lang(&args[0]).into_iter().next() {
                cstate.strs.remove(&dst_v);
                cstate.ints.remove(&dst_v);
                synth.push(ExtractedAstStmt {
                    line,
                    seq: end_idx + synth.len(),
                    is_assign: true,
                    lhs_vars: vec![dst_v],
                    rhs_text: args[1..].join(" + "),
                    ..Default::default()
                });
            }
        } else if sc == "snprintf" && args.len() >= 3 {
            if let Some(dst_v) = extract_vars_4lang(&args[0]).into_iter().next() {
                cstate.strs.remove(&dst_v);
                cstate.ints.remove(&dst_v);
                synth.push(ExtractedAstStmt {
                    line,
                    seq: end_idx + synth.len(),
                    is_assign: true,
                    lhs_vars: vec![dst_v],
                    rhs_text: args[2..].join(" + "),
                    ..Default::default()
                });
            }
        }
    }
    out.extend(synth);
}

pub(crate) fn analyze_4lang_cst_cfg_ssa(
    raw_src: &str,
    lang: SourceLang,
    file_path: &str,
) -> FileAstCfgSsaSummary {
    let cleaned_b = strip_comments_for_lang(raw_src.as_bytes(), lang);
    let cleaned = String::from_utf8(cleaned_b).unwrap_or_else(|_| raw_src.to_string());
    let lang_key = match lang {
        SourceLang::Rust => "rust",
        SourceLang::Kotlin => "kotlin",
        SourceLang::Ruby => "ruby",
        _ => "cpp",
    };

    let mut functions = extract_functions_4lang(&cleaned, lang, file_path);
    let stmts = extract_4lang_cst_statements(raw_src, lang_key, lang);
    let lines: Vec<&str> = cleaned.lines().collect();
    let total_lines = lines.len().max(1);

    let mut blocks: Vec<CfgBasicBlock> = Vec::new();
    let mut phi_nodes: Vec<CfgPhiNode> = Vec::new();
    let mut ssa_versions: HashMap<String, u32> = HashMap::new();
    let mut dominator_kills: Vec<CfgDominatorGuardKill> = Vec::new();
    let mut reassignment_kills = 0usize;

    // Build basic blocks, dominator guard kills, and branch join Phi-SSA nodes
    let mut cur_block_start = 1usize;
    let mut cur_defs: Vec<(String, u32)> = Vec::new();
    let mut branch_tainted_vars: HashMap<String, (u32, bool)> = HashMap::new();

    for (idx, &raw_ln) in lines.iter().enumerate() {
        let lineno = idx + 1;
        let t = raw_ln.trim();
        if t.is_empty() {
            continue;
        }
        let is_branch_hdr = t.starts_with("if ")
            || t.starts_with("if(")
            || t.starts_with("else")
            || t.starts_with("elsif ")
            || t.starts_with("unless ")
            || t.starts_with("match ")
            || t.starts_with("when ");
        if is_branch_hdr && lineno > cur_block_start {
            let bid = blocks.len();
            blocks.push(CfgBasicBlock {
                block_id: bid,
                start_line: cur_block_start,
                end_line: lineno - 1,
                terminator: CfgTerminator::Fallthrough,
                succs: vec![bid + 1],
                ssa_defs: std::mem::take(&mut cur_defs),
                phi_nodes: Vec::new(),
            });
            cur_block_start = lineno;
        }

        let enclosing_scope_end = functions
            .iter()
            .find(|f| lineno >= f.start_line && lineno <= f.end_line)
            .map(|f| f.end_line)
            .unwrap_or(total_lines);

        // Guard dominator kills:
        // - Rust/Kotlin/C++: `if !is_allowed(x) { return ... }` / `require(isAllowed(x))`
        // - Ruby: `return unless allowed?(x)` / `raise unless valid?(x)`
        if (t.starts_with("if ") || t.starts_with("if(") || t.starts_with("unless "))
            && (t.contains("return") || t.contains("panic!") || t.contains("raise ") || t.contains("throw ") || t.contains("Err("))
        {
            for v in extract_vars_4lang(t) {
                if t.contains("allow") || t.contains("valid") || t.contains("digits") || t.contains("alphanumeric") || t.contains("parse") {
                    dominator_kills.push(CfgDominatorGuardKill {
                        var_name: v,
                        guard_line: lineno,
                        effective_from_line: lineno + 1,
                        scope_end_line: enclosing_scope_end,
                        guard_kind: "dominator_validation_guard",
                    });
                }
            }
        }
        if lang == SourceLang::Kotlin && t.starts_with("require(") {
            for v in extract_vars_4lang(t) {
                dominator_kills.push(CfgDominatorGuardKill {
                    var_name: v,
                    guard_line: lineno,
                    effective_from_line: lineno + 1,
                    scope_end_line: enclosing_scope_end,
                    guard_kind: "kotlin_require_precondition",
                });
            }
        }
        if lang == SourceLang::Ruby && (t.starts_with("return unless ") || t.starts_with("raise unless ")) {
            for v in extract_vars_4lang(t) {
                dominator_kills.push(CfgDominatorGuardKill {
                    var_name: v,
                    guard_line: lineno,
                    effective_from_line: lineno + 1,
                    scope_end_line: enclosing_scope_end,
                    guard_kind: "ruby_unless_guard",
                });
            }
        }
    }

    for st in &stmts {
        if st.is_assign {
            let rhs_vars = extract_vars_4lang(&st.rhs_text);
            let is_const = rhs_vars.is_empty();
            for lv in &st.lhs_vars {
                let prev_v = ssa_versions.get(lv).copied().unwrap_or(0);
                let next_v = prev_v + 1;
                ssa_versions.insert(lv.clone(), next_v);
                cur_defs.push((lv.clone(), next_v));
                if prev_v > 0 && is_const {
                    reassignment_kills += 1;
                }
                if let Some((old_ver, old_taint)) = branch_tainted_vars.insert(lv.clone(), (next_v, !is_const)) {
                    phi_nodes.push(CfgPhiNode {
                        var_name: lv.clone(),
                        dst_version: next_v + 1,
                        incoming_versions: vec![old_ver, next_v],
                        may_tainted: old_taint || !is_const,
                        join_line: st.line,
                    });
                }
            }
        }
    }

    let last_bid = blocks.len();
    blocks.push(CfgBasicBlock {
        block_id: last_bid,
        start_line: cur_block_start,
        end_line: total_lines,
        terminator: CfgTerminator::Return,
        succs: Vec::new(),
        ssa_defs: cur_defs,
        phi_nodes: phi_nodes.clone(),
    });

    // Populate IrFunctionSummary calls, return_vars, and bitmasks for inter-procedural analysis
    for f in &mut functions {
        let param_set: HashSet<String> = f.params.iter().map(|p| p.name.clone()).collect();
        for st in &stmts {
            if st.line < f.start_line || st.line > f.end_line {
                continue;
            }
            if st.is_call {
                let mut arg_vars_list = Vec::new();
                for a in &st.args_text {
                    let av = extract_vars_4lang(a);
                    for (p_idx, p) in f.params.iter().enumerate() {
                        if p_idx < 31 && av.iter().any(|x| x == &p.name) {
                            if matches!(
                                st.short_callee.as_str(),
                                "system" | "popen" | "strcpy" | "sprintf" | "exec" | "rawQuery" | "eval"
                            ) {
                                f.sink_param_mask |= 1u32 << p_idx;
                            }
                        }
                    }
                    arg_vars_list.push(av);
                }
                f.calls.push(IrCallSite {
                    callee: st.full_callee.clone(),
                    receiver: if st.receiver_var.is_empty() {
                        None
                    } else {
                        Some(st.receiver_var.clone())
                    },
                    arg_vars: arg_vars_list,
                    generic_type_args: 0,
                    line: st.line,
                });
            }
            if st.is_return {
                for rv in extract_vars_4lang(&st.rhs_text) {
                    if param_set.contains(&rv) {
                        for (p_idx, p) in f.params.iter().enumerate() {
                            if p_idx < 31 && p.name == rv {
                                f.param_to_return_mask |= 1u32 << p_idx;
                            }
                        }
                    }
                    if !f.return_vars.contains(&rv) {
                        f.return_vars.push(rv);
                    }
                }
            }
        }
    }

    let ast_nodes = stmts.len() + functions.len() * 4 + blocks.len() * 2;
    FileAstCfgSsaSummary {
        normalized_source: cleaned,
        generic_calls_stripped: 0,
        ast_node_count: ast_nodes.max(1),
        ast_error_nodes: 0,
        parser_engine: "deadhand-4lang-cst-ssa-v1",
        blocks,
        phi_nodes,
        ssa_max_versions: ssa_versions,
        dominator_kills,
        ssa_reassignment_kills: reassignment_kills,
        functions,
    }
}
