// DEADHAND tree-sitter Constant-Folding, Dead-Branch Elimination, CHA Helper Summary
// & Container Key/Index-Sensitive Dataflow Engine (ABI v1000)
// SPDX-License-Identifier: MIT
// Pure textbook static program analysis (Constant Propagation Lattice + Dead-Branch Pruning
// + Map-Key / List-Index Container Sensitivity + Class-Hierarchy Return Summaries).
// Zero `.unwrap()`, zero `.expect()`, zero panics, <= 240 chars per line.

use std::collections::{HashMap, HashSet};

#[derive(Clone, Debug, Default)]
pub struct ConstFoldState {
    pub ints: HashMap<String, i64>,
    pub strs: HashMap<String, String>,
}

#[derive(Clone, Debug, Default)]
pub struct HelperSummaryMap {
    pub const_return_methods: HashSet<String>,
    pub source_return_methods: HashSet<String>,
    pub sanitizer_methods: HashSet<String>,
    pub const_ints: HashMap<String, i64>,
    pub const_strs: HashMap<String, String>,
}

#[derive(Clone, Debug, Default)]
pub struct ContainerTaintState {
    pub map_entries: HashMap<(String, String), bool>,
    pub list_entries: HashMap<String, Vec<bool>>,
}

impl ContainerTaintState {
    pub fn clear(&mut self) {
        self.map_entries.clear();
        self.list_entries.clear();
    }

    pub fn set_map_key(&mut self, var: &str, key: &str, tainted: bool) {
        let v = var.trim().trim_start_matches('$').to_string();
        let k = unquote_lit(key);
        if !v.is_empty() && !k.is_empty() {
            self.map_entries.insert((v, k), tainted);
        }
    }

    pub fn get_map_key(&self, var: &str, key: &str) -> Option<bool> {
        let v = var.trim().trim_start_matches('$');
        let k = unquote_lit(key);
        if v.is_empty() || k.is_empty() {
            return None;
        }
        self.map_entries.get(&(v.to_string(), k)).copied()
    }

    pub fn list_push(&mut self, var: &str, tainted: bool) {
        let v = var.trim().trim_start_matches('$').to_string();
        if !v.is_empty() {
            let vec = self.list_entries.entry(v).or_default();
            if vec.len() < 128 {
                vec.push(tainted);
            }
        }
    }

    pub fn list_insert(&mut self, var: &str, idx: usize, tainted: bool) {
        let v = var.trim().trim_start_matches('$').to_string();
        if !v.is_empty() {
            let vec = self.list_entries.entry(v).or_default();
            if vec.len() < 128 {
                let pos = idx.min(vec.len());
                vec.insert(pos, tainted);
            }
        }
    }

    pub fn list_remove(&mut self, var: &str, idx: usize) {
        let v = var.trim().trim_start_matches('$');
        if let Some(vec) = self.list_entries.get_mut(v) {
            if idx < vec.len() {
                vec.remove(idx);
            }
        }
    }

    pub fn list_get(&self, var: &str, idx: usize) -> Option<bool> {
        let v = var.trim().trim_start_matches('$');
        self.list_entries.get(v).and_then(|vec| vec.get(idx).copied())
    }
}

pub fn unquote_lit(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2 {
        let b = t.as_bytes();
        let first = b[0];
        let last = b[b.len() - 1];
        if (first == b'\'' && last == b'\'') || (first == b'"' && last == b'"') {
            return t[1..t.len() - 1].to_string();
        }
    }
    String::new()
}

pub fn is_quoted_literal_no_interp(raw: &str) -> bool {
    let t = raw.trim();
    if t.len() < 2 {
        return false;
    }
    let b = t.as_bytes();
    let q = b[0];
    if (q != b'\'' && q != b'"') || b[b.len() - 1] != q {
        return false;
    }
    // Check no unescaped middle quote of same kind and no `$` interpolation in double quotes
    let inner = &t[1..t.len() - 1];
    if q == b'"' && inner.contains('$') {
        return false;
    }
    let ib = inner.as_bytes();
    let mut i = 0usize;
    while i < ib.len() {
        if ib[i] == b'\\' {
            i += 2;
            continue;
        }
        if ib[i] == q {
            return false;
        }
        i += 1;
    }
    true
}

fn strip_outer_parens(mut s: &str) -> &str {
    loop {
        let t = s.trim();
        if t.len() < 2 || !t.starts_with('(') || !t.ends_with(')') {
            return t;
        }
        let b = t.as_bytes();
        let mut depth = 0i32;
        let mut wraps_all = true;
        for (idx, &ch) in b.iter().enumerate() {
            if ch == b'(' {
                depth += 1;
            } else if ch == b')' {
                depth -= 1;
                if depth == 0 && idx + 1 < b.len() {
                    wraps_all = false;
                    break;
                }
            }
        }
        if wraps_all && depth == 0 {
            s = &t[1..t.len() - 1];
        } else {
            return t;
        }
    }
}

pub fn eval_int_expr(expr: &str, ints: &HashMap<String, i64>, depth: usize) -> Option<i64> {
    if depth > 16 {
        return None;
    }
    let t = strip_outer_parens(expr);
    if t.is_empty() {
        return None;
    }
    // Scan right-to-left at paren depth 0 for binary `+` or `-` (ignoring unary)
    let b = t.as_bytes();
    let mut p_depth = 0i32;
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
        if c == b')' || c == b']' {
            p_depth += 1;
            continue;
        }
        if c == b'(' || c == b'[' {
            p_depth -= 1;
            continue;
        }
        if p_depth == 0 && (c == b'+' || c == b'-') && i > 0 {
            let prev = t[..i].trim_end();
            if !prev.is_empty() {
                let pb = prev.as_bytes()[prev.len() - 1];
                if !matches!(pb, b'+' | b'-' | b'*' | b'/' | b'%' | b'(') {
                    let lhs = eval_int_expr(prev, ints, depth + 1)?;
                    let rhs = eval_int_expr(&t[i + 1..], ints, depth + 1)?;
                    return if c == b'+' {
                        lhs.checked_add(rhs)
                    } else {
                        lhs.checked_sub(rhs)
                    };
                }
            }
        }
    }
    // Scan right-to-left at paren depth 0 for `*`, `/`, `%`
    p_depth = 0;
    in_q = 0;
    i = b.len();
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
        if c == b')' || c == b']' {
            p_depth += 1;
            continue;
        }
        if c == b'(' || c == b'[' {
            p_depth -= 1;
            continue;
        }
        if p_depth == 0 && matches!(c, b'*' | b'/' | b'%') && i > 0 {
            let lhs = eval_int_expr(&t[..i], ints, depth + 1)?;
            let rhs = eval_int_expr(&t[i + 1..], ints, depth + 1)?;
            return match c {
                b'*' => lhs.checked_mul(rhs),
                b'/' => if rhs != 0 { lhs.checked_div(rhs) } else { None },
                _ => if rhs != 0 { lhs.checked_rem(rhs) } else { None },
            };
        }
    }
    if let Some(rest) = t.strip_prefix('-') {
        return eval_int_expr(rest, ints, depth + 1)?.checked_neg();
    }
    if let Some(rest) = t.strip_prefix('+') {
        return eval_int_expr(rest, ints, depth + 1);
    }
    // `len('literal')`
    if let Some(inner) = t.strip_prefix("len(").and_then(|s| s.strip_suffix(')')) {
        if is_quoted_literal_no_interp(inner) {
            return Some(unquote_lit(inner).chars().count() as i64);
        }
    }
    if t.eq_ignore_ascii_case("true") {
        return Some(1);
    }
    if t.eq_ignore_ascii_case("false") {
        return Some(0);
    }
    if let Ok(n) = t.parse::<i64>() {
        return Some(n);
    }
    // Single ASCII char literal `'A'` in Java/C# arithmetic contexts
    if t.len() == 3 && t.starts_with('\'') && t.ends_with('\'') {
        return Some(t.as_bytes()[1] as i64);
    }
    let clean = t.trim_start_matches('$').trim_start_matches("this.");
    if let Some(&v) = ints.get(clean) {
        return Some(v);
    }
    if clean.contains('(') && clean.ends_with(')') {
        let compact: String = clean.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        if let Some(&v) = ints.get(&compact) {
            return Some(v);
        }
    }
    None
}

pub fn eval_str_expr(
    expr: &str,
    strs: &HashMap<String, String>,
    ints: &HashMap<String, i64>,
) -> Option<String> {
    let t = strip_outer_parens(expr);
    if is_quoted_literal_no_interp(t) {
        return Some(unquote_lit(t));
    }
    // Java `s.charAt(i)`
    if let Some(pos) = t.find(".charAt(") {
        if t.ends_with(')') {
            let base_expr = &t[..pos];
            let idx_expr = &t[pos + 8..t.len() - 1];
            let base_s = eval_str_expr(base_expr, strs, ints)?;
            let idx = eval_int_expr(idx_expr, ints, 0)?;
            if idx >= 0 {
                return base_s.chars().nth(idx as usize).map(|c| c.to_string());
            }
        }
    }
    // Python / JS / C# `s[i]`
    if let Some(lb) = t.rfind('[') {
        if t.ends_with(']') && !t[lb + 1..t.len() - 1].contains(':') {
            let base_expr = &t[..lb];
            let idx_expr = &t[lb + 1..t.len() - 1];
            let base_s = eval_str_expr(base_expr, strs, ints)?;
            let idx = eval_int_expr(idx_expr, ints, 0)?;
            let chars: Vec<char> = base_s.chars().collect();
            let resolved = if idx >= 0 {
                usize::try_from(idx).ok().and_then(|u| chars.get(u).copied())
            } else {
                idx.checked_neg()
                    .and_then(|neg| usize::try_from(neg).ok())
                    .and_then(|back| {
                        if back >= 1 && back <= chars.len() {
                            chars.get(chars.len() - back).copied()
                        } else {
                            None
                        }
                    })
            };
            return resolved.map(|c| c.to_string());
        }
    }
    let clean = t.trim_start_matches('$').trim_start_matches("this.");
    if let Some(v) = strs.get(clean) {
        return Some(v.clone());
    }
    if clean.contains('(') && clean.ends_with(')') {
        let compact: String = clean.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        if let Some(v) = strs.get(&compact) {
            return Some(v.clone());
        }
    }
    None
}

pub fn eval_bool_cond(
    cond: &str,
    ints: &HashMap<String, i64>,
    strs: &HashMap<String, String>,
    depth: usize,
) -> Option<bool> {
    if depth > 12 {
        return None;
    }
    let t = strip_outer_parens(cond);
    if t.eq_ignore_ascii_case("true") {
        return Some(true);
    }
    if t.eq_ignore_ascii_case("false") {
        return Some(false);
    }
    // Logical `&&` / `and` and `||` / `or` at top level
    if let Some((l, r)) = split_top_level_kw(t, " || ").or_else(|| split_top_level_kw(t, " or ")) {
        let lv = eval_bool_cond(l, ints, strs, depth + 1);
        let rv = eval_bool_cond(r, ints, strs, depth + 1);
        if lv == Some(true) || rv == Some(true) {
            return Some(true);
        }
        if lv == Some(false) && rv == Some(false) {
            return Some(false);
        }
        return None;
    }
    if let Some((l, r)) = split_top_level_kw(t, " && ").or_else(|| split_top_level_kw(t, " and ")) {
        let lv = eval_bool_cond(l, ints, strs, depth + 1);
        let rv = eval_bool_cond(r, ints, strs, depth + 1);
        if lv == Some(false) || rv == Some(false) {
            return Some(false);
        }
        if lv == Some(true) && rv == Some(true) {
            return Some(true);
        }
        return None;
    }
    if let Some(rest) = t.strip_prefix('!') {
        if !rest.starts_with('=') {
            return eval_bool_cond(rest, ints, strs, depth + 1).map(|v| !v);
        }
    }
    if let Some(rest) = t.strip_prefix("not ") {
        return eval_bool_cond(rest, ints, strs, depth + 1).map(|v| !v);
    }
    // Python `'sub' not in s` / `'sub' in s`
    if let Some((lhs, rhs)) = split_top_level_kw(t, " not in ") {
        let sub = eval_str_expr(lhs, strs, ints)?;
        let hay = eval_str_expr(rhs, strs, ints)?;
        return Some(!hay.contains(&sub));
    }
    if let Some((lhs, rhs)) = split_top_level_kw(t, " in ") {
        let sub = eval_str_expr(lhs, strs, ints)?;
        let hay = eval_str_expr(rhs, strs, ints)?;
        return Some(hay.contains(&sub));
    }
    // Java `a.equals(b)`
    if let Some(pos) = t.find(".equals(") {
        if t.ends_with(')') {
            let lhs = eval_str_expr(&t[..pos], strs, ints)?;
            let rhs = eval_str_expr(&t[pos + 8..t.len() - 1], strs, ints)?;
            return Some(lhs == rhs);
        }
    }
    for op in ["===", "!==", ">=", "<=", "==", "!=", ">", "<"] {
        if let Some((lhs, rhs)) = split_top_level_kw(t, op) {
            if let (Some(li), Some(ri)) = (eval_int_expr(lhs, ints, 0), eval_int_expr(rhs, ints, 0)) {
                return Some(match op {
                    ">=" => li >= ri,
                    "<=" => li <= ri,
                    "==" | "===" => li == ri,
                    "!=" | "!==" => li != ri,
                    ">" => li > ri,
                    "<" => li < ri,
                    _ => return None,
                });
            }
            if matches!(op, "==" | "===" | "!=" | "!==") {
                if let (Some(ls), Some(rs)) = (eval_str_expr(lhs, strs, ints), eval_str_expr(rhs, strs, ints)) {
                    return Some(if op.starts_with('=') { ls == rs } else { ls != rs });
                }
            }
        }
    }
    if t.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'$' | b'(' | b')' | b' ')
    }) {
        if let Some(iv) = eval_int_expr(t, ints, 0) {
            return Some(iv != 0);
        }
    }
    None
}

fn split_top_level_kw<'a>(s: &'a str, kw: &str) -> Option<(&'a str, &'a str)> {
    let b = s.as_bytes();
    let kb = kw.as_bytes();
    if kb.is_empty() || b.len() < kb.len() {
        return None;
    }
    let mut depth = 0i32;
    let mut in_q: u8 = 0;
    let mut i = 0usize;
    while i + kb.len() <= b.len() {
        let c = b[i];
        if in_q != 0 {
            if c == b'\\' {
                i += 2;
                continue;
            }
            if c == in_q {
                in_q = 0;
            }
            i += 1;
            continue;
        }
        if c == b'\'' || c == b'"' {
            in_q = c;
            i += 1;
            continue;
        }
        if c == b'(' || c == b'[' || c == b'{' {
            depth += 1;
        } else if c == b')' || c == b']' || c == b'}' {
            depth -= 1;
        } else if depth == 0 && &b[i..i + kb.len()] == kb {
            // Avoid matching `>` inside `>=` or `->` or `=>`
            if (kw == ">" || kw == "<") && i + 1 < b.len() && b[i + 1] == b'=' {
                i += 1;
                continue;
            }
            if kw == ">" && i > 0 && (b[i - 1] == b'-' || b[i - 1] == b'=') {
                i += 1;
                continue;
            }
            return Some((&s[..i], &s[i + kb.len()..]));
        }
        i += 1;
    }
    None
}

fn text_has_web_request_source(body: &str) -> bool {
    const TOKENS: &[&str] = &[
        "request.getParameter",
        "req.getParameter",
        "request.getHeader",
        "req.getHeader",
        "request.getCookies",
        "req.getCookies",
        "request.getQueryString",
        "req.getQueryString",
        "request.args",
        "request.form",
        "request.cookies",
        "request.headers",
        "request.values",
        "request.json",
        "self.request.args",
        "self.request.form",
        "self.request.cookies",
        "self.request.headers",
        "req.query",
        "req.body",
        "req.params",
        "r.URL.Query",
        "r.FormValue",
        "$_GET",
        "$_POST",
        "$_REQUEST",
        "$_COOKIE",
        "Request.Query",
        "Request.Form",
    ];
    TOKENS.iter().any(|tok| body.contains(tok))
}

fn text_has_sanitizer(body: &str) -> bool {
    const SANS: &[&str] = &[
        "escape_for_html(",
        "html.escape(",
        "markupsafe.escape(",
        "Encode.forHtml(",
        "HtmlUtils.htmlEscape(",
        "encodeForHTML(",
        "encodeForSQL(",
        "encodeForLDAP(",
        "encodeForXPath(",
        "htmlspecialchars(",
        "DOMPurify.sanitize(",
        "escapeshellarg(",
        "shlex.quote(",
    ];
    SANS.iter().any(|tok| body.contains(tok))
}

fn is_common_helper_method_name(m_name: &str) -> bool {
    matches!(
        m_name,
        "get"
            | "set"
            | "put"
            | "add"
            | "pop"
            | "remove"
            | "append"
            | "insert"
            | "read"
            | "write"
            | "open"
            | "close"
            | "init"
            | "run"
            | "main"
    )
}

fn has_word_token(s: &str, word: &str) -> bool {
    s.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|t| t == word)
}

fn merge_const_int_cand(map: &mut HashMap<String, Option<i64>>, key: String, val: i64) {
    match map.get(&key) {
        None => {
            map.insert(key, Some(val));
        }
        Some(Some(prev)) if *prev == val => {}
        _ => {
            map.insert(key, None);
        }
    }
}

fn merge_const_str_cand(map: &mut HashMap<String, Option<String>>, key: String, val: String) {
    match map.get(&key) {
        None => {
            map.insert(key, Some(val));
        }
        Some(Some(prev)) if *prev == val => {}
        _ => {
            map.insert(key, None);
        }
    }
}

fn is_ccpp_helper_path(p_low: &str) -> bool {
    p_low.ends_with(".h")
        || p_low.ends_with(".hpp")
        || p_low.ends_with(".hh")
        || p_low.ends_with(".c")
        || p_low.ends_with(".cc")
        || p_low.ends_with(".cpp")
        || p_low.ends_with(".cxx")
}

#[cfg(feature = "treesitter")]
pub fn build_helper_summaries_ts(helper_files: &[(String, String)]) -> HelperSummaryMap {
    let mut method_stats: HashMap<String, (usize, usize, bool, usize)> = HashMap::new();
    let mut cand_ints: HashMap<String, Option<i64>> = HashMap::new();
    let mut cand_strs: HashMap<String, Option<String>> = HashMap::new();

    for (path, content) in helper_files {
        if content.is_empty() || content.len() > 1_000_000 {
            continue;
        }
        let p_low = path.to_ascii_lowercase();
        let mut parser = tree_sitter::Parser::new();
        let is_dyn = p_low.ends_with(".py") || p_low.ends_with(".js") || p_low.ends_with(".php");
        let lang_res = if p_low.ends_with(".py") {
            parser.set_language(&tree_sitter_python::LANGUAGE.into())
        } else if p_low.ends_with(".java") {
            parser.set_language(&tree_sitter_java::LANGUAGE.into())
        } else if p_low.ends_with(".ts") {
            parser.set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
        } else if p_low.ends_with(".js") {
            parser.set_language(&tree_sitter_javascript::LANGUAGE.into())
        } else if p_low.ends_with(".go") {
            parser.set_language(&tree_sitter_go::LANGUAGE.into())
        } else if p_low.ends_with(".php") {
            let php_lang = if content.contains("<?") {
                tree_sitter_php::LANGUAGE_PHP
            } else {
                tree_sitter_php::LANGUAGE_PHP_ONLY
            };
            parser.set_language(&php_lang.into())
        } else if p_low.ends_with(".cs") {
            parser.set_language(&tree_sitter_c_sharp::LANGUAGE.into())
        } else {
            continue;
        };
        if lang_res.is_err() {
            continue;
        }
        if let Some(tree) = parser.parse(content.as_bytes(), None) {
            let mut assign_counts: HashMap<String, usize> = HashMap::new();
            collect_reassigned_ids_ts(tree.root_node(), content.as_bytes(), &mut assign_counts);
            let mut local_ints: HashMap<String, i64> = HashMap::new();
            let mut local_strs: HashMap<String, String> = HashMap::new();
            scan_helper_defs_ts(
                tree.root_node(),
                content.as_bytes(),
                None,
                is_dyn,
                &assign_counts,
                &mut local_ints,
                &mut local_strs,
                &mut cand_ints,
                &mut cand_strs,
                &mut method_stats,
            );
        }
    }

    let mut out = HelperSummaryMap::default();
    scan_ccpp_helpers_into(helper_files, &mut cand_ints, &mut cand_strs, &mut out.const_return_methods);

    for (k, v_opt) in cand_ints {
        if let Some(v) = v_opt {
            out.const_ints.insert(k, v);
        }
    }
    for (k, v_opt) in cand_strs {
        if let Some(v) = v_opt {
            out.const_strs.insert(k, v);
        }
    }
    for (m_name, (total_defs, const_defs, any_web_src, san_defs)) in method_stats {
        if is_common_helper_method_name(&m_name) {
            continue;
        }
        if total_defs > 0 && const_defs == total_defs && !any_web_src && san_defs == 0 {
            out.const_return_methods.insert(m_name.clone());
        }
        if any_web_src {
            out.source_return_methods.insert(m_name.clone());
        }
        if total_defs > 0 && san_defs == total_defs {
            out.sanitizer_methods.insert(m_name);
        }
    }
    out
}

#[cfg(not(feature = "treesitter"))]
pub fn build_helper_summaries_ts(helper_files: &[(String, String)]) -> HelperSummaryMap {
    let mut out = HelperSummaryMap::default();
    let mut cand_ints: HashMap<String, Option<i64>> = HashMap::new();
    let mut cand_strs: HashMap<String, Option<String>> = HashMap::new();
    scan_ccpp_helpers_into(helper_files, &mut cand_ints, &mut cand_strs, &mut out.const_return_methods);
    for (k, v_opt) in cand_ints {
        if let Some(v) = v_opt {
            out.const_ints.insert(k, v);
        }
    }
    for (k, v_opt) in cand_strs {
        if let Some(v) = v_opt {
            out.const_strs.insert(k, v);
        }
    }
    out
}

#[cfg(feature = "treesitter")]
fn slice_bytes<'a>(n: tree_sitter::Node<'_>, src: &'a [u8]) -> &'a str {
    let s = n.start_byte();
    let e = n.end_byte();
    if s <= e && e <= src.len() {
        std::str::from_utf8(&src[s..e]).unwrap_or("")
    } else {
        ""
    }
}

#[cfg(feature = "treesitter")]
pub(crate) fn collect_direct_returns_ts(n: tree_sitter::Node<'_>, src: &[u8], rets: &mut Vec<String>, is_root: bool) {
    let k = n.kind();
    if !is_root
        && matches!(
            k,
            "function_definition"
                | "method_declaration"
                | "function_declaration"
                | "method_definition"
                | "lambda"
                | "lambda_expression"
        )
    {
        return;
    }
    if k == "return_statement" {
        let raw = slice_bytes(n, src).trim();
        let expr = raw
            .strip_prefix("return")
            .unwrap_or(raw)
            .trim()
            .trim_end_matches(';')
            .trim();
        rets.push(expr.to_string());
        return;
    }
    let mut w = n.walk();
    for ch in n.children(&mut w) {
        collect_direct_returns_ts(ch, src, rets, false);
    }
}

#[cfg(feature = "treesitter")]
fn collect_reassigned_ids_ts(n: tree_sitter::Node<'_>, src: &[u8], counts: &mut HashMap<String, usize>) {
    let k = n.kind();
    if matches!(
        k,
        "assignment" | "assignment_expression" | "augmented_assignment" | "update_expression"
    ) {
        if let Some(lhs) = n
            .child_by_field_name("left")
            .or_else(|| n.child_by_field_name("argument"))
            .or_else(|| n.named_child(0))
        {
            let txt = slice_bytes(lhs, src).trim();
            if !txt.is_empty() {
                *counts.entry(txt.to_string()).or_insert(0) += 1;
                for tok in txt.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
                    if !tok.is_empty() {
                        *counts.entry(tok.to_string()).or_insert(0) += 1;
                    }
                }
            }
        }
    }
    let mut w = n.walk();
    for ch in n.children(&mut w) {
        collect_reassigned_ids_ts(ch, src, counts);
    }
}

#[cfg(feature = "treesitter")]
#[allow(clippy::too_many_arguments)]
fn scan_helper_defs_ts(
    n: tree_sitter::Node<'_>,
    src: &[u8],
    enclosing_cls: Option<&str>,
    is_dyn: bool,
    assign_counts: &HashMap<String, usize>,
    local_ints: &mut HashMap<String, i64>,
    local_strs: &mut HashMap<String, String>,
    cand_ints: &mut HashMap<String, Option<i64>>,
    cand_strs: &mut HashMap<String, Option<String>>,
    stats: &mut HashMap<String, (usize, usize, bool, usize)>,
) {
    let k = n.kind();
    if matches!(k, "class_declaration" | "struct_specifier" | "object_declaration") {
        let cname = n
            .child_by_field_name("name")
            .map(|cn| slice_bytes(cn, src).trim())
            .unwrap_or("");
        let next_cls = if cname.is_empty() { enclosing_cls } else { Some(cname) };
        let mut w = n.walk();
        for ch in n.children(&mut w) {
            scan_helper_defs_ts(
                ch, src, next_cls, is_dyn, assign_counts, local_ints, local_strs, cand_ints, cand_strs, stats,
            );
        }
        return;
    }

    if matches!(k, "field_declaration" | "constant_declaration" | "property_declaration" | "const_spec" | "lexical_declaration") {
        let decl_txt = slice_bytes(n, src);
        let hdr = decl_txt.split('=').next().unwrap_or(decl_txt);
        let is_priv = has_word_token(hdr, "private");
        let is_static_or_top = enclosing_cls.is_none() || has_word_token(hdr, "static") || has_word_token(hdr, "const");
        let is_immut = has_word_token(hdr, "final") || has_word_token(hdr, "const") || has_word_token(hdr, "readonly");
        if !is_priv && is_static_or_top {
            let mut w_v = n.walk();
            for sub in n.children(&mut w_v) {
                if matches!(sub.kind(), "variable_declarator" | "const_elem" | "property_elem") || k == "const_spec" {
                    let tgt = if k == "const_spec" { n } else { sub };
                    let l_opt = tgt.child_by_field_name("name").or_else(|| tgt.named_child(0));
                    let r_opt = tgt.child_by_field_name("value").or_else(|| tgt.child_by_field_name("initializer")).or_else(|| {
                        if tgt.named_child_count() >= 2 { tgt.named_child(tgt.named_child_count() - 1) } else { None }
                    });
                    if let (Some(ln), Some(rn)) = (l_opt, r_opt) {
                        let fname = slice_bytes(ln, src).trim().trim_start_matches('$');
                        let r_clean = slice_bytes(rn, src).trim().trim_start_matches('=').trim();
                        if !fname.is_empty() && fname.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                            if is_immut || assign_counts.get(fname).copied().unwrap_or(0) == 0 {
                                if let Some(iv) = eval_int_expr(r_clean, local_ints, 0) {
                                    local_ints.insert(fname.to_string(), iv);
                                    if let Some(cls) = enclosing_cls {
                                        merge_const_int_cand(cand_ints, format!("{}.{}", cls, fname), iv);
                                        merge_const_int_cand(cand_ints, format!("{}::{}", cls, fname), iv);
                                    } else {
                                        merge_const_int_cand(cand_ints, fname.to_string(), iv);
                                    }
                                } else if let Some(sv) = eval_str_expr(r_clean, local_strs, local_ints) {
                                    local_strs.insert(fname.to_string(), sv.clone());
                                    if let Some(cls) = enclosing_cls {
                                        merge_const_str_cand(cand_strs, format!("{}.{}", cls, fname), sv.clone());
                                        merge_const_str_cand(cand_strs, format!("{}::{}", cls, fname), sv);
                                    } else {
                                        merge_const_str_cand(cand_strs, fname.to_string(), sv);
                                    }
                                }
                            }
                        }
                    }
                    if k == "const_spec" {
                        break;
                    }
                }
            }
        }
    }

    if matches!(
        k,
        "function_definition" | "method_declaration" | "function_declaration" | "method_definition"
    ) {
        if let Some(name_n) = n.child_by_field_name("name") {
            let m_name = slice_bytes(name_n, src).trim().to_string();
            if !m_name.is_empty() && !m_name.starts_with("__") {
                let body_txt = slice_bytes(n, src);
                let hdr_pre = body_txt.split('(').next().unwrap_or("");
                let is_priv = has_word_token(hdr_pre, "private");
                let param_cnt = n
                    .child_by_field_name("parameters")
                    .map(|pn| {
                        let mut wp = pn.walk();
                        pn.named_children(&mut wp).filter(|c| !c.kind().contains("comment")).count()
                    })
                    .unwrap_or(99);
                let has_src = text_has_web_request_source(body_txt);
                let has_san = text_has_sanitizer(body_txt);
                let mut rets = Vec::new();
                collect_direct_returns_ts(n, src, &mut rets, true);
                let all_const = !rets.is_empty()
                    && !has_src
                    && rets.iter().all(|r| {
                        is_quoted_literal_no_interp(r)
                            || r.parse::<i64>().is_ok()
                            || r.eq_ignore_ascii_case("true")
                            || r.eq_ignore_ascii_case("false")
                    });
                if !is_priv
                    && param_cnt == 0
                    && !has_src
                    && !rets.is_empty()
                    && rets.iter().all(|r| !r.is_empty())
                    && (!is_dyn || rets.len() >= 2 || !has_word_token(body_txt, "if"))
                {
                    if let Some(first_i) = eval_int_expr(&rets[0], local_ints, 0) {
                        if rets.iter().skip(1).all(|r| eval_int_expr(r, local_ints, 0) == Some(first_i)) {
                            if let Some(cls) = enclosing_cls {
                                merge_const_int_cand(cand_ints, format!("{}.{}()", cls, m_name), first_i);
                                merge_const_int_cand(cand_ints, format!("{}::{}()", cls, m_name), first_i);
                            }
                            if !is_common_helper_method_name(&m_name) {
                                merge_const_int_cand(cand_ints, format!("{}()", m_name), first_i);
                            }
                        }
                    } else if let Some(first_s) = eval_str_expr(&rets[0], local_strs, local_ints) {
                        if rets.iter().skip(1).all(|r| eval_str_expr(r, local_strs, local_ints).as_ref() == Some(&first_s)) {
                            if let Some(cls) = enclosing_cls {
                                merge_const_str_cand(cand_strs, format!("{}.{}()", cls, m_name), first_s.clone());
                                merge_const_str_cand(cand_strs, format!("{}::{}()", cls, m_name), first_s.clone());
                            }
                            if !is_common_helper_method_name(&m_name) {
                                merge_const_str_cand(cand_strs, format!("{}()", m_name), first_s);
                            }
                        }
                    }
                }
                let entry = stats.entry(m_name).or_insert((0, 0, false, 0));
                entry.0 += 1;
                if all_const {
                    entry.1 += 1;
                }
                if has_src {
                    entry.2 = true;
                }
                if has_san {
                    entry.3 += 1;
                }
            }
        }
    }
    let mut w = n.walk();
    for ch in n.children(&mut w) {
        scan_helper_defs_ts(
            ch, src, enclosing_cls, is_dyn, assign_counts, local_ints, local_strs, cand_ints, cand_strs, stats,
        );
    }
}

fn find_single_eq_ccpp(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    let mut in_q: u8 = 0;
    let mut dp = 0i32;
    let mut i = 0usize;
    while i < b.len() {
        let c = b[i];
        if in_q != 0 {
            if c == b'\\' {
                i += 2;
                continue;
            }
            if c == in_q {
                in_q = 0;
            }
            i += 1;
            continue;
        }
        if c == b'"' || c == b'\'' {
            in_q = c;
            i += 1;
            continue;
        }
        if c == b'(' {
            dp += 1;
        } else if c == b')' {
            dp = (dp - 1).max(0);
        } else if c == b'=' && dp == 0 {
            let nxt = b.get(i + 1).copied().unwrap_or(0);
            let prv = if i > 0 { b[i - 1] } else { 0 };
            if nxt == b'=' || matches!(prv, b'=' | b'!' | b'<' | b'>') {
                i += 1;
                continue;
            }
            return Some(i);
        }
        i += 1;
    }
    None
}

fn scan_ccpp_helpers_into(
    helper_files: &[(String, String)],
    cand_ints: &mut HashMap<String, Option<i64>>,
    cand_strs: &mut HashMap<String, Option<String>>,
    const_ret_methods: &mut HashSet<String>,
) {
    use crate::rust_sast_lexer_engine::{strip_comments_for_lang, SourceLang};
    let mut ccpp_cleaned: Vec<(bool, String)> = Vec::new();
    let mut raw_defs: Vec<(String, String)> = Vec::new();
    let mut raw_globals: Vec<(String, String, bool)> = Vec::new();
    let mut mutated_globals: HashSet<String> = HashSet::new();

    for (path, content) in helper_files {
        if content.is_empty() || content.len() > 1_000_000 {
            continue;
        }
        let p_low = path.to_ascii_lowercase();
        if !is_ccpp_helper_path(&p_low) {
            continue;
        }
        let is_hdr = p_low.ends_with(".h") || p_low.ends_with(".hpp") || p_low.ends_with(".hh");
        let stripped = strip_comments_for_lang(content.as_bytes(), SourceLang::CCpp);
        let cleaned = String::from_utf8(stripped).unwrap_or_else(|_| content.clone());
        let mut bd = 0i32;
        let mut pre_cont = false;
        for ln in cleaned.lines() {
            let t = ln.trim();
            if pre_cont {
                pre_cont = t.ends_with('\\');
                continue;
            }
            if t.is_empty() {
                continue;
            }
            if t.starts_with('#') {
                if let Some(rest) = t.strip_prefix("#define ") {
                    let dc = rest.trim_end_matches('\\').trim();
                    let mut sp = dc.splitn(2, char::is_whitespace);
                    let mn = sp.next().unwrap_or("").trim();
                    let mv = sp.next().unwrap_or("").trim();
                    if !mn.is_empty()
                        && !mn.starts_with('_')
                        && !mn.contains('(')
                        && !matches!(mn, "true" | "false" | "NULL" | "nullptr")
                        && mn.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                        && !mv.is_empty()
                    {
                        raw_defs.push((mn.to_string(), mv.to_string()));
                    }
                }
                pre_cont = t.ends_with('\\');
                continue;
            }
            if bd == 0 {
                let sc = t.trim_end_matches(';').trim();
                if let Some(eq_i) = find_single_eq_ccpp(sc) {
                    let lhs = sc[..eq_i].trim();
                    let rhs = sc[eq_i + 1..].trim();
                    if !lhs.contains('(') && !lhs.contains('[') && !has_word_token(lhs, "extern") {
                        let is_stat = has_word_token(lhs, "static");
                        if !is_stat || is_hdr {
                            let is_cst = has_word_token(lhs, "const") || has_word_token(lhs, "constexpr");
                            let vname = lhs
                                .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                                .find(|w| !w.is_empty())
                                .unwrap_or("");
                            let vlow = vname.to_ascii_lowercase();
                            if !vname.is_empty()
                                && !vlow.contains("argc")
                                && !vlow.contains("argv")
                                && vname.bytes().next().map(|b| !b.is_ascii_digit()).unwrap_or(false)
                            {
                                raw_globals.push((vname.to_string(), rhs.to_string(), is_cst));
                            }
                        }
                    }
                }
            } else {
                let sc = t.trim_end_matches(';').trim();
                if let Some(eq_i) = find_single_eq_ccpp(sc) {
                    let lhs = sc[..eq_i]
                        .trim()
                        .trim_end_matches(|c: char| matches!(c, '+' | '-' | '*' | '/' | '|' | '&' | '^'));
                    if !lhs.contains(' ') {
                        for tok in lhs.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
                            if !tok.is_empty() {
                                mutated_globals.insert(tok.to_string());
                            }
                        }
                    }
                }
                if sc.contains("++") || sc.contains("--") {
                    for tok in sc.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
                        if !tok.is_empty() {
                            mutated_globals.insert(tok.to_string());
                        }
                    }
                }
            }
            bd = (bd + t.bytes().filter(|&b| b == b'{').count() as i32
                - t.bytes().filter(|&b| b == b'}').count() as i32)
                .max(0);
        }
        ccpp_cleaned.push((is_hdr, cleaned));
    }

    let mut ccpp_ints: HashMap<String, i64> = HashMap::new();
    let mut ccpp_strs: HashMap<String, String> = HashMap::new();
    for _pass in 0..2 {
        for (mn, mv) in &raw_defs {
            if let Some(iv) = eval_int_expr(mv, &ccpp_ints, 0) {
                ccpp_ints.insert(mn.clone(), iv);
                merge_const_int_cand(cand_ints, mn.clone(), iv);
            } else if let Some(sv) = eval_str_expr(mv, &ccpp_strs, &ccpp_ints) {
                ccpp_strs.insert(mn.clone(), sv.clone());
                merge_const_str_cand(cand_strs, mn.clone(), sv);
            }
        }
    }
    for (vn, rhs, is_cst) in &raw_globals {
        if *is_cst || !mutated_globals.contains(vn) {
            if let Some(iv) = eval_int_expr(rhs, &ccpp_ints, 0) {
                ccpp_ints.insert(vn.clone(), iv);
                merge_const_int_cand(cand_ints, vn.clone(), iv);
            } else if let Some(sv) = eval_str_expr(rhs, &ccpp_strs, &ccpp_ints) {
                ccpp_strs.insert(vn.clone(), sv.clone());
                merge_const_str_cand(cand_strs, vn.clone(), sv);
            }
        }
    }
    for (is_hdr, cleaned) in &ccpp_cleaned {
        let (fn_i, fn_s) = collect_ccpp_zero_arg_const_fns(cleaned, *is_hdr, &ccpp_ints, &ccpp_strs);
        for (fk, iv) in fn_i {
            let bare = fk.trim_end_matches("()");
            if !is_common_helper_method_name(bare) {
                const_ret_methods.insert(bare.to_string());
            }
            merge_const_int_cand(cand_ints, fk, iv);
        }
        for (fk, sv) in fn_s {
            let bare = fk.trim_end_matches("()");
            if !is_common_helper_method_name(bare) {
                const_ret_methods.insert(bare.to_string());
            }
            merge_const_str_cand(cand_strs, fk, sv);
        }
    }
}

pub(crate) fn collect_ccpp_zero_arg_const_fns(
    cleaned_src: &str,
    allow_static: bool,
    base_ints: &HashMap<String, i64>,
    base_strs: &HashMap<String, String>,
) -> (HashMap<String, i64>, HashMap<String, String>) {
    let mut c_ints: HashMap<String, Option<i64>> = HashMap::new();
    let mut c_strs: HashMap<String, Option<String>> = HashMap::new();
    let b = cleaned_src.as_bytes();
    let mut in_q: u8 = 0;
    let mut last_top_sep = 0usize;
    let mut i = 0usize;
    while i < b.len() {
        let ch = b[i];
        if in_q != 0 {
            if ch == b'\\' {
                i += 2;
                continue;
            }
            if ch == in_q {
                in_q = 0;
            }
            i += 1;
            continue;
        }
        if ch == b'"' || ch == b'\'' {
            in_q = ch;
            i += 1;
            continue;
        }
        if ch == b'#' && (i == 0 || b[i - 1] == b'\n') {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            last_top_sep = (i + 1).min(b.len());
            i += 1;
            continue;
        }
        if ch == b';' {
            last_top_sep = i + 1;
            i += 1;
            continue;
        }
        if ch == b'{' {
            // Find matching closing brace `}`
            let mut depth = 1i32;
            let mut k = i + 1;
            let mut bq: u8 = 0;
            while k < b.len() && depth > 0 {
                let kc = b[k];
                if bq != 0 {
                    if kc == b'\\' {
                        k += 2;
                        continue;
                    }
                    if kc == bq {
                        bq = 0;
                    }
                    k += 1;
                    continue;
                }
                if kc == b'"' || kc == b'\'' {
                    bq = kc;
                    k += 1;
                    continue;
                }
                if kc == b'{' {
                    depth += 1;
                } else if kc == b'}' {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                k += 1;
            }
            if depth == 0 && k < b.len() {
                let hdr = cleaned_src.get(last_top_sep..i).unwrap_or("").trim();
                let body = cleaned_src.get((i + 1)..k).unwrap_or("").trim();
                eval_ccpp_zero_arg_fn_candidate(hdr, body, allow_static, base_ints, base_strs, &mut c_ints, &mut c_strs);
                i = k + 1;
                last_top_sep = i;
                continue;
            }
        }
        i += 1;
    }
    let out_i = c_ints.into_iter().filter_map(|(k, v)| v.map(|iv| (k, iv))).collect();
    let out_s = c_strs.into_iter().filter_map(|(k, v)| v.map(|sv| (k, sv))).collect();
    (out_i, out_s)
}

fn eval_ccpp_zero_arg_fn_candidate(
    hdr: &str,
    body: &str,
    allow_static: bool,
    base_ints: &HashMap<String, i64>,
    base_strs: &HashMap<String, String>,
    c_ints: &mut HashMap<String, Option<i64>>,
    c_strs: &mut HashMap<String, Option<String>>,
) {
    let Some(lp) = hdr.find('(') else { return };
    let Some(rp) = hdr.rfind(')') else { return };
    if rp < lp {
        return;
    }
    let params = hdr[lp + 1..rp].trim();
    if !params.is_empty() && params != "void" {
        return;
    }
    let pre = hdr[..lp].trim();
    if (!allow_static && has_word_token(pre, "static"))
        || has_word_token(pre, "struct")
        || has_word_token(pre, "class")
        || has_word_token(pre, "namespace")
        || has_word_token(pre, "union")
        || has_word_token(pre, "enum")
    {
        return;
    }
    let mut toks: Vec<&str> = pre
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|w| !w.is_empty())
        .collect();
    let Some(fn_name) = toks.pop() else { return };
    if toks.is_empty()
        || toks.contains(&"void")
        || matches!(fn_name, "main" | "if" | "while" | "for" | "switch")
    {
        return;
    }
    const IMPURE: &[&str] = &[
        "rand", "fgets", "gets", "recv", "scanf", "getenv", "read", "fread", "getchar", "fgetc", "time", "clock",
        "for", "while", "switch", "goto",
    ];
    if IMPURE.iter().any(|w| has_word_token(body, w)) {
        return;
    }
    let mut rets: Vec<&str> = Vec::new();
    for seg in body.split(|c| matches!(c, ';' | '{' | '}')) {
        let st = seg.trim();
        if st == "return" {
            return;
        }
        if let Some(re) = st.strip_prefix("return ").or_else(|| st.strip_prefix("return(")) {
            let expr = if st.starts_with("return(") { &st[6..] } else { re }.trim();
            if expr.is_empty() {
                return;
            }
            rets.push(expr);
        }
    }
    if rets.is_empty() || (has_word_token(body, "if") && rets.len() < 2) {
        return;
    }
    let fk = format!("{}()", fn_name);
    if let Some(fi) = eval_int_expr(rets[0], base_ints, 0) {
        if rets.iter().skip(1).all(|r| eval_int_expr(r, base_ints, 0) == Some(fi)) {
            merge_const_int_cand(c_ints, fk, fi);
        }
    } else if let Some(fs) = eval_str_expr(rets[0], base_strs, base_ints) {
        if rets.iter().skip(1).all(|r| eval_str_expr(r, base_strs, base_ints).as_ref() == Some(&fs)) {
            merge_const_str_cand(c_strs, fk, fs);
        }
    }
}
