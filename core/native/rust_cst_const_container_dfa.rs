// SPECTRE tree-sitter Constant-Folding, Dead-Branch Elimination, CHA Helper Summary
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
    if let Ok(n) = t.parse::<i64>() {
        return Some(n);
    }
    // Single ASCII char literal `'A'` in Java/C# arithmetic contexts
    if t.len() == 3 && t.starts_with('\'') && t.ends_with('\'') {
        return Some(t.as_bytes()[1] as i64);
    }
    let clean = t.trim_start_matches('$');
    ints.get(clean).copied()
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
    let clean = t.trim_start_matches('$');
    strs.get(clean).cloned()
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

#[cfg(feature = "treesitter")]
pub fn build_helper_summaries_ts(helper_files: &[(String, String)]) -> HelperSummaryMap {
    let mut method_stats: HashMap<String, (usize, usize, bool, usize)> = HashMap::new();
    for (path, content) in helper_files {
        if content.is_empty() || content.len() > 1_000_000 {
            continue;
        }
        let p_low = path.to_ascii_lowercase();
        let mut parser = tree_sitter::Parser::new();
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
            scan_helper_defs_ts(tree.root_node(), content.as_bytes(), &mut method_stats);
        }
    }

    let mut out = HelperSummaryMap::default();
    for (m_name, (total_defs, const_defs, any_web_src, san_defs)) in method_stats {
        if matches!(
            m_name.as_str(),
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
        ) {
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
pub fn build_helper_summaries_ts(_helper_files: &[(String, String)]) -> HelperSummaryMap {
    HelperSummaryMap::default()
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
fn collect_direct_returns_ts(n: tree_sitter::Node<'_>, src: &[u8], rets: &mut Vec<String>, is_root: bool) {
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
fn scan_helper_defs_ts(
    n: tree_sitter::Node<'_>,
    src: &[u8],
    stats: &mut HashMap<String, (usize, usize, bool, usize)>,
) {
    let k = n.kind();
    if matches!(
        k,
        "function_definition" | "method_declaration" | "function_declaration" | "method_definition"
    ) {
        if let Some(name_n) = n.child_by_field_name("name") {
            let m_name = slice_bytes(name_n, src).trim().to_string();
            if !m_name.is_empty() && !m_name.starts_with("__") {
                let body_txt = slice_bytes(n, src);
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
        scan_helper_defs_ts(ch, src, stats);
    }
}
