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

pub const HSAN_CWE_79: u32 = 1 << 0;
pub const HSAN_CWE_78: u32 = 1 << 1;
pub const HSAN_CWE_22: u32 = 1 << 2;
pub const HSAN_CWE_89: u32 = 1 << 3;
pub const HSAN_CWE_90: u32 = 1 << 4;
pub const HSAN_CWE_643: u32 = 1 << 5;
pub const HSAN_CWE_601: u32 = 1 << 6;
pub const HSAN_CWE_917: u32 = 1 << 7;
pub const HSAN_ALL: u32 = 0xFFFF_FFFF;

pub fn helper_sanitizes_cwe(mask: u32, rule_cwe: &str) -> bool {
    if mask == 0 {
        return false;
    }
    if mask == HSAN_ALL {
        return true;
    }
    let up = rule_cwe.trim().to_ascii_uppercase();
    let rest = up.strip_prefix("CWE-").unwrap_or(up.as_str()).trim();
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    let cwe_num = digits.parse::<u32>().unwrap_or(0);
    let req = match cwe_num {
        79 | 80 | 81 | 83 => HSAN_CWE_79,
        77 | 78 | 88 => HSAN_CWE_78,
        22 | 23 | 36 | 73 | 98 => HSAN_CWE_22,
        89 => HSAN_CWE_89,
        90 => HSAN_CWE_90,
        643 => HSAN_CWE_643,
        601 => HSAN_CWE_601,
        94 | 95 | 917 => HSAN_CWE_917,
        _ => 0,
    };
    req != 0 && (mask & req) != 0
}

#[derive(Clone, Debug)]
pub struct HelperSinkForward {
    pub param_idx: usize,
    pub inner_arg_idx: usize,
    pub inner_full_callee: String,
    pub inner_short_callee: String,
    pub inner_call_text: String,
}

#[derive(Clone, Debug, Default)]
pub struct HelperSummaryMap {
    pub const_return_methods: HashSet<String>,
    pub source_return_methods: HashSet<String>,
    pub sanitizer_methods: HashSet<String>,
    pub sanitizer_method_cwes: HashMap<String, u32>,
    pub sink_wrapper_methods: HashMap<String, Vec<HelperSinkForward>>,
    pub const_ints: HashMap<String, i64>,
    pub const_strs: HashMap<String, String>,
    pub class_const_return_methods: HashSet<String>,
    pub class_sanitizer_method_cwes: HashMap<String, u32>,
    pub class_passthrough_param_masks: HashMap<String, u32>,
    pub interface_impls: HashMap<String, Vec<String>>,
    pub factory_return_types: HashMap<String, Vec<String>>,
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

    pub fn has_map(&self, var: &str) -> bool {
        let v = var.trim().trim_start_matches('$');
        !v.is_empty() && self.map_entries.keys().any(|(mv, _)| mv == v)
    }

    pub fn clear_map(&mut self, var: &str) {
        let v = var.trim().trim_start_matches('$');
        if !v.is_empty() {
            self.map_entries.retain(|(mv, _), _| mv != v);
        }
    }

    pub fn remove_map_key(&mut self, var: &str, key: &str) {
        let v = var.trim().trim_start_matches('$');
        let k = unquote_lit(key);
        if !v.is_empty() && !k.is_empty() {
            self.map_entries.remove(&(v.to_string(), k));
        }
    }

    pub fn list_last(&self, var: &str) -> Option<bool> {
        let v = var.trim().trim_start_matches('$');
        self.list_entries.get(v).and_then(|vec| vec.last().copied())
    }

    pub fn list_pop_last(&mut self, var: &str) -> Option<bool> {
        let v = var.trim().trim_start_matches('$');
        self.list_entries.get_mut(v).and_then(|vec| vec.pop())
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

    pub fn list_any_tainted(&self, var: &str) -> Option<bool> {
        let v = var.trim().trim_start_matches('$');
        self.list_entries.get(v).map(|vec| vec.iter().any(|&t| t))
    }

    pub fn has_bean_fields(&self, var: &str) -> bool {
        let v = var.trim().trim_start_matches('$');
        !v.is_empty() && self.map_entries.keys().any(|(mv, mk)| mv == v && mk.starts_with("bean:"))
    }
}

pub fn unquote_lit(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 6 && (t.starts_with("\"\"\"") && t.ends_with("\"\"\"") || t.starts_with("'''") && t.ends_with("'''")) {
        return t[3..t.len() - 3].to_string();
    }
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
    if t.len() >= 6 && ((t.starts_with("\"\"\"") && t.ends_with("\"\"\"")) || (t.starts_with("'''") && t.ends_with("'''"))) {
        let q3 = &t[..3];
        let inner = &t[3..t.len() - 3];
        return !inner.contains(q3) && !(q3 == "\"\"\"" && inner.contains('$'));
    }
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
    // Scan right-to-left at paren depth 0 for `*`, `//`, `/`, `%`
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
        if p_depth == 0 && c == b'/' && i > 1 && b[i - 1] == b'/' {
            let lhs = eval_int_expr(&t[..i - 1], ints, depth + 1)?;
            let rhs = eval_int_expr(&t[i + 1..], ints, depth + 1)?;
            return if rhs != 0 { lhs.checked_div(rhs) } else { None };
        }
        if p_depth == 0 && matches!(c, b'*' | b'/' | b'%') && i > 0 {
            if c == b'/' && b.get(i + 1) == Some(&b'/') {
                continue;
            }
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
    eval_str_expr_depth(expr, strs, ints, 0)
}

fn eval_str_expr_depth(
    expr: &str,
    strs: &HashMap<String, String>,
    ints: &HashMap<String, i64>,
    depth: usize,
) -> Option<String> {
    if depth > 12 {
        return None;
    }
    let t = strip_outer_parens(expr);
    if is_quoted_literal_no_interp(t) {
        return Some(unquote_lit(t));
    }
    // Python raw string literal `r"..."` / `r'...'` without interpolation
    if let Some(raw_inner) = t.strip_prefix('r').or_else(|| t.strip_prefix('R')) {
        if is_quoted_literal_no_interp(raw_inner) {
            return Some(unquote_lit(raw_inner));
        }
    }
    // Python f-string `f"..."` / `f'...'` when all `{expr}` placeholders fold to constants
    if let Some(f_body) = t.strip_prefix("f\"").and_then(|s| s.strip_suffix('"'))
        .or_else(|| t.strip_prefix("f'").and_then(|s| s.strip_suffix('\'')))
        .or_else(|| t.strip_prefix("F\"").and_then(|s| s.strip_suffix('"')))
        .or_else(|| t.strip_prefix("F'").and_then(|s| s.strip_suffix('\'')))
    {
        if !f_body.contains('\\') && f_body.len() <= 2048 {
            let mut out = String::with_capacity(f_body.len());
            let mut rem = f_body;
            let mut ok_all = true;
            while let Some(bo) = rem.find('{') {
                out.push_str(&rem[..bo]);
                let after = &rem[bo + 1..];
                if after.starts_with('{') {
                    out.push('{');
                    rem = &after[1..];
                    continue;
                }
                let Some(bc) = after.find('}') else {
                    ok_all = false;
                    break;
                };
                let slot = after[..bc].split(':').next().unwrap_or("").split('!').next().unwrap_or("").trim();
                if let Some(sv) = eval_str_expr_depth(slot, strs, ints, depth + 1) {
                    out.push_str(&sv);
                } else if let Some(iv) = eval_int_expr(slot, ints, 0) {
                    out.push_str(&iv.to_string());
                } else {
                    ok_all = false;
                    break;
                }
                rem = &after[bc + 1..];
            }
            if ok_all {
                out.push_str(rem);
                if out.len() <= 4096 {
                    return Some(out);
                }
            }
        }
    }
    // Top-level string concatenation `a + b`
    if let Some((lhs, rhs)) = split_top_level_kw(t, "+") {
        let l_trim = lhs.trim();
        let r_trim = rhs.trim();
        if !l_trim.is_empty() && !r_trim.is_empty() {
            let ls = eval_str_expr_depth(l_trim, strs, ints, depth + 1)?;
            let rs = eval_str_expr_depth(r_trim, strs, ints, depth + 1)?;
            if ls.len() + rs.len() <= 4096 {
                return Some(format!("{ls}{rs}"));
            }
        }
    }
    // `str(const_int)`
    if let Some(inner) = t.strip_prefix("str(").and_then(|s| s.strip_suffix(')')) {
        if let Some(iv) = eval_int_expr(inner, ints, 0) {
            return Some(iv.to_string());
        }
        if let Some(sv) = eval_str_expr_depth(inner, strs, ints, depth + 1) {
            return Some(sv);
        }
    }
    // `.upper()` / `.lower()` / `.strip()`
    for (sfx, mode) in [(".upper()", 1u8), (".lower()", 2u8), (".strip()", 3u8), (".trim()", 3u8)] {
        if let Some(base_e) = t.strip_suffix(sfx) {
            let bs = eval_str_expr_depth(base_e, strs, ints, depth + 1)?;
            return Some(match mode {
                1 => bs.to_uppercase(),
                2 => bs.to_lowercase(),
                _ => bs.trim().to_string(),
            });
        }
    }
    // Java `s.charAt(i)`
    if let Some(pos) = t.find(".charAt(") {
        if t.ends_with(')') {
            let base_expr = &t[..pos];
            let idx_expr = &t[pos + 8..t.len() - 1];
            let base_s = eval_str_expr_depth(base_expr, strs, ints, depth + 1)?;
            let idx = eval_int_expr(idx_expr, ints, 0)?;
            if idx >= 0 {
                return base_s.chars().nth(idx as usize).map(|c| c.to_string());
            }
        }
    }
    // Python / JS / C# `s[i]` or slice `s[i:j]`
    if let Some(lb) = t.rfind('[') {
        if t.ends_with(']') {
            let base_expr = &t[..lb];
            let inside = &t[lb + 1..t.len() - 1];
            if let Some((s_part, e_part)) = inside.split_once(':') {
                if !e_part.contains(':') {
                    let base_s = eval_str_expr_depth(base_expr, strs, ints, depth + 1)?;
                    let chars: Vec<char> = base_s.chars().collect();
                    let n_ch = chars.len() as i64;
                    let si = if s_part.trim().is_empty() { 0 } else { eval_int_expr(s_part, ints, 0)? };
                    let ei = if e_part.trim().is_empty() { n_ch } else { eval_int_expr(e_part, ints, 0)? };
                    let norm_s = (if si < 0 { (n_ch + si).max(0) } else { si.min(n_ch) }) as usize;
                    let norm_e = (if ei < 0 { (n_ch + ei).max(0) } else { ei.min(n_ch) }) as usize;
                    if norm_s <= norm_e && norm_e <= chars.len() {
                        return Some(chars[norm_s..norm_e].iter().collect());
                    }
                }
            } else {
                let base_s = eval_str_expr_depth(base_expr, strs, ints, depth + 1)?;
                let idx = eval_int_expr(inside, ints, 0)?;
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
    }
    let clean = t.trim_start_matches('$').trim_start_matches("this.").trim_start_matches("self.");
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
    // Java `a.equals(b)` & Python/JS `.startswith(...)` / `.endswith(...)` / `len(var)`
    if let Some(pos) = t.find(".equals(") {
        if t.ends_with(')') {
            let lhs = eval_str_expr(&t[..pos], strs, ints)?;
            let rhs = eval_str_expr(&t[pos + 8..t.len() - 1], strs, ints)?;
            return Some(lhs == rhs);
        }
    }
    for (m_pat, is_sw) in [(".startswith(", true), (".startsWith(", true), (".endswith(", false), (".endsWith(", false)] {
        if let Some(pos) = t.find(m_pat) {
            if t.ends_with(')') {
                let lhs = eval_str_expr(&t[..pos], strs, ints)?;
                let rhs = eval_str_expr(&t[pos + m_pat.len()..t.len() - 1], strs, ints)?;
                return Some(if is_sw { lhs.starts_with(&rhs) } else { lhs.ends_with(&rhs) });
            }
        }
    }
    if let Some(lhs) = t.strip_suffix(" is True") {
        return eval_bool_cond(lhs, ints, strs, depth + 1);
    }
    if let Some(lhs) = t.strip_suffix(" is False") {
        return eval_bool_cond(lhs, ints, strs, depth + 1).map(|b| !b);
    }
    for op in ["===", "!==", ">=", "<=", "==", "!=", ">", "<"] {
        if let Some((lhs, rhs)) = split_top_level_kw(t, op) {
            let eval_int_or_strlen = |e: &str| -> Option<i64> {
                if let Some(iv) = eval_int_expr(e, ints, 0) {
                    return Some(iv);
                }
                let et = strip_outer_parens(e);
                if let Some(inner) = et.strip_prefix("len(").and_then(|s| s.strip_suffix(')')) {
                    if let Some(sv) = eval_str_expr(inner, strs, ints) {
                        return Some(sv.chars().count() as i64);
                    }
                }
                None
            };
            if let (Some(li), Some(ri)) = (eval_int_or_strlen(lhs), eval_int_or_strlen(rhs)) {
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
        "request.getPathInfo",
        "req.getPathInfo",
        "request.getInputStream",
        "req.getInputStream",
        "request.getReader",
        "req.getReader",
        "request.getRequestURI",
        "request.getRequestURL",
        ".getOriginalFilename(",
        ".getSubmittedFileName(",
        "request.args",
        "request.form",
        "request.cookies",
        "request.headers",
        "request.values",
        "request.json",
        "request.get_json",
        "request.data",
        "request.get_data",
        "request.query_string",
        "request.query_params",
        "request.environ",
        "request.files",
        "request.view_args",
        "request.full_path",
        "request.url",
        "request.GET",
        "request.POST",
        "request.COOKIES",
        "request.META",
        "self.request.args",
        "self.request.form",
        "self.request.cookies",
        "self.request.headers",
        "self.request.query_string",
        "req.query",
        "req.body",
        "req.params",
        "req.cookies",
        "req.headers",
        "searchParams.get",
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

fn classify_sanitizer_cwe_mask(body: &str) -> u32 {
    let mut mask = 0u32;
    for tok in [
        "escape_for_html(", "html.escape(", "markupsafe.escape(", "flask.escape(",
        "cgi.escape(", "saxutils.escape(", "Encode.forHtml(", "HtmlUtils.htmlEscape(",
        "StringEscapeUtils.escapeHtml4(", "StringEscapeUtils.escapeHtml(", "TextUtil.replaceEntities(",
        "encodeForHTML(", "htmlspecialchars(", "DOMPurify.sanitize(", "bleach.clean(",
    ] {
        if body.contains(tok) {
            mask |= HSAN_CWE_79;
        }
    }
    for tok in ["shlex.quote(", "pipes.quote(", "escapeshellarg(", "escapeshellcmd("] {
        if body.contains(tok) {
            mask |= HSAN_CWE_78;
        }
    }
    for tok in ["os.path.basename(", "posixpath.basename(", "ntpath.basename(", "secure_filename(", "FilenameUtils.getName("] {
        if body.contains(tok) {
            mask |= HSAN_CWE_22;
        }
    }
    for tok in ["encodeForSQL(", "mysqli_real_escape_string("] {
        if body.contains(tok) {
            mask |= HSAN_CWE_89;
        }
    }
    for tok in ["escape_filter_chars(", "encodeForLDAP(", "escape_dn_chars(", "escapeLdapFilter("] {
        if body.contains(tok) {
            mask |= HSAN_CWE_90;
        }
    }
    for tok in ["encodeForXPath(", "sanitize_xpath_var("] {
        if body.contains(tok) {
            mask |= HSAN_CWE_643;
        }
    }
    for tok in ["url_has_allowed_host_and_scheme(", "validate_redirect_target("] {
        if body.contains(tok) {
            mask |= HSAN_CWE_601;
        }
    }
    for tok in ["SimpleEvaluationContext.forReadOnlyDataBinding(", "SimpleEvaluationContext.forPropertyAccessors("] {
        if body.contains(tok) {
            mask |= HSAN_CWE_917;
        }
    }
    for tok in ["Integer.parseInt(", "Long.parseLong(", "UUID.fromString(", "uuid.UUID("] {
        if body.contains(tok) {
            mask = HSAN_ALL;
        }
    }
    mask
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

#[derive(Default)]
struct ChaAccumulator {
    // qk ("ClassName.method") -> (total_defs, const_defs, san_defs, common_san_mask, union_pass_mask)
    class_method_stats: HashMap<String, (usize, usize, usize, u32, u32)>,
    interface_impls: HashMap<String, Vec<String>>,
    factory_return_types: HashMap<String, Vec<String>>,
}

#[cfg(feature = "treesitter")]
fn extract_class_supertypes_hdr(cls_hdr: &str, cname: &str, out: &mut HashMap<String, Vec<String>>) {
    if cname.is_empty() {
        return;
    }
    for kw in [" implements ", " extends ", " : "] {
        if let Some(pos) = cls_hdr.find(kw) {
            let tail = cls_hdr[pos + kw.len()..].split('{').next().unwrap_or("");
            let cut = tail.split(" implements ").next().unwrap_or(tail);
            for raw_t in cut.split(',') {
                let base = raw_t
                    .trim()
                    .split(['<', ' ', '\t', '\r', '\n'])
                    .next()
                    .unwrap_or("")
                    .rsplit('.')
                    .next()
                    .unwrap_or("")
                    .trim();
                if !base.is_empty() && base != cname && base.as_bytes()[0].is_ascii_uppercase() {
                    let entry = out.entry(base.to_string()).or_default();
                    if !entry.iter().any(|x| x == cname) && entry.len() < 32 {
                        entry.push(cname.to_string());
                    }
                }
            }
        }
    }
}

#[cfg(feature = "treesitter")]
fn compute_fn_passthrough_mask_ts(fn_node: tree_sitter::Node<'_>, src: &[u8], rets: &[String]) -> u32 {
    if rets.is_empty() {
        return 0;
    }
    let Some(params_n) = fn_node.child_by_field_name("parameters") else {
        return 0;
    };
    let mut p_masks: HashMap<String, u32> = HashMap::new();
    let mut eff_idx = 0usize;
    let mut wp = params_n.walk();
    for p in params_n.named_children(&mut wp) {
        if p.kind().contains("comment") {
            continue;
        }
        let pname = extract_param_ident_ts(p, src);
        if matches!(pname, "self" | "cls" | "this") {
            continue;
        }
        if !pname.is_empty() && eff_idx < 16 {
            p_masks.insert(pname.to_string(), 1u32 << eff_idx);
        }
        eff_idx += 1;
    }
    if p_masks.is_empty() {
        return 0;
    }
    let mut stack = vec![fn_node];
    let mut nodes = Vec::new();
    while let Some(cur) = stack.pop() {
        if cur.id() != fn_node.id()
            && matches!(
                cur.kind(),
                "function_definition" | "method_declaration" | "function_declaration" | "method_definition"
            )
        {
            continue;
        }
        nodes.push(cur);
        let mut wc = cur.walk();
        let children: Vec<_> = cur.children(&mut wc).collect();
        for ch in children.into_iter().rev() {
            if stack.len() < 1024 {
                stack.push(ch);
            }
        }
    }
    for nd in nodes {
        if matches!(nd.kind(), "assignment" | "assignment_expression" | "variable_declarator") {
            let l_opt = nd.child_by_field_name("left").or_else(|| nd.child_by_field_name("name"));
            let r_opt = nd.child_by_field_name("right").or_else(|| nd.child_by_field_name("value"));
            if let (Some(ln), Some(rn)) = (l_opt, r_opt) {
                let lv = slice_bytes(ln, src).trim().trim_start_matches('$');
                let rv = slice_bytes(rn, src).trim();
                if !lv.is_empty() && lv.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                    if is_quoted_literal_no_interp(rv) || classify_sanitizer_cwe_mask(rv) == HSAN_ALL {
                        p_masks.remove(lv);
                    } else {
                        let mut m = 0u32;
                        for tok in rv.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
                            if let Some(&pm) = p_masks.get(tok) {
                                m |= pm;
                            }
                        }
                        if m != 0 {
                            p_masks.insert(lv.to_string(), m);
                        }
                    }
                }
            }
        }
    }
    let mut ret_mask = 0u32;
    for r in rets {
        if !is_quoted_literal_no_interp(r) {
            for tok in r.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
                if let Some(&pm) = p_masks.get(tok) {
                    ret_mask |= pm;
                }
            }
        }
    }
    ret_mask
}

#[cfg(feature = "treesitter")]
pub fn build_helper_summaries_ts(helper_files: &[(String, String)]) -> HelperSummaryMap {
    let mut method_stats: HashMap<String, (usize, usize, bool, usize, u32)> = HashMap::new();
    let mut cand_ints: HashMap<String, Option<i64>> = HashMap::new();
    let mut cand_strs: HashMap<String, Option<String>> = HashMap::new();
    let mut sink_wrappers: HashMap<String, Vec<HelperSinkForward>> = HashMap::new();
    let mut cha = ChaAccumulator::default();

    for (path, content) in helper_files {
        if content.is_empty() || content.len() > 1_000_000 {
            continue;
        }
        let p_low = path.to_ascii_lowercase();
        let mod_stem = path
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(path.as_str())
            .split('.')
            .next()
            .unwrap_or("");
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
            let mod_opt = if !mod_stem.is_empty() && mod_stem != "__init__" {
                Some(mod_stem)
            } else {
                None
            };
            scan_helper_defs_ts(
                tree.root_node(),
                content.as_bytes(),
                None,
                mod_opt,
                is_dyn,
                &assign_counts,
                &mut local_ints,
                &mut local_strs,
                &mut cand_ints,
                &mut cand_strs,
                &mut method_stats,
                &mut sink_wrappers,
                &mut cha,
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
    for (m_name, (total_defs, const_defs, any_web_src, san_defs, san_mask)) in method_stats {
        if is_common_helper_method_name(&m_name) {
            continue;
        }
        if total_defs > 0 && const_defs == total_defs && !any_web_src && san_defs == 0 {
            out.const_return_methods.insert(m_name.clone());
        }
        if any_web_src {
            out.source_return_methods.insert(m_name.clone());
        }
        if total_defs > 0 && san_defs == total_defs && san_mask != 0 {
            out.sanitizer_method_cwes.insert(m_name.clone(), san_mask);
            if san_mask == HSAN_ALL {
                out.sanitizer_methods.insert(m_name);
            }
        }
    }
    out.sink_wrapper_methods = sink_wrappers;
    for (qk, (c_tot, c_const, c_san, c_san_mask, c_pass_mask)) in cha.class_method_stats {
        if c_tot > 0 && c_const == c_tot && c_san == 0 && c_pass_mask == 0 {
            out.class_const_return_methods.insert(qk.clone());
        }
        if c_tot > 0 && c_san == c_tot && c_san_mask != 0 {
            out.class_sanitizer_method_cwes.insert(qk.clone(), c_san_mask);
        }
        if c_pass_mask != 0 {
            out.class_passthrough_param_masks.insert(qk, c_pass_mask);
        }
    }
    out.interface_impls = cha.interface_impls;
    out.factory_return_types = cha.factory_return_types;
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
fn extract_param_ident_ts<'a>(p: tree_sitter::Node<'a>, src: &'a [u8]) -> &'a str {
    if let Some(nn) = p.child_by_field_name("name").or_else(|| p.child_by_field_name("pattern")) {
        if let Some(sub_n) = nn.child_by_field_name("name") {
            let st = slice_bytes(sub_n, src).trim().trim_start_matches('*').trim_start_matches('$');
            if !st.is_empty() && st.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                return st;
            }
        }
        let nt = slice_bytes(nn, src).trim().trim_start_matches('*').trim_start_matches('$');
        if !nt.is_empty() && nt.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return nt;
        }
    }
    let raw_p = slice_bytes(p, src).trim();
    let before_eq = raw_p.split('=').next().unwrap_or(raw_p).trim();
    let before_colon = before_eq.split(':').next().unwrap_or(before_eq).trim();
    before_colon
        .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '$')
        .map(|tok| tok.trim().trim_start_matches('$'))
        .find(|t| {
            !t.is_empty()
                && !matches!(*t, "final" | "var" | "val" | "const" | "mut" | "ref" | "in" | "out")
                && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
        .unwrap_or("")
}

#[cfg(feature = "treesitter")]
fn compute_fn_return_sanitizer_mask_ts(
    fn_node: tree_sitter::Node<'_>,
    src: &[u8],
    m_name: &str,
    rets: &[String],
) -> u32 {
    if matches!(m_name, "escape_for_html" | "encodeForHTML" | "htmlEscape") {
        return HSAN_CWE_79;
    }
    if rets.is_empty() {
        return 0;
    }
    // Collect local variable sanitizer masks inside function body (excluding header signature)
    let mut local_san: HashMap<String, u32> = HashMap::new();
    let mut stack = vec![fn_node];
    let mut nodes = Vec::new();
    while let Some(cur) = stack.pop() {
        if cur.id() != fn_node.id()
            && matches!(
                cur.kind(),
                "function_definition" | "method_declaration" | "function_declaration" | "method_definition"
            )
        {
            continue;
        }
        nodes.push(cur);
        let mut wc = cur.walk();
        let children: Vec<_> = cur.children(&mut wc).collect();
        for ch in children.into_iter().rev() {
            if stack.len() < 1024 {
                stack.push(ch);
            }
        }
    }
    for nd in nodes {
        if matches!(nd.kind(), "assignment" | "assignment_expression" | "variable_declarator") {
            let l_opt = nd.child_by_field_name("left").or_else(|| nd.child_by_field_name("name"));
            let r_opt = nd.child_by_field_name("right").or_else(|| nd.child_by_field_name("value"));
            if let (Some(ln), Some(rn)) = (l_opt, r_opt) {
                let lv = slice_bytes(ln, src).trim().trim_start_matches('$');
                let rv = slice_bytes(rn, src).trim();
                if !lv.is_empty() && lv.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                    let direct_m = classify_sanitizer_cwe_mask(rv);
                    if direct_m != 0 {
                        local_san.insert(lv.to_string(), direct_m);
                    } else if let Some(& alias_m) = local_san.get(rv.trim_start_matches('$')) {
                        local_san.insert(lv.to_string(), alias_m);
                    } else {
                        local_san.remove(lv);
                    }
                }
            }
        }
    }
    let mut combined = HSAN_ALL;
    let mut saw_any = false;
    for r in rets {
        let rt = r.trim();
        if rt.is_empty() {
            return 0;
        }
        if is_quoted_literal_no_interp(rt) || rt.parse::<i64>().is_ok() {
            continue;
        }
        let rm = classify_sanitizer_cwe_mask(rt);
        let eff_m = if rm != 0 {
            rm
        } else {
            local_san.get(rt.trim_start_matches('$')).copied().unwrap_or(0)
        };
        if eff_m == 0 {
            return 0;
        }
        combined &= eff_m;
        saw_any = true;
    }
    if saw_any { combined } else { 0 }
}

#[cfg(feature = "treesitter")]
fn scan_helper_fn_sink_forwards_ts(
    fn_node: tree_sitter::Node<'_>,
    src: &[u8],
    m_name: &str,
    sink_wrappers: &mut HashMap<String, Vec<HelperSinkForward>>,
) {
    if is_common_helper_method_name(m_name) {
        return;
    }
    let Some(params_n) = fn_node.child_by_field_name("parameters") else {
        return;
    };
    let mut param_masks: HashMap<String, u32> = HashMap::new();
    let mut eff_idx = 0usize;
    let mut wp = params_n.walk();
    for p in params_n.named_children(&mut wp) {
        let pk = p.kind();
        if pk.contains("comment") {
            continue;
        }
        let pname = extract_param_ident_ts(p, src);
        if pname == "self" || pname == "cls" || pname == "this" {
            continue;
        }
        if !pname.is_empty() && eff_idx < 16 {
            param_masks.insert(pname.to_string(), 1u32 << eff_idx);
        }
        eff_idx += 1;
    }
    if param_masks.is_empty() {
        return;
    }

    // Walk function body once in lexical order to propagate local assignments and inspect inner calls
    let mut stack = vec![fn_node];
    let mut ordered_nodes = Vec::new();
    while let Some(cur) = stack.pop() {
        if cur.id() != fn_node.id()
            && matches!(
                cur.kind(),
                "function_definition" | "method_declaration" | "function_declaration" | "method_definition"
            )
        {
            continue;
        }
        ordered_nodes.push(cur);
        let mut wc = cur.walk();
        let children: Vec<_> = cur.children(&mut wc).collect();
        for ch in children.into_iter().rev() {
            if stack.len() < 2048 {
                stack.push(ch);
            }
        }
    }

    for node in ordered_nodes {
        let nk = node.kind();
        if matches!(nk, "assignment" | "assignment_expression" | "variable_declarator") {
            let l_opt = node.child_by_field_name("left").or_else(|| node.child_by_field_name("name"));
            let r_opt = node.child_by_field_name("right").or_else(|| node.child_by_field_name("value"));
            if let (Some(ln), Some(rn)) = (l_opt, r_opt) {
                let lv = slice_bytes(ln, src).trim().trim_start_matches('$');
                let rv = slice_bytes(rn, src);
                if !lv.is_empty() && lv.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                    let mut m = 0u32;
                    for tok in rv.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
                        if let Some(&pm) = param_masks.get(tok) {
                            m |= pm;
                        }
                    }
                    if m != 0 && classify_sanitizer_cwe_mask(rv) == 0 {
                        param_masks.insert(lv.to_string(), m);
                    }
                }
            }
        } else if matches!(nk, "call" | "call_expression" | "method_invocation") {
            let fn_opt = node
                .child_by_field_name("function")
                .or_else(|| node.child_by_field_name("name"));
            let args_opt = node.child_by_field_name("arguments");
            let mut full_c = String::new();
            if nk == "method_invocation" {
                if let (Some(on), Some(nn)) = (node.child_by_field_name("object"), node.child_by_field_name("name")) {
                    full_c = format!("{}.{}", slice_bytes(on, src).trim(), slice_bytes(nn, src).trim());
                }
            }
            if full_c.is_empty() {
                if let Some(fn_n) = fn_opt {
                    full_c = slice_bytes(fn_n, src).trim().replace(' ', "");
                }
            }
            let short_c = full_c.rsplit(['.', ':']).next().unwrap_or(&full_c).to_string();
            if short_c.is_empty() || short_c == m_name {
                continue;
            }
            if let Some(an) = args_opt {
                let mut wa = an.walk();
                let named_args: Vec<_> = an
                    .named_children(&mut wa)
                    .filter(|c| !c.kind().contains("comment"))
                    .collect();
                for (arg_i, arg_node) in named_args.iter().take(3).enumerate() {
                    let raw_a_txt = slice_bytes(*arg_node, src);
                    let a_txt = if let Some((kw, val)) = raw_a_txt.split_once('=') {
                        let kwt = kw.trim();
                        if !kwt.is_empty()
                            && !val.starts_with('=')
                            && kwt.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                        {
                            val.trim()
                        } else {
                            raw_a_txt
                        }
                    } else {
                        raw_a_txt
                    };
                    if !is_quoted_literal_no_interp(a_txt) && classify_sanitizer_cwe_mask(a_txt) == 0 {
                        let mut m_arg = 0u32;
                        for tok in a_txt.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
                            if let Some(&pm) = param_masks.get(tok) {
                                m_arg |= pm;
                            }
                        }
                        for bit in 0..16usize {
                            if (m_arg & (1u32 << bit)) != 0 {
                                let entry = sink_wrappers.entry(m_name.to_string()).or_default();
                                if entry.len() < 12
                                    && !entry.iter().any(|e| {
                                        e.param_idx == bit
                                            && e.inner_arg_idx == arg_i
                                            && e.inner_short_callee == short_c
                                    })
                                {
                                    entry.push(HelperSinkForward {
                                        param_idx: bit,
                                        inner_arg_idx: arg_i,
                                        inner_full_callee: full_c.clone(),
                                        inner_short_callee: short_c.clone(),
                                        inner_call_text: slice_bytes(node, src).trim().to_string(),
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(feature = "treesitter")]
#[allow(clippy::too_many_arguments)]
fn scan_helper_defs_ts(
    n: tree_sitter::Node<'_>,
    src: &[u8],
    enclosing_cls: Option<&str>,
    mod_stem: Option<&str>,
    is_dyn: bool,
    assign_counts: &HashMap<String, usize>,
    local_ints: &mut HashMap<String, i64>,
    local_strs: &mut HashMap<String, String>,
    cand_ints: &mut HashMap<String, Option<i64>>,
    cand_strs: &mut HashMap<String, Option<String>>,
    stats: &mut HashMap<String, (usize, usize, bool, usize, u32)>,
    sink_wrappers: &mut HashMap<String, Vec<HelperSinkForward>>,
    cha: &mut ChaAccumulator,
) {
    let k = n.kind();
    if matches!(
        k,
        "class_declaration"
            | "class_definition"
            | "record_declaration"
            | "struct_specifier"
            | "object_declaration"
    ) {
        let cname = n
            .child_by_field_name("name")
            .map(|cn| slice_bytes(cn, src).trim())
            .unwrap_or("");
        let cls_hdr = slice_bytes(n, src).split('{').next().unwrap_or("");
        extract_class_supertypes_hdr(cls_hdr, cname, &mut cha.interface_impls);
        let next_cls = if cname.is_empty() { enclosing_cls } else { Some(cname) };
        let mut w = n.walk();
        for ch in n.children(&mut w) {
            scan_helper_defs_ts(
                ch, src, next_cls, mod_stem, is_dyn, assign_counts, local_ints, local_strs, cand_ints, cand_strs, stats, sink_wrappers, cha,
            );
        }
        return;
    }

    // Python module-level and class-level single-assignment constants (`assignment` inside `expression_statement`)
    if k == "assignment" {
        let in_top_or_cls = n
            .parent()
            .and_then(|p| if p.kind() == "expression_statement" { p.parent() } else { Some(p) })
            .map(|gp| matches!(gp.kind(), "module" | "class_body") || (gp.kind() == "block" && enclosing_cls.is_some()))
            .unwrap_or(false);
        if in_top_or_cls {
            if let (Some(ln), Some(rn)) = (n.child_by_field_name("left"), n.child_by_field_name("right")) {
                let fname = slice_bytes(ln, src).trim();
                let r_clean = slice_bytes(rn, src).trim();
                if !fname.is_empty()
                    && fname.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    && assign_counts.get(fname).copied().unwrap_or(0) <= 1
                {
                    if let Some(iv) = eval_int_expr(r_clean, local_ints, 0) {
                        local_ints.insert(fname.to_string(), iv);
                        if let Some(cls) = enclosing_cls {
                            merge_const_int_cand(cand_ints, format!("{}.{}", cls, fname), iv);
                        } else {
                            merge_const_int_cand(cand_ints, fname.to_string(), iv);
                            if let Some(ms) = mod_stem {
                                merge_const_int_cand(cand_ints, format!("{}.{}", ms, fname), iv);
                            }
                        }
                    } else if let Some(sv) = eval_str_expr(r_clean, local_strs, local_ints) {
                        local_strs.insert(fname.to_string(), sv.clone());
                        if let Some(cls) = enclosing_cls {
                            merge_const_str_cand(cand_strs, format!("{}.{}", cls, fname), sv);
                        } else {
                            merge_const_str_cand(cand_strs, fname.to_string(), sv.clone());
                            if let Some(ms) = mod_stem {
                                merge_const_str_cand(cand_strs, format!("{}.{}", ms, fname), sv);
                            }
                        }
                    }
                }
            }
        }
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
                scan_helper_fn_sink_forwards_ts(n, src, &m_name, sink_wrappers);
                let body_txt = slice_bytes(n, src);
                let hdr_pre = body_txt.split('(').next().unwrap_or("");
                let is_priv = has_word_token(hdr_pre, "private");
                let param_cnt = n
                    .child_by_field_name("parameters")
                    .map(|pn| {
                        let mut wp = pn.walk();
                        pn.named_children(&mut wp)
                            .filter(|c| {
                                let ck = c.kind();
                                if ck.contains("comment") {
                                    return false;
                                }
                                let pt = slice_bytes(*c, src).trim();
                                pt != "self" && pt != "cls"
                            })
                            .count()
                    })
                    .unwrap_or(99);
                let has_src = text_has_web_request_source(body_txt);
                let mut rets = Vec::new();
                collect_direct_returns_ts(n, src, &mut rets, true);
                let san_mask = compute_fn_return_sanitizer_mask_ts(n, src, &m_name, &rets);
                let has_san = san_mask != 0;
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
                            if let Some(ms) = mod_stem {
                                merge_const_int_cand(cand_ints, format!("{}.{}()", ms, m_name), first_i);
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
                            if let Some(ms) = mod_stem {
                                merge_const_str_cand(cand_strs, format!("{}.{}()", ms, m_name), first_s.clone());
                            }
                            if !is_common_helper_method_name(&m_name) {
                                merge_const_str_cand(cand_strs, format!("{}()", m_name), first_s);
                            }
                        }
                    }
                }
                let entry = stats.entry(m_name.clone()).or_insert((0, 0, false, 0, HSAN_ALL));
                entry.0 += 1;
                if all_const {
                    entry.1 += 1;
                }
                if has_src {
                    entry.2 = true;
                }
                if has_san {
                    entry.3 += 1;
                    entry.4 &= san_mask;
                } else {
                    entry.4 = 0;
                }
                if let Some(cls) = enclosing_cls {
                    let qk = format!("{}.{}", cls, m_name);
                    let pass_m = compute_fn_passthrough_mask_ts(n, src, &rets);
                    let ce = cha
                        .class_method_stats
                        .entry(qk.clone())
                        .or_insert((0, 0, 0, HSAN_ALL, 0));
                    ce.0 += 1;
                    if all_const && !has_san && !has_src {
                        ce.1 += 1;
                    }
                    if has_san {
                        ce.2 += 1;
                        ce.3 &= san_mask;
                    } else {
                        ce.3 = 0;
                    }
                    ce.4 |= pass_m;
                    for r in &rets {
                        if let Some(after_new) = r.trim().strip_prefix("new ") {
                            let r_ty = after_new
                                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.')
                                .next()
                                .unwrap_or("")
                                .rsplit('.')
                                .next()
                                .unwrap_or("");
                            if !r_ty.is_empty() && r_ty.as_bytes()[0].is_ascii_uppercase() {
                                for fk in [qk.clone(), m_name.clone()] {
                                    let fe = cha.factory_return_types.entry(fk).or_default();
                                    if !fe.iter().any(|x| x == r_ty) && fe.len() < 16 {
                                        fe.push(r_ty.to_string());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    let mut w = n.walk();
    for ch in n.children(&mut w) {
        scan_helper_defs_ts(
            ch, src, enclosing_cls, mod_stem, is_dyn, assign_counts, local_ints, local_strs, cand_ints, cand_strs, stats, sink_wrappers, cha,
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
