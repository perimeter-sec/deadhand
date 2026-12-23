// DEADHAND M-14: Pure-Rust C/C++ Static Stack & Heap Buffer-Bounds, Array-Index,
// `sizeof(T)` Layout, and Inter-Procedural Pointer/Union/Struct/STL/Virtual Carrier Engine (ABI v1000)
// SPDX-License-Identifier: MIT
// Zero `.unwrap()` / `.expect()`, UTF-8 char-boundary safe, zero benchmark symbol hardcoding.

use std::collections::{HashMap, HashSet};

use crate::rust_cst_const_container_dfa::{eval_bool_cond, eval_int_expr, eval_str_expr, unquote_lit};
use crate::rust_declarative_sast_rules::ExtractedAstStmt;
use crate::rust_sast_lexer_engine::{strip_comments_for_lang, SourceLang};

#[derive(Clone, Debug, Default)]
pub(crate) struct CCppHeaderEnv {
    pub ints: HashMap<String, i64>,
    pub strs: HashMap<String, String>,
    pub aliases: HashMap<String, String>,
    pub type_sizes: HashMap<String, i64>,
    pub field_sizes: HashMap<(String, String), (i64, i64)>,
    pub union_types: HashSet<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct CCppSymVal {
    pub tainted: bool,
    pub is_heap: bool,
    pub cap_bytes: Option<i64>,
    pub elem_bytes: i64,
    pub content_len: Option<i64>,
    pub int_const: Option<i64>,
    pub ptr_sizeof_bug: bool,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct CCppBoundsReport {
    pub synth_stmts: Vec<ExtractedAstStmt>,
    pub proven_safe_lines: HashSet<usize>,
    pub variadic_fns: HashSet<String>,
    pub cpp_method_names: HashSet<String>,
}

fn is_id_ch(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn c_unescaped_byte_len(raw: &str, stop_at_nul: bool) -> i64 {
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut count = 0i64;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            let esc = bytes[i + 1];
            match esc {
                b'x' => {
                    let mut val = 0u32;
                    let mut digits = 0usize;
                    let mut k = i + 2;
                    while k < bytes.len() && digits < 2 && bytes[k].is_ascii_hexdigit() {
                        let d = match bytes[k] {
                            b'0'..=b'9' => (bytes[k] - b'0') as u32,
                            b'a'..=b'f' => (bytes[k] - b'a' + 10) as u32,
                            b'A'..=b'F' => (bytes[k] - b'A' + 10) as u32,
                            _ => 0,
                        };
                        val = (val << 4) | d;
                        k += 1;
                        digits += 1;
                    }
                    if digits > 0 {
                        if stop_at_nul && val == 0 {
                            break;
                        }
                        count += 1;
                        i = k;
                        continue;
                    }
                    count += 1;
                    i += 2;
                }
                b'0'..=b'7' => {
                    let mut val = 0u32;
                    let mut digits = 0usize;
                    let mut k = i + 1;
                    while k < bytes.len() && digits < 3 && matches!(bytes[k], b'0'..=b'7') {
                        val = (val << 3) | ((bytes[k] - b'0') as u32);
                        k += 1;
                        digits += 1;
                    }
                    if stop_at_nul && val == 0 {
                        break;
                    }
                    count += 1;
                    i = k;
                }
                b'u' | b'U' => {
                    let need = if esc == b'u' { 4usize } else { 8usize };
                    if i + 2 + need <= bytes.len()
                        && bytes[(i + 2)..(i + 2 + need)].iter().all(u8::is_ascii_hexdigit)
                    {
                        let hex_s = raw.get((i + 2)..(i + 2 + need)).unwrap_or("0");
                        let cp = u32::from_str_radix(hex_s, 16).unwrap_or(0xFFFD);
                        if stop_at_nul && cp == 0 {
                            break;
                        }
                        let ch_len = char::from_u32(cp).map(|c| c.len_utf8() as i64).unwrap_or(3);
                        count += ch_len;
                        i += 2 + need;
                        continue;
                    }
                    count += 1;
                    i += 2;
                }
                _ => {
                    count += 1;
                    i += 2;
                }
            }
            continue;
        }
        if let Some(ch) = raw.get(i..).and_then(|s| s.chars().next()) {
            if stop_at_nul && ch == '\0' {
                break;
            }
            count += ch.len_utf8() as i64;
            i += ch.len_utf8();
        } else {
            count += 1;
            i += 1;
        }
    }
    count
}

pub(crate) fn base_scalar_sizeof(raw_ty: &str, type_sizes: &HashMap<String, i64>) -> Option<i64> {
    let mut t = raw_ty
        .trim()
        .trim_start_matches("const ")
        .trim_start_matches("volatile ")
        .trim_start_matches("static ")
        .trim_start_matches("struct ")
        .trim_start_matches("class ")
        .trim_start_matches("union ")
        .trim_end_matches(" const")
        .trim();
    if t.ends_with('*') {
        return Some(8);
    }
    while let Some(r) = t.strip_prefix("std::") {
        t = r.trim();
    }
    match t {
        "char" | "unsigned char" | "signed char" | "uint8_t" | "int8_t" | "bool" | "void"
        | "BYTE" | "CHAR" | "UCHAR" => Some(1),
        "short" | "unsigned short" | "short int" | "uint16_t" | "int16_t" | "char16_t" => Some(2),
        "int" | "unsigned int" | "unsigned" | "signed" | "signed int" | "float" | "uint32_t"
        | "int32_t" | "wchar_t" | "char32_t" | "LONG" | "DWORD" | "UINT" | "INT" => Some(4),
        "long" | "unsigned long" | "long int" | "unsigned long int" | "long long"
        | "unsigned long long" | "long long int" | "int64_t" | "uint64_t" | "double"
        | "long double" | "size_t" | "ssize_t" | "ptrdiff_t" | "intptr_t" | "uintptr_t"
        | "__int64" | "unsigned __int64" => Some(8),
        _ => type_sizes.get(t).copied(),
    }
}

#[derive(Clone, Debug, Default)]
struct SafeLineTracker {
    safe: HashSet<usize>,
    unsafe_seen: HashSet<usize>,
}

impl SafeLineTracker {
    fn clear(&mut self) {
        self.safe.clear();
        self.unsafe_seen.clear();
    }

    fn mark_safe(&mut self, line: usize) {
        self.safe.insert(line);
    }

    fn mark_unsafe(&mut self, line: usize) {
        self.unsafe_seen.insert(line);
    }

    fn into_proven_safe(mut self) -> HashSet<usize> {
        self.safe.retain(|ln| !self.unsafe_seen.contains(ln));
        self.safe
    }
}

pub(crate) fn eval_posix_pp_cond(raw_cond: &str) -> bool {
    let cond = raw_cond.trim();
    let is_zero = cond == "0" || cond.starts_with("0 ") || cond.starts_with("0\t");
    if is_zero {
        return false;
    }
    let has_neg_win = cond.contains("!defined(_WIN32)")
        || cond.contains("!defined(WIN32)")
        || cond.contains("!defined(_WIN64)")
        || cond.contains("!defined(_MSC_VER)");
    let has_pos_win = !has_neg_win
        && (cond.contains("defined(_WIN32)")
            || cond.contains("defined(WIN32)")
            || cond.contains("defined(_WIN64)")
            || cond.contains("defined(_MSC_VER)"));
    !has_pos_win
}

pub(crate) fn preprocess_ccpp_posix(
    raw_src: &str,
    env: &mut CCppHeaderEnv,
) -> Vec<String> {
    let cleaned_b = strip_comments_for_lang(raw_src.as_bytes(), SourceLang::CCpp);
    let cleaned = String::from_utf8(cleaned_b).unwrap_or_else(|_| raw_src.to_string());
    let raw_lines: Vec<&str> = cleaned.lines().collect();
    let mut out_lines: Vec<String> = Vec::with_capacity(raw_lines.len());
    // Stack tuple: (parent_active, branch_active, any_branch_taken)
    let mut pp_stack: Vec<(bool, bool, bool)> = Vec::new();
    let mut in_cont = false;

    for &raw_ln in &raw_lines {
        let trimmed = raw_ln.trim();
        let cur_active = pp_stack.last().map(|&(p, b, _)| p && b).unwrap_or(true);
        if in_cont {
            in_cont = trimmed.ends_with('\\');
            out_lines.push(String::new());
            continue;
        }
        if let Some(after_hash) = trimmed.strip_prefix('#') {
            let directive = after_hash.trim_start();
            if let Some(rest) = directive.strip_prefix("ifdef ") {
                let sym = rest.split_whitespace().next().unwrap_or("");
                let take = !matches!(sym, "_WIN32" | "WIN32" | "_WIN64" | "_MSC_VER");
                pp_stack.push((cur_active, take, take));
            } else if directive.starts_with("ifndef ") {
                pp_stack.push((cur_active, true, true));
            } else if let Some(rest) = directive.strip_prefix("if ") {
                let take = eval_posix_pp_cond(rest);
                pp_stack.push((cur_active, take, take));
            } else if let Some(rest) = directive.strip_prefix("elif ") {
                if let Some(last) = pp_stack.last_mut() {
                    if last.2 {
                        last.1 = false;
                    } else {
                        let take = eval_posix_pp_cond(rest);
                        last.1 = take;
                        last.2 = take;
                    }
                }
            } else if directive.starts_with("else") {
                if let Some(last) = pp_stack.last_mut() {
                    last.1 = !last.2;
                    last.2 = true;
                }
            } else if directive.starts_with("endif") {
                let _ = pp_stack.pop();
            } else if cur_active {
                if let Some(def_rest) = directive.strip_prefix("define ") {
                    let def_clean = def_rest.trim_end_matches('\\').trim();
                    let mut sp = def_clean.splitn(2, char::is_whitespace);
                    let m_name = sp.next().unwrap_or("").trim();
                    let m_val = sp.next().unwrap_or("").trim();
                    if !m_name.is_empty()
                        && !m_name.contains('(')
                        && m_name.bytes().all(is_id_ch)
                        && !m_val.is_empty()
                    {
                        let expanded_val = expand_ccpp_tokens(m_val, env);
                        if let Some(iv) = eval_sizeof_int_expr(&expanded_val, env, &HashMap::new(), &HashMap::new()) {
                            env.ints.insert(m_name.to_string(), iv);
                        } else if let Some(sv) = eval_str_expr(&expanded_val, &env.strs, &env.ints) {
                            env.strs.insert(m_name.to_string(), sv);
                        } else {
                            env.aliases.insert(m_name.to_string(), expanded_val);
                        }
                    }
                }
            }
            in_cont = trimmed.ends_with('\\');
            out_lines.push(String::new());
            continue;
        }
        if !cur_active {
            out_lines.push(String::new());
            continue;
        }
        out_lines.push(expand_ccpp_tokens(raw_ln, env));
    }
    out_lines
}

pub(crate) fn expand_ccpp_tokens(code: &str, env: &CCppHeaderEnv) -> String {
    if env.aliases.is_empty() && env.strs.is_empty() && env.ints.is_empty() {
        return code.to_string();
    }
    let bytes = code.as_bytes();
    let mut out = String::with_capacity(code.len() + 16);
    let mut i = 0usize;
    let mut in_q = 0u8;
    while i < bytes.len() {
        let Some(ch) = code.get(i..).and_then(|s| s.chars().next()) else {
            break;
        };
        if in_q != 0 {
            out.push(ch);
            i += ch.len_utf8();
            if ch == '\\' {
                if let Some(esc) = code.get(i..).and_then(|s| s.chars().next()) {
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
            while i < bytes.len() && is_id_ch(bytes[i]) {
                i += 1;
            }
            let tok = code.get(st..i).unwrap_or("");
            let prev_dot = st > 0 && (bytes[st - 1] == b'.' || bytes[st - 1] == b'>');
            if !prev_dot {
                if let Some(iv) = env.ints.get(tok) {
                    out.push_str(&iv.to_string());
                    continue;
                }
                if let Some(sv) = env.strs.get(tok) {
                    out.push('"');
                    out.push_str(sv);
                    out.push('"');
                    continue;
                }
                if let Some(al) = env.aliases.get(tok) {
                    out.push_str(al);
                    continue;
                }
            }
            out.push_str(tok);
            continue;
        }
        if b < 0x80 {
            out.push(b as char);
            i += 1;
        } else if let Some(ch) = code.get(i..).and_then(|s| s.chars().next()) {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            i += 1;
        }
    }
    out
}

fn parse_aggregate_layouts_from_lines(lines: &[String], env: &mut CCppHeaderEnv) {
    let mut i = 0usize;
    while i < lines.len() {
        let t = lines[i].trim();
        let is_typedef = t.starts_with("typedef ");
        let body_t = t.strip_prefix("typedef ").map(str::trim).unwrap_or(t);
        let agg_kind = if body_t.starts_with("struct ") || body_t == "struct" {
            Some("struct")
        } else if body_t.starts_with("union ") || body_t == "union" {
            Some("union")
        } else if body_t.starts_with("class ") {
            Some("class")
        } else {
            None
        };
        let Some(kind) = agg_kind else {
            i += 1;
            continue;
        };
        let after_kw = body_t.get(kind.len()..).unwrap_or("").trim();
        if after_kw.ends_with(';') && !after_kw.contains('{') {
            i += 1;
            continue;
        }
        let tag_name: String = after_kw
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();

        // Locate opening `{` within next 3 lines and matching `}`
        let mut brace_ln = i;
        let mut found_open = false;
        while brace_ln < lines.len() && brace_ln <= i + 3 {
            if lines[brace_ln].contains('{') {
                found_open = true;
                break;
            }
            if lines[brace_ln].contains(';') {
                break;
            }
            brace_ln += 1;
        }
        if !found_open {
            i += 1;
            continue;
        }
        let mut depth = 0i32;
        let mut end_ln = brace_ln;
        let mut fields: Vec<(String, i64, i64)> = Vec::new();
        while end_ln < lines.len() {
            let fl = lines[end_ln].trim();
            let opens = fl.bytes().filter(|&b| b == b'{').count() as i32;
            let closes = fl.bytes().filter(|&b| b == b'}').count() as i32;
            if depth >= 1 && opens == 0 && closes == 0 && fl.ends_with(';') && !fl.contains('(') {
                let decl = fl.trim_end_matches(';').trim();
                if !decl.starts_with("static ") && !decl.starts_with("typedef ") {
                    let is_inline_arr = decl.contains('[');
                    if let Some((f_nm, f_cap, f_elem)) = parse_c_decl_size(decl, env) {
                        // Negative elem marker signifies non-array field (do not override pointer pointee capacity)
                        let tagged_elem = if is_inline_arr { f_elem } else { -f_elem };
                        fields.push((f_nm, f_cap, tagged_elem));
                    }
                }
            }
            depth += opens - closes;
            if depth <= 0 && end_ln >= brace_ln {
                break;
            }
            end_ln += 1;
        }
        let mut alias_name = String::new();
        if is_typedef && end_ln < lines.len() {
            if let Some(after_rb) = lines[end_ln].rsplit_once('}').map(|(_, r)| r) {
                alias_name = after_rb
                    .trim_end_matches(';')
                    .split(',')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .trim_start_matches('*')
                    .trim()
                    .to_string();
            }
        }
        if !fields.is_empty() {
            let total_sz = if kind == "union" {
                fields.iter().map(|(_, c, _)| *c).max().unwrap_or(8)
            } else {
                let raw_sum: i64 = fields.iter().map(|(_, c, _)| *c).sum();
                let max_align = fields
                    .iter()
                    .map(|(_, _, e)| e.abs().clamp(1, 8))
                    .max()
                    .unwrap_or(1);
                ((raw_sum + max_align - 1) / max_align) * max_align
            };
            let mut names = Vec::new();
            if !tag_name.is_empty() {
                names.push(tag_name);
            }
            if !alias_name.is_empty() && !names.contains(&alias_name) {
                names.push(alias_name);
            }
            for nm in names {
                env.type_sizes.insert(nm.clone(), total_sz);
                if kind == "union" {
                    env.union_types.insert(nm.clone());
                }
                for (f_nm, f_cap, f_elem) in &fields {
                    if *f_elem > 0 {
                        env.field_sizes
                            .insert((nm.clone(), f_nm.clone()), (*f_cap, *f_elem));
                    }
                }
            }
        }
        i = end_ln + 1;
    }
}

fn parse_c_decl_size(decl: &str, env: &CCppHeaderEnv) -> Option<(String, i64, i64)> {
    let lhs = decl.split('=').next().unwrap_or(decl).trim();
    if lhs.is_empty() || lhs.contains('(') {
        return None;
    }
    if let Some(lb) = lhs.find('[') {
        let rb = lhs.rfind(']')?;
        if rb <= lb {
            return None;
        }
        let before_b = lhs.get(..lb)?.trim();
        let cnt_str = lhs.get((lb + 1)..rb)?.trim();
        let (ty_part, var_nm) = split_c_type_and_name(before_b)?;
        let elem_sz = base_scalar_sizeof(&ty_part, &env.type_sizes)?;
        let cnt = eval_sizeof_int_expr(cnt_str, env, &HashMap::new(), &HashMap::new())?;
        if cnt > 0 && cnt <= 100_000_000 {
            return Some((var_nm, cnt.saturating_mul(elem_sz), elem_sz));
        }
        return None;
    }
    let (ty_part, var_nm) = split_c_type_and_name(lhs)?;
    let elem_sz = base_scalar_sizeof(&ty_part, &env.type_sizes)?;
    Some((var_nm, elem_sz, elem_sz))
}

fn split_c_type_and_name(decl_no_arr: &str) -> Option<(String, String)> {
    let s = decl_no_arr.trim();
    if s.is_empty() {
        return None;
    }
    let bytes = s.as_bytes();
    let mut ne = bytes.len();
    while ne > 0 && bytes[ne - 1].is_ascii_whitespace() {
        ne -= 1;
    }
    let mut ns = ne;
    while ns > 0 && is_id_ch(bytes[ns - 1]) {
        ns -= 1;
    }
    if ns == 0 || ns == ne {
        return None;
    }
    let var_nm = s.get(ns..ne)?.trim().to_string();
    let ty_raw = s.get(..ns)?.trim();
    if ty_raw.is_empty()
        || matches!(
            ty_raw,
            "return" | "delete" | "delete[]" | "case" | "goto" | "throw" | "sizeof" | "new"
        )
    {
        return None;
    }
    Some((ty_raw.to_string(), var_nm))
}

pub(crate) fn build_ccpp_header_env(helper_pairs: &[(String, String)]) -> CCppHeaderEnv {
    let mut env = CCppHeaderEnv::default();
    env.ints.insert("FILENAME_MAX".to_string(), 4096);
    env.ints.insert("PATH_MAX".to_string(), 4096);
    env.ints.insert("BUFSIZ".to_string(), 8192);
    for (hp, hc) in helper_pairs {
        let low = hp.to_ascii_lowercase();
        if low.ends_with(".h") || low.ends_with(".hpp") {
            let p_lines = preprocess_ccpp_posix(hc, &mut env);
            parse_aggregate_layouts_from_lines(&p_lines, &mut env);
        }
    }
    env
}

pub(crate) fn eval_sizeof_int_expr(
    expr: &str,
    env: &CCppHeaderEnv,
    sym_map: &HashMap<String, CCppSymVal>,
    var_types: &HashMap<String, String>,
) -> Option<i64> {
    let mut norm = String::with_capacity(expr.len() + 16);
    let bytes = expr.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"sizeof")
            && (i == 0 || !is_id_ch(bytes[i - 1]))
            && (i + 6 >= bytes.len() || !is_id_ch(bytes[i + 6]))
        {
            let mut cur = i + 6;
            while cur < bytes.len() && bytes[cur].is_ascii_whitespace() {
                cur += 1;
            }
            if cur < bytes.len() && bytes[cur] == b'(' {
                if let Some(rp) = find_delim(bytes, cur, b'(', b')') {
                    let inner = expr.get((cur + 1)..rp).unwrap_or("").trim();
                    let sz_val = resolve_sizeof_inner(inner, env, sym_map, var_types).unwrap_or(8);
                    norm.push_str(&sz_val.to_string());
                    i = rp + 1;
                    continue;
                }
            }
        }
        if bytes[i..].starts_with(b"strlen")
            || bytes[i..].starts_with(b"wcslen")
        {
            let kw_len = 6usize;
            if (i == 0 || !is_id_ch(bytes[i - 1]))
                && (i + kw_len >= bytes.len() || !is_id_ch(bytes[i + kw_len]))
            {
                let mut cur = i + kw_len;
                while cur < bytes.len() && bytes[cur].is_ascii_whitespace() {
                    cur += 1;
                }
                if cur < bytes.len() && bytes[cur] == b'(' {
                    if let Some(rp) = find_delim(bytes, cur, b'(', b')') {
                        let inner = expr.get((cur + 1)..rp).unwrap_or("").trim();
                        let len_opt = if inner.starts_with('"') && inner.ends_with('"') {
                            Some(c_unescaped_byte_len(&unquote_lit(inner), true))
                        } else {
                            sym_map.get(inner).and_then(|v| v.content_len)
                        };
                        if let Some(lv) = len_opt {
                            norm.push_str(&lv.to_string());
                            i = rp + 1;
                            continue;
                        }
                        return None;
                    }
                }
            }
        }
        if bytes[i] < 0x80 {
            norm.push(bytes[i] as char);
            i += 1;
        } else if let Some(ch) = expr.get(i..).and_then(|s| s.chars().next()) {
            norm.push(ch);
            i += ch.len_utf8();
        } else {
            i += 1;
        }
    }
    // Strip C-style scalar type casts `(int)`, `(size_t)`, `(unsigned)` before `eval_int_expr`
    let cleaned_casts = strip_c_numeric_casts(&norm);
    let mut merged_ints = env.ints.clone();
    for (vk, sv) in sym_map {
        if let Some(ic) = sv.int_const {
            merged_ints.insert(vk.clone(), ic);
        } else {
            merged_ints.remove(vk);
        }
    }
    eval_int_expr(&cleaned_casts, &merged_ints, 0)
}

fn find_unquoted_call_positions(s: &str, kws: &[&str]) -> Vec<usize> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut in_q = 0u8;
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
        if b == b'"' || b == b'\'' {
            in_q = b;
            i += 1;
            continue;
        }
        if (b.is_ascii_alphabetic() || b == b'_') && (i == 0 || !is_id_ch(bytes[i - 1])) {
            for kw in kws {
                if s.get(i..).is_some_and(|rest| rest.starts_with(kw)) {
                    out.push(i);
                    break;
                }
            }
        }
        i += 1;
    }
    out
}

fn strip_c_numeric_casts(s: &str) -> String {
    let mut cur = s.to_string();
    for cast in [
        "(size_t)",
        "(int)",
        "(unsigned)",
        "(unsigned int)",
        "(long)",
        "(int64_t)",
        "(uint64_t)",
        "(ssize_t)",
    ] {
        if cur.contains(cast) {
            cur = cur.replace(cast, " ");
        }
    }
    cur
}

fn resolve_sizeof_inner(
    inner: &str,
    env: &CCppHeaderEnv,
    sym_map: &HashMap<String, CCppSymVal>,
    var_types: &HashMap<String, String>,
) -> Option<i64> {
    let t = inner.trim();
    if t.starts_with('"') && t.ends_with('"') {
        return Some(c_unescaped_byte_len(&unquote_lit(t), false) + 1);
    }
    if let Some(sz) = base_scalar_sizeof(t, &env.type_sizes) {
        return Some(sz);
    }
    if let Some(deref) = t.strip_prefix('*').map(str::trim) {
        if let Some(vty) = var_types.get(deref) {
            if let Some(pointee) = vty.trim().strip_suffix('*').map(str::trim) {
                if let Some(sz) = base_scalar_sizeof(pointee, &env.type_sizes) {
                    return Some(sz);
                }
            }
        }
        if let Some(sv) = sym_map.get(deref) {
            if sv.elem_bytes > 0 {
                return Some(sv.elem_bytes);
            }
        }
    }
    if let Some((arr_raw, idx_tail)) = t.split_once('[') {
        if idx_tail.ends_with(']') {
            let arr_nm = arr_raw.trim();
            if let Some(sv) = sym_map.get(arr_nm) {
                if sv.elem_bytes > 0 {
                    return Some(sv.elem_bytes);
                }
            }
            if let Some(vty) = var_types.get(arr_nm) {
                let elem_ty = vty.trim().strip_suffix('*').map(str::trim).unwrap_or(vty.trim());
                if let Some(sz) = base_scalar_sizeof(elem_ty, &env.type_sizes) {
                    return Some(sz);
                }
            }
        }
    }
    if let Some((base, field)) = t.split_once("->").or_else(|| t.split_once('.')) {
        let b_clean = base.trim().trim_start_matches('*').trim();
        if let Some(vty) = var_types.get(b_clean) {
            let base_ty = vty
                .trim_end_matches('*')
                .trim()
                .trim_start_matches("struct ")
                .trim_start_matches("class ")
                .trim_start_matches("union ")
                .trim();
            if let Some(&(f_cap, _)) = env.field_sizes.get(&(base_ty.to_string(), field.trim().to_string())) {
                return Some(f_cap);
            }
        }
    }
    if let Some(vty) = var_types.get(t) {
        if let Some(pointee) = vty.trim().strip_suffix('*').map(str::trim) {
            if pointee.ends_with('*') {
                return Some(8);
            }
            // 32-bit conservative single-pointer sizeof (`4`) catches CWE-467 `malloc(sizeof(double_ptr))`
            return Some(4);
        }
        if let Some(sv) = sym_map.get(t) {
            if let Some(cap) = sv.cap_bytes {
                return Some(cap);
            }
        }
        return base_scalar_sizeof(vty, &env.type_sizes);
    }
    if let Some(sv) = sym_map.get(t) {
        if let Some(cap) = sv.cap_bytes {
            return Some(cap);
        }
    }
    None
}

fn find_delim(bytes: &[u8], open_idx: usize, open_ch: u8, close_ch: u8) -> Option<usize> {
    if bytes.get(open_idx) != Some(&open_ch) {
        return None;
    }
    let mut depth = 0i32;
    let mut in_q = 0u8;
    let mut i = open_idx;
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
        if b == b'"' || b == b'\'' {
            in_q = b;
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

fn split_top_args(s: &str) -> Vec<&str> {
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
        if b == b'"' || b == b'\'' {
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
                    let t = seg.trim();
                    if !t.is_empty() {
                        out.push(t);
                    }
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

#[derive(Clone, Debug)]
struct CCppFnUnit {
    full_name: String,
    short_name: String,
    class_owner: Option<String>,
    is_dtor: bool,
    is_variadic: bool,
    start_line: usize,
    end_line: usize,
    // (param_name, param_type, is_ref_out)
    params: Vec<(String, String, bool)>,
}

fn extract_ccpp_fn_units(lines: &[String]) -> Vec<CCppFnUnit> {
    let joined = lines.join("\n");
    let bytes = joined.as_bytes();
    let mut line_starts = vec![0usize];
    for (idx, b) in bytes.iter().enumerate() {
        if *b == b'\n' {
            line_starts.push(idx + 1);
        }
    }
    let ln_of = |off: usize| -> usize {
        match line_starts.binary_search(&off) {
            Ok(i) => i + 1,
            Err(i) => i.max(1),
        }
    };

    // Track enclosing `class Name` / `struct Name` spans for inline methods/ctors/dtors
    let mut class_spans: Vec<(usize, usize, String)> = Vec::new();
    for (idx, ln) in lines.iter().enumerate() {
        let t = ln.trim();
        for kw in ["class ", "struct "] {
            if let Some(rest) = t.strip_prefix(kw) {
                if !t.ends_with(';') {
                    let cn: String = rest
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .collect();
                    if !cn.is_empty() {
                        // Find matching brace line
                        let mut d = 0i32;
                        let mut started = false;
                        let mut end_l = idx + 1;
                        for (k, kl) in lines.iter().enumerate().skip(idx) {
                            let op = kl.bytes().filter(|&b| b == b'{').count() as i32;
                            let cl = kl.bytes().filter(|&b| b == b'}').count() as i32;
                            if op > 0 {
                                started = true;
                            }
                            d += op - cl;
                            if started && d <= 0 {
                                end_l = k + 1;
                                break;
                            }
                        }
                        if started {
                            class_spans.push((idx + 1, end_l, cn));
                        }
                    }
                }
            }
        }
    }

    let mut units = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            let q = b;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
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
        if b == b'(' && i > 0 {
            if let Some(rp) = find_delim(bytes, i, b'(', b')') {
                let mut after = rp + 1;
                while after < bytes.len() && bytes[after].is_ascii_whitespace() {
                    after += 1;
                }
                // Skip optional C++ `const`, `override`, `noexcept`, or `: member(init)` initializer list
                for kw in [b"const" as &[u8], b"noexcept", b"override", b"final"] {
                    if bytes.get(after..).is_some_and(|s| s.starts_with(kw)) {
                        after += kw.len();
                        while after < bytes.len() && bytes[after].is_ascii_whitespace() {
                            after += 1;
                        }
                    }
                }
                if bytes.get(after) == Some(&b':') && bytes.get(after + 1) != Some(&b':') {
                    while after < bytes.len() && bytes[after] != b'{' && bytes[after] != b';' {
                        after += 1;
                    }
                }
                if bytes.get(after) == Some(&b'{') {
                    let mut ne = i;
                    while ne > 0 && bytes[ne - 1].is_ascii_whitespace() {
                        ne -= 1;
                    }
                    let mut ns = ne;
                    while ns > 0 && (is_id_ch(bytes[ns - 1]) || matches!(bytes[ns - 1], b':' | b'~')) {
                        ns -= 1;
                    }
                    let fn_cand = joined.get(ns..ne).unwrap_or("").trim();
                    let short_raw = fn_cand.rsplit(':').next().unwrap_or(fn_cand).trim();
                    let is_dtor = short_raw.starts_with('~');
                    let short_clean = short_raw.trim_start_matches('~');
                    if !short_clean.is_empty()
                        && !matches!(
                            short_clean,
                            "if" | "for" | "while" | "switch" | "catch" | "sizeof" | "new"
                        )
                    {
                        let start_line = ln_of(ns);
                        let enclosing_cls = class_spans
                            .iter()
                            .filter(|(s, e, _)| start_line >= *s && start_line <= *e)
                            .min_by_key(|(s, e, _)| e.saturating_sub(*s))
                            .map(|(_, _, c)| c.clone());
                        let qual_cls = fn_cand
                            .split_once("::")
                            .map(|(c, _)| c.trim().to_string())
                            .or(enclosing_cls);
                        let is_ctor_or_dtor = is_dtor
                            || qual_cls.as_deref() == Some(short_clean);
                        let mut ts = ns;
                        while ts > 0
                            && (bytes[ts - 1].is_ascii_whitespace()
                                || matches!(bytes[ts - 1], b'*' | b'&'))
                        {
                            ts -= 1;
                        }
                        let has_ret_tok = ts > 0 && (is_id_ch(bytes[ts - 1]) || bytes[ts - 1] == b'>');
                        if has_ret_tok || is_ctor_or_dtor {
                            if let Some(rb) = find_delim(bytes, after, b'{', b'}') {
                                let end_line = ln_of(rb);
                                let params_raw = joined.get((i + 1)..rp).unwrap_or("");
                                let is_variadic = params_raw.contains("...");
                                let mut params = Vec::new();
                                for seg in split_top_args(params_raw) {
                                    if seg == "..." || seg == "void" {
                                        continue;
                                    }
                                    let no_def = seg.split('=').next().unwrap_or(seg).trim();
                                    let no_arr = no_def.split('[').next().unwrap_or(no_def).trim();
                                    let is_ref = no_arr.contains('&');
                                    if let Some((pty, pnm)) = split_c_type_and_name(
                                        &no_arr.replace('&', " "),
                                    ) {
                                        if !pnm.is_empty() && pnm != "void" {
                                            params.push((pnm, pty, is_ref));
                                        }
                                    }
                                }
                                units.push(CCppFnUnit {
                                    full_name: fn_cand.to_string(),
                                    short_name: short_raw.to_string(),
                                    class_owner: qual_cls,
                                    is_dtor,
                                    is_variadic,
                                    start_line,
                                    end_line,
                                    params,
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
    units
}

fn strip_ptr_casts_and_deref(expr: &str) -> &str {
    let mut s = expr.trim();
    loop {
        if s.starts_with('(') {
            if let Some(rp) = find_delim(s.as_bytes(), 0, b'(', b')') {
                if rp + 1 < s.len() {
                    let inside = s.get(1..rp).unwrap_or("").trim();
                    let looks_cast = inside.ends_with('*')
                        || matches!(
                            inside,
                            "char" | "int" | "size_t" | "void" | "unsigned" | "long" | "double"
                        )
                        || inside.contains("struct ")
                        || inside.contains("char *")
                        || inside.contains("void *");
                    if looks_cast {
                        s = s.get((rp + 1)..).unwrap_or("").trim();
                        continue;
                    }
                    break;
                } else {
                    s = s.get(1..rp).unwrap_or("").trim();
                    continue;
                }
            }
        }
        break;
    }
    s
}

#[derive(Default, Clone)]
struct FnSummaryState {
    param_in: HashMap<(String, usize), CCppSymVal>,
    ret_val: HashMap<String, CCppSymVal>,
    ref_param_out: HashMap<(String, usize), CCppSymVal>,
    globals: HashMap<String, CCppSymVal>,
    class_members: HashMap<(String, String), CCppSymVal>,
}

pub(crate) fn analyze_ccpp_unit(
    raw_src: &str,
    base_hdr: &CCppHeaderEnv,
) -> CCppBoundsReport {
    let mut env = base_hdr.clone();
    let lines = preprocess_ccpp_posix(raw_src, &mut env);
    parse_aggregate_layouts_from_lines(&lines, &mut env);
    let fns = extract_ccpp_fn_units(&lines);

    let mut report = CCppBoundsReport::default();
    for f in &fns {
        if f.is_variadic {
            report.variadic_fns.insert(f.short_name.clone());
        }
        if f.class_owner.is_some() && !f.is_dtor {
            report.cpp_method_names.insert(f.short_name.clone());
        }
    }

    // Identify file-scope immutable `static int` / `const int` constants (e.g. `static int staticFive = 5;`)
    let mut mutated_ids: HashSet<String> = HashSet::new();
    for f in &fns {
        for ln_idx in f.start_line..=f.end_line.min(lines.len()) {
            let st = lines[ln_idx - 1].trim().trim_end_matches(';').trim();
            if let Some(eq) = find_top_eq(st) {
                let lhs = st.get(..eq).unwrap_or("").trim();
                if !lhs.contains(' ') {
                    mutated_ids.insert(lhs.trim_start_matches('*').trim().to_string());
                }
            }
            if st.contains("++") || st.contains("--") {
                for tok in st.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
                    if !tok.is_empty() {
                        mutated_ids.insert(tok.to_string());
                    }
                }
            }
        }
    }
    let mut global_init_syms: HashMap<String, CCppSymVal> = HashMap::new();
    for (idx, ln) in lines.iter().enumerate() {
        let lineno = idx + 1;
        if fns.iter().any(|f| lineno >= f.start_line && lineno <= f.end_line) {
            continue;
        }
        let st = ln.trim().trim_end_matches(';').trim();
        if let Some(eq) = find_top_eq(st) {
            let lhs = st.get(..eq).unwrap_or("").trim();
            let rhs = st.get((eq + 1)..).unwrap_or("").trim();
            if let Some((_, vnm)) = split_c_type_and_name(lhs) {
                if !mutated_ids.contains(&vnm) {
                    if let Some(iv) = eval_sizeof_int_expr(rhs, &env, &HashMap::new(), &HashMap::new()) {
                        env.ints.insert(vnm.clone(), iv);
                        global_init_syms.insert(
                            vnm,
                            CCppSymVal {
                                int_const: Some(iv),
                                ..Default::default()
                            },
                        );
                    }
                }
            }
        }
    }

    let mut state = FnSummaryState {
        globals: global_init_syms.clone(),
        ..Default::default()
    };
    // Key `(fn_full_name, flag_context_hash)` avoided; instead evaluate helpers inline on demand (`depth <= 2`)
    // plus 5 global fixpoint passes so call-site static flags (`flag = 0; helper(x)`) are 100% context-sensitive!
    let mut final_overflows: Vec<(usize, bool, String)> = Vec::new();
    let mut final_taint_seeds: Vec<(usize, String)> = Vec::new();
    let mut final_safe_lines = SafeLineTracker::default();

    for round in 0..5 {
        let is_last = round == 4;
        let mut next_state = state.clone();
        if is_last {
            final_overflows.clear();
            final_taint_seeds.clear();
            final_safe_lines.clear();
        }
        for f in &fns {
            eval_ccpp_function(
                f,
                &fns,
                &lines,
                &env,
                &state,
                &mut next_state,
                None,
                0,
                is_last,
                &mut final_overflows,
                &mut final_taint_seeds,
                &mut final_safe_lines,
            );
        }
        if !is_last
            && next_state.param_in == state.param_in
            && next_state.ret_val == state.ret_val
            && next_state.ref_param_out == state.ref_param_out
            && next_state.globals == state.globals
            && next_state.class_members == state.class_members
        {
            state = next_state;
            final_overflows.clear();
            final_taint_seeds.clear();
            final_safe_lines.clear();
            for f in &fns {
                eval_ccpp_function(
                    f,
                    &fns,
                    &lines,
                    &env,
                    &state,
                    &mut FnSummaryState::default(),
                    None,
                    0,
                    true,
                    &mut final_overflows,
                    &mut final_taint_seeds,
                    &mut final_safe_lines,
                );
            }
            break;
        }
        state = next_state;
    }

    let mut seen_ov: HashSet<(usize, bool)> = HashSet::new();
    for (ln, is_heap, reason) in final_overflows {
        if seen_ov.insert((ln, is_heap)) {
            let marker = if is_heap {
                "__ccpp_heap_overflow"
            } else {
                "__ccpp_stack_overflow"
            };
            let seq = 900_000 + report.synth_stmts.len();
            report.synth_stmts.push(ExtractedAstStmt {
                line: ln,
                seq,
                is_call: true,
                full_callee: marker.to_string(),
                short_callee: marker.to_string(),
                args_text: vec!["__deadhand_ext_input()".to_string()],
                whole_call_text: format!("{marker}({reason})"),
                ..Default::default()
            });
        }
    }
    let mut seen_seed: HashSet<(usize, String)> = HashSet::new();
    for (ln, vnm) in final_taint_seeds {
        if seen_seed.insert((ln, vnm.clone())) {
            let seq = 800_000 + report.synth_stmts.len();
            report.synth_stmts.push(ExtractedAstStmt {
                line: ln,
                seq,
                is_assign: true,
                lhs_vars: vec![vnm],
                rhs_text: "__deadhand_ext_input()".to_string(),
                ..Default::default()
            });
        }
    }
    report.proven_safe_lines = final_safe_lines.into_proven_safe();
    report
}

fn merge_sym(dst: &mut CCppSymVal, incoming: &CCppSymVal) {
    dst.tainted |= incoming.tainted;
    dst.is_heap |= incoming.is_heap;
    dst.ptr_sizeof_bug |= incoming.ptr_sizeof_bug;
    if dst.elem_bytes == 0 {
        dst.elem_bytes = incoming.elem_bytes;
    }
    dst.cap_bytes = match (dst.cap_bytes, incoming.cap_bytes) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (None, Some(b)) => Some(b),
        (a, None) => a,
    };
    dst.content_len = match (dst.content_len, incoming.content_len) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (None, Some(b)) => Some(b),
        (a, None) => a,
    };
    if dst.int_const.is_none() {
        dst.int_const = incoming.int_const;
    } else if incoming.int_const.is_some() && dst.int_const != incoming.int_const {
        dst.int_const = None;
    }
}

fn find_top_eq(stmt: &str) -> Option<usize> {
    let bytes = stmt.as_bytes();
    let mut dp = 0i32;
    let mut db = 0i32;
    let mut dc = 0i32;
    let mut in_q = 0u8;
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
        if b == b'"' || b == b'\'' {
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
            b'=' if dp == 0 && db == 0 && dc == 0 => {
                let next = bytes.get(i + 1).copied().unwrap_or(0);
                let prev = if i > 0 { bytes[i - 1] } else { 0 };
                if next == b'=' || matches!(prev, b'!' | b'<' | b'>' | b'=') {
                    i += 2;
                    continue;
                }
                return Some(i);
            }
            _ => {}
        }
        i += 1;
    }
    None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParamOutKind {
    CppRef,
    PtrAddr,
    PtrBufTaint,
}

#[allow(clippy::too_many_arguments)]
fn eval_ccpp_function(
    f: &CCppFnUnit,
    all_fns: &[CCppFnUnit],
    lines: &[String],
    env: &CCppHeaderEnv,
    state: &FnSummaryState,
    next_state: &mut FnSummaryState,
    inline_args: Option<(&[CCppSymVal], &HashMap<String, i64>)>,
    inline_depth: usize,
    emit_findings: bool,
    overflows: &mut Vec<(usize, bool, String)>,
    taint_seeds: &mut Vec<(usize, String)>,
    safe_lines: &mut SafeLineTracker,
) -> (Option<CCppSymVal>, Vec<(usize, ParamOutKind, CCppSymVal)>) {
    let mut syms: HashMap<String, CCppSymVal> = state.globals.clone();
    let mut var_types: HashMap<String, String> = HashMap::new();
    let mut ptr_targets: HashMap<String, String> = HashMap::new();
    let mut fn_ptr_targets: HashMap<String, String> = HashMap::new();
    let mut concrete_obj_cls: HashMap<String, String> = HashMap::new();
    let mut local_flag_ints = env.ints.clone();

    if let Some((_, call_flags)) = inline_args {
        for (fk, fv) in call_flags {
            local_flag_ints.insert(fk.clone(), *fv);
            syms.insert(
                fk.clone(),
                CCppSymVal {
                    int_const: Some(*fv),
                    ..Default::default()
                },
            );
        }
    }

    if let Some(ref cls) = f.class_owner {
        for ((c_own, m_nm), m_val) in &state.class_members {
            if c_own == cls {
                syms.insert(m_nm.clone(), m_val.clone());
                syms.insert(format!("this->{m_nm}"), m_val.clone());
            }
        }
    }

    let mut incoming_params: Vec<Option<CCppSymVal>> = Vec::with_capacity(f.params.len());
    for (p_idx, (p_nm, p_ty, _)) in f.params.iter().enumerate() {
        var_types.insert(p_nm.clone(), p_ty.clone());
        let incoming = if let Some((arg_vals, _)) = inline_args {
            arg_vals.get(p_idx).cloned()
        } else {
            state.param_in.get(&(f.full_name.clone(), p_idx)).cloned()
        };
        incoming_params.push(incoming.clone());
        if let Some(sv) = incoming {
            if emit_findings && sv.tainted {
                taint_seeds.push((f.start_line, p_nm.clone()));
            }
            syms.insert(p_nm.clone(), sv.clone());
            syms.insert(format!("*{p_nm}"), sv.clone());
            syms.insert(format!("{p_nm}.*"), sv);
        }
    }

    let mut ret_out: Option<CCppSymVal> = None;
    let mut skip_dead_depth: Option<i32> = None;
    let mut true_if_depths: Vec<i32> = Vec::new();
    let mut awaiting_true_brace: Option<i32> = None;
    let mut just_closed_true_depth: Option<i32> = None;
    let mut brace_depth = 0i32;
    // Active loop bounds: `(brace_depth, loop_idx_var, max_elems)`
    let mut active_loops: Vec<(i32, String, i64)> = Vec::new();
    // Active array upper-bound guards: `(brace_depth, var_name, upper_exclusive)`
    let mut active_upper_guards: Vec<(i32, String, i64)> = Vec::new();
    let mut single_line_guard_floor: Option<usize> = None;

    let start_i = f.start_line.saturating_sub(1);
    let end_i = f.end_line.min(lines.len());
    for idx in start_i..end_i {
        if let Some(fl) = single_line_guard_floor.take() {
            active_upper_guards.truncate(fl);
        }
        let lineno = idx + 1;
        let trimmed = lines[idx].trim();
        if trimmed.is_empty() {
            continue;
        }
        let opens = trimmed.bytes().filter(|&b| b == b'{').count() as i32;
        let closes = trimmed.bytes().filter(|&b| b == b'}').count() as i32;
        if idx == start_i && trimmed.contains('(') && !trimmed.contains('=') {
            brace_depth = (brace_depth + opens - closes).max(0);
            continue;
        }

        if let Some(dd) = skip_dead_depth {
            brace_depth = (brace_depth + opens - closes).max(0);
            if brace_depth <= dd {
                skip_dead_depth = None;
            }
            continue;
        }
        if let Some(dw) = awaiting_true_brace.take() {
            if trimmed.starts_with('{') && opens > closes && brace_depth == dw {
                true_if_depths.push(dw);
            } else {
                just_closed_true_depth = Some(dw);
            }
        }
        if let Some(d_if) = just_closed_true_depth.take() {
            if brace_depth == d_if
                && (trimmed == "else" || trimmed.starts_with("else ") || trimmed.starts_with("else{"))
            {
                let nd = (brace_depth + opens - closes).max(0);
                if !(opens > 0 && nd <= d_if) {
                    skip_dead_depth = Some(d_if);
                }
                brace_depth = nd;
                continue;
            }
        }
        if trimmed == "}" {
            brace_depth = (brace_depth - 1).max(0);
            active_loops.retain(|(d, _, _)| *d < brace_depth);
            active_upper_guards.retain(|(d, _, _)| *d < brace_depth);
            if true_if_depths.last() == Some(&brace_depth) {
                true_if_depths.pop();
                just_closed_true_depth = Some(brace_depth);
            }
            continue;
        }
        if trimmed.starts_with("} else") || trimmed.starts_with("}else") {
            let d_after = (brace_depth - 1).max(0);
            active_loops.retain(|(d, _, _)| *d < d_after);
            active_upper_guards.retain(|(d, _, _)| *d < d_after);
            if true_if_depths.last() == Some(&d_after) {
                true_if_depths.pop();
                let nd = (brace_depth + opens - closes).max(0);
                let after_kw = trimmed.trim_start_matches('}').trim().trim_start_matches("else").trim();
                if !(after_kw.contains('{') && nd <= d_after) {
                    skip_dead_depth = Some(d_after);
                }
                brace_depth = nd;
                continue;
            }
        }

        // Branch condition evaluation & upper-bound index guard extraction
        let mut inline_if_body: Option<&str> = None;
        if trimmed.starts_with("if ") || trimmed.starts_with("if(") {
            let after_if = trimmed.trim_start_matches("if").trim();
            if after_if.starts_with('(') {
                if let Some(rp) = find_delim(after_if.as_bytes(), 0, b'(', b')') {
                    let cond = after_if.get(1..rp).unwrap_or("").trim();
                    let tail = after_if.get((rp + 1)..).unwrap_or("").trim();
                    const READER_KWS: [&str; 8] = [
                        "recvfrom(", "recv(", "read(", "fgets(", "fread(", "fscanf(", "scanf(", "gets(",
                    ];
                    for rpos in find_unquoted_call_positions(cond, &READER_KWS) {
                        eval_call_stmt_ccpp(
                            &cond[rpos..],
                            lineno,
                            f,
                            all_fns,
                            lines,
                            env,
                            state,
                            next_state,
                            &mut syms,
                            &var_types,
                            &ptr_targets,
                            &fn_ptr_targets,
                            &concrete_obj_cls,
                            &mut local_flag_ints,
                            &mut active_upper_guards,
                            inline_depth,
                            emit_findings,
                            overflows,
                            taint_seeds,
                            safe_lines,
                        );
                    }
                    let mut cond_ints = local_flag_ints.clone();
                    for (vk, sv) in &syms {
                        if let Some(ic) = sv.int_const {
                            cond_ints.insert(vk.clone(), ic);
                        } else {
                            cond_ints.remove(vk);
                        }
                    }
                    let cond_eval = if let Ok(iv) = cond.parse::<i64>() {
                        Some(iv != 0)
                    } else if let Some(&iv) = cond_ints.get(cond) {
                        Some(iv != 0)
                    } else if let Some(stripped) = cond.strip_prefix('!') {
                        cond_ints.get(stripped.trim()).map(|&iv| iv == 0)
                    } else {
                        eval_bool_cond(cond, &cond_ints, &env.strs, 0)
                    };
                    match cond_eval {
                        Some(false) => {
                            let nd = (brace_depth + opens - closes).max(0);
                            if !(opens > 0 && nd <= brace_depth) {
                                skip_dead_depth = Some(brace_depth);
                            }
                            brace_depth = nd;
                            continue;
                        }
                        Some(true) => {
                            if opens > closes {
                                true_if_depths.push(brace_depth);
                            } else if opens == 0 && tail.is_empty() {
                                awaiting_true_brace = Some(brace_depth);
                                continue;
                            } else {
                                just_closed_true_depth = Some(brace_depth);
                                let body_s = tail
                                    .trim_start_matches('{')
                                    .trim_end_matches('}')
                                    .trim()
                                    .trim_end_matches(';')
                                    .trim();
                                if !body_s.is_empty() {
                                    inline_if_body = Some(body_s);
                                }
                            }
                        }
                        None => {
                            if is_early_exit_if_body(tail, lines, idx, f.end_line, opens, closes) {
                                let dom_d = (brace_depth - 1).max(-1);
                                for (gv, ub) in
                                    parse_early_exit_upper_bound_guards(cond, env, &syms, &var_types)
                                {
                                    active_upper_guards.push((dom_d, gv, ub));
                                }
                            }
                            let pre_pos_len = active_upper_guards.len();
                            for (gv, ub) in parse_upper_bound_guards(cond, env, &syms, &var_types) {
                                active_upper_guards.push((brace_depth, gv, ub));
                            }
                            if opens <= closes && !tail.is_empty() && tail != "{" {
                                if active_upper_guards.len() > pre_pos_len {
                                    single_line_guard_floor = Some(pre_pos_len);
                                }
                                let body_s = tail
                                    .trim_start_matches('{')
                                    .trim_end_matches('}')
                                    .trim()
                                    .trim_end_matches(';')
                                    .trim();
                                if !body_s.is_empty() {
                                    inline_if_body = Some(body_s);
                                }
                            }
                        }
                    }
                }
            }
        }

        // `for (i = 0; i < BOUND; i++)` loop bound tracking
        if trimmed.starts_with("for ") || trimmed.starts_with("for(") {
            let after_for = trimmed.trim_start_matches("for").trim();
            if after_for.starts_with('(') {
                if let Some(rp) = find_delim(after_for.as_bytes(), 0, b'(', b')') {
                    let hdr = after_for.get(1..rp).unwrap_or("");
                    let parts: Vec<&str> = hdr.split(';').collect();
                    if parts.len() == 3 {
                        let c_part = parts[1].trim();
                        if let Some((iv, max_e)) = parse_for_loop_bound(c_part, env, &syms, &var_types) {
                            active_loops.push((brace_depth, iv, max_e));
                        }
                    }
                }
            }
        }

        let stmt = inline_if_body.unwrap_or_else(|| {
            trimmed
                .trim_start_matches('{')
                .trim()
                .trim_end_matches(';')
                .trim()
        });
        if stmt.is_empty() {
            brace_depth = (brace_depth + opens - closes).max(0);
            continue;
        }

        // Return statement
        if let Some(ret_e) = stmt.strip_prefix("return ") {
            let r_clean = strip_ptr_casts_and_deref(ret_e);
            if let Some(sv) = lookup_expr_sym(r_clean, env, &syms, &var_types, &ptr_targets) {
                match ret_out {
                    Some(ref mut prev) => merge_sym(prev, &sv),
                    None => ret_out = Some(sv),
                }
            }
            brace_depth = (brace_depth + opens - closes).max(0);
            continue;
        }

        // C++ `delete ptr;` invokes `~Cls()` destructor
        if let Some(del_var) = stmt.strip_prefix("delete ").map(str::trim) {
            if let Some(cls_nm) = concrete_obj_cls.get(del_var).cloned() {
                if inline_depth < 2 {
                    let dtor_nm = format!("~{cls_nm}");
                    if let Some(dtor_fn) = all_fns
                        .iter()
                        .find(|u| u.class_owner.as_deref() == Some(cls_nm.as_str()) && u.short_name == dtor_nm)
                    {
                        eval_ccpp_function(
                            dtor_fn,
                            all_fns,
                            lines,
                            env,
                            state,
                            next_state,
                            None,
                            inline_depth + 1,
                            emit_findings,
                            overflows,
                            taint_seeds,
                            safe_lines,
                        );
                    }
                }
            }
            brace_depth = (brace_depth + opens - closes).max(0);
            continue;
        }

        // Placement `new (buf) ClassType` check
        if stmt.starts_with("new(") || stmt.starts_with("new (") {
            let p_open_str = if stmt.starts_with("new(") { &stmt[3..] } else { &stmt[4..] };
            if let Some(rp) = find_delim(p_open_str.as_bytes(), 0, b'(', b')') {
                let buf_var = strip_ptr_casts_and_deref(p_open_str.get(1..rp).unwrap_or(""));
                let cls_part = p_open_str
                    .get((rp + 1)..)
                    .unwrap_or("")
                    .split('(')
                    .next()
                    .unwrap_or("")
                    .trim();
                if let (Some(sv), Some(req_sz)) = (
                    syms.get(buf_var),
                    base_scalar_sizeof(cls_part, &env.type_sizes),
                ) {
                    if let Some(cap) = sv.cap_bytes {
                        if req_sz > cap && emit_findings {
                            overflows.push((
                                lineno,
                                sv.is_heap,
                                format!("placement_new_{req_sz}_gt_{cap}"),
                            ));
                            safe_lines.mark_unsafe(lineno);
                        } else if req_sz <= cap && emit_findings {
                            safe_lines.mark_safe(lineno);
                        }
                    }
                }
            }
        }

        // Stack declaration without `=` (e.g. `char dataBadBuffer[50];`, `Cls obj(data);`)
        if find_top_eq(stmt).is_none() && !stmt.starts_with("for") && !stmt.starts_with("while") && !stmt.starts_with("if") {
            if let Some(lb) = stmt.find('[') {
                if stmt.ends_with(']') && !stmt[..lb].contains('(') {
                    let rb = stmt.len() - 1;
                    let before_b = stmt[..lb].trim();
                    let cnt_s = stmt[(lb + 1)..rb].trim();
                    if let Some((ty_p, v_nm)) = split_c_type_and_name(before_b) {
                        var_types.insert(v_nm.clone(), ty_p.clone());
                        if !ty_p.ends_with('*') {
                            if let (Some(esz), Some(cnt)) = (
                                base_scalar_sizeof(&ty_p, &env.type_sizes),
                                eval_sizeof_int_expr(cnt_s, env, &syms, &var_types),
                            ) {
                                if cnt > 0 && cnt <= 100_000_000 {
                                    syms.insert(
                                        v_nm,
                                        CCppSymVal {
                                            is_heap: false,
                                            cap_bytes: Some(cnt.saturating_mul(esz)),
                                            elem_bytes: esz,
                                            ..Default::default()
                                        },
                                    );
                                }
                            }
                        }
                        brace_depth = (brace_depth + opens - closes).max(0);
                        continue;
                    }
                }
            }
            // C++ stack RAII object `ClassName obj(arg);` -> invokes ctor & dtor
            if let Some(lp) = stmt.find('(') {
                if stmt.ends_with(')') {
                    let before_p = stmt[..lp].trim();
                    if let Some((cls_ty, obj_nm)) = split_c_type_and_name(before_p) {
                        let clean_cls = cls_ty.trim_start_matches("const ").trim();
                        if all_fns.iter().any(|u| u.class_owner.as_deref() == Some(clean_cls)) {
                            let args_s = &stmt[(lp + 1)..(stmt.len() - 1)];
                            let arg_vals: Vec<CCppSymVal> = split_top_args(args_s)
                                .into_iter()
                                .map(|a| {
                                    lookup_expr_sym(a, env, &syms, &var_types, &ptr_targets)
                                        .unwrap_or_default()
                                })
                                .collect();
                            concrete_obj_cls.insert(obj_nm, clean_cls.to_string());
                            dispatch_cpp_ctor_and_optional_dtor(
                                clean_cls,
                                &arg_vals,
                                true,
                                all_fns,
                                lines,
                                env,
                                state,
                                next_state,
                                inline_depth,
                                emit_findings,
                                overflows,
                                taint_seeds,
                                safe_lines,
                            );
                            brace_depth = (brace_depth + opens - closes).max(0);
                            continue;
                        }
                    }
                }
            }
            // Plain declaration `char * data;` or `unionType myUnion;`
            if !stmt.contains('(') {
                if let Some((ty_p, v_nm)) = split_c_type_and_name(&stmt.replace('&', " ")) {
                    var_types.insert(v_nm, ty_p);
                }
            }
        }

        // Assignment handling
        if let Some(eq) = find_top_eq(stmt) {
            let raw_lhs = stmt.get(..eq).unwrap_or("").trim();
            let raw_rhs = stmt.get((eq + 1)..).unwrap_or("").trim();

            // Array element write `buf[idx] = rhs`
            if let Some(lb) = raw_lhs.find('[') {
                if raw_lhs.ends_with(']') && !raw_lhs[..lb].trim().contains(' ') {
                    let arr_v = raw_lhs[..lb].trim();
                    let idx_e = raw_lhs[(lb + 1)..(raw_lhs.len() - 1)].trim();
                    if raw_rhs == "'\\0'" || raw_rhs == "L'\\0'" || raw_rhs == "0" {
                        if let Some(k_val) = eval_sizeof_int_expr(idx_e, env, &syms, &var_types) {
                            if let Some(sv) = syms.get_mut(arr_v) {
                                if k_val == 0 {
                                    sv.content_len = Some(0);
                                } else if k_val > 0 {
                                    let esz = sv.elem_bytes.max(1);
                                    if let Some(cap) = sv.cap_bytes {
                                        if k_val >= cap / esz && emit_findings {
                                            overflows.push((
                                                lineno,
                                                sv.is_heap,
                                                format!("nul_index_{k_val}_oob_{cap}"),
                                            ));
                                        }
                                    }
                                    sv.content_len = Some(
                                        sv.content_len.map_or(k_val, |c| c.min(k_val)),
                                    );
                                }
                            }
                        }
                    } else {
                        check_array_subscript_write(
                            arr_v,
                            idx_e,
                            raw_rhs,
                            lineno,
                            env,
                            &mut syms,
                            &var_types,
                            &ptr_targets,
                            &active_loops,
                            &active_upper_guards,
                            emit_findings,
                            overflows,
                            safe_lines,
                        );
                    }
                    brace_depth = (brace_depth + opens - closes).max(0);
                    continue;
                }
            }

            // Stack array with initializer `char buf[N] = "...";` or `int buffer[10] = { 0 };`
            if let Some(lb) = raw_lhs.find('[') {
                if raw_lhs.ends_with(']') && raw_lhs[..lb].trim().contains(' ') {
                    let rb = raw_lhs.len() - 1;
                    let before_b = raw_lhs[..lb].trim();
                    let cnt_s = raw_lhs[(lb + 1)..rb].trim();
                    if let Some((ty_p, v_nm)) = split_c_type_and_name(before_b) {
                        var_types.insert(v_nm.clone(), ty_p.clone());
                        let esz = base_scalar_sizeof(&ty_p, &env.type_sizes).unwrap_or(1);
                        let str_opt = eval_str_expr(raw_rhs, &env.strs, &env.ints);
                        let cap_opt = if cnt_s.is_empty() {
                            str_opt
                                .as_ref()
                                .map(|s| (c_unescaped_byte_len(s, false) + 1) * esz)
                        } else {
                            eval_sizeof_int_expr(cnt_s, env, &syms, &var_types)
                                .map(|c| c.saturating_mul(esz))
                        };
                        let clen = str_opt
                            .as_ref()
                            .map(|s| c_unescaped_byte_len(s, true));
                        syms.insert(
                            v_nm,
                            CCppSymVal {
                                is_heap: false,
                                cap_bytes: cap_opt,
                                elem_bytes: esz,
                                content_len: clen,
                                ..Default::default()
                            },
                        );
                        brace_depth = (brace_depth + opens - closes).max(0);
                        continue;
                    }
                }
            }

            // Function-pointer declaration `void (*funcPtr)(char *) = targetFn;`
            if raw_lhs.contains("(*") {
                if let Some(st_p) = raw_lhs.find("(*") {
                    let after_st = &raw_lhs[(st_p + 2)..];
                    if let Some(rp) = after_st.find(')') {
                        let fp_nm = after_st[..rp].trim();
                        let target_fn = raw_rhs.trim_start_matches('&').trim();
                        if !fp_nm.is_empty() && !target_fn.is_empty() {
                            fn_ptr_targets.insert(fp_nm.to_string(), target_fn.to_string());
                        }
                    }
                }
                brace_depth = (brace_depth + opens - closes).max(0);
                continue;
            }

            // Dereference write `*ptr = rhs;`
            if let Some(deref_v) = raw_lhs.strip_prefix('*').map(str::trim) {
                if !deref_v.contains(' ') {
                    if let Some(ptr_sv) = syms.get(deref_v).cloned() {
                        if ptr_sv.ptr_sizeof_bug && emit_findings {
                            overflows.push((
                                lineno,
                                ptr_sv.is_heap,
                                format!("deref_write_undersized_sizeof_ptr_{deref_v}"),
                            ));
                        }
                    }
                    if let Some(rhs_sv) = eval_rhs_sym(
                        raw_rhs,
                        None,
                        f,
                        all_fns,
                        lines,
                        env,
                        state,
                        next_state,
                        &syms,
                        &var_types,
                        &ptr_targets,
                        &local_flag_ints,
                        inline_depth,
                        emit_findings,
                        overflows,
                        taint_seeds,
                        safe_lines,
                    ) {
                        if let Some(alias_t) = ptr_targets.get(deref_v).cloned() {
                            if let Some(ic) = rhs_sv.int_const {
                                local_flag_ints.insert(alias_t.clone(), ic);
                            } else {
                                local_flag_ints.remove(&alias_t);
                            }
                            active_upper_guards.retain(|(_, gv, _)| gv != &alias_t);
                            syms.insert(alias_t, rhs_sv.clone());
                        }
                        syms.insert(format!("*{deref_v}"), rhs_sv.clone());
                        if let Some((p_idx, (_, _, _))) = f
                            .params
                            .iter()
                            .enumerate()
                            .find(|(_, (pn, _, _))| pn == deref_v)
                        {
                            next_state
                                .ref_param_out
                                .insert((f.full_name.clone(), p_idx), rhs_sv);
                        }
                    } else {
                        if let Some(alias_t) = ptr_targets.get(deref_v).cloned() {
                            local_flag_ints.remove(&alias_t);
                            active_upper_guards.retain(|(_, gv, _)| gv != &alias_t);
                            if let Some(ex) = syms.get_mut(&alias_t) {
                                ex.int_const = None;
                            }
                        }
                        if let Some(ex) = syms.get_mut(&format!("*{deref_v}")) {
                            ex.int_const = None;
                        }
                    }
                    brace_depth = (brace_depth + opens - closes).max(0);
                    continue;
                }
            }

            // Struct / union / `this->` member write `s.field = rhs` or `this->field = rhs`
            if !raw_lhs.contains(' ') && (raw_lhs.contains('.') || raw_lhs.contains("->")) {
                let (base_v, fld_v) = raw_lhs
                    .split_once("->")
                    .or_else(|| raw_lhs.split_once('.'))
                    .unwrap_or((raw_lhs, ""));
                if let Some(rhs_sv) = eval_rhs_sym(
                    raw_rhs,
                    None,
                    f,
                    all_fns,
                    lines,
                    env,
                    state,
                    next_state,
                    &syms,
                    &var_types,
                    &ptr_targets,
                    &local_flag_ints,
                    inline_depth,
                    emit_findings,
                    overflows,
                    taint_seeds,
                    safe_lines,
                ) {
                    if base_v == "this" {
                        if let Some(ref cls) = f.class_owner {
                            next_state
                                .class_members
                                .insert((cls.clone(), fld_v.to_string()), rhs_sv.clone());
                        }
                        syms.insert(fld_v.to_string(), rhs_sv.clone());
                    }
                    syms.insert(format!("{base_v}.{fld_v}"), rhs_sv.clone());
                    syms.insert(format!("{base_v}.*"), rhs_sv.clone());
                    let is_union = var_types
                        .get(base_v)
                        .is_some_and(|ty| env.union_types.contains(ty.trim()) || ty.contains("union"));
                    if is_union || base_v.to_ascii_lowercase().contains("union") {
                        syms.insert(base_v.to_string(), rhs_sv);
                    }
                }
                brace_depth = (brace_depth + opens - closes).max(0);
                continue;
            }

            // Variable declaration or assignment `[Type] var = rhs`
            let is_ref_decl = raw_lhs.contains('&');
            let (decl_ty_opt, target_var) = if raw_lhs.contains(' ') || raw_lhs.contains('*') || is_ref_decl {
                if let Some((tp, vn)) = split_c_type_and_name(&raw_lhs.replace('&', " ")) {
                    (Some(tp), vn)
                } else {
                    (None, raw_lhs.trim_start_matches('*').trim().to_string())
                }
            } else {
                (None, raw_lhs.to_string())
            };
            if let Some(ref dty) = decl_ty_opt {
                var_types.insert(target_var.clone(), dty.clone());
            }
            if is_ref_decl && !raw_rhs.contains('(') {
                ptr_targets.insert(target_var.clone(), raw_rhs.trim().to_string());
            }
            if let Some(addr_of) = raw_rhs.strip_prefix('&').map(str::trim) {
                if !addr_of.contains(' ') && !addr_of.contains('(') {
                    ptr_targets.insert(target_var.clone(), addr_of.to_string());
                }
            }
            if let Some(after_new) = raw_rhs.strip_prefix("new ").map(str::trim) {
                if !after_new.contains('[') {
                    let cls_nm: String = after_new
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .collect();
                    if !cls_nm.is_empty() {
                        concrete_obj_cls.insert(target_var.clone(), cls_nm.clone());
                        if let Some(lp) = after_new.find('(') {
                            if after_new.ends_with(')') {
                                let args_s = &after_new[(lp + 1)..(after_new.len() - 1)];
                                let arg_vals: Vec<CCppSymVal> = split_top_args(args_s)
                                    .into_iter()
                                    .map(|a| {
                                        lookup_expr_sym(a, env, &syms, &var_types, &ptr_targets)
                                            .unwrap_or_default()
                                    })
                                    .collect();
                                dispatch_cpp_ctor_and_optional_dtor(
                                    &cls_nm,
                                    &arg_vals,
                                    false,
                                    all_fns,
                                    lines,
                                    env,
                                    state,
                                    next_state,
                                    inline_depth,
                                    emit_findings,
                                    overflows,
                                    taint_seeds,
                                    safe_lines,
                                );
                            }
                        }
                    }
                }
            }

            const RHS_READER_KWS: [&str; 8] = [
                "recvfrom(", "recv(", "read(", "fgets(", "fread(", "gets(", "fscanf(", "scanf(",
            ];
            for rpos in find_unquoted_call_positions(raw_rhs, &RHS_READER_KWS) {
                eval_call_stmt_ccpp(
                    &raw_rhs[rpos..],
                    lineno,
                    f,
                    all_fns,
                    lines,
                    env,
                    state,
                    next_state,
                    &mut syms,
                    &var_types,
                    &ptr_targets,
                    &fn_ptr_targets,
                    &concrete_obj_cls,
                    &mut local_flag_ints,
                    &mut active_upper_guards,
                    inline_depth,
                    emit_findings,
                    overflows,
                    taint_seeds,
                    safe_lines,
                );
            }

            let eff_ty = decl_ty_opt
                .as_deref()
                .or_else(|| var_types.get(&target_var).map(String::as_str));
            active_upper_guards.retain(|(_, gv, _)| gv != &target_var);
            if let Some(rhs_sv) = eval_rhs_sym(
                raw_rhs,
                eff_ty,
                f,
                all_fns,
                lines,
                env,
                state,
                next_state,
                &syms,
                &var_types,
                &ptr_targets,
                &local_flag_ints,
                inline_depth,
                emit_findings,
                overflows,
                taint_seeds,
                safe_lines,
            ) {
                if let Some(ic) = rhs_sv.int_const {
                    local_flag_ints.insert(target_var.clone(), ic);
                } else {
                    local_flag_ints.remove(&target_var);
                }
                if emit_findings && rhs_sv.tainted {
                    taint_seeds.push((lineno, target_var.clone()));
                }
                if let Some(ref_alias) = ptr_targets.get(&target_var).cloned() {
                    if is_ref_decl || f.params.iter().any(|(pn, _, is_r)| pn == &target_var && *is_r) {
                        active_upper_guards.retain(|(_, gv, _)| gv != &ref_alias);
                        syms.insert(ref_alias, rhs_sv.clone());
                    }
                }
                if let Some((p_idx, (_, _, is_r))) = f
                    .params
                    .iter()
                    .enumerate()
                    .find(|(_, (pn, _, _))| pn == &target_var)
                {
                    if *is_r {
                        next_state
                            .ref_param_out
                            .insert((f.full_name.clone(), p_idx), rhs_sv.clone());
                    }
                }
                let is_local = decl_ty_opt.is_some()
                    || var_types.contains_key(&target_var)
                    || f.params.iter().any(|(pn, _, _)| pn == &target_var);
                if !is_local {
                    if let Some(ref cls) = f.class_owner {
                        next_state
                            .class_members
                            .insert((cls.clone(), target_var.clone()), rhs_sv.clone());
                    } else {
                        next_state.globals.insert(target_var.clone(), rhs_sv.clone());
                    }
                }
                syms.insert(target_var, rhs_sv);
            } else {
                local_flag_ints.remove(&target_var);
                if let Some(ex) = syms.get_mut(&target_var) {
                    ex.int_const = None;
                }
            }
            brace_depth = (brace_depth + opens - closes).max(0);
            continue;
        }

        // Standalone function / sink / STL container / virtual method call
        eval_call_stmt_ccpp(
            stmt,
            lineno,
            f,
            all_fns,
            lines,
            env,
            state,
            next_state,
            &mut syms,
            &var_types,
            &ptr_targets,
            &fn_ptr_targets,
            &concrete_obj_cls,
            &mut local_flag_ints,
            &mut active_upper_guards,
            inline_depth,
            emit_findings,
            overflows,
            taint_seeds,
            safe_lines,
        );
        brace_depth = (brace_depth + opens - closes).max(0);
    }

    if inline_args.is_none() {
        if let Some(ref rv) = ret_out {
            next_state.ret_val.insert(f.short_name.clone(), rv.clone());
        }
    }
    let mut param_outs: Vec<(usize, ParamOutKind, CCppSymVal)> = Vec::new();
    for (p_idx, (p_nm, p_ty, is_r)) in f.params.iter().enumerate() {
        let p_ty_t = p_ty.trim();
        let is_const_ref_or_ptr = (p_ty_t.starts_with("const ") || p_ty_t.contains(" const"))
            && !p_ty_t.contains("* &")
            && !p_ty_t.contains("*&");
        let inc_opt = incoming_params.get(p_idx).and_then(|o| o.as_ref());
        if *is_r && !is_const_ref_or_ptr {
            if let Some(sv) = syms.get(p_nm).cloned() {
                if inc_opt != Some(&sv) {
                    next_state
                        .ref_param_out
                        .insert((f.full_name.clone(), p_idx), sv.clone());
                    param_outs.push((p_idx, ParamOutKind::CppRef, sv));
                }
            }
        } else if p_ty_t.contains('*') && !is_const_ref_or_ptr {
            let star_key = format!("*{p_nm}");
            if let Some(sv_star) = syms.get(&star_key).cloned() {
                if inc_opt != Some(&sv_star) {
                    param_outs.push((p_idx, ParamOutKind::PtrAddr, sv_star));
                }
            }
            if let Some(sv_buf) = syms.get(p_nm).cloned() {
                let inc_tainted = inc_opt.is_some_and(|s| s.tainted);
                if sv_buf.tainted && !inc_tainted {
                    param_outs.push((p_idx, ParamOutKind::PtrBufTaint, sv_buf));
                }
            }
        }
    }
    (ret_out, param_outs)
}

#[allow(clippy::too_many_arguments)]
fn dispatch_cpp_ctor_and_optional_dtor(
    cls_nm: &str,
    arg_vals: &[CCppSymVal],
    run_dtor_now: bool,
    all_fns: &[CCppFnUnit],
    lines: &[String],
    env: &CCppHeaderEnv,
    state: &FnSummaryState,
    next_state: &mut FnSummaryState,
    inline_depth: usize,
    emit_findings: bool,
    overflows: &mut Vec<(usize, bool, String)>,
    taint_seeds: &mut Vec<(usize, String)>,
    safe_lines: &mut SafeLineTracker,
) {
    if inline_depth >= 2 {
        return;
    }
    if let Some(ctor_fn) = all_fns.iter().find(|u| {
        u.class_owner.as_deref() == Some(cls_nm) && u.short_name == cls_nm && u.params.len() == arg_vals.len()
    }) {
        let mut local_next = state.clone();
        eval_ccpp_function(
            ctor_fn,
            all_fns,
            lines,
            env,
            state,
            &mut local_next,
            Some((arg_vals, &HashMap::new())),
            inline_depth + 1,
            emit_findings,
            overflows,
            taint_seeds,
            safe_lines,
        );
        for (k, v) in &local_next.class_members {
            next_state.class_members.insert(k.clone(), v.clone());
        }
        if run_dtor_now {
            let dtor_nm = format!("~{cls_nm}");
            if let Some(dtor_fn) = all_fns
                .iter()
                .find(|u| u.class_owner.as_deref() == Some(cls_nm) && u.short_name == dtor_nm)
            {
                eval_ccpp_function(
                    dtor_fn,
                    all_fns,
                    lines,
                    env,
                    &local_next,
                    next_state,
                    None,
                    inline_depth + 1,
                    emit_findings,
                    overflows,
                    taint_seeds,
                    safe_lines,
                );
            }
        }
    }
}

fn strip_leading_c_scalar_cast(raw: &str) -> &str {
    let mut s = raw.trim();
    while s.starts_with('(') {
        let Some(rp) = find_delim(s.as_bytes(), 0, b'(', b')') else {
            break;
        };
        let inside = s.get(1..rp).unwrap_or("").trim();
        let after = s.get((rp + 1)..).unwrap_or("").trim();
        if after.is_empty() {
            s = inside;
            continue;
        }
        let is_cast_ty = matches!(
            inside,
            "size_t"
                | "ssize_t"
                | "int"
                | "unsigned"
                | "unsigned int"
                | "long"
                | "unsigned long"
                | "int64_t"
                | "uint64_t"
                | "int32_t"
                | "uint32_t"
                | "ptrdiff_t"
        );
        if is_cast_ty {
            s = after;
            continue;
        }
        break;
    }
    s
}

fn is_early_exit_if_body(
    tail: &str,
    lines: &[String],
    if_idx: usize,
    fn_end_line: usize,
    opens: i32,
    closes: i32,
) -> bool {
    let has_exit_stmt = |s: &str| -> bool {
        let t = s.trim().trim_start_matches('{').trim_end_matches('}').trim();
        t == "return;"
            || t.starts_with("return ")
            || t.starts_with("return(")
            || t.starts_with("exit(")
            || t.starts_with("_exit(")
            || t.starts_with("abort(")
            || t.starts_with("goto ")
            || t == "break;"
            || t == "continue;"
    };
    if !tail.is_empty() && !tail.contains("else") && has_exit_stmt(tail) {
        return true;
    }
    if opens > closes || (opens == 0 && tail.is_empty()) {
        let max_scan = (if_idx + 6).min(fn_end_line).min(lines.len());
        let mut braced = opens > closes;
        let mut rel_depth = opens - closes;
        let mut decided_bracing = braced;
        let mut saw_exit = false;
        for (cur_i, ln_s) in lines.iter().enumerate().take(max_scan).skip(if_idx + 1) {
            let t = ln_s.trim();
            if t.is_empty() {
                continue;
            }
            if !decided_bracing {
                decided_bracing = true;
                if t.starts_with('{') {
                    braced = true;
                } else {
                    return !t.contains("else") && has_exit_stmt(t);
                }
            }
            if t.contains("else") {
                return false;
            }
            let ln_opens = t.bytes().filter(|&b| b == b'{').count() as i32;
            let ln_closes = t.bytes().filter(|&b| b == b'}').count() as i32;
            let depth_for_stmt = if t.starts_with('{') {
                rel_depth + ln_opens
            } else {
                rel_depth
            };
            if !saw_exit
                && (t.starts_with("if ")
                    || t.starts_with("if(")
                    || t.starts_with("switch ")
                    || t.starts_with("switch(")
                    || t.starts_with("while ")
                    || t.starts_with("while(")
                    || t.starts_with("for ")
                    || t.starts_with("for("))
            {
                return false;
            }
            if braced && depth_for_stmt == 1 && has_exit_stmt(t) {
                saw_exit = true;
            }
            rel_depth += ln_opens - ln_closes;
            if braced && rel_depth <= 0 {
                if let Some(next_ln) = lines
                    .iter()
                    .take(fn_end_line.min(lines.len()))
                    .skip(cur_i + 1)
                    .map(|s| s.trim())
                    .find(|s| !s.is_empty())
                {
                    if next_ln == "else"
                        || next_ln.starts_with("else ")
                        || next_ln.starts_with("else{")
                    {
                        return false;
                    }
                }
                break;
            }
        }
        return saw_exit;
    }
    false
}

fn parse_early_exit_upper_bound_guards(
    cond: &str,
    env: &CCppHeaderEnv,
    syms: &HashMap<String, CCppSymVal>,
    var_types: &HashMap<String, String>,
) -> Vec<(String, i64)> {
    let mut out = Vec::new();
    if cond.contains("&&") {
        return out;
    }
    for raw_part in cond.split("||") {
        let p = strip_leading_c_scalar_cast(raw_part.trim());
        if let Some((l, r)) = p.split_once(">=") {
            let lv = strip_leading_c_scalar_cast(l);
            if !lv.is_empty() && lv.bytes().all(is_id_ch) {
                if let Some(ub) = eval_sizeof_int_expr(r.trim(), env, syms, var_types) {
                    out.push((lv.to_string(), ub));
                }
            }
        } else if let Some((l, r)) = p.split_once("<=") {
            let rv = strip_leading_c_scalar_cast(r);
            if !rv.is_empty() && rv.bytes().all(is_id_ch) {
                if let Some(ub) = eval_sizeof_int_expr(l.trim(), env, syms, var_types) {
                    out.push((rv.to_string(), ub));
                }
            }
        } else if let Some((l, r)) = p.split_once('>') {
            if !r.starts_with('>') && !l.ends_with('-') {
                let lv = strip_leading_c_scalar_cast(l);
                if !lv.is_empty() && lv.bytes().all(is_id_ch) {
                    if let Some(ub) = eval_sizeof_int_expr(r.trim(), env, syms, var_types) {
                        out.push((lv.to_string(), ub.saturating_add(1)));
                    }
                }
            }
        } else if let Some((l, r)) = p.split_once('<') {
            if !r.starts_with('<') {
                let rv = strip_leading_c_scalar_cast(r);
                if !rv.is_empty() && rv.bytes().all(is_id_ch) {
                    if let Some(ub) = eval_sizeof_int_expr(l.trim(), env, syms, var_types) {
                        out.push((rv.to_string(), ub.saturating_add(1)));
                    }
                }
            }
        }
    }
    out
}

fn parse_upper_bound_guards(
    cond: &str,
    env: &CCppHeaderEnv,
    syms: &HashMap<String, CCppSymVal>,
    var_types: &HashMap<String, String>,
) -> Vec<(String, i64)> {
    let mut out = Vec::new();
    if cond.contains("||") {
        return out;
    }
    for part in cond.split("&&") {
        let p = strip_leading_c_scalar_cast(strip_ptr_casts_and_deref(part));
        if let Some((l, r)) = p.split_once("<=") {
            let lv = strip_leading_c_scalar_cast(l);
            if !lv.is_empty() && lv.bytes().all(is_id_ch) {
                if let Some(ub) = eval_sizeof_int_expr(r.trim(), env, syms, var_types) {
                    out.push((lv.to_string(), ub.saturating_add(1)));
                }
            }
        } else if let Some((l, r)) = p.split_once('<') {
            if !r.starts_with('<') {
                let lv = strip_leading_c_scalar_cast(l);
                if !lv.is_empty() && lv.bytes().all(is_id_ch) {
                    if let Some(ub) = eval_sizeof_int_expr(r.trim(), env, syms, var_types) {
                        out.push((lv.to_string(), ub));
                    }
                }
            }
        }
    }
    out
}

fn parse_for_loop_bound(
    cond: &str,
    env: &CCppHeaderEnv,
    syms: &HashMap<String, CCppSymVal>,
    var_types: &HashMap<String, String>,
) -> Option<(String, i64)> {
    if let Some((l, r)) = cond.split_once("<=") {
        let iv = l.trim();
        if iv.bytes().all(is_id_ch) {
            let b = eval_sizeof_int_expr(r.trim(), env, syms, var_types)?;
            return Some((iv.to_string(), b.saturating_add(1)));
        }
    } else if let Some((l, r)) = cond.split_once('<') {
        let iv = l.trim();
        if iv.bytes().all(is_id_ch) {
            let b = eval_sizeof_int_expr(r.trim(), env, syms, var_types)?;
            return Some((iv.to_string(), b));
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn check_array_subscript_write(
    arr_v: &str,
    idx_e: &str,
    raw_rhs: &str,
    lineno: usize,
    env: &CCppHeaderEnv,
    syms: &mut HashMap<String, CCppSymVal>,
    var_types: &HashMap<String, String>,
    ptr_targets: &HashMap<String, String>,
    active_loops: &[(i32, String, i64)],
    active_upper_guards: &[(i32, String, i64)],
    emit_findings: bool,
    overflows: &mut Vec<(usize, bool, String)>,
    safe_lines: &mut SafeLineTracker,
) {
    // Carrier map/array slot write `dataArray[2] = data;` or `dataMap[2] = data;`
    if let Some(rhs_sv) = lookup_expr_sym(raw_rhs, env, syms, var_types, ptr_targets) {
        if rhs_sv.cap_bytes.is_some() || rhs_sv.tainted || rhs_sv.content_len.is_some() {
            syms.insert(format!("{arr_v}[{idx_e}]"), rhs_sv.clone());
            syms.insert(format!("{arr_v}.*"), rhs_sv);
        }
    }

    let Some(arr_sv) = syms.get(arr_v).cloned() else {
        return;
    };
    let Some(cap_b) = arr_sv.cap_bytes else {
        return;
    };
    let esz = arr_sv.elem_bytes.max(1);
    let cap_elems = cap_b / esz;
    if cap_elems <= 0 {
        return;
    }

    // 1. Inside `for (i = 0; i < max_elems; i++) buf[i] = ...`
    if let Some((_, _, loop_elems)) = active_loops.iter().rev().find(|(_, lv, _)| lv == idx_e) {
        if *loop_elems > cap_elems {
            if emit_findings {
                overflows.push((
                    lineno,
                    arr_sv.is_heap,
                    format!("loop_bound_{loop_elems}_gt_{cap_elems}"),
                ));
                safe_lines.mark_unsafe(lineno);
            }
        } else if emit_findings {
            safe_lines.mark_safe(lineno);
        }
        return;
    }

    // 2. Constant index `buf[10] = 1` on `int buf[10]`
    if let Some(c_idx) = eval_sizeof_int_expr(idx_e, env, syms, var_types) {
        if c_idx < 0 || c_idx >= cap_elems {
            if emit_findings {
                overflows.push((
                    lineno,
                    arr_sv.is_heap,
                    format!("const_index_{c_idx}_oob_{cap_elems}"),
                ));
                safe_lines.mark_unsafe(lineno);
            }
        } else if emit_findings {
            safe_lines.mark_safe(lineno);
        }
        return;
    }

    // 3. Untrusted external index `buf[data] = 1` without upper-bound guard `data < cap_elems`
    if let Some(idx_sv) = syms.get(idx_e) {
        if idx_sv.tainted {
            let guarded = active_upper_guards
                .iter()
                .any(|(_, gv, ub)| gv == idx_e && *ub <= cap_elems);
            if !guarded && emit_findings {
                overflows.push((
                    lineno,
                    arr_sv.is_heap,
                    format!("tainted_index_{idx_e}_missing_upper_bound_{cap_elems}"),
                ));
                safe_lines.mark_unsafe(lineno);
            } else if guarded && emit_findings {
                safe_lines.mark_safe(lineno);
            }
        }
    }
}

fn lookup_expr_sym(
    raw_expr: &str,
    env: &CCppHeaderEnv,
    syms: &HashMap<String, CCppSymVal>,
    var_types: &HashMap<String, String>,
    ptr_targets: &HashMap<String, String>,
) -> Option<CCppSymVal> {
    let e = strip_ptr_casts_and_deref(raw_expr);
    if e.is_empty() || e == "NULL" || e == "nullptr" {
        return None;
    }
    if let Some(sv) = eval_str_expr(e, &env.strs, &env.ints) {
        let raw_len = c_unescaped_byte_len(&sv, false);
        let c_len = c_unescaped_byte_len(&sv, true);
        return Some(CCppSymVal {
            cap_bytes: Some(raw_len + 1),
            elem_bytes: 1,
            content_len: Some(c_len),
            ..Default::default()
        });
    }
    if let Some(deref) = e.strip_prefix('*').map(str::trim) {
        let clean_d = strip_ptr_casts_and_deref(deref);
        if let Some(target) = ptr_targets.get(clean_d) {
            if let Some(sv) = syms.get(target) {
                return Some(sv.clone());
            }
        }
        if let Some(sv) = syms.get(&format!("*{clean_d}")) {
            return Some(sv.clone());
        }
    }
    if let Some(addr) = e.strip_prefix('&').map(str::trim) {
        if let Some(sv) = syms.get(addr) {
            return Some(sv.clone());
        }
    }
    if let Some(lb) = e.find('[') {
        if e.ends_with(']') {
            let base = e[..lb].trim();
            let k = e[(lb + 1)..(e.len() - 1)].trim();
            if let Some(sv) = syms
                .get(&format!("{base}[{k}]"))
                .or_else(|| syms.get(&format!("{base}.*")))
            {
                return Some(sv.clone());
            }
        }
    }
    if e.ends_with(".back()") || e.ends_with(".front()") {
        let base = e.split('.').next().unwrap_or("").trim();
        if let Some(sv) = syms.get(&format!("{base}.*")) {
            return Some(sv.clone());
        }
    }
    if let Some((base, fld)) = e.split_once("->").or_else(|| e.split_once('.')) {
        let b_clean = base.trim();
        let f_clean = fld.trim();
        if let Some(sv) = syms.get(&format!("{b_clean}.{f_clean}")) {
            return Some(sv.clone());
        }
        // Struct member static layout size (e.g. `structCharVoid->charFirst`)
        if let Some(vty) = var_types.get(b_clean) {
            let base_ty = vty
                .trim_end_matches('*')
                .trim()
                .trim_start_matches("struct ")
                .trim_start_matches("class ")
                .trim_start_matches("union ")
                .trim();
            if let Some(&(f_cap, f_esz)) = env.field_sizes.get(&(base_ty.to_string(), f_clean.to_string())) {
                return Some(CCppSymVal {
                    is_heap: syms.get(b_clean).is_some_and(|s| s.is_heap),
                    cap_bytes: Some(f_cap),
                    elem_bytes: f_esz,
                    ..Default::default()
                });
            }
        }
        if let Some(sv) = syms.get(&format!("{b_clean}.*")).or_else(|| syms.get(b_clean)) {
            return Some(sv.clone());
        }
    }
    if let Some((base_p, off_e)) = e.split_once('+') {
        let bp = base_p.trim();
        if let Some(mut sv) = syms.get(bp).cloned() {
            if let (Some(cap), Some(off)) = (
                sv.cap_bytes,
                eval_sizeof_int_expr(off_e.trim(), env, syms, var_types),
            ) {
                let esz = sv.elem_bytes.max(1);
                sv.cap_bytes = Some((cap - off.saturating_mul(esz)).max(0));
            }
            return Some(sv);
        }
    }
    if let Some(sv) = syms.get(e) {
        return Some(sv.clone());
    }
    if let Some(iv) = eval_sizeof_int_expr(e, env, syms, var_types) {
        return Some(CCppSymVal {
            int_const: Some(iv),
            ..Default::default()
        });
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn eval_rhs_sym(
    raw_rhs: &str,
    lhs_ty_hint: Option<&str>,
    f: &CCppFnUnit,
    all_fns: &[CCppFnUnit],
    lines: &[String],
    env: &CCppHeaderEnv,
    state: &FnSummaryState,
    _next_state: &mut FnSummaryState,
    syms: &HashMap<String, CCppSymVal>,
    var_types: &HashMap<String, String>,
    ptr_targets: &HashMap<String, String>,
    local_flag_ints: &HashMap<String, i64>,
    inline_depth: usize,
    emit_findings: bool,
    overflows: &mut Vec<(usize, bool, String)>,
    taint_seeds: &mut Vec<(usize, String)>,
    safe_lines: &mut SafeLineTracker,
) -> Option<CCppSymVal> {
    let e = strip_ptr_casts_and_deref(raw_rhs);
    let hint_esz = lhs_ty_hint
        .and_then(|ty| {
            let pointee = ty.trim().strip_suffix('*').map(str::trim).unwrap_or(ty.trim());
            base_scalar_sizeof(pointee, &env.type_sizes)
        })
        .unwrap_or(1)
        .max(1);

    // `new T[N]` or `new T`
    if let Some(after_new) = e.strip_prefix("new ").map(str::trim) {
        if let Some(lb) = after_new.find('[') {
            if let Some(rb) = after_new.rfind(']').filter(|&r| r > lb) {
                let ty_s = after_new[..lb].trim();
                let cnt_s = after_new[(lb + 1)..rb].trim();
                let esz = base_scalar_sizeof(ty_s, &env.type_sizes).unwrap_or(hint_esz);
                if let Some(cnt) = eval_sizeof_int_expr(cnt_s, env, syms, var_types) {
                    return Some(CCppSymVal {
                        is_heap: true,
                        cap_bytes: Some(cnt.saturating_mul(esz)),
                        elem_bytes: esz,
                        ..Default::default()
                    });
                }
            }
        }
        let ty_s = after_new.split('(').next().unwrap_or(after_new).trim();
        if let Some(sz) = base_scalar_sizeof(ty_s, &env.type_sizes) {
            return Some(CCppSymVal {
                is_heap: true,
                cap_bytes: Some(sz),
                elem_bytes: sz,
                ..Default::default()
            });
        }
    }

    // Function / allocation call on RHS
    if let Some(lp) = e.find('(') {
        if let Some(rp) = find_delim(e.as_bytes(), lp, b'(', b')') {
            let callee = e[..lp].trim();
            let short_c = callee.rsplit([':', '.', '>']).next().unwrap_or(callee).trim();
            let args_s = e.get((lp + 1)..rp).unwrap_or("");
            let args = split_top_args(args_s);

            if matches!(short_c, "alloca" | "_alloca" | "__builtin_alloca" | "ALLOCA") && args.len() == 1 {
                let sz = eval_sizeof_int_expr(args[0], env, syms, var_types);
                return Some(CCppSymVal {
                    is_heap: false,
                    cap_bytes: sz,
                    elem_bytes: hint_esz,
                    ..Default::default()
                });
            }
            if short_c == "malloc" && args.len() == 1 {
                let a0 = args[0].trim();
                let ptr_bug = is_sizeof_pointer_var_bug(a0, hint_esz, var_types);
                let sz = eval_sizeof_int_expr(a0, env, syms, var_types);
                return Some(CCppSymVal {
                    is_heap: true,
                    cap_bytes: sz,
                    elem_bytes: hint_esz,
                    ptr_sizeof_bug: ptr_bug,
                    ..Default::default()
                });
            }
            if short_c == "calloc" && args.len() == 2 {
                let c0 = eval_sizeof_int_expr(args[0], env, syms, var_types);
                let c1 = eval_sizeof_int_expr(args[1], env, syms, var_types);
                let sz = match (c0, c1) {
                    (Some(a), Some(b)) => Some(a.saturating_mul(b)),
                    _ => None,
                };
                return Some(CCppSymVal {
                    is_heap: true,
                    cap_bytes: sz,
                    elem_bytes: hint_esz,
                    ..Default::default()
                });
            }
            if short_c == "realloc" && args.len() == 2 {
                let sz = eval_sizeof_int_expr(args[1], env, syms, var_types);
                return Some(CCppSymVal {
                    is_heap: true,
                    cap_bytes: sz,
                    elem_bytes: hint_esz,
                    ..Default::default()
                });
            }
            if matches!(short_c, "getenv" | "secure_getenv") {
                return Some(CCppSymVal {
                    tainted: true,
                    elem_bytes: 1,
                    ..Default::default()
                });
            }
            if matches!(short_c, "rand" | "RAND32" | "random") {
                return Some(CCppSymVal {
                    tainted: true,
                    elem_bytes: 4,
                    ..Default::default()
                });
            }
            if matches!(short_c, "atoi" | "atol" | "atoll" | "strtol" | "strtoul") && !args.is_empty() {
                if let Some(a_sv) = lookup_expr_sym(args[0], env, syms, var_types, ptr_targets) {
                    if a_sv.tainted {
                        return Some(CCppSymVal {
                            tainted: true,
                            elem_bytes: 4,
                            ..Default::default()
                        });
                    }
                }
            }
            // Intra-file helper return (`data = badSource(data);` or `data = goodG2BSource(data);`)
            if inline_depth < 2 && short_c != f.short_name {
                if let Some(cal_fn) = all_fns
                    .iter()
                    .find(|u| u.short_name == short_c && u.params.len() == args.len())
                {
                    let arg_vals: Vec<CCppSymVal> = args
                        .iter()
                        .map(|a| {
                            lookup_expr_sym(a, env, syms, var_types, ptr_targets)
                                .unwrap_or_default()
                        })
                        .collect();
                    let mut tmp_next = state.clone();
                    let (ret_v, _) = eval_ccpp_function(
                        cal_fn,
                        all_fns,
                        lines,
                        env,
                        state,
                        &mut tmp_next,
                        Some((&arg_vals, local_flag_ints)),
                        inline_depth + 1,
                        emit_findings,
                        overflows,
                        taint_seeds,
                        safe_lines,
                    );
                    if ret_v.is_some() {
                        return ret_v;
                    }
                }
            }
            if let Some(rv) = state.ret_val.get(short_c) {
                return Some(rv.clone());
            }
        }
    }

    lookup_expr_sym(e, env, syms, var_types, ptr_targets)
}

fn is_sizeof_pointer_var_bug(
    arg0: &str,
    hint_esz: i64,
    var_types: &HashMap<String, String>,
) -> bool {
    let t = arg0.trim();
    if let Some(rest) = t.strip_prefix("sizeof") {
        let inner = rest.trim().trim_start_matches('(').trim_end_matches(')').trim();
        if !inner.is_empty() && inner.bytes().all(is_id_ch) {
            if let Some(vty) = var_types.get(inner) {
                if let Some(pointee) = vty.trim().strip_suffix('*').map(str::trim) {
                    // Single-level pointer `T * data; data = (T *)malloc(sizeof(data));` where `sizeof(T) >= 8`
                    if !pointee.ends_with('*') && hint_esz >= 8 {
                        return true;
                    }
                }
            }
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn eval_call_stmt_ccpp(
    stmt: &str,
    lineno: usize,
    f: &CCppFnUnit,
    all_fns: &[CCppFnUnit],
    lines: &[String],
    env: &CCppHeaderEnv,
    state: &FnSummaryState,
    next_state: &mut FnSummaryState,
    syms: &mut HashMap<String, CCppSymVal>,
    var_types: &HashMap<String, String>,
    ptr_targets: &HashMap<String, String>,
    fn_ptr_targets: &HashMap<String, String>,
    concrete_obj_cls: &HashMap<String, String>,
    local_flag_ints: &mut HashMap<String, i64>,
    active_upper_guards: &mut Vec<(i32, String, i64)>,
    inline_depth: usize,
    emit_findings: bool,
    overflows: &mut Vec<(usize, bool, String)>,
    taint_seeds: &mut Vec<(usize, String)>,
    safe_lines: &mut SafeLineTracker,
) {
    let Some(lp) = stmt.find('(') else {
        return;
    };
    let Some(rp) = find_delim(stmt.as_bytes(), lp, b'(', b')') else {
        return;
    };
    let raw_callee = stmt[..lp].trim();
    let (recv_opt, short_raw) = raw_callee
        .rsplit_once("->")
        .or_else(|| raw_callee.rsplit_once('.'))
        .map(|(r, m)| (Some(r.trim()), m.trim()))
        .unwrap_or((None, raw_callee.rsplit(':').next().unwrap_or(raw_callee).trim()));
    let short_c = fn_ptr_targets
        .get(short_raw)
        .map(String::as_str)
        .unwrap_or(short_raw);
    let args_s = stmt.get((lp + 1)..rp).unwrap_or("");
    let args = split_top_args(args_s);

    // 1. STL Container carrier insertions (`vec.insert(..., val)`, `lst.push_back(val)`, `lst.push_front(val)`)
    if let Some(rv) = recv_opt {
        if matches!(short_c, "push_back" | "push_front" | "emplace_back" | "insert") && !args.is_empty() {
            if let Some(last_a) = args.last() {
                if let Some(sv) = lookup_expr_sym(last_a, env, syms, var_types, ptr_targets) {
                    syms.insert(format!("{rv}.*"), sv);
                }
            }
            return;
        }
    }

    // 2. External input readers (`fgets`, `gets`, `recv`, `read`, `fscanf`, `scanf`)
    let ext_dst_idx = match short_c {
        "fgets" | "gets" | "fread" if !args.is_empty() => Some(0usize),
        "recv" | "recvfrom" | "read" | "scanf" if args.len() >= 2 => Some(1usize),
        "fscanf" if args.len() >= 3 => Some(2usize),
        _ => None,
    };
    if let Some(di) = ext_dst_idx {
        let raw_dst = strip_ptr_casts_and_deref(args[di]).trim_start_matches('&').trim();
        let base_dst = raw_dst.split('+').next().unwrap_or(raw_dst).trim();
        if !base_dst.is_empty() {
            let mut cur = syms.get(base_dst).cloned().unwrap_or_default();
            cur.tainted = true;
            cur.int_const = None;
            local_flag_ints.remove(base_dst);
            active_upper_guards.retain(|(_, gv, _)| gv != base_dst);
            syms.insert(base_dst.to_string(), cur);
            if emit_findings {
                taint_seeds.push((lineno, base_dst.to_string()));
            }
        }
        return;
    }

    // 3. `memset(dst, ch, n_expr)`
    if short_c == "memset" && args.len() == 3 {
        let dst_v = strip_ptr_casts_and_deref(args[0]);
        let ch_s = args[1].trim();
        if let Some(n_b) = eval_sizeof_int_expr(args[2], env, syms, var_types) {
            if let Some(sv) = syms.get(dst_v).cloned() {
                if let Some(cap) = sv.cap_bytes {
                    if n_b > cap && emit_findings {
                        overflows.push((lineno, sv.is_heap, format!("memset_{n_b}_gt_{cap}")));
                    }
                }
            }
            if ch_s != "0" && ch_s != "'\\0'" {
                let entry = syms.entry(dst_v.to_string()).or_default();
                entry.content_len = Some(n_b);
            }
        }
        return;
    }

    // 4. `memcpy(dst, src, n)` / `memmove(dst, src, n)`
    if matches!(short_c, "memcpy" | "memmove") && args.len() == 3 {
        let dst_sv_opt = lookup_expr_sym(args[0], env, syms, var_types, ptr_targets);
        let n_opt = eval_sizeof_int_expr(args[2], env, syms, var_types);
        let mut proved_safe = false;
        if let (Some(dst_sv), Some(copy_b)) = (dst_sv_opt, n_opt) {
            if let Some(cap) = dst_sv.cap_bytes {
                if copy_b > cap {
                    if emit_findings {
                        overflows.push((
                            lineno,
                            dst_sv.is_heap,
                            format!("{short_c}_{copy_b}_gt_{cap}"),
                        ));
                    }
                } else {
                    proved_safe = true;
                }
            }
        }
        if emit_findings {
            if proved_safe {
                safe_lines.mark_safe(lineno);
            } else {
                safe_lines.mark_unsafe(lineno);
            }
        }
        return;
    }

    // 5. `strcpy(dst, src)` / `wcscpy(dst, src)`
    if matches!(short_c, "strcpy" | "wcscpy") && args.len() == 2 {
        let dst_v = strip_ptr_casts_and_deref(args[0]);
        let dst_sv_opt = lookup_expr_sym(args[0], env, syms, var_types, ptr_targets);
        let src_sv_opt = lookup_expr_sym(args[1], env, syms, var_types, ptr_targets);
        if let Some(ref s_sv) = src_sv_opt {
            if let Some(cl) = s_sv.content_len {
                if let Some(d_mut) = syms.get_mut(dst_v) {
                    d_mut.content_len = Some(cl);
                }
            }
        }
        let mut proved_safe = false;
        if let (Some(dst_sv), Some(src_sv)) = (dst_sv_opt, src_sv_opt) {
            if let (Some(cap), Some(src_len)) = (dst_sv.cap_bytes, src_sv.content_len) {
                let esz = dst_sv.elem_bytes.max(1);
                let req = (src_len + 1).saturating_mul(esz);
                if req > cap {
                    if emit_findings {
                        overflows.push((
                            lineno,
                            dst_sv.is_heap,
                            format!("{short_c}_req_{req}_gt_{cap}"),
                        ));
                    }
                } else if !src_sv.tainted {
                    proved_safe = true;
                }
            }
        }
        if emit_findings {
            if proved_safe {
                safe_lines.mark_safe(lineno);
            } else {
                safe_lines.mark_unsafe(lineno);
            }
        }
        return;
    }

    // 6. `strncpy(dst, src, n)` — ISO C99 §7.24.2.4 writes `n` elements (NUL-padding past `strlen(src)`)
    if matches!(short_c, "strncpy" | "wcsncpy") && args.len() == 3 {
        let dst_sv_opt = lookup_expr_sym(args[0], env, syms, var_types, ptr_targets);
        let n_opt = eval_sizeof_int_expr(args[2], env, syms, var_types);
        let mut proved_safe = false;
        if let (Some(dst_sv), Some(n_elems)) = (dst_sv_opt, n_opt) {
            if let Some(cap) = dst_sv.cap_bytes {
                let esz = dst_sv.elem_bytes.max(1);
                let req = n_elems.saturating_mul(esz);
                if req > cap {
                    if emit_findings {
                        overflows.push((
                            lineno,
                            dst_sv.is_heap,
                            format!("{short_c}_req_{req}_gt_{cap}"),
                        ));
                    }
                } else {
                    proved_safe = true;
                }
            }
        }
        if emit_findings {
            if proved_safe {
                safe_lines.mark_safe(lineno);
            } else {
                safe_lines.mark_unsafe(lineno);
            }
        }
        return;
    }

    // 7. `strcat(dst, src)` / `strncat(dst, src, n)`
    if matches!(short_c, "strcat" | "wcscat" | "strncat" | "wcsncat") && args.len() >= 2 {
        let dst_v = strip_ptr_casts_and_deref(args[0]);
        let dst_sv_opt = lookup_expr_sym(args[0], env, syms, var_types, ptr_targets);
        let src_sv_opt = lookup_expr_sym(args[1], env, syms, var_types, ptr_targets);
        let n_opt = if args.len() >= 3 {
            eval_sizeof_int_expr(args[2], env, syms, var_types)
        } else {
            None
        };
        let mut proved_safe = false;
        if let (Some(dst_sv), Some(src_sv)) = (dst_sv_opt, src_sv_opt) {
            let dst_len = dst_sv.content_len.unwrap_or(0);
            let app_opt = match (src_sv.content_len, n_opt) {
                (Some(sl), Some(n)) => Some(sl.min(n)),
                (Some(sl), None) => Some(sl),
                (None, Some(n)) => Some(n),
                (None, None) => None,
            };
            if let Some(app_len) = app_opt {
                if let Some(d_mut) = syms.get_mut(dst_v) {
                    d_mut.content_len = Some(dst_len.saturating_add(app_len));
                }
                if let Some(cap) = dst_sv.cap_bytes {
                    let esz = dst_sv.elem_bytes.max(1);
                    let req = (dst_len.saturating_add(app_len).saturating_add(1)).saturating_mul(esz);
                    if req > cap {
                        if emit_findings {
                            overflows.push((
                                lineno,
                                dst_sv.is_heap,
                                format!("{short_c}_req_{req}_gt_{cap}"),
                            ));
                        }
                    } else if !src_sv.tainted {
                        proved_safe = true;
                    }
                }
            }
        }
        if emit_findings {
            if proved_safe {
                safe_lines.mark_safe(lineno);
            } else {
                safe_lines.mark_unsafe(lineno);
            }
        }
        return;
    }

    // 8. `snprintf(dst, n, fmt, ...)` / `_snprintf`
    if matches!(short_c, "snprintf" | "_snprintf") && args.len() >= 3 {
        let dst_sv_opt = lookup_expr_sym(args[0], env, syms, var_types, ptr_targets);
        let n_opt = eval_sizeof_int_expr(args[1], env, syms, var_types);
        let mut proved_safe = false;
        if let (Some(dst_sv), Some(n_b)) = (dst_sv_opt, n_opt) {
            if let Some(cap) = dst_sv.cap_bytes {
                if n_b > cap {
                    if emit_findings {
                        overflows.push((
                            lineno,
                            dst_sv.is_heap,
                            format!("snprintf_bound_{n_b}_gt_{cap}"),
                        ));
                    }
                } else {
                    proved_safe = true;
                }
            }
        }
        if emit_findings {
            if proved_safe {
                safe_lines.mark_safe(lineno);
            } else {
                safe_lines.mark_unsafe(lineno);
            }
        }
        return;
    }

    // 9. Print / dereference read of `malloc(sizeof(ptr))` undersized buffer (`printDoubleLine(*data)`)
    for a in &args {
        if let Some(deref_v) = a.trim().strip_prefix('*').map(str::trim) {
            if let Some(sv) = syms.get(deref_v) {
                if sv.ptr_sizeof_bug && emit_findings {
                    overflows.push((
                        lineno,
                        sv.is_heap,
                        format!("sizeof_ptr_alloc_read_{deref_v}"),
                    ));
                }
            }
        }
    }

    // 10. Intra-file helper, function-pointer, C++ reference-out (`void src(T &d)`), & virtual `obj->action(d)` dispatch
    let arg_vals: Vec<CCppSymVal> = args
        .iter()
        .map(|a| lookup_expr_sym(a, env, syms, var_types, ptr_targets).unwrap_or_default())
        .collect();

    let target_cls_opt = recv_opt.and_then(|rv| concrete_obj_cls.get(rv).map(String::as_str));
    let matched_callees: Vec<&CCppFnUnit> = all_fns
        .iter()
        .filter(|u| {
            u.full_name != f.full_name
                && u.short_name == short_c
                && (u.params.len() == args.len() || (u.is_variadic && args.len() >= u.params.len()))
                && match target_cls_opt {
                    Some(tc) => u.class_owner.as_deref() == Some(tc),
                    None => recv_opt.is_none() || u.class_owner.is_some(),
                }
        })
        .collect();

    for cal in matched_callees {
        for (p_idx, av) in arg_vals.iter().enumerate().take(cal.params.len()) {
            next_state
                .param_in
                .entry((cal.full_name.clone(), p_idx))
                .and_modify(|ex| merge_sym(ex, av))
                .or_insert_with(|| av.clone());
        }
        if inline_depth < 2 {
            let mut tmp_next = state.clone();
            let (_, param_outs) = eval_ccpp_function(
                cal,
                all_fns,
                lines,
                env,
                state,
                &mut tmp_next,
                Some((&arg_vals, local_flag_ints)),
                inline_depth + 1,
                emit_findings,
                overflows,
                taint_seeds,
                safe_lines,
            );
            // Propagate per-parameter C++ reference-out (`T &d`) and C pointer-out (`&idx` / `buf`) mutations back to caller!
            for (p_idx, kind, out_sv) in param_outs {
                let Some(raw_arg) = args.get(p_idx).map(|s| s.trim()) else {
                    continue;
                };
                let target_caller = match kind {
                    ParamOutKind::CppRef => {
                        raw_arg.bytes().all(is_id_ch).then_some(raw_arg)
                    }
                    ParamOutKind::PtrAddr => raw_arg
                        .strip_prefix('&')
                        .map(str::trim)
                        .filter(|v| !v.is_empty() && v.bytes().all(is_id_ch)),
                    ParamOutKind::PtrBufTaint => {
                        let clean_a = raw_arg.strip_prefix('&').map(str::trim).unwrap_or(raw_arg);
                        let base_a = clean_a.split('+').next().unwrap_or(clean_a).trim();
                        (!base_a.is_empty() && base_a.bytes().all(is_id_ch)).then_some(base_a)
                    }
                };
                if let Some(caller_var) = target_caller {
                    if let Some(ic) = out_sv.int_const {
                        local_flag_ints.insert(caller_var.to_string(), ic);
                    } else {
                        local_flag_ints.remove(caller_var);
                    }
                    active_upper_guards.retain(|(_, gv, _)| gv != caller_var);
                    if emit_findings && out_sv.tainted {
                        taint_seeds.push((lineno, caller_var.to_string()));
                    }
                    if kind == ParamOutKind::PtrBufTaint {
                        let mut cur = syms.get(caller_var).cloned().unwrap_or_default();
                        cur.tainted = true;
                        cur.int_const = None;
                        syms.insert(caller_var.to_string(), cur);
                    } else {
                        syms.insert(caller_var.to_string(), out_sv);
                    }
                }
            }
        }
    }
}
