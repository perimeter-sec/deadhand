// DEADHAND 6-Language Polyglot SAST Sharp-Edges, Taint & Fail-Open Kernel (ABI v1000)
// SPDX-License-Identifier: MIT
// Memory-safe, zero-dependency static analysis engine covering:
//   1. 6-Language Fail-Open Defaults & Hardcoded Fallback Secrets (CWE-1188 / CWE-636)
//   2. Multi-Line Taint-Flow & Parameterized Query / Sanitizer Suppression (JS/TS, Go, Java, PHP, C#)
//   3. Constant-Time Secret Comparison & Cryptographic Sharp-Edges (CWE-208 / CWE-347 / CWE-327 / CWE-22)
//   4. 6-Framework Unauthenticated Privileged Entry-Point Verifier (CWE-306)
//   5. Non-Atomic Financial / Quota Check-Then-Act TOCTOU Race Detector (CWE-362)

use std::collections::{HashMap, HashSet};

use super::rust_sast_lexer_engine::{can_start_js_regex, strip_comments_for_lang, SourceLang};

pub struct SastFinding {
    pub lineno: usize,
    pub title: String,
    pub category: &'static str,
    pub severity: &'static str,
    pub cvss: f64,
    pub vector: &'static str,
    pub cwe: &'static str,
    pub owasp: &'static str,
    pub remediation: String,
}

pub fn json_escape_into(out: &mut String, raw: &str) {
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                let hex = b"0123456789abcdef";
                out.push_str("\\u00");
                out.push(hex[((code >> 4) & 0x0f) as usize] as char);
                out.push(hex[(code & 0x0f) as usize] as char);
            }
            c => out.push(c),
        }
    }
}

pub fn serialize_findings_json(items: &[SastFinding]) -> String {
    let mut out = String::with_capacity(items.len().saturating_mul(280).saturating_add(4));
    out.push('[');
    for (idx, f) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"lineno\":");
        out.push_str(&f.lineno.to_string());
        out.push_str(",\"title\":\"");
        json_escape_into(&mut out, &f.title);
        out.push_str("\",\"category\":\"");
        json_escape_into(&mut out, f.category);
        out.push_str("\",\"severity\":\"");
        out.push_str(f.severity);
        out.push_str("\",\"cvss\":");
        out.push_str(&format!("{:.1}", f.cvss));
        out.push_str(",\"vector\":\"");
        out.push_str(f.vector);
        out.push_str("\",\"cwe\":\"");
        out.push_str(f.cwe);
        out.push_str("\",\"owasp\":\"");
        json_escape_into(&mut out, f.owasp);
        out.push_str("\",\"remediation\":\"");
        json_escape_into(&mut out, &f.remediation);
        out.push_str("\"}");
    }
    out.push(']');
    out
}

pub fn serialize_taint_bundle_json(items: &[SastFinding], safe_lines: &HashSet<usize>) -> String {
    let mut sorted_safe: Vec<usize> = safe_lines.iter().copied().collect();
    sorted_safe.sort_unstable();
    let mut out = String::with_capacity(items.len().saturating_mul(280).saturating_add(64));
    out.push_str("{\"findings\":");
    out.push_str(&serialize_findings_json(items));
    out.push_str(",\"safe_lines\":[");
    for (i, ln) in sorted_safe.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&ln.to_string());
    }
    out.push_str("]}");
    out
}

#[inline]
fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$'
}

#[inline]
fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

#[inline]
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

pub fn contains_ci(hay: &str, needle_lower: &str) -> bool {
    let hb = hay.as_bytes();
    let nb = needle_lower.as_bytes();
    if nb.is_empty() || hb.len() < nb.len() {
        return false;
    }
    hb.windows(nb.len()).any(|w| w.eq_ignore_ascii_case(nb))
}

pub fn contains_word_ci(hay: &str, word_lower: &str) -> bool {
    let hb = hay.as_bytes();
    let wb = word_lower.as_bytes();
    if wb.is_empty() || hb.len() < wb.len() {
        return false;
    }
    for i in 0..=(hb.len() - wb.len()) {
        if hb[i..i + wb.len()].eq_ignore_ascii_case(wb) {
            let left_ok = i == 0 || !is_word_byte(hb[i - 1]);
            let right_ok = i + wb.len() == hb.len() || !is_word_byte(hb[i + wb.len()]);
            if left_ok && right_ok {
                return true;
            }
        }
    }
    false
}

pub fn contains_exact_ident(hay: &str, ident: &str, php_mode: bool) -> bool {
    let hb = hay.as_bytes();
    let ib = ident.as_bytes();
    if ib.is_empty() || hb.len() < ib.len() {
        return false;
    }
    for i in 0..=(hb.len() - ib.len()) {
        if &hb[i..i + ib.len()] == ib {
            let left_ok = if php_mode {
                i == 0 || !is_word_byte(hb[i - 1])
            } else {
                i == 0 || !is_ident_cont(hb[i - 1])
            };
            let right_ok = if php_mode {
                i + ib.len() == hb.len() || !is_word_byte(hb[i + ib.len()])
            } else {
                i + ib.len() == hb.len() || !is_ident_cont(hb[i + ib.len()])
            };
            if left_ok && right_ok {
                return true;
            }
        }
    }
    false
}

pub fn has_sql_keyword(s: &str) -> bool {
    contains_word_ci(s, "select")
        || contains_word_ci(s, "insert")
        || contains_word_ci(s, "update")
        || contains_word_ci(s, "delete")
}

pub fn has_dom_sanitizer(s: &str) -> bool {
    for fn_nm in ["dompurify.sanitize", "sanitizehtml", "escapehtml", "xss"] {
        let hb = s.as_bytes();
        let nb = fn_nm.as_bytes();
        if hb.len() >= nb.len() {
            for i in 0..=(hb.len() - nb.len()) {
                if hb[i..i + nb.len()].eq_ignore_ascii_case(nb) {
                    let left_ok = i == 0 || !is_word_byte(hb[i - 1]);
                    if !left_ok {
                        continue;
                    }
                    let mut k = i + nb.len();
                    while k < hb.len() && hb[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if k < hb.len() && hb[k] == b'(' {
                        return true;
                    }
                }
            }
        }
    }
    false
}

pub fn clean_source_by_ext(src: &str, ext_or_name: &str) -> String {
    let ext = ext_or_name
        .rsplit('.')
        .next()
        .unwrap_or(ext_or_name)
        .trim_start_matches('.')
        .to_ascii_lowercase();
    let lang = match ext.as_str() {
        "py" | "python" | "rb" | "env" => SourceLang::Python,
        "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts" | "vue" => SourceLang::JsTs,
        "go" => SourceLang::Go,
        "java" => SourceLang::Java,
        "cs" => SourceLang::CSharp,
        "php" => SourceLang::Php,
        _ => SourceLang::from_tag_or_sniff(ext.as_bytes(), src.as_bytes()),
    };
    let cleaned = strip_comments_for_lang(src.as_bytes(), lang);
    String::from_utf8_lossy(&cleaned).into_owned()
}

fn match_sep_pair_ci(s: &str, a: &str, b: &str) -> bool {
    let sb = s.as_bytes();
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if sb.len() == ab.len() + bb.len() {
        return sb.get(..ab.len()).map(|p| p.eq_ignore_ascii_case(ab)).unwrap_or(false)
            && sb.get(ab.len()..).map(|p| p.eq_ignore_ascii_case(bb)).unwrap_or(false);
    }
    if sb.len() == ab.len() + 1 + bb.len() {
        let sep = sb[ab.len()];
        if matches!(sep, b'.' | b'_' | b'-') {
            return sb.get(..ab.len()).map(|p| p.eq_ignore_ascii_case(ab)).unwrap_or(false)
                && sb.get(ab.len() + 1..).map(|p| p.eq_ignore_ascii_case(bb)).unwrap_or(false);
        }
    }
    false
}

fn is_fail_open_enforce_key(k: &str) -> bool {
    const PAIRS: &[(&str, &str)] = &[
        ("require", "auth"),
        ("auth", "enabled"),
        ("enable", "auth"),
        ("verify", "ssl"),
        ("ssl", "verify"),
        ("verify", "tls"),
        ("verify", "signature"),
        ("enforce", "mfa"),
        ("csrf", "enabled"),
    ];
    PAIRS.iter().any(|(a, b)| match_sep_pair_ci(k, a, b))
}

fn is_fail_open_bypass_key(k: &str) -> bool {
    const PAIRS: &[(&str, &str)] = &[
        ("skip", "auth"),
        ("disable", "auth"),
        ("bypass", "auth"),
        ("allow", "anonymous"),
        ("insecure", "tls"),
    ];
    PAIRS.iter().any(|(a, b)| match_sep_pair_ci(k, a, b))
}

fn is_fail_open_secret_key(k: &str) -> bool {
    const PAIRS: &[(&str, &str)] = &[
        ("jwt", "secret"),
        ("secret", "key"),
        ("app", "secret"),
        ("session", "secret"),
        ("auth", "secret"),
        ("signing", "key"),
        ("encryption", "key"),
        ("token", "secret"),
        ("hmac", "secret"),
        ("master", "key"),
    ];
    let tail = match k.rfind(|c: char| matches!(c, '.' | '_' | '-' | ':')) {
        Some(pos) => {
            let suffix = &k[pos + 1..];
            if PAIRS.iter().any(|(a, b)| match_sep_pair_ci(k, a, b)) {
                return true;
            }
            if let Some(prev_pos) = k[..pos].rfind(|c: char| matches!(c, '.' | '_' | '-' | ':')) {
                let two_seg = &k[prev_pos + 1..];
                if PAIRS.iter().any(|(a, b)| match_sep_pair_ci(two_seg, a, b)) {
                    return true;
                }
            }
            suffix
        }
        None => k,
    };
    PAIRS.iter().any(|(a, b)| match_sep_pair_ci(tail, a, b))
}

pub fn classify_fail_open_pair(
    lineno: usize,
    lang: &str,
    key_name: &str,
    fallback_val: &str,
) -> Option<SastFinding> {
    let k = key_name.trim();
    let v = fallback_val.trim();
    if k.is_empty() || v.is_empty() {
        return None;
    }
    let v_low = v.to_ascii_lowercase();
    let is_disabled = matches!(v_low.as_str(), "false" | "0" | "off" | "no" | "disabled");
    let is_enabled = matches!(v_low.as_str(), "true" | "1" | "on" | "yes" | "enabled");
    if (is_fail_open_enforce_key(k) && is_disabled) || (is_fail_open_bypass_key(k) && is_enabled) {
        return Some(SastFinding {
            lineno,
            title: format!("Fail-Open Security Control Default ({lang}: {k})"),
            category: "Authentication / Access Control (SAST)",
            severity: "High",
            cvss: 7.8,
            vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
            cwe: "CWE-636",
            owasp: "A05:2021 - Security Misconfiguration",
            remediation: format!(
                concat!(
                    "Xavfsizlik kaliti (`{}`) odatiy holatda himoyani o'chirib qo'ymasin; ",
                    "`Fail-Closed` (`true` / majburiy tekshiruv) qiymatini standart qiling."
                ),
                k
            ),
        });
    }
    if is_fail_open_secret_key(k)
        && v.len() >= 3
        && !matches!(
            v_low.as_str(),
            "none" | "null" | "undefined" | "false" | "true" | "nil" | "\"\"" | "''"
        )
    {
        return Some(SastFinding {
            lineno,
            title: format!("Fail-Open Hardcoded Fallback Secret ({lang}: {k})"),
            category: "Cryptographic / Insecure Default (SAST)",
            severity: "High",
            cvss: 8.6,
            vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            cwe: "CWE-1188",
            owasp: "A05:2021 - Security Misconfiguration",
            remediation: format!(
                concat!(
                    "`{}` o'zgaruvchisi topilmaganda standart matnga qaytmasin (`Fail-Secure` qiling: ",
                    "muhit o'zgaruvchisi yo'q bo'lsa dastur ishga tushishni rad etsin)."
                ),
                k
            ),
        });
    }
    None
}

fn parse_quoted_at(s: &str, mut idx: usize) -> Option<(String, usize)> {
    let b = s.as_bytes();
    while idx < b.len() && b[idx].is_ascii_whitespace() {
        idx += 1;
    }
    if idx >= b.len() || (b[idx] != b'"' && b[idx] != b'\'') {
        return None;
    }
    let q = b[idx];
    idx += 1;
    let start = idx;
    while idx < b.len() {
        if b[idx] == b'\\' && idx + 1 < b.len() {
            idx += 2;
            continue;
        }
        if b[idx] == q {
            return s.get(start..idx).map(|sub| (sub.to_string(), idx + 1));
        }
        idx += 1;
    }
    None
}

fn parse_fallback_atom_at(s: &str, mut idx: usize) -> Option<(String, usize)> {
    let b = s.as_bytes();
    while idx < b.len() && b[idx].is_ascii_whitespace() {
        idx += 1;
    }
    if idx >= b.len() {
        return None;
    }
    if b[idx] == b'"' || b[idx] == b'\'' {
        return parse_quoted_at(s, idx);
    }
    let start = idx;
    while idx < b.len() && (b[idx].is_ascii_alphanumeric() || b[idx] == b'_') {
        idx += 1;
    }
    if idx > start {
        if let Some(tok) = s.get(start..idx) {
            let low = tok.to_ascii_lowercase();
            if matches!(low.as_str(), "true" | "false") || tok.bytes().all(|c| c.is_ascii_digit()) {
                return Some((low, idx));
            }
        }
    }
    None
}

fn push_unique_fo(
    findings: &mut Vec<SastFinding>,
    seen: &mut HashSet<(usize, &'static str)>,
    cand: Option<SastFinding>,
) {
    if let Some(hit) = cand {
        if seen.insert((hit.lineno, hit.cwe)) {
            findings.push(hit);
        }
    }
}

pub fn scan_python_fail_open(src: &str) -> Vec<SastFinding> {
    let cleaned = clean_source_by_ext(src, "py");
    let b = cleaned.as_bytes();
    let n = b.len();
    let mut findings = Vec::new();
    let mut seen: HashSet<(usize, &'static str)> = HashSet::new();
    let mut i = 0usize;
    let mut lineno = 1usize;

    while i < n {
        let ch = b[i];
        if ch == b'\n' {
            lineno += 1;
            i += 1;
            continue;
        }
        if (ch == b'\'' || ch == b'"') && i + 2 < n && b[i + 1] == ch && b[i + 2] == ch {
            let q = ch;
            i += 3;
            while i < n {
                if b[i] == b'\n' {
                    lineno += 1;
                }
                if b[i] == b'\\' && i + 1 < n {
                    if b[i + 1] == b'\n' {
                        lineno += 1;
                    }
                    i += 2;
                    continue;
                }
                if i + 2 < n && b[i] == q && b[i + 1] == q && b[i + 2] == q {
                    i += 3;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if ch == b'\'' || ch == b'"' {
            let q = ch;
            i += 1;
            while i < n && b[i] != b'\n' {
                if b[i] == b'\\' && i + 1 < n {
                    i += 2;
                    continue;
                }
                if b[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if is_word_byte(ch) {
            let start = i;
            while i < n && (is_word_byte(b[i]) || b[i] == b'.') {
                i += 1;
            }
            let call_nm = &cleaned[start..i];
            if matches!(
                call_nm,
                "os.getenv" | "getenv" | "os.environ.get" | "environ.get"
            ) {
                let mut k = i;
                while k < n && (b[k] == b' ' || b[k] == b'\t') {
                    k += 1;
                }
                if k < n && b[k] == b'(' {
                    if let Some((env_key, after_k)) = parse_quoted_at(&cleaned, k + 1) {
                        let mut m = after_k;
                        while m < n && (b[m] == b' ' || b[m] == b'\t') {
                            m += 1;
                        }
                        if m < n && b[m] == b',' {
                            if let Some((fb_v, _)) = parse_fallback_atom_at(&cleaned, m + 1) {
                                push_unique_fo(
                                    &mut findings,
                                    &mut seen,
                                    classify_fail_open_pair(lineno, "Python", &env_key, &fb_v),
                                );
                            }
                        } else if m < n && b[m] == b')' {
                            let mut p = m + 1;
                            while p < n && (b[p] == b' ' || b[p] == b'\t') {
                                p += 1;
                            }
                            if p + 3 <= n
                                && &b[p..p + 2] == b"or"
                                && !is_word_byte(b[p + 2])
                            {
                                if let Some((fb_v, _)) = parse_fallback_atom_at(&cleaned, p + 2) {
                                    push_unique_fo(
                                        &mut findings,
                                        &mut seen,
                                        classify_fail_open_pair(lineno, "Python", &env_key, &fb_v),
                                    );
                                }
                            }
                        }
                    }
                }
            }
            continue;
        }
        i += 1;
    }
    findings
}

fn scan_js_fail_open_line(
    lineno: usize,
    s: &str,
    findings: &mut Vec<SastFinding>,
    seen: &mut HashSet<(usize, &'static str)>,
) {
    let mut search_from = 0usize;
    while let Some(rel) = s[search_from..].find("process.env") {
        let pos = search_from + rel + "process.env".len();
        search_from = pos;
        let b = s.as_bytes();
        let mut idx = pos;
        let key_opt: Option<(String, usize)> = if idx < b.len() && b[idx] == b'.' {
            idx += 1;
            let ks = idx;
            while idx < b.len() && is_word_byte(b[idx]) {
                idx += 1;
            }
            if idx > ks {
                Some((s[ks..idx].to_string(), idx))
            } else {
                None
            }
        } else if idx < b.len() && b[idx] == b'[' {
            if let Some((k_s, after_q)) = parse_quoted_at(s, idx + 1) {
                let mut m = after_q;
                while m < b.len() && b[m].is_ascii_whitespace() {
                    m += 1;
                }
                if m < b.len() && b[m] == b']' {
                    Some((k_s, m + 1))
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };
        if let Some((env_key, after_key)) = key_opt {
            let mut m = after_key;
            while m < b.len() && b[m].is_ascii_whitespace() {
                m += 1;
            }
            if m + 2 <= b.len() && (&b[m..m + 2] == b"||" || &b[m..m + 2] == b"??") {
                if let Some((fb_v, _)) = parse_fallback_atom_at(s, m + 2) {
                    push_unique_fo(
                        findings,
                        seen,
                        classify_fail_open_pair(lineno, "JS/TS", &env_key, &fb_v),
                    );
                }
            }
        }
    }
}

fn scan_go_fail_open_line(
    lineno: usize,
    s: &str,
    go_env_vars: &mut HashMap<String, String>,
    findings: &mut Vec<SastFinding>,
    seen: &mut HashSet<(usize, &'static str)>,
) {
    if let Some(ge_pos) = s.find("os.Getenv(") {
        let lhs = s[..ge_pos].trim();
        let var_nm = lhs.strip_suffix(":=").or_else(|| lhs.strip_suffix('=')).unwrap_or("").trim();
        if !var_nm.is_empty() && var_nm.bytes().all(is_word_byte) {
            if let Some((env_k, _)) = parse_quoted_at(s, ge_pos + "os.Getenv(".len()) {
                go_env_vars.insert(var_nm.to_string(), env_k);
            }
        }
    }
    let b = s.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        if is_word_byte(b[i]) && !b[i].is_ascii_digit() {
            let ks = i;
            while i < b.len() && is_word_byte(b[i]) {
                i += 1;
            }
            let ident = &s[ks..i];
            let mut m = i;
            while m < b.len() && b[m].is_ascii_whitespace() {
                m += 1;
            }
            if m < b.len() && b[m] == b'=' && (m + 1 >= b.len() || b[m + 1] != b'=') && (m == 0 || b[m - 1] != b':' && b[m - 1] != b'!') {
                if let Some(env_k) = go_env_vars.get(ident) {
                    if let Some((fb_v, _)) = parse_quoted_at(s, m + 1) {
                        push_unique_fo(findings, seen, classify_fail_open_pair(lineno, "Go", env_k, &fb_v));
                    }
                }
            }
            let low_id = ident.to_ascii_lowercase();
            if matches!(low_id.as_str(), "getenv" | "get_env" | "getenvdefault" | "get_envdefault" | "getenvor" | "get_envor")
                && m < b.len()
                && b[m] == b'('
            {
                if let Some((ek, ak)) = parse_quoted_at(s, m + 1) {
                    let mut c = ak;
                    while c < b.len() && b[c].is_ascii_whitespace() {
                        c += 1;
                    }
                    if c < b.len() && b[c] == b',' {
                        if let Some((fv, _)) = parse_quoted_at(s, c + 1) {
                            push_unique_fo(findings, seen, classify_fail_open_pair(lineno, "Go", &ek, &fv));
                        }
                    }
                }
            }
            continue;
        }
        i += 1;
    }
}

fn scan_java_fail_open_line(
    lineno: usize,
    s: &str,
    findings: &mut Vec<SastFinding>,
    seen: &mut HashSet<(usize, &'static str)>,
) {
    for fn_tok in ["getOrDefault(", "getProperty("] {
        let mut from = 0usize;
        while let Some(rel) = s[from..].find(fn_tok) {
            let pos = from + rel + fn_tok.len();
            from = pos;
            if let Some((ek, ak)) = parse_quoted_at(s, pos) {
                let b = s.as_bytes();
                let mut m = ak;
                while m < b.len() && b[m].is_ascii_whitespace() {
                    m += 1;
                }
                if m < b.len() && b[m] == b',' {
                    if let Some((fv, _)) = parse_quoted_at(s, m + 1) {
                        push_unique_fo(findings, seen, classify_fail_open_pair(lineno, "Java", &ek, &fv));
                    }
                }
            }
        }
    }
    let mut vfrom = 0usize;
    while let Some(rel) = s[vfrom..].find("@Value(") {
        let pos = vfrom + rel + "@Value(".len();
        vfrom = pos;
        if let Some((val_expr, _)) = parse_quoted_at(s, pos) {
            if let Some( inner ) = val_expr.strip_prefix("${").and_then(|x| x.strip_suffix('}')) {
                if let Some((ek, fv)) = inner.split_once(':') {
                    push_unique_fo(findings, seen, classify_fail_open_pair(lineno, "Java", ek, fv));
                }
            }
        }
    }
}

fn scan_php_fail_open_line(
    lineno: usize,
    s: &str,
    findings: &mut Vec<SastFinding>,
    seen: &mut HashSet<(usize, &'static str)>,
) {
    let b = s.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'$' && i + 2 < b.len() && b[i + 1] == b'_' {
            for pfx in [b"$_env[".as_slice(), b"$_server[".as_slice()] {
                if b.len() > i + pfx.len()
                    && b.get(i..i + pfx.len())
                        .map(|p| p.eq_ignore_ascii_case(pfx))
                        .unwrap_or(false)
                {
                    if let Some((ek, ak)) = parse_quoted_at(s, i + pfx.len()) {
                        let mut m = ak;
                        while m < b.len() && b[m].is_ascii_whitespace() {
                            m += 1;
                        }
                        if m < b.len() && b[m] == b']' {
                            m += 1;
                            while m < b.len() && b[m].is_ascii_whitespace() {
                                m += 1;
                            }
                            if m + 2 <= b.len() && &b[m..m + 2] == b"??" {
                                if let Some((fv, _)) = parse_fallback_atom_at(s, m + 2) {
                                    push_unique_fo(findings, seen, classify_fail_open_pair(lineno, "PHP", &ek, &fv));
                                }
                            }
                        }
                    }
                }
            }
            i += 2;
            continue;
        }
        if is_word_byte(b[i]) && (i == 0 || (b[i - 1] != b'$' && !is_word_byte(b[i - 1]))) {
            let ks = i;
            while i < b.len() && is_word_byte(b[i]) {
                i += 1;
            }
            let ident = &s[ks..i];
            let mut m = i;
            while m < b.len() && b[m].is_ascii_whitespace() {
                m += 1;
            }
            if ident.eq_ignore_ascii_case("getenv") && m < b.len() && b[m] == b'(' {
                if let Some((ek, ak)) = parse_quoted_at(s, m + 1) {
                    let mut p = ak;
                    while p < b.len() && b[p].is_ascii_whitespace() {
                        p += 1;
                    }
                    if p < b.len() && b[p] == b')' {
                        p += 1;
                        while p < b.len() && b[p].is_ascii_whitespace() {
                            p += 1;
                        }
                        if p + 2 <= b.len() && &b[p..p + 2] == b"?:" {
                            if let Some((fv, _)) = parse_fallback_atom_at(s, p + 2) {
                                push_unique_fo(findings, seen, classify_fail_open_pair(lineno, "PHP", &ek, &fv));
                            }
                        }
                    }
                }
            } else if ident.eq_ignore_ascii_case("env") && m < b.len() && b[m] == b'(' {
                if let Some((ek, ak)) = parse_quoted_at(s, m + 1) {
                    let mut p = ak;
                    while p < b.len() && b[p].is_ascii_whitespace() {
                        p += 1;
                    }
                    if p < b.len() && b[p] == b',' {
                        if let Some((fv, _)) = parse_fallback_atom_at(s, p + 1) {
                            push_unique_fo(findings, seen, classify_fail_open_pair(lineno, "PHP", &ek, &fv));
                        }
                    }
                }
            }
            continue;
        }
        i += 1;
    }
}

fn scan_cs_fail_open_line(
    lineno: usize,
    s: &str,
    findings: &mut Vec<SastFinding>,
    seen: &mut HashSet<(usize, &'static str)>,
) {
    for pfx in ["Environment.GetEnvironmentVariable(", "Configuration["] {
        let mut from = 0usize;
        while let Some(rel) = s[from..].find(pfx) {
            let pos = from + rel + pfx.len();
            from = pos;
            let close_ch = if pfx.ends_with('[') { b']' } else { b')' };
            if let Some((ek, ak)) = parse_quoted_at(s, pos) {
                let b = s.as_bytes();
                let mut m = ak;
                while m < b.len() && b[m].is_ascii_whitespace() {
                    m += 1;
                }
                if m < b.len() && b[m] == close_ch {
                    m += 1;
                    while m < b.len() && b[m].is_ascii_whitespace() {
                        m += 1;
                    }
                    if m + 2 <= b.len() && &b[m..m + 2] == b"??" {
                        if let Some((fv, _)) = parse_quoted_at(s, m + 2) {
                            push_unique_fo(findings, seen, classify_fail_open_pair(lineno, "C#", &ek, &fv));
                        }
                    }
                }
            }
        }
    }
    let mut gfrom = 0usize;
    while let Some(rel) = s[gfrom..].find("GetValue") {
        let pos = gfrom + rel + "GetValue".len();
        gfrom = pos;
        let b = s.as_bytes();
        let mut m = pos;
        if m < b.len() && b[m] == b'<' {
            while m < b.len() && b[m] != b'>' {
                m += 1;
            }
            if m < b.len() {
                m += 1;
            }
        }
        while m < b.len() && b[m].is_ascii_whitespace() {
            m += 1;
        }
        if m < b.len() && b[m] == b'(' {
            if let Some((ek, ak)) = parse_quoted_at(s, m + 1) {
                let mut c = ak;
                while c < b.len() && b[c].is_ascii_whitespace() {
                    c += 1;
                }
                if c < b.len() && b[c] == b',' {
                    if let Some((fv, _)) = parse_fallback_atom_at(s, c + 1) {
                        push_unique_fo(findings, seen, classify_fail_open_pair(lineno, "C#", &ek, &fv));
                    }
                }
            }
        }
    }
}

pub fn analyze_fail_open_defaults_all(src: &str, ext_or_name: &str) -> Vec<SastFinding> {
    let ext = ext_or_name
        .rsplit('.')
        .next()
        .unwrap_or(ext_or_name)
        .trim_start_matches('.')
        .to_ascii_lowercase();
    if ext == "py" || ext == "python" {
        return scan_python_fail_open(src);
    }
    let cleaned = clean_source_by_ext(src, &ext);
    let mut findings = Vec::new();
    let mut seen: HashSet<(usize, &'static str)> = HashSet::new();
    let mut go_env_vars: HashMap<String, String> = HashMap::new();
    for (idx, raw_ln) in cleaned.lines().enumerate() {
        let lineno = idx + 1;
        let s = raw_ln.trim();
        if s.is_empty() {
            continue;
        }
        match ext.as_str() {
            "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts" => scan_js_fail_open_line(lineno, s, &mut findings, &mut seen),
            "go" => {
                if s.starts_with("func ") {
                    go_env_vars.clear();
                }
                scan_go_fail_open_line(lineno, s, &mut go_env_vars, &mut findings, &mut seen);
            }
            "java" => scan_java_fail_open_line(lineno, s, &mut findings, &mut seen),
            "php" => scan_php_fail_open_line(lineno, s, &mut findings, &mut seen),
            "cs" => scan_cs_fail_open_line(lineno, s, &mut findings, &mut seen),
            _ => {}
        }
    }
    findings
}

fn is_js_const_lit(rhs: &str) -> bool {
    let t = rhs.trim();
    if t.is_empty() {
        return false;
    }
    if matches!(t, "true" | "false" | "null" | "\"\"" | "''" | "``")
        || t.bytes().all(|c| c.is_ascii_digit())
    {
        return true;
    }
    let b = t.as_bytes();
    if b.len() >= 2 && (b[0] == b'"' || b[0] == b'\'') && b[b.len() - 1] == b[0] {
        let inner = &t[1..t.len() - 1];
        return !inner.contains(b[0] as char)
            && !inner.contains('$')
            && !inner.contains('+')
            && !inner.contains('{');
    }
    if b.len() >= 2 && b[0] == b'`' && b[b.len() - 1] == b'`' {
        let inner = &t[1..t.len() - 1];
        return !inner.contains('`') && !inner.contains('$');
    }
    false
}

fn has_js_param_query_array(s: &str) -> bool {
    for tok in [".query(", ".execute(", ".Query(", ".Execute("] {
        let hb = s.as_bytes();
        let nb = tok.as_bytes();
        if hb.len() < nb.len() {
            continue;
        }
        for i in 0..=(hb.len() - nb.len()) {
            if hb[i..i + nb.len()].eq_ignore_ascii_case(nb) {
                let mut k = i + nb.len();
                while k < hb.len() && hb[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k < hb.len() && matches!(hb[k], b'\'' | b'"' | b'`') {
                    let q = hb[k];
                    k += 1;
                    let qs = k;
                    while k < hb.len() && hb[k] != q {
                        if hb[k] == b'\\' && k + 1 < hb.len() {
                            k += 2;
                            continue;
                        }
                        k += 1;
                    }
                    if k < hb.len() {
                        let sql_lit = &s[qs..k];
                        let has_ph = sql_lit.contains('?')
                            || sql_lit
                                .as_bytes()
                                .windows(2)
                                .any(|w| w[0] == b'$' && w[1].is_ascii_digit());
                        if has_ph && !sql_lit.contains('+') && !sql_lit.contains("${") {
                            let mut m = k + 1;
                            while m < hb.len() && hb[m].is_ascii_whitespace() {
                                m += 1;
                            }
                            if m < hb.len() && hb[m] == b',' {
                                m += 1;
                                while m < hb.len() && hb[m].is_ascii_whitespace() {
                                    m += 1;
                                }
                                if m < hb.len() && hb[m] == b'[' {
                                    return true;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    false
}

fn extract_call_ident_arg(s: &str, call_tok: &str, require_word_left: bool) -> Option<String> {
    let hb = s.as_bytes();
    let nb = call_tok.as_bytes();
    if hb.len() < nb.len() {
        return None;
    }
    for i in 0..=(hb.len() - nb.len()) {
        if &hb[i..i + nb.len()] == nb {
            if require_word_left && i > 0 && is_ident_cont(hb[i - 1]) {
                continue;
            }
            let mut k = i + nb.len();
            while k < hb.len() && hb[k].is_ascii_whitespace() {
                k += 1;
            }
            if k < hb.len() && hb[k] == b'(' {
                k += 1;
                while k < hb.len() && hb[k].is_ascii_whitespace() {
                    k += 1;
                }
                let vs = k;
                if vs < hb.len() && is_ident_start(hb[vs]) {
                    while k < hb.len() && is_ident_cont(hb[k]) {
                        k += 1;
                    }
                    let var_nm = &s[vs..k];
                    while k < hb.len() && hb[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if k < hb.len() && (hb[k] == b')' || hb[k] == b',') {
                        return Some(var_nm.to_string());
                    }
                }
            }
        }
    }
    None
}

fn is_js_func_decl(s: &str) -> bool {
    let mut rest = s;
    if let Some(r) = rest.strip_prefix("export ") {
        rest = r.trim_start();
    }
    if let Some(r) = rest.strip_prefix("async ") {
        rest = r.trim_start();
    }
    if let Some(r) = rest.strip_prefix("function ") {
        let rt = r.trim_start();
        return !rt.is_empty() && is_ident_start(rt.as_bytes()[0]);
    }
    false
}

fn parse_js_var_decls(s: &str) -> Vec<(&str, &str)> {
    let mut out = Vec::new();
    for kw in ["const ", "let ", "var "] {
        if let Some(rest) = s.strip_prefix(kw) {
            let rt = rest.trim_start();
            if rt.starts_with('{') {
                if let Some(close_b) = rt.find('}') {
                    let inner = &rt[1..close_b];
                    let after_b = rt[close_b + 1..].trim_start();
                    let eq_pos = after_b.find('=');
                    if let Some(ep) = eq_pos {
                        if ep + 1 < after_b.len() && after_b.as_bytes()[ep + 1] != b'=' {
                            let rhs = after_b[ep + 1..].trim().trim_end_matches(';').trim();
                            if !rhs.is_empty() {
                                for part in inner.split(',') {
                                    let vn = part.split(':').last().unwrap_or(part).split('=').next().unwrap_or("").trim();
                                    if !vn.is_empty() && vn.bytes().all(is_ident_cont) {
                                        out.push((vn, rhs));
                                    }
                                }
                                return out;
                            }
                        }
                    }
                }
            }
            let b = rt.as_bytes();
            if b.is_empty() || !is_ident_start(b[0]) {
                return out;
            }
            let mut k = 1usize;
            while k < b.len() && is_ident_cont(b[k]) {
                k += 1;
            }
            let vname = &rt[..k];
            let mut m = k;
            while m < b.len() && b[m].is_ascii_whitespace() {
                m += 1;
            }
            if m < b.len() && b[m] == b':' {
                m += 1;
                while m < b.len() && b[m] != b'=' {
                    m += 1;
                }
            }
            if m < b.len() && b[m] == b'=' && (m + 1 >= b.len() || b[m + 1] != b'=') {
                let rhs = rt[m + 1..].trim().trim_end_matches(';').trim();
                if !rhs.is_empty() {
                    out.push((vname, rhs));
                    return out;
                }
            }
        }
    }
    out
}

fn emit_sast(
    findings: &mut Vec<SastFinding>,
    seen: &mut HashSet<(usize, &'static str)>,
    lineno: usize,
    title: String,
    category: &'static str,
    severity: &'static str,
    cvss: f64,
    vector: &'static str,
    cwe: &'static str,
    owasp: &'static str,
    remediation: String,
) {
    if seen.insert((lineno, cwe)) {
        findings.push(SastFinding {
            lineno,
            title,
            category,
            severity,
            cvss,
            vector,
            cwe,
            owasp,
            remediation,
        });
    }
}

fn check_js_ts_sinks(
    lineno: usize,
    s: &str,
    const_vars: &HashSet<String>,
    srv_tainted: &HashSet<String>,
    dom_tainted: &HashSet<String>,
    sql_tainted: &HashSet<String>,
    safe_lines: &mut HashSet<usize>,
    findings: &mut Vec<SastFinding>,
    seen: &mut HashSet<(usize, &'static str)>,
) {
    for prop in [".innerHTML", ".outerHTML"] {
        if let Some(pos) = s.find(prop) {
            let tail = s[pos + prop.len()..].trim_start();
            let rhs_opt = tail
                .strip_prefix("+=")
                .or_else(|| tail.strip_prefix('='))
                .filter(|r| !r.starts_with('='))
                .map(|r| r.trim_start().trim_end_matches(';').trim());
            if let Some(rhs_var) = rhs_opt {
                if !rhs_var.is_empty() && rhs_var.bytes().all(is_ident_cont) {
                    if const_vars.contains(rhs_var) {
                        safe_lines.insert(lineno);
                    } else if dom_tainted.contains(rhs_var) {
                        emit_sast(
                            findings, seen, lineno,
                            "Potential DOM-Based XSS (JS Multi-Line Taint-Flow)".to_string(),
                            "Cross-Site Scripting (SAST)", "High", 7.4,
                            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                            "CWE-79", "A03:2021 - Injection",
                            "`textContent` yoki `DOMPurify.sanitize()` ishlating.".to_string(),
                        );
                    }
                }
            }
        }
    }
    for sq_obj in ["db.", "pool.", "client.", "conn.", "sequelize.", "knex."] {
        for sq_m in ["query", "execute", "raw"] {
            let pat = format!("{sq_obj}{sq_m}");
            if let Some(v) = extract_call_ident_arg(s, &pat, true) {
                if sql_tainted.contains(&v) {
                    emit_sast(
                        findings, seen, lineno,
                        "Potential SQL Injection (JS/Node Multi-Line Data-Flow)".to_string(),
                        "Injection (SAST)", "High", 8.6,
                        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L",
                        "CWE-89", "A03:2021 - Injection",
                        "Parametrlangan so'rovlar (`db.query('SELECT ... WHERE id = $1', [id])`) ishlating.".to_string(),
                    );
                }
            }
        }
    }
    for ex_fn in ["exec", "execSync"] {
        if let Some(v) = extract_call_ident_arg(s, ex_fn, true) {
            if srv_tainted.contains(&v) {
                emit_sast(
                    findings, seen, lineno,
                    "Potential OS Command Injection Sink (JS/Node Multi-Line Data-Flow)".to_string(),
                    "RCE / Command Injection (SAST)", "Critical", 9.8,
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    "CWE-78", "A03:2021 - Injection",
                    "`child_process.execFile` va qat'iy argumentlar massividan foydalaning.".to_string(),
                );
            }
        }
    }
    for ss_fn in ["axios.get", "axios.post", "axios.request", "fetch"] {
        if ss_fn == "fetch"
            && (contains_ci(s, "app.fetch(")
                || contains_ci(s, "router.fetch(")
                || contains_ci(s, "hono.fetch("))
        {
            continue;
        }
        if let Some(v) = extract_call_ident_arg(s, ss_fn, true) {
            if srv_tainted.contains(&v) {
                emit_sast(
                    findings, seen, lineno,
                    "Potential Server-Side Request Forgery (JS/Node Data-Flow)".to_string(),
                    "SSRF (SAST)", "High", 8.2,
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N",
                    "CWE-918", "A10:2021 - Server-Side Request Forgery",
                    "Chiquvchi domenlar uchun allowlist va ichki IP bloklovchi qo'llang.".to_string(),
                );
            }
        }
    }
}

pub fn analyze_js_ts_taint(src: &str) -> (Vec<SastFinding>, HashSet<usize>) {
    let raw_cleaned = clean_source_by_ext(src, "js");
    let ts_hint = if src.contains("</") || src.contains("/>") { "snippet.tsx" } else { "snippet.ts" };
    let cfg_sum = crate::rust_sast_ast_cfg_ssa::analyze_file_ast_cfg_ssa_with_path(
        &raw_cleaned,
        crate::rust_sast_lexer_engine::SourceLang::JsTs,
        ts_hint,
    );
    let cleaned = cfg_sum.normalized_source;
    let dom_kills = cfg_sum.dominator_kills;
    let mut findings = Vec::new();
    let mut safe_lines: HashSet<usize> = HashSet::new();
    let mut const_vars: HashSet<String> = HashSet::new();
    let mut srv_tainted: HashSet<String> = HashSet::new();
    let mut dom_tainted: HashSet<String> = HashSet::new();
    let mut sql_tainted: HashSet<String> = HashSet::new();
    let mut last_taint_ln: HashMap<String, usize> = HashMap::new();
    let mut seen: HashSet<(usize, &'static str)> = HashSet::new();

    let mut pending_ln = String::new();
    let mut pending_start = 0usize;
    let mut pending_end = 0usize;
    let mut process_stmt = |lineno: usize, end_ln: usize, s: &str| {
        if is_js_func_decl(s) {
            const_vars.clear();
            srv_tainted.clear();
            dom_tainted.clear();
            sql_tainted.clear();
            last_taint_ln.clear();
        }
        if !dom_kills.is_empty() {
            srv_tainted.retain(|v| !crate::rust_sast_ast_cfg_ssa::is_var_killed_by_dominator_guard(&dom_kills, v, lineno, last_taint_ln.get(v).copied().unwrap_or(0)));
            dom_tainted.retain(|v| !crate::rust_sast_ast_cfg_ssa::is_var_killed_by_dominator_guard(&dom_kills, v, lineno, last_taint_ln.get(v).copied().unwrap_or(0)));
            sql_tainted.retain(|v| !crate::rust_sast_ast_cfg_ssa::is_var_killed_by_dominator_guard(&dom_kills, v, lineno, last_taint_ln.get(v).copied().unwrap_or(0)));
        }
        scan_js_fail_open_line(lineno, s, &mut findings, &mut seen);
        if has_js_param_query_array(s) {
            for ln_i in lineno..=end_ln {
                safe_lines.insert(ln_i);
            }
        }
        for (vname, rhs) in parse_js_var_decls(s) {
            if is_js_const_lit(rhs) || has_dom_sanitizer(rhs) {
                const_vars.insert(vname.to_string());
                srv_tainted.remove(vname);
                dom_tainted.remove(vname);
                sql_tainted.remove(vname);
                continue;
            }
            const_vars.remove(vname);
            let uses_srv = [
                "req.query", "req.body", "req.params", "req.headers",
                "request.query", "request.body", "request.params", "ctx.query",
            ]
            .iter()
            .any(|p| contains_exact_ident(rhs, p, false))
                || srv_tainted.iter().any(|tv| contains_exact_ident(rhs, tv, false));
            let uses_dom = [
                "location.search", "location.hash", "location.href",
                "window.name", "URLSearchParams", "event.data",
            ]
            .iter()
            .any(|p| contains_exact_ident(rhs, p, false))
                || dom_tainted.iter().any(|tv| contains_exact_ident(rhs, tv, false));
            if uses_srv {
                srv_tainted.insert(vname.to_string());
                last_taint_ln.insert(vname.to_string(), lineno);
                if has_sql_keyword(rhs) && (rhs.contains('+') || rhs.contains("${")) {
                    sql_tainted.insert(vname.to_string());
                }
            }
            if uses_dom || uses_srv {
                dom_tainted.insert(vname.to_string());
                last_taint_ln.insert(vname.to_string(), lineno);
            }
        }
        check_js_ts_sinks(
            lineno, s, &const_vars, &srv_tainted, &dom_tainted, &sql_tainted,
            &mut safe_lines, &mut findings, &mut seen,
        );
    };

    for (idx, raw_ln) in cleaned.lines().enumerate() {
        let cur_ln = idx + 1;
        let t_ln = raw_ln.trim();
        if t_ln.is_empty() {
            continue;
        }
        if pending_ln.is_empty() {
            pending_start = cur_ln;
            pending_ln.push_str(t_ln);
        } else {
            pending_ln.push(' ');
            pending_ln.push_str(t_ln);
        }
        pending_end = cur_ln;
        let is_assign_cont = pending_ln.ends_with('=')
            && !pending_ln.ends_with("==")
            && !pending_ln.ends_with("!=")
            && !pending_ln.ends_with(">=")
            && !pending_ln.ends_with("<=");
        if is_assign_cont || pending_ln.ends_with('+') {
            continue;
        }
        let s_owned = std::mem::take(&mut pending_ln);
        process_stmt(pending_start, pending_end, s_owned.as_str());
    }
    if !pending_ln.is_empty() {
        let s_owned = std::mem::take(&mut pending_ln);
        process_stmt(pending_start, pending_end, s_owned.as_str());
    }
    (findings, safe_lines)
}

fn has_go_java_param_sql(s: &str) -> bool {
    if contains_ci(s, "preparestatement(") || contains_ci(s, "preparestatement (") {
        return true;
    }
    for tok in [".query(", ".queryrow(", ".exec("] {
        let hb = s.as_bytes();
        let nb = tok.as_bytes();
        if hb.len() < nb.len() {
            continue;
        }
        for i in 0..=(hb.len() - nb.len()) {
            if hb[i..i + nb.len()].eq_ignore_ascii_case(nb) {
                let mut k = i + nb.len();
                while k < hb.len() && hb[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k < hb.len() && (hb[k] == b'"' || hb[k] == b'`') {
                    let q = hb[k];
                    k += 1;
                    let qs = k;
                    while k < hb.len() && hb[k] != q {
                        if q == b'"' && hb[k] == b'\\' && k + 1 < hb.len() {
                            k += 2;
                            continue;
                        }
                        k += 1;
                    }
                    if k < hb.len() {
                        let sql_s = &s[qs..k];
                        let has_ph = sql_s.contains('?')
                            || sql_s.as_bytes().windows(2).any(|w| w[0] == b'$' && w[1].is_ascii_digit());
                        if has_ph && !sql_s.contains('+') && !sql_s.contains('%') {
                            let mut m = k + 1;
                            while m < hb.len() && hb[m].is_ascii_whitespace() {
                                m += 1;
                            }
                            if m < hb.len() && hb[m] == b',' {
                                return true;
                            }
                        }
                    }
                }
            }
        }
    }
    false
}

fn parse_go_or_java_assign(s: &str, is_go: bool) -> Option<(&str, &str)> {
    if is_go {
        let b = s.as_bytes();
        if b.is_empty() || !is_word_byte(b[0]) || b[0].is_ascii_digit() {
            return None;
        }
        let mut k = 1usize;
        while k < b.len() && is_word_byte(b[k]) {
            k += 1;
        }
        let vname = &s[..k];
        let tail = s[k..].trim_start();
        let rhs = tail
            .strip_prefix(":=")
            .or_else(|| tail.strip_prefix('=').filter(|r| !r.starts_with('=')))?
            .trim();
        if !rhs.is_empty() {
            return Some((vname, rhs));
        }
        return None;
    }
    let rest = s.strip_prefix("final ").map(str::trim_start).unwrap_or(s);
    for ty_kw in ["String ", "string ", "var ", "CharSequence ", "Object ", "StringBuilder "] {
        if let Some(after_ty) = rest.strip_prefix(ty_kw) {
            let rt = after_ty.trim_start();
            let b = rt.as_bytes();
            if b.is_empty() || !is_word_byte(b[0]) || b[0].is_ascii_digit() {
                return None;
            }
            let mut k = 1usize;
            while k < b.len() && is_word_byte(b[k]) {
                k += 1;
            }
            let vname = &rt[..k];
            let tail = rt[k..].trim_start();
            if let Some(rhs_raw) = tail.strip_prefix('=').filter(|r| !r.starts_with('=')) {
                let rhs = rhs_raw.trim().trim_end_matches(';').trim();
                if !rhs.is_empty() {
                    return Some((vname, rhs));
                }
            }
        }
    }
    None
}

fn extract_go_java_cmd_var(s: &str) -> Option<String> {
    if let Some(v) = extract_call_ident_arg(s, "Runtime.getRuntime().exec", false) {
        return Some(v);
    }
    if let Some(pos) = s.find("exec.Command(") {
        let mut k = pos + "exec.Command(".len();
        if let Some((sh_nm, ak)) = parse_quoted_at(s, k) {
            if matches!(sh_nm.as_str(), "sh" | "bash") {
                let b = s.as_bytes();
                k = ak;
                while k < b.len() && b[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k < b.len() && b[k] == b',' {
                    if let Some((flag_s, af)) = parse_quoted_at(s, k + 1) {
                        if flag_s == "-c" {
                            k = af;
                            while k < b.len() && b[k].is_ascii_whitespace() {
                                k += 1;
                            }
                            if k < b.len() && b[k] == b',' {
                                k += 1;
                                while k < b.len() && b[k].is_ascii_whitespace() {
                                    k += 1;
                                }
                                let vs = k;
                                while k < b.len() && is_word_byte(b[k]) {
                                    k += 1;
                                }
                                if k > vs {
                                    let var_nm = &s[vs..k];
                                    while k < b.len() && b[k].is_ascii_whitespace() {
                                        k += 1;
                                    }
                                    if k < b.len() && b[k] == b')' {
                                        return Some(var_nm.to_string());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

pub fn analyze_go_java_taint(src: &str, is_go: bool) -> (Vec<SastFinding>, HashSet<usize>) {
    let raw_cleaned = clean_source_by_ext(src, if is_go { "go" } else { "java" });
    let cfg_sum = crate::rust_sast_ast_cfg_ssa::analyze_file_ast_cfg_ssa(
        &raw_cleaned,
        if is_go { SourceLang::Go } else { SourceLang::Java },
    );
    let cleaned = cfg_sum.normalized_source;
    let dom_kills = cfg_sum.dominator_kills;
    let mut findings = Vec::new();
    let mut safe_lines: HashSet<usize> = HashSet::new();
    let mut tainted: HashSet<String> = HashSet::new();
    let mut sql_tainted: HashSet<String> = HashSet::new();
    let mut last_taint_ln: HashMap<String, usize> = HashMap::new();
    let mut seen: HashSet<(usize, &'static str)> = HashSet::new();
    let mut go_env_vars: HashMap<String, String> = HashMap::new();
    let lang_lbl = if is_go { "Go" } else { "Java" };

    for (idx, raw_ln) in cleaned.lines().enumerate() {
        let lineno = idx + 1;
        let s = raw_ln.trim();
        if s.is_empty() {
            continue;
        }
        let is_java_meth = !is_go
            && (s.starts_with("public ") || s.starts_with("private ") || s.starts_with("protected "))
            && s.contains('(');
        if (is_go && s.starts_with("func ")) || is_java_meth {
            tainted.clear();
            sql_tainted.clear();
            last_taint_ln.clear();
        }
        if !dom_kills.is_empty() {
            tainted.retain(|v| !crate::rust_sast_ast_cfg_ssa::is_var_killed_by_dominator_guard(&dom_kills, v, lineno, last_taint_ln.get(v).copied().unwrap_or(0)));
            sql_tainted.retain(|v| !crate::rust_sast_ast_cfg_ssa::is_var_killed_by_dominator_guard(&dom_kills, v, lineno, last_taint_ln.get(v).copied().unwrap_or(0)));
        }
        if is_go {
            scan_go_fail_open_line(lineno, s, &mut go_env_vars, &mut findings, &mut seen);
        } else {
            scan_java_fail_open_line(lineno, s, &mut findings, &mut seen);
        }
        if has_go_java_param_sql(s) {
            safe_lines.insert(lineno);
        }
        if let Some((vname, rhs)) = parse_go_or_java_assign(s, is_go) {
            let has_ext = [
                "r.URL.Query().Get(", "r.FormValue(", "r.PathValue(",
                "req.URL.Query().Get(", "req.FormValue(", "req.PathValue(",
                "c.Query(", "c.Param(", "c.PostForm(",
                "ctx.Query(", "ctx.Param(", "ctx.PostForm(",
                "request.getParameter(", "request.getHeader(",
                "req.getParameter(", "req.getHeader(",
            ]
            .iter()
            .any(|p| rhs.contains(p))
                || tainted.iter().any(|tv| contains_exact_ident(rhs, tv, false));
            if has_ext {
                tainted.insert(vname.to_string());
                last_taint_ln.insert(vname.to_string(), lineno);
                if has_sql_keyword(rhs)
                    && (rhs.contains('+') || rhs.contains("fmt.Sprintf") || rhs.contains("String.format"))
                {
                    sql_tainted.insert(vname.to_string());
                }
            } else {
                tainted.remove(vname);
                sql_tainted.remove(vname);
            }
        }
        for sq_fn in ["Query", "QueryRow", "Exec", "executeQuery", "executeUpdate", "execute"] {
            let mut hit_sq = false;
            if let Some(v) = extract_call_ident_arg(s, sq_fn, true) {
                if sql_tainted.contains(&v) {
                    hit_sq = true;
                }
            }
            if !hit_sq && !safe_lines.contains(&lineno) {
                if let Some(op) = find_word_call_open_paren(s, 0, sq_fn, false) {
                    let arg_s = s.get(op + 1..).unwrap_or("");
                    if has_sql_keyword(arg_s)
                        && (arg_s.contains('+')
                            || arg_s.contains("fmt.Sprintf")
                            || arg_s.contains("String.format"))
                        && tainted.iter().any(|tv| contains_exact_ident(arg_s, tv, false))
                    {
                        hit_sq = true;
                    }
                }
            }
            if hit_sq {
                emit_sast(
                    &mut findings, &mut seen, lineno,
                    format!("Potential SQL Injection ({lang_lbl} Multi-Line Data-Flow)"),
                    "Injection (SAST)", "High", 8.6,
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L",
                    "CWE-89", "A03:2021 - Injection",
                    "`PreparedStatement` (`?`) yoki Go `$1` parametrlangan so'rov ishlating.".to_string(),
                );
            }
        }
        if let Some(cmd_v) = extract_go_java_cmd_var(s) {
            if tainted.contains(&cmd_v) {
                emit_sast(
                    &mut findings, &mut seen, lineno,
                    format!("Potential OS Command Injection ({lang_lbl} Multi-Line Data-Flow)"),
                    "RCE / Command Injection (SAST)", "Critical", 9.8,
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    "CWE-78", "A03:2021 - Injection",
                    "`sh -c` va `Runtime.exec(String)` o'rniga qat'iy argumentlar massivini uzating.".to_string(),
                );
            }
        }
    }
    (findings, safe_lines)
}

fn is_php_or_cs_func_decl(s: &str, is_php: bool) -> bool {
    let mut rest = s;
    loop {
        let mut advanced = false;
        for kw in ["public ", "private ", "protected ", "internal ", "static ", "async "] {
            if let Some(r) = rest.strip_prefix(kw) {
                rest = r.trim_start();
                advanced = true;
            }
        }
        if !advanced {
            break;
        }
    }
    if rest.starts_with("function ") {
        return true;
    }
    if !is_php && rest.len() < s.len() && rest.contains('(') && !rest.contains('=') {
        return true;
    }
    false
}

fn extract_php_sql_sink_var(s: &str) -> Option<String> {
    for fn_nm in ["->query", "mysqli_query", "pg_query", "DB::select", "DB::statement"] {
        if let Some(pos) = s.find(fn_nm) {
            if !fn_nm.starts_with("->") && pos > 0 && is_word_byte(s.as_bytes()[pos - 1]) {
                continue;
            }
            let b = s.as_bytes();
            let mut k = pos + fn_nm.len();
            while k < b.len() && b[k].is_ascii_whitespace() {
                k += 1;
            }
            if k < b.len() && b[k] == b'(' {
                k += 1;
                while k < b.len() && b[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k < b.len() && b[k] == b'$' {
                    let vs = k;
                    k += 1;
                    while k < b.len() && is_word_byte(b[k]) {
                        k += 1;
                    }
                    let v1 = &s[vs..k];
                    while k < b.len() && b[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if k < b.len() && b[k] == b',' {
                        let mut m = k + 1;
                        while m < b.len() && b[m].is_ascii_whitespace() {
                            m += 1;
                        }
                        if m < b.len() && b[m] == b'$' {
                            let vs2 = m;
                            m += 1;
                            while m < b.len() && is_word_byte(b[m]) {
                                m += 1;
                            }
                            let v2 = &s[vs2..m];
                            while m < b.len() && b[m].is_ascii_whitespace() {
                                m += 1;
                            }
                            if m < b.len() && (b[m] == b')' || b[m] == b',') {
                                return Some(v2.to_string());
                            }
                        }
                        return Some(v1.to_string());
                    }
                    if k < b.len() && b[k] == b')' {
                        return Some(v1.to_string());
                    }
                }
            }
        }
    }
    None
}

fn extract_php_cmd_sink_var(s: &str) -> Option<String> {
    for fn_nm in ["system", "passthru", "proc_open", "popen", "exec", "shell_exec"] {
        let hb = s.as_bytes();
        let nb = fn_nm.as_bytes();
        if hb.len() < nb.len() {
            continue;
        }
        for i in 0..=(hb.len() - nb.len()) {
            if &hb[i..i + nb.len()] == nb {
                if i > 0 && (is_word_byte(hb[i - 1]) || hb[i - 1] == b'$' || hb[i - 1] == b'>') {
                    continue;
                }
                let mut k = i + nb.len();
                while k < hb.len() && hb[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k < hb.len() && hb[k] == b'(' {
                    k += 1;
                    while k < hb.len() && hb[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if k < hb.len() && hb[k] == b'$' {
                        let vs = k;
                        k += 1;
                        while k < hb.len() && is_word_byte(hb[k]) {
                            k += 1;
                        }
                        let v1 = &s[vs..k];
                        while k < hb.len() && hb[k].is_ascii_whitespace() {
                            k += 1;
                        }
                        if k < hb.len() && (hb[k] == b')' || hb[k] == b',') {
                            return Some(v1.to_string());
                        }
                    }
                }
            }
        }
    }
    None
}

fn extract_cs_attr_params(s: &str, tainted: &mut HashSet<String>) {
    for attr in ["[FromQuery]", "[FromBody]", "[FromRoute]", "[FromHeader]"] {
        let mut from = 0usize;
        while let Some(rel) = s[from..].find(attr) {
            let pos = from + rel + attr.len();
            from = pos;
            let tail = s[pos..].trim_start();
            if let Some(after_ty) = tail.strip_prefix("string ") {
                let rt = after_ty.trim_start();
                let b = rt.as_bytes();
                let mut k = 0usize;
                while k < b.len() && is_word_byte(b[k]) {
                    k += 1;
                }
                if k > 0 && !b[0].is_ascii_digit() {
                    tainted.insert(rt[..k].to_string());
                }
            }
        }
    }
}

fn extract_cs_cmd_sink_var(s: &str) -> Option<String> {
    if let Some(pos) = s.find("Process.Start") {
        let b = s.as_bytes();
        let mut k = pos + "Process.Start".len();
        while k < b.len() && b[k].is_ascii_whitespace() {
            k += 1;
        }
        if k < b.len() && b[k] == b'(' {
            k += 1;
            if let Some((sh_nm, ak)) = parse_quoted_at(s, k) {
                if matches!(sh_nm.as_str(), "cmd" | "cmd.exe" | "/bin/sh") {
                    k = ak;
                    while k < b.len() && b[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if k < b.len() && b[k] == b',' {
                        k += 1;
                    }
                }
            }
            while k < b.len() && b[k].is_ascii_whitespace() {
                k += 1;
            }
            let vs = k;
            while k < b.len() && is_word_byte(b[k]) {
                k += 1;
            }
            if k > vs && !b[vs].is_ascii_digit() {
                let var_nm = &s[vs..k];
                while k < b.len() && b[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k < b.len() && (b[k] == b')' || b[k] == b',') {
                    return Some(var_nm.to_string());
                }
            }
        }
    }
    None
}

fn process_php_taint_line(
    lineno: usize,
    s: &str,
    tainted: &mut HashSet<String>,
    sql_tainted: &mut HashSet<String>,
    safe_lines: &mut HashSet<usize>,
    findings: &mut Vec<SastFinding>,
    seen: &mut HashSet<(usize, &'static str)>,
) {
    scan_php_fail_open_line(lineno, s, findings, seen);
    if ["->prepare(", "->prepare (", "bindparam(", "bindvalue(", "htmlspecialchars(", "escapeshellarg("]
        .iter()
        .any(|p| contains_ci(s, p))
    {
        safe_lines.insert(lineno);
    }
    if (s.starts_with("if ") || s.starts_with("if("))
        && (contains_ci(s, "strpos(") || contains_ci(s, "str_starts_with("))
        && (s.contains("!== 0") || s.contains("!= 0") || s.contains("!str_starts_with"))
    {
        let guarded_now: Vec<String> = tainted
            .iter()
            .filter(|tv| contains_exact_ident(s, tv, true))
            .cloned()
            .collect();
        for gv in guarded_now {
            tainted.remove(&gv);
        }
    }
    if s.starts_with('$') && s.ends_with(';') {
        let b = s.as_bytes();
        let mut k = 1usize;
        while k < b.len() && is_word_byte(b[k]) {
            k += 1;
        }
        if k > 1 {
            let vname = &s[..k];
            let tail = s[k..].trim_start();
            if let Some(rhs_raw) = tail.strip_prefix('=').filter(|r| !r.starts_with('=')) {
                let rhs = rhs_raw.trim().trim_end_matches(';').trim();
                if rhs.starts_with("(int)")
                    || ["intval", "floatval"]
                        .iter()
                        .any(|fn_s| contains_word_ci(rhs, fn_s))
                {
                    tainted.remove(vname);
                    sql_tainted.remove(vname);
                } else if ["basename", "escapeshellarg"]
                    .iter()
                    .any(|fn_s| contains_word_ci(rhs, fn_s))
                {
                    tainted.remove(vname);
                } else {
                    let has_ext = [
                        "$_GET[", "$_POST[", "$_REQUEST[", "$_COOKIE[", "$_SERVER[",
                        "$request->input(", "$request->query(", "$request->post(",
                        "$request->get(", "Request::input(",
                    ]
                    .iter()
                    .any(|p| rhs.contains(p))
                        || tainted.iter().any(|tv| contains_exact_ident(rhs, tv, true));
                    if has_ext {
                        tainted.insert(vname.to_string());
                        if has_sql_keyword(rhs) && (rhs.contains('.') || rhs.contains('"')) {
                            sql_tainted.insert(vname.to_string());
                        }
                    }
                }
            }
        }
    }
    if let Some(sq_v) = extract_php_sql_sink_var(s) {
        if sql_tainted.contains(&sq_v) {
            emit_sast(
                findings, seen, lineno,
                "Potential SQL Injection (PHP Multi-Line Data-Flow)".to_string(),
                "Injection (SAST)", "High", 8.6,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L",
                "CWE-89", "A03:2021 - Injection",
                "PDO `$pdo->prepare('SELECT ... WHERE id = :id')` va `bindValue()` ishlating.".to_string(),
            );
        }
    }
    if let Some(cmd_v) = extract_php_cmd_sink_var(s) {
        if tainted.contains(&cmd_v) {
            emit_sast(
                findings, seen, lineno,
                "Potential OS Command Injection (PHP Multi-Line Data-Flow)".to_string(),
                "RCE / Command Injection (SAST)", "Critical", 9.8,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "CWE-78", "A03:2021 - Injection",
                "`escapeshellarg()` yoki Symfony Process massiv argumentlaridan foydalaning.".to_string(),
            );
        }
    }
    if !contains_ci(s, "basename(") && !contains_ci(s, "realpath(") {
        for lfi_fn in ["file_get_contents", "readfile", "fopen", "include", "require", "include_once", "require_once"] {
            if let Some(op) = find_word_call_open_paren(s, 0, lfi_fn, false) {
                let arg_s = s.get(op + 1..).unwrap_or("");
                if tainted.iter().any(|tv| contains_exact_ident(arg_s, tv, true)) {
                    emit_sast(
                        findings, seen, lineno,
                        "Potential Local File Inclusion / Path Traversal (PHP Multi-Line Data-Flow)".to_string(),
                        "LFI / Path Traversal (SAST)", "High", 7.8,
                        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                        "CWE-22", "A01:2021 - Broken Access Control",
                        "`basename()` va `realpath()` orqali bazaviy katalog chegarasini tekshiring.".to_string(),
                    );
                }
            }
        }
    }
}

fn process_cs_taint_line(
    lineno: usize,
    s: &str,
    tainted: &mut HashSet<String>,
    sql_tainted: &mut HashSet<String>,
    safe_lines: &mut HashSet<usize>,
    findings: &mut Vec<SastFinding>,
    seen: &mut HashSet<(usize, &'static str)>,
) {
    scan_cs_fail_open_line(lineno, s, findings, seen);
    if [
        "parameters.add(", "parameters.addwithvalue(",
        "new sqlparameter(", "fromsqlinterpolated(",
    ]
    .iter()
    .any(|p| contains_ci(s, p))
    {
        safe_lines.insert(lineno);
    }
    extract_cs_attr_params(s, tainted);
    let s_decl = s.strip_prefix("using ").map(str::trim_start).unwrap_or(s);
    for ty_kw in ["string ", "var "] {
        if let Some(after_ty) = s_decl.strip_prefix(ty_kw) {
            let rt = after_ty.trim_start();
            let b = rt.as_bytes();
            let mut k = 0usize;
            while k < b.len() && is_word_byte(b[k]) {
                k += 1;
            }
            if k > 0 && !b[0].is_ascii_digit() {
                let vname = &rt[..k];
                let tail = rt[k..].trim_start();
                if let Some(rhs_raw) = tail.strip_prefix('=').filter(|r| !r.starts_with('=')) {
                    let rhs = rhs_raw.trim().trim_end_matches(';').trim();
                    let has_ext = [
                        "Request.Query[", "Request.Form[", "Request.Headers[",
                        "Request.RouteValues[", "HttpContext.Request.",
                        "req.Query[", "req.Form[", "req.Headers[",
                        "request.Query[", "request.Form[",
                    ]
                    .iter()
                    .any(|p| rhs.contains(p))
                        || tainted.iter().any(|tv| contains_exact_ident(rhs, tv, false));
                    if has_ext {
                        tainted.insert(vname.to_string());
                        if has_sql_keyword(rhs)
                            && (rhs.contains('+')
                                || rhs.contains("$\"")
                                || rhs.contains("$@\"")
                                || rhs.contains("@$\"")
                                || rhs.contains("string.Format"))
                        {
                            sql_tainted.insert(vname.to_string());
                        }
                    }
                }
            }
        }
    }
    for sq_fn in ["new SqlCommand", "ExecuteSqlRawAsync", "ExecuteSqlRaw", "QueryAsync"] {
        let mut hit_sq = false;
        if let Some(v) = extract_call_ident_arg(s, sq_fn, true) {
            if sql_tainted.contains(&v) {
                hit_sq = true;
            }
        }
        if !hit_sq && !safe_lines.contains(&lineno) {
            if let Some(op) = find_word_call_open_paren(s, 0, sq_fn, false) {
                let arg_s = s.get(op + 1..).unwrap_or("");
                if has_sql_keyword(arg_s)
                    && (arg_s.contains('+')
                        || arg_s.contains("$\"")
                        || arg_s.contains("string.Format"))
                    && tainted.iter().any(|tv| contains_exact_ident(arg_s, tv, false))
                {
                    hit_sq = true;
                }
            }
        }
        if hit_sq {
            emit_sast(
                findings, seen, lineno,
                "Potential SQL Injection (C#/.NET Multi-Line Data-Flow)".to_string(),
                "Injection (SAST)", "High", 8.6,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L",
                "CWE-89", "A03:2021 - Injection",
                "`SqlCommand` bilan `@param` (`Parameters.AddWithValue`) yoki `FromSqlInterpolated` ishlating.".to_string(),
            );
        }
    }
    if let Some(cmd_v) = extract_cs_cmd_sink_var(s) {
        if tainted.contains(&cmd_v) {
            emit_sast(
                findings, seen, lineno,
                "Potential OS Command Injection (C#/.NET Multi-Line Data-Flow)".to_string(),
                "RCE / Command Injection (SAST)", "Critical", 9.8,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "CWE-78", "A03:2021 - Injection",
                "`ProcessStartInfo.ArgumentList` va `UseShellExecute = false` ishlating.".to_string(),
            );
        }
    }
}

pub fn analyze_php_cs_taint(src: &str, is_php: bool) -> (Vec<SastFinding>, HashSet<usize>) {
    let raw_cleaned = clean_source_by_ext(src, if is_php { "php" } else { "cs" });
    let cfg_sum = crate::rust_sast_ast_cfg_ssa::analyze_file_ast_cfg_ssa(
        &raw_cleaned,
        if is_php { SourceLang::Php } else { SourceLang::CSharp },
    );
    let cleaned = cfg_sum.normalized_source;
    let dom_kills = cfg_sum.dominator_kills;
    let mut findings = Vec::new();
    let mut safe_lines: HashSet<usize> = HashSet::new();
    let mut tainted: HashSet<String> = HashSet::new();
    let mut sql_tainted: HashSet<String> = HashSet::new();
    let mut seen: HashSet<(usize, &'static str)> = HashSet::new();

    for (idx, raw_ln) in cleaned.lines().enumerate() {
        let lineno = idx + 1;
        let s = raw_ln.trim();
        if s.is_empty() {
            continue;
        }
        if is_php_or_cs_func_decl(s, is_php) {
            tainted.clear();
            sql_tainted.clear();
        }
        if !dom_kills.is_empty() {
            tainted.retain(|v| !crate::rust_sast_ast_cfg_ssa::is_var_killed_by_dominator_guard(&dom_kills, v, lineno, 0));
            sql_tainted.retain(|v| !crate::rust_sast_ast_cfg_ssa::is_var_killed_by_dominator_guard(&dom_kills, v, lineno, 0));
        }
        if is_php {
            process_php_taint_line(lineno, s, &mut tainted, &mut sql_tainted, &mut safe_lines, &mut findings, &mut seen);
        } else {
            process_cs_taint_line(lineno, s, &mut tainted, &mut sql_tainted, &mut safe_lines, &mut findings, &mut seen);
        }
    }
    (findings, safe_lines)
}

fn is_secret_timing_ident(op: &str) -> bool {
    const SUFFIXES: &[&str] = &[
        "expected_sig", "sig_hex", "signature", "hmac", "hmac_digest",
        "hmac_hex", "hmac_sig", "mac_digest", "webhook_secret", "api_secret",
        "api_key", "secret_token", "csrf_token", "verify_token", "digest_hex",
    ];
    let low = op.trim().to_ascii_lowercase();
    if low.is_empty() {
        return false;
    }
    for suf in SUFFIXES {
        if low == *suf {
            return true;
        }
        if low.len() > suf.len() && low.ends_with(suf) {
            let prev = low.as_bytes()[low.len() - suf.len() - 1];
            if matches!(prev, b'.' | b'_' | b'$') {
                return true;
            }
        }
    }
    false
}

fn is_benign_compare_operand(op: &str) -> bool {
    let t = op.trim();
    matches!(
        t,
        "None" | "null" | "nil" | "undefined" | "false" | "true" | "False" | "True"
            | "0" | "-1" | "\"\"" | "''" | "``" | "[]" | "{}" | "len" | "length"
    ) || t.starts_with("len(")
}

fn collect_eq_and_equals_pairs(s: &str) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    let b = s.as_bytes();
    let mut i = 0usize;
    while i + 1 < b.len() {
        let op_len = if i + 3 <= b.len() && (&b[i..i + 3] == b"===" || &b[i..i + 3] == b"!==") {
            3usize
        } else if &b[i..i + 2] == b"==" || &b[i..i + 2] == b"!=" {
            if i > 0 && matches!(b[i - 1], b'<' | b'>' | b'=' | b'!') {
                i += 1;
                continue;
            }
            2usize
        } else {
            0usize
        };
        if op_len > 0 {
            let mut le = i;
            while le > 0 && b[le - 1].is_ascii_whitespace() {
                le -= 1;
            }
            let mut ls = le;
            while ls > 0 && (is_ident_cont(b[ls - 1]) || b[ls - 1] == b'.') {
                ls -= 1;
            }
            let mut rs = i + op_len;
            while rs < b.len() && b[rs].is_ascii_whitespace() {
                rs += 1;
            }
            let mut re = rs;
            while re < b.len() && (is_ident_cont(b[re]) || matches!(b[re], b'.' | b'"' | b'\'' | b'-')) {
                re += 1;
            }
            if le > ls && re > rs {
                pairs.push((s[ls..le].to_string(), s[rs..re].to_string()));
            }
            i += op_len;
            continue;
        }
        i += 1;
    }
    for eq_m in [".equals(", ".Equals("] {
        let mut from = 0usize;
        while let Some(rel) = s[from..].find(eq_m) {
            let pos = from + rel;
            from = pos + eq_m.len();
            let mut ls = pos;
            while ls > 0 && (is_ident_cont(b[ls - 1]) || b[ls - 1] == b'.') {
                ls -= 1;
            }
            let mut rs = pos + eq_m.len();
            while rs < b.len() && b[rs].is_ascii_whitespace() {
                rs += 1;
            }
            let mut re = rs;
            while re < b.len() && (is_ident_cont(b[re]) || b[re] == b'.') {
                re += 1;
            }
            if pos > ls && re > rs {
                pairs.push((s[ls..pos].to_string(), s[rs..re].to_string()));
            }
        }
    }
    pairs
}

fn has_jwt_sig_bypass(s: &str) -> bool {
    if s.contains("parseClaimsJwt(") || s.contains("InsecureIgnoreSignature") {
        return true;
    }
    if let Some(pos) = s.find("verify_signature") {
        let tail = s[pos + "verify_signature".len()..]
            .trim_start_matches(|c: char| c == '"' || c == '\'' || c.is_ascii_whitespace());
        if let Some(after_c) = tail.strip_prefix(':') {
            let val = after_c.trim_start();
            if val.starts_with("False") || val.starts_with("false") {
                return true;
            }
        }
    }
    if let Some(pos) = s.find("jwt.decode(") {
        let sub = &s[pos + "jwt.decode(".len()..];
        let win = sub.split(')').next().unwrap_or(sub);
        if let Some(vp) = win.find("verify") {
            let after_v = win[vp + "verify".len()..].trim_start();
            if let Some(after_eq) = after_v.strip_prefix('=').filter(|r| !r.starts_with('=')) {
                if after_eq.trim_start().starts_with("False") {
                    return true;
                }
            }
        }
    }
    if let Some(pos) = s.find("algorithms") {
        let tail = s[pos + "algorithms".len()..].trim_start();
        if let Some(after_op) = tail.strip_prefix('=').or_else(|| tail.strip_prefix(':')) {
            let arr = after_op.trim_start();
            if let Some(inside) = arr.strip_prefix('[').and_then(|x| x.split(']').next()) {
                if inside.contains("\"none\"") || inside.contains("'none'") {
                    return true;
                }
            }
        }
    }
    false
}

fn has_aes_ecb_mode(s: &str) -> bool {
    if [
        "aes.mode_ecb", "modes.ecb(", "modes.ecb (",
        "aes-128-ecb", "aes-192-ecb", "aes-256-ecb",
    ]
    .iter()
    .any(|p| contains_ci(s, p))
    {
        return true;
    }
    let low = s.to_ascii_lowercase();
    if let Some(pos) = low.find("cipher.getinstance(") {
        let tail = low[pos + "cipher.getinstance(".len()..].trim_start();
        if tail.starts_with("\"aes/ecb") || tail.starts_with("'aes/ecb") {
            return true;
        }
    }
    false
}

pub fn analyze_sharp_edges(filename: &str, src: &str) -> Vec<SastFinding> {
    if src.is_empty() {
        return Vec::new();
    }
    let cleaned = clean_source_by_ext(src, filename);
    let has_path_guard = ["commonpath", "abspath", "resolve()", "getCanonicalPath", "Clean("]
        .iter()
        .any(|g| cleaned.contains(g));
    let mut findings = Vec::new();
    let mut seen: HashSet<(usize, &'static str)> = HashSet::new();

    for (i, raw_ln) in cleaned.lines().enumerate() {
        let idx = i + 1;
        let s = raw_ln.trim();
        if s.is_empty() {
            continue;
        }
        let has_safe_ct = [
            "compare_digest", "timingSafeEqual", "ConstantTimeCompare",
            "MessageDigest.isEqual", "hash_equals", "FixedTimeEquals", "secure_compare",
        ]
        .iter()
        .any(|fn_s| s.contains(fn_s));
        if !has_safe_ct {
            for (lhs, rhs) in collect_eq_and_equals_pairs(s) {
                if is_benign_compare_operand(&lhs) || is_benign_compare_operand(&rhs) {
                    continue;
                }
                if is_secret_timing_ident(&lhs) || is_secret_timing_ident(&rhs) {
                    emit_sast(
                        &mut findings, &mut seen, idx,
                        "Non-Constant-Time Cryptographic Signature / Secret Comparison (Timing Side-Channel)".to_string(),
                        "Cryptographic & API Sharp-Edges (SAST)", "High", 7.4,
                        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
                        "CWE-208", "A02:2021 - Cryptographic Failures",
                        concat!(
                            "Standart `==` / `.equals()` o'rniga `hmac.compare_digest`, `crypto.timingSafeEqual`, ",
                            "`subtle.ConstantTimeCompare` yoki `hash_equals` ishlating."
                        ).to_string(),
                    );
                    break;
                }
            }
        }
        if has_jwt_sig_bypass(s) {
            emit_sast(
                &mut findings, &mut seen, idx,
                "JWT Signature Verification Disabled or 'alg: none' Accepted".to_string(),
                "Cryptographic & API Sharp-Edges (SAST)", "Critical", 9.1,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                "CWE-347", "A02:2021 - Cryptographic Failures",
                concat!(
                    "JWT imzosini har doim qat'iy algoritm ro'yxati (`RS256`/`ES256`/`HS256`) ",
                    "bilan tekshiring va `verify_signature: True` saqlang."
                ).to_string(),
            );
        }
        if has_aes_ecb_mode(s) {
            emit_sast(
                &mut findings, &mut seen, idx,
                "Deterministic Block Cipher Mode (AES-ECB) Used in Cryptography".to_string(),
                "Cryptographic & API Sharp-Edges (SAST)", "Medium", 5.9,
                "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
                "CWE-327", "A02:2021 - Cryptographic Failures",
                "`AES-ECB` rejimidan voz keching va autentifikatsiyalangan `AES-256-GCM` yoki `ChaCha20-Poly1305` AEAD rejimini qo'llang.".to_string(),
            );
        }
        if s.contains(".extractall(") && !s.contains("filter=") && !has_path_guard {
            emit_sast(
                &mut findings, &mut seen, idx,
                "Unvalidated Archive Extraction (ZipSlip / TarSlip Path Traversal)".to_string(),
                "Cryptographic & API Sharp-Edges (SAST)", "High", 8.1,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
                "CWE-22", "A01:2021 - Broken Access Control",
                "`tar.extractall(..., filter='data')` ishlating va har bir arxiv fayl yo'lini `os.path.commonpath` orqali tekshiring.".to_string(),
            );
        }
    }
    findings
}

fn extract_state_changing_route(s: &str) -> Option<String> {
    const PY_JS_GO_PREFIXES: &[&str] = &[
        "@app.post(", "@app.put(", "@app.delete(", "@app.patch(",
        "@router.post(", "@router.put(", "@router.delete(", "@router.patch(",
        "@bp.post(", "@bp.put(", "@bp.delete(", "@bp.patch(",
        "app.post(", "app.put(", "app.delete(", "app.patch(",
        "router.post(", "router.put(", "router.delete(", "router.patch(",
        "r.POST(", "r.PUT(", "r.DELETE(", "r.PATCH(",
        "router.POST(", "router.PUT(", "router.DELETE(", "router.PATCH(",
        "g.POST(", "g.PUT(", "g.DELETE(", "g.PATCH(",
        "e.POST(", "e.PUT(", "e.DELETE(", "e.PATCH(",
        "mux.POST(", "mux.PUT(", "mux.DELETE(", "mux.PATCH(",
        "Route::post(", "Route::put(", "Route::delete(", "Route::patch(",
        "[HttpPost(", "[HttpPut(", "[HttpDelete(", "[HttpPatch(",
    ];
    for pfx in PY_JS_GO_PREFIXES {
        if let Some(pos) = s.find(pfx) {
            if !pfx.starts_with('@') && !pfx.starts_with('[') && pos > 0 && is_word_byte(s.as_bytes()[pos - 1]) {
                continue;
            }
            if let Some((route_s, _)) = parse_quoted_at(s, pos + pfx.len()) {
                if !route_s.is_empty() {
                    return Some(route_s);
                }
            }
        }
    }
    for sp_pfx in ["@PostMapping(", "@PutMapping(", "@DeleteMapping(", "@PatchMapping("] {
        if let Some(pos) = s.find(sp_pfx) {
            let tail = s[pos + sp_pfx.len()..].trim_start();
            let after_val = if let Some(av) = tail.strip_prefix("value") {
                av.trim_start().strip_prefix('=').unwrap_or(av).trim_start()
            } else {
                tail
            };
            if let Some((route_s, _)) = parse_quoted_at(after_val, 0) {
                if !route_s.is_empty() {
                    return Some(route_s);
                }
            }
        }
    }
    None
}

fn route_has_segment(route: &str, segs: &[&str]) -> bool {
    let clean = route.split('?').next().unwrap_or(route);
    for part in clean.split('/') {
        let p = part.trim();
        if !p.is_empty() && segs.iter().any(|sg| p.eq_ignore_ascii_case(sg)) {
            return true;
        }
    }
    false
}

fn has_route_auth_guard(win: &str) -> bool {
    if [
        "depends(", "depends (", "security(", "security (",
        "login_required", "jwt_required", "permission_required", "require_auth",
        "authmiddleware", "authenticate", "useguards", "authguard",
        "preauthorize", "secured", "rolesallowed", "[authorize",
        "authrequired", "requireadmin",
    ]
    .iter()
    .any(|g| contains_ci(win, g))
    {
        return true;
    }
    let low = win.to_ascii_lowercase();
    if let Some(pos) = low.find("middleware(") {
        let inside = low[pos + "middleware(".len()..].split(')').next().unwrap_or("");
        if inside.contains("auth") || inside.contains("sanctum") || inside.contains("admin") {
            return true;
        }
    }
    false
}

fn has_global_router_auth_use(low_src: &str) -> bool {
    for pfx in ["router.use(", "app.use("] {
        let mut from = 0usize;
        while let Some(rel) = low_src[from..].find(pfx) {
            let pos = from + rel + pfx.len();
            let inside = low_src[pos..].split(')').next().unwrap_or("");
            if inside.contains("auth")
                || inside.contains("jwt")
                || inside.contains("guard")
                || inside.contains("protect")
                || inside.contains("verifytoken")
            {
                return true;
            }
            from = pos;
        }
    }
    if let Some(pos) = low_src.find("route::middleware(") {
        let after = &low_src[pos + "route::middleware(".len()..];
        let head = after.split('\n').next().unwrap_or("");
        if (head.contains("auth") || head.contains("sanctum") || head.contains("admin"))
            && after[..after.len().min(160)].contains("group(")
        {
            return true;
        }
    }
    false
}

pub fn analyze_entry_points(filename: &str, src: &str) -> Vec<SastFinding> {
    if src.is_empty() {
        return Vec::new();
    }
    let cleaned = clean_source_by_ext(src, filename);
    let lines: Vec<&str> = cleaned.lines().collect();
    if lines.is_empty() {
        return Vec::new();
    }
    let low_all = cleaned.to_ascii_lowercase();
    let class_header = low_all.split("class ").next().unwrap_or(&low_all);
    let file_level_guard = class_header.contains("[authorize]")
        || class_header.contains("[authorize(")
        || class_header.contains("@preauthorize")
        || has_global_router_auth_use(&low_all);

    const PUB_SEGS: &[&str] = &[
        "login", "signin", "register", "signup", "webhook", "health",
        "public", "oauth", "callback", "reset", "forgot",
    ];
    const PRIV_SEGS: &[&str] = &[
        "admin", "internal", "transfer", "withdraw", "payout", "refund",
        "users", "roles", "permissions", "config", "backup", "delete", "purge",
    ];
    let mut findings = Vec::new();
    for (i, raw_ln) in lines.iter().enumerate() {
        let idx = i + 1;
        let s = raw_ln.trim();
        if s.is_empty() {
            continue;
        }
        let Some(route_s) = extract_state_changing_route(s) else {
            continue;
        };
        if route_has_segment(&route_s, PUB_SEGS) || !route_has_segment(&route_s, PRIV_SEGS) {
            continue;
        }
        let ws = i.saturating_sub(4);
        let we = (i + 6).min(lines.len());
        let win = lines[ws..we].join("\n");
        let explicit_anon = win.contains("[AllowAnonymous]") || win.contains("@Public(") || win.contains("@Public (");
        if explicit_anon || (!file_level_guard && !has_route_auth_guard(&win)) {
            findings.push(SastFinding {
                lineno: idx,
                title: format!("Privileged State-Changing Route Lacks Authentication Guard ({route_s})"),
                category: "Entry-Point Access Control (SAST)",
                severity: "High",
                cvss: 8.2,
                vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N",
                cwe: "CWE-306",
                owasp: "A01:2021 - Broken Access Control",
                remediation: format!(
                    concat!(
                        "`{}` endpointiga qat'iy autentifikatsiya va RBAC middleware ",
                        "(`Depends(require_admin)`, `@PreAuthorize`, `[Authorize]`) bog'lang."
                    ),
                    route_s
                ),
            });
        }
    }
    findings
}

fn has_toctou_check(raw_ln: &str) -> bool {
    const TOKENS: &[&str] = &[
        "balance", "wallet", "credits", "credit", "quota", "stock", "coupon_count",
    ];
    let b = raw_ln.as_bytes();
    for i in 0..b.len() {
        if i + 2 <= b.len() && &b[i..i + 2] == b"if" {
            let left_ok = i == 0 || !is_word_byte(b[i - 1]);
            let right_ok = i + 2 == b.len() || !is_word_byte(b[i + 2]);
            if !left_ok || !right_ok {
                continue;
            }
            let win_end = (i + 120).min(b.len());
            let sb = &b[i + 2..win_end];
            for tok in TOKENS {
                let tb = tok.as_bytes();
                if sb.len() < tb.len() {
                    continue;
                }
                for p in 0..=(sb.len() - tb.len()) {
                    if sb[p..p + tb.len()].eq_ignore_ascii_case(tb) {
                        let l_ok = p == 0 || !is_word_byte(sb[p - 1]);
                        let r_ok = p + tb.len() == sb.len() || !is_word_byte(sb[p + tb.len()]);
                        if l_ok && r_ok {
                            let mut k = p + tb.len();
                            while k < sb.len() && (sb[k].is_ascii_whitespace() || sb[k] == b')') {
                                k += 1;
                            }
                            if k < sb.len() && (sb[k] == b'>' || sb[k] == b'<') {
                                return true;
                            }
                            let mut m = p;
                            loop {
                                while m > 0 && sb[m - 1].is_ascii_whitespace() {
                                    m -= 1;
                                }
                                if m > 0 && sb[m - 1] == b'.' {
                                    m -= 1;
                                } else if m >= 2 && &sb[m - 2..m] == b"->" {
                                    m -= 2;
                                } else {
                                    break;
                                }
                                while m > 0 && sb[m - 1].is_ascii_whitespace() {
                                    m -= 1;
                                }
                                let id_end = m;
                                while m > 0 && (is_word_byte(sb[m - 1]) || sb[m - 1] == b'$') {
                                    m -= 1;
                                }
                                if m == id_end {
                                    break;
                                }
                            }
                            while m > 0 && (sb[m - 1].is_ascii_whitespace() || sb[m - 1] == b'(') {
                                m -= 1;
                            }
                            if (m > 0 && (sb[m - 1] == b'<' || sb[m - 1] == b'>'))
                                || (m >= 2
                                    && sb[m - 1] == b'='
                                    && (sb[m - 2] == b'<' || sb[m - 2] == b'>'))
                            {
                                return true;
                            }
                        }
                    }
                }
            }
        }
    }
    false
}

fn has_toctou_mutate(win: &str) -> bool {
    const TOKENS: &[&str] = &[
        "balance", "wallet", "credits", "credit", "quota", "stock", "coupon_count",
    ];
    let low = win.to_ascii_lowercase();
    let lb = low.as_bytes();
    for tok in TOKENS {
        let tb = tok.as_bytes();
        if lb.len() >= tb.len() {
            for i in 0..=(lb.len() - tb.len()) {
                if lb[i..i + tb.len()].eq_ignore_ascii_case(tb) {
                    let l_ok = i == 0 || !is_word_byte(lb[i - 1]);
                    let r_ok = i + tb.len() == lb.len() || !is_word_byte(lb[i + tb.len()]);
                    if l_ok && r_ok {
                        let mut k = i + tb.len();
                        while k < lb.len() && lb[k].is_ascii_whitespace() {
                            k += 1;
                        }
                        if k + 2 <= lb.len() && &lb[k..k + 2] == b"-=" {
                            return true;
                        }
                        if k < lb.len()
                            && lb[k] == b'='
                            && (k + 1 >= lb.len() || lb[k + 1] != b'=')
                        {
                            let mut rhs_end = k + 1;
                            while rhs_end < lb.len() && lb[rhs_end] != b'\n' && lb[rhs_end] != b';'
                            {
                                rhs_end += 1;
                            }
                            let rhs = &lb[k + 1..rhs_end];
                            if rhs.len() >= tb.len() {
                                for r in 0..=(rhs.len() - tb.len()) {
                                    if rhs[r..r + tb.len()].eq_ignore_ascii_case(tb) {
                                        let rl_ok = r == 0 || !is_word_byte(rhs[r - 1]);
                                        let rr_ok = r + tb.len() == rhs.len()
                                            || !is_word_byte(rhs[r + tb.len()]);
                                        if rl_ok && rr_ok {
                                            let mut s = r + tb.len();
                                            while s < rhs.len() && rhs[s].is_ascii_whitespace() {
                                                s += 1;
                                            }
                                            if s < rhs.len()
                                                && rhs[s] == b'-'
                                                && (s + 1 >= rhs.len() || rhs[s + 1] != b'>')
                                            {
                                                return true;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    if let Some(up_pos) = low.find("update ") {
        let after_u = low[up_pos + 7..].trim_start();
        if let Some(set_pos) = after_u.find(" set ") {
            let after_set = after_u[set_pos + 5..].trim_start();
            for tok in ["balance", "wallet", "credits", "credit", "quota", "stock"] {
                if let Some(rest) = after_set.strip_prefix(tok) {
                    if rest.trim_start().starts_with('=') {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn has_toctou_lock(win: &str) -> bool {
    let low = win.to_ascii_lowercase();
    for g in [
        "for update", "with_for_update", "select_for_update", "transaction.atomic",
        "lock(", "lock (", "mutex", "semaphore", "synchronized", "serializable", "interlocked",
    ] {
        if low.contains(g) {
            return true;
        }
    }
    for ln in low.lines() {
        if let Some(wp) = ln.find("where ") {
            let clause = ln[wp + 6..].split(';').next().unwrap_or("");
            if clause.contains(">=") {
                return true;
            }
        }
    }
    false
}

pub fn analyze_toctou(filename: &str, src: &str) -> Vec<SastFinding> {
    if src.is_empty() {
        return Vec::new();
    }
    let cleaned = clean_source_by_ext(src, filename);
    let lines: Vec<&str> = cleaned.lines().collect();
    let mut findings = Vec::new();
    for (i, raw_ln) in lines.iter().enumerate() {
        let idx = i + 1;
        if !has_toctou_check(raw_ln) {
            continue;
        }
        let ws = i.saturating_sub(8);
        let we = (i + 13).min(lines.len());
        let win = lines[ws..we].join("\n");
        if has_toctou_mutate(&win) && !has_toctou_lock(&win) {
            findings.push(SastFinding {
                lineno: idx,
                title: "Non-Atomic Balance / Quota Check-Then-Act Race Window (TOCTOU)".to_string(),
                category: "Concurrency & Database Integrity (SAST)",
                severity: "High",
                cvss: 7.5,
                vector: "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:N",
                cwe: "CWE-362",
                owasp: "A04:2021 - Insecure Design",
                remediation: concat!(
                    "Balans/kvota yechishni `SELECT ... FOR UPDATE` qator qulfi yoki bitta atomik ",
                    "`UPDATE ... WHERE balance >= :amount` so'rovi bilan bajaring."
                ).to_string(),
            });
        }
    }
    findings
}

pub fn analyze_sast_polyglot_payload_json(payload: &str) -> String {
    let Some((hdr, src)) = payload.split_once('\n') else {
        return "[]".to_string();
    };
    let (mode_raw, target_raw) = hdr.split_once('\t').unwrap_or((hdr, ""));
    let mode = mode_raw.trim();
    let target = target_raw.trim();
    match mode {
        "TAINT" => {
            if is_test_or_fixture_target(target) {
                return serialize_taint_bundle_json(&[], &HashSet::new());
            }
            let ext = target
                .rsplit('.')
                .next()
                .unwrap_or(target)
                .trim_start_matches('.')
                .to_ascii_lowercase();
            let (f, s) = match ext.as_str() {
                "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts" | "vue" => analyze_js_ts_taint(src),
                "go" => analyze_go_java_taint(src, true),
                "java" => analyze_go_java_taint(src, false),
                "php" => analyze_php_cs_taint(src, true),
                "cs" => analyze_php_cs_taint(src, false),
                _ => (Vec::new(), HashSet::new()),
            };
            serialize_taint_bundle_json(&f, &s)
        }
        "FAIL_OPEN" => serialize_findings_json(&analyze_fail_open_defaults_all(src, target)),
        "SHARP" => serialize_findings_json(&analyze_sharp_edges(target, src)),
        "ENTRYPOINT" => serialize_findings_json(&analyze_entry_points(target, src)),
        "TOCTOU" => serialize_findings_json(&analyze_toctou(target, src)),
        "BASELINE_SINKS" => serialize_findings_json(&analyze_baseline_sinks(target, src)),
        "SUPPLY_MANIFEST" => audit_supply_chain_manifest_json(target, src),
        "JS_BANNERS" => extract_js_bundle_banners_json(src),
        _ => "[]".to_string(),
    }
}

fn extract_json_top_section_pairs(json_s: &str, section_name: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let b = json_s.as_bytes();
    let mut i = 0usize;
    let mut depth = 0i32;
    while i < b.len() {
        if b[i] == b'"' {
            if let Some((key_s, after_k)) = parse_quoted_at(json_s, i) {
                i = after_k;
                if depth == 1 && key_s == section_name {
                    while i < b.len() && b[i].is_ascii_whitespace() {
                        i += 1;
                    }
                    if i < b.len() && b[i] == b':' {
                        i += 1;
                        while i < b.len() && b[i].is_ascii_whitespace() {
                            i += 1;
                        }
                        if i < b.len() && b[i] == b'{' {
                            i += 1;
                            let mut sub_d = 1i32;
                            while i < b.len() && sub_d > 0 {
                                if sub_d == 1 && b[i] == b'"' {
                                    if let Some((pk, apk)) = parse_quoted_at(json_s, i) {
                                        i = apk;
                                        while i < b.len() && b[i].is_ascii_whitespace() {
                                            i += 1;
                                        }
                                        if i < b.len() && b[i] == b':' {
                                            i += 1;
                                            while i < b.len() && b[i].is_ascii_whitespace() {
                                                i += 1;
                                            }
                                            if i < b.len() && b[i] == b'"' {
                                                if let Some((pv, apv)) = parse_quoted_at(json_s, i) {
                                                    out.push((pk, pv));
                                                    i = apv;
                                                    continue;
                                                }
                                            } else if i < b.len() && b[i] == b'[' {
                                                i += 1;
                                                let mut items = Vec::new();
                                                while i < b.len() && b[i] != b']' {
                                                    if b[i] == b'"' {
                                                        if let Some((iv, aiv)) = parse_quoted_at(json_s, i) {
                                                            items.push(iv);
                                                            i = aiv;
                                                            continue;
                                                        }
                                                    }
                                                    i += 1;
                                                }
                                                if i < b.len() {
                                                    i += 1;
                                                }
                                                out.push((pk, items.join(" && ")));
                                                continue;
                                            }
                                        }
                                        continue;
                                    }
                                }
                                if b[i] == b'"' {
                                    if let Some((_, next_i)) = parse_quoted_at(json_s, i) {
                                        i = next_i;
                                        continue;
                                    }
                                } else if b[i] == b'{' {
                                    sub_d += 1;
                                } else if b[i] == b'}' {
                                    sub_d -= 1;
                                }
                                i += 1;
                            }
                            return out;
                        }
                    }
                }
                continue;
            }
        }
        if b[i] == b'{' {
            depth += 1;
        } else if b[i] == b'}' {
            depth -= 1;
        }
        i += 1;
    }
    out
}

fn has_suspicious_manifest_hook(cmd: &str) -> bool {
    for kw in ["curl", "wget", "powershell", "pwsh", "nc", "ncat", "iwr"] {
        if contains_word_ci(cmd, kw) {
            return true;
        }
    }
    if contains_ci(cmd, "invoke-webrequest") || contains_ci(cmd, "eval(") || contains_ci(cmd, "eval (") {
        return true;
    }
    let low = cmd.to_ascii_lowercase();
    for (bin_nm, flag_nm) in [
        ("sh", "-c"), ("bash", "-c"), ("zsh", "-c"),
        ("node", "-e"), ("python", "-c"), ("python3", "-c"), ("base64", "-d"),
    ] {
        let lb = low.as_bytes();
        let bb = bin_nm.as_bytes();
        if lb.len() >= bb.len() {
            for i in 0..=(lb.len() - bb.len()) {
                if &lb[i..i + bb.len()] == bb && (i == 0 || !is_word_byte(lb[i - 1])) && (i + bb.len() == lb.len() || !is_word_byte(lb[i + bb.len()])) {
                    let mut k = i + bb.len();
                    while k < lb.len() && lb[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if low[k..].starts_with(flag_nm) {
                        let fe = k + flag_nm.len();
                        if fe == lb.len() || !is_word_byte(lb[fe]) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

pub fn audit_supply_chain_manifest_json(filename: &str, content: &str) -> String {
    let fname = filename.rsplit('/').next().unwrap_or(filename).to_ascii_lowercase();
    let mut items: Vec<(String, &'static str, f64, &'static str, String)> = Vec::new();
    if fname == "package.json" || fname == "composer.json" {
        let scripts = extract_json_top_section_pairs(content, "scripts");
        const HOOKS: &[&str] = &[
            "preinstall", "install", "postinstall", "preuninstall", "post-install-cmd", "post-update-cmd",
        ];
        for hk in HOOKS {
            if let Some((_, cmd_s)) = scripts.iter().find(|(k, _)| k == hk) {
                if !cmd_s.is_empty() && has_suspicious_manifest_hook(cmd_s) {
                    items.push((
                        format!("Suspicious Package Lifecycle Hook '{hk}' Executes Shell/Network Payload ({fname})"),
                        "Critical", 9.3, "CWE-506",
                        format!("`{fname}` ichidagi `{hk}` lifecycle skriptini tekshiring va CI da `npm ci --ignore-scripts` rejimini yoqing."),
                    ));
                    break;
                }
            }
        }
        let dep_sec_nm = if fname == "package.json" { "dependencies" } else { "require" };
        let deps = extract_json_top_section_pairs(content, dep_sec_nm);
        let mut unpinned: Vec<String> = Vec::new();
        for (dk, dv) in deps {
            let vt = dv.trim();
            if vt == "*" || vt == "latest" || vt.starts_with("http://") || vt.starts_with("git+http://") {
                unpinned.push(format!("{dk}:{dv}"));
            }
        }
        if !unpinned.is_empty() {
            let top3: Vec<&str> = unpinned.iter().take(3).map(String::as_str).collect();
            items.push((
                format!("Unpinned Wildcard or Insecure HTTP Dependency in {fname} ({})", top3.join(", ")),
                "Medium", 6.5, "CWE-1104",
                "Production bog'liqliklarda `*`/`latest`/`http://` o'rniga aniq versiya va lockfile (`package-lock.json`) ishlating.".to_string(),
            ));
        }
    }
    if matches!(fname.as_str(), "requirements.txt" | "pip.conf" | ".npmrc" | "pyproject.toml") {
        let mut has_idx_issue = false;
        for raw_ln in content.lines() {
            let clean_ln = raw_ln.split('#').next().unwrap_or("").trim();
            if clean_ln.is_empty() {
                continue;
            }
            let low = clean_ln.to_ascii_lowercase();
            if low.contains("--extra-index-url") || low.contains("--trusted-host") {
                has_idx_issue = true;
                break;
            }
            for k in ["registry", "index-url", "extra-index-url"] {
                if let Some(pos) = low.find(k) {
                    let tail = low[pos + k.len()..]
                        .trim_start_matches(|c: char| c.is_ascii_whitespace() || c == '=' || c == ':');
                    if tail.starts_with("http://") {
                        has_idx_issue = true;
                        break;
                    }
                }
            }
            if has_idx_issue {
                break;
            }
        }
        if has_idx_issue {
            items.push((
                format!("Dependency Confusion / Unencrypted Package Index Configuration ({fname})"),
                "High", 8.2, "CWE-427",
                "`--extra-index-url` va `http://` reestr o'rniga yagona HTTPS ichki proxy (`--index-url https://...`) va namespace scoping qo'llang.".to_string(),
            ));
        }
    }
    let mut out = String::from("[");
    for (idx, (t, sev, cvss, cwe, rem)) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"title\":\"");
        json_escape_into(&mut out, t);
        out.push_str("\",\"severity\":\"");
        out.push_str(sev);
        out.push_str("\",\"cvss\":");
        out.push_str(&format!("{:.1}", cvss));
        out.push_str(",\"cwe\":\"");
        out.push_str(cwe);
        out.push_str("\",\"remediation\":\"");
        json_escape_into(&mut out, rem);
        out.push_str("\"}");
    }
    out.push(']');
    out
}

fn parse_semver3_bytes(b: &[u8], mut idx: usize) -> Option<(u32, u32, u32, String)> {
    while idx < b.len() && (b[idx].is_ascii_whitespace() || matches!(b[idx], b'@' | b'/' | b':' | b'=')) {
        idx += 1;
    }
    if idx < b.len() && (b[idx] == b'v' || b[idx] == b'V') {
        idx += 1;
    }
    let s1 = idx;
    while idx < b.len() && b[idx].is_ascii_digit() && idx - s1 <= 4 {
        idx += 1;
    }
    if idx == s1 || idx - s1 > 4 || idx >= b.len() || b[idx] != b'.' {
        return None;
    }
    let maj: u32 = std::str::from_utf8(&b[s1..idx]).ok()?.parse().ok()?;
    idx += 1;
    let s2 = idx;
    while idx < b.len() && b[idx].is_ascii_digit() && idx - s2 <= 4 {
        idx += 1;
    }
    if idx == s2 || idx - s2 > 4 || idx >= b.len() || b[idx] != b'.' {
        return None;
    }
    let min_v: u32 = std::str::from_utf8(&b[s2..idx]).ok()?.parse().ok()?;
    idx += 1;
    let s3 = idx;
    while idx < b.len() && b[idx].is_ascii_digit() && idx - s3 <= 4 {
        idx += 1;
    }
    if idx == s3 || idx - s3 > 4 {
        return None;
    }
    if idx < b.len() && (b[idx] == b'.' || b[idx].is_ascii_digit()) {
        return None;
    }
    let pat_v: u32 = std::str::from_utf8(&b[s3..idx]).ok()?.parse().ok()?;
    let ver_s = std::str::from_utf8(&b[s1..idx]).ok()?.to_string();
    Some((maj, min_v, pat_v, ver_s))
}

fn is_preserved_js_banner_bytes(blk: &[u8], is_bang: bool) -> bool {
    is_bang
        || blk.windows(8).any(|w| w.eq_ignore_ascii_case(b"@license"))
        || blk.windows(9).any(|w| w.eq_ignore_ascii_case(b"@preserve"))
        || blk.windows(9).any(|w| w.eq_ignore_ascii_case(b"copyright"))
        || blk.windows(3).any(|w| w.eq_ignore_ascii_case(b"(c)"))
        || blk.windows(7).any(|w| w.eq_ignore_ascii_case(b"license"))
        || blk.windows(14).any(|w| w.eq_ignore_ascii_case(b"released under"))
        || blk.windows(11).any(|w| w.eq_ignore_ascii_case(b"mit license"))
}

fn has_clean_banner_line_prefix(b_low: &[u8], kw_idx: usize) -> bool {
    let mut p = kw_idx;
    while p > 0 {
        let ch = b_low[p - 1];
        if ch == b'\n' || ch == b'\r' {
            break;
        }
        if !(ch.is_ascii_whitespace() || matches!(ch, b'*' | b'!' | b'/' | b'-')) {
            return false;
        }
        p -= 1;
    }
    true
}

fn scan_js_banner_block(
    block: &[u8],
    is_preserved: bool,
    is_leading_header: bool,
    found: &mut Vec<(&'static str, String)>,
    seen: &mut HashSet<(&'static str, String)>,
) {
    if !is_preserved && !is_leading_header {
        return;
    }
    const SPECS: &[(&str, &[u8], bool, &[u32])] = &[
        ("jquery", b"jquery", true, &[1, 2, 3]),
        ("bootstrap", b"bootstrap", true, &[2, 3, 4, 5]),
        ("lodash", b"lodash", true, &[3, 4]),
        ("underscore", b"underscore", true, &[1]),
        ("handlebars", b"handlebars", true, &[1, 2, 3, 4]),
        ("dompurify", b"dompurify", true, &[0, 1, 2, 3]),
        ("moment", b"moment", true, &[1, 2]),
        ("angular", b"angularjs", false, &[1]),
        ("angular", b"angular.js", false, &[1]),
        ("axios", b"axios", true, &[0, 1]),
        ("vue", b"vue.js", false, &[2, 3]),
        ("vue", b"vue", false, &[2, 3]),
        ("react-dom", b"react-dom", true, &[15, 16, 17, 18, 19]),
        ("next", b"next.js", false, &[9, 10, 11, 12, 13, 14, 15]),
        ("next", b"next", false, &[9, 10, 11, 12, 13, 14, 15]),
        ("tinymce", b"tinymce", true, &[4, 5, 6, 7]),
        ("ckeditor", b"ckeditor", true, &[3, 4, 5, 40, 41, 42, 43]),
        ("mermaid", b"mermaid", true, &[8, 9, 10, 11]),
        ("marked", b"marked", true, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]),
        ("chart.js", b"chart.js", false, &[2, 3, 4]),
        ("chart.js", b"chartjs", false, &[2, 3, 4]),
        ("swagger-ui", b"swagger-ui-bundle", true, &[2, 3, 4, 5]),
        ("swagger-ui", b"swagger-ui", true, &[2, 3, 4, 5]),
    ];
    if block.len() < 5 {
        return;
    }
    let mut b_low = Vec::with_capacity(block.len());
    for &ch in block {
        b_low.push(ch.to_ascii_lowercase());
    }
    for (pkg_nm, kw, allow_dot_js, majors) in SPECS {
        if b_low.len() < kw.len() + 2 {
            continue;
        }
        let mut i = 0usize;
        while i + kw.len() <= b_low.len() {
            if &b_low[i..i + kw.len()] != *kw {
                i += 1;
                continue;
            }
            let left_ok = i == 0
                || (!b_low[i - 1].is_ascii_alphanumeric() && b_low[i - 1] != b'-' && b_low[i - 1] != b'_');
            let kw_pos = i;
            let mut k = i + kw.len();
            i = k;
            if !left_ok {
                continue;
            }
            if !is_preserved && !has_clean_banner_line_prefix(&b_low, kw_pos) {
                continue;
            }
            if *allow_dot_js {
                for sfx in [&b".production.min.js"[..], &b".development.js"[..], &b".min.js"[..], &b".js"[..]] {
                    if k + sfx.len() <= b_low.len() && &b_low[k..k + sfx.len()] == sfx {
                        k += sfx.len();
                        break;
                    }
                }
            }
            if k >= b_low.len() || !(b_low[k].is_ascii_whitespace() || matches!(b_low[k], b'@' | b'/' | b':' | b'=')) {
                continue;
            }
            if let Some((maj, min_v, pat_v, ver_s)) = parse_semver3_bytes(&b_low, k) {
                let axios_blocked = *pkg_nm == "axios"
                    && !is_preserved
                    && maj == 1
                    && (min_v > 6 || (min_v == 6 && pat_v >= 2));
                if majors.contains(&maj) && !axios_blocked {
                    if seen.insert((*pkg_nm, ver_s.clone())) {
                        found.push((*pkg_nm, ver_s));
                    }
                    break;
                }
            }
        }
    }
}

fn consume_js_banner_tpl_segment(
    src: &[u8],
    mut i: usize,
    tpl_brace_stack: &mut Vec<usize>,
) -> (usize, bool) {
    let n = src.len();
    while i < n {
        if src[i] == b'\\' {
            i = (i + 2).min(n);
            continue;
        }
        if src[i] == b'$' && i + 1 < n && src[i + 1] == b'{' {
            tpl_brace_stack.push(0);
            return (i + 2, true);
        }
        if src[i] == b'`' {
            return (i + 1, false);
        }
        i += 1;
    }
    (i, false)
}

pub fn extract_js_bundle_banners_json(js_text: &str) -> String {
    let bytes = js_text.as_bytes();
    let n = bytes.len().min(4_194_304);
    let src = &bytes[..n];
    let mut found: Vec<(&'static str, String)> = Vec::new();
    let mut seen: HashSet<(&'static str, String)> = HashSet::new();
    let mut saw_code_token = false;
    let mut prev_non_ws: u8 = 0;
    let mut last_ident: Vec<u8> = Vec::with_capacity(16);
    let mut tpl_brace_stack: Vec<usize> = Vec::new();
    let mut i = 0usize;
    if n >= 3 && src[0] == 0xEF && src[1] == 0xBB && src[2] == 0xBF {
        i = 3;
    }
    if i + 1 < n && src[i] == b'#' && src[i + 1] == b'!' {
        while i < n && src[i] != b'\n' {
            i += 1;
        }
    }
    while i < n {
        let ch = src[i];
        if ch.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if i + 1 < n && ch == b'/' && src[i + 1] == b'*' {
            let is_leading = !saw_code_token;
            let is_bang = i + 2 < n && src[i + 2] == b'!';
            let c_start = i + 2;
            let mut k = c_start;
            while k + 1 < n && !(src[k] == b'*' && src[k + 1] == b'/') {
                k += 1;
            }
            let slice_end = k.min(c_start + 4096);
            let blk = &src[c_start..slice_end];
            let is_pres = is_preserved_js_banner_bytes(blk, is_bang);
            if is_pres || is_leading {
                scan_js_banner_block(blk, is_pres, is_leading, &mut found, &mut seen);
            }
            i = if k + 1 < n { k + 2 } else { n };
            continue;
        }
        if i + 1 < n && ch == b'/' && src[i + 1] == b'/' {
            let is_leading = !saw_code_token;
            let c_start = i + 2;
            let mut k = c_start;
            while k < n && src[k] != b'\n' {
                k += 1;
            }
            let blk = &src[c_start..k.min(c_start + 512)];
            let is_bang = c_start < n && src[c_start] == b'!';
            let is_pres = is_preserved_js_banner_bytes(blk, is_bang);
            if is_pres || is_leading {
                scan_js_banner_block(blk, is_pres, is_leading, &mut found, &mut seen);
            }
            i = if k < n { k + 1 } else { n };
            continue;
        }
        if matches!(ch, b'\'' | b'"') {
            saw_code_token = true;
            let q = ch;
            i += 1;
            while i < n {
                if src[i] == b'\\' {
                    if i + 1 < n && src[i + 1] == b'\r' && i + 2 < n && src[i + 2] == b'\n' {
                        i += 3;
                    } else {
                        i = (i + 2).min(n);
                    }
                    continue;
                }
                if src[i] == b'\n' {
                    break;
                }
                if src[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            prev_non_ws = q;
            last_ident.clear();
            continue;
        }
        if ch == b'`' {
            saw_code_token = true;
            let (nxt, entered_expr) = consume_js_banner_tpl_segment(src, i + 1, &mut tpl_brace_stack);
            i = nxt;
            prev_non_ws = if entered_expr { b'{' } else { b'`' };
            last_ident.clear();
            continue;
        }
        if ch == b'{' && !tpl_brace_stack.is_empty() {
            if let Some(top) = tpl_brace_stack.last_mut() {
                *top = top.saturating_add(1);
            }
            saw_code_token = true;
            prev_non_ws = b'{';
            last_ident.clear();
            i += 1;
            continue;
        }
        if ch == b'}' && !tpl_brace_stack.is_empty() {
            saw_code_token = true;
            let resume_tpl = match tpl_brace_stack.last_mut() {
                Some(top) if *top == 0 => true,
                Some(top) => {
                    *top -= 1;
                    false
                }
                None => false,
            };
            if resume_tpl {
                let _ = tpl_brace_stack.pop();
                let (nxt, entered_expr) = consume_js_banner_tpl_segment(src, i + 1, &mut tpl_brace_stack);
                i = nxt;
                prev_non_ws = if entered_expr { b'{' } else { b'`' };
                last_ident.clear();
                continue;
            }
            prev_non_ws = b'}';
            last_ident.clear();
            i += 1;
            continue;
        }
        if ch == b'/' && can_start_js_regex(prev_non_ws, &last_ident) {
            saw_code_token = true;
            i += 1;
            let mut in_class = false;
            while i < n && src[i] != b'\n' && src[i] != b'\r' {
                if src[i] == b'\\' {
                    i = (i + 2).min(n);
                    continue;
                }
                if src[i] == b'[' {
                    in_class = true;
                } else if src[i] == b']' {
                    in_class = false;
                } else if src[i] == b'/' && !in_class {
                    i += 1;
                    while i < n && src[i].is_ascii_alphabetic() {
                        i += 1;
                    }
                    break;
                }
                i += 1;
            }
            prev_non_ws = b'/';
            last_ident.clear();
            continue;
        }
        if ch.is_ascii_alphabetic() || ch == b'_' || ch == b'$' {
            saw_code_token = true;
            let was_dot = prev_non_ws == b'.';
            last_ident.clear();
            while i < n && (src[i].is_ascii_alphanumeric() || src[i] == b'_' || src[i] == b'$') {
                if !was_dot && last_ident.len() < 16 {
                    last_ident.push(src[i]);
                }
                prev_non_ws = src[i];
                i += 1;
            }
            continue;
        }
        saw_code_token = true;
        prev_non_ws = ch;
        last_ident.clear();
        i += 1;
    }
    let mut out = String::from("[");
    for (idx, (pkg, ver)) in found.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"pkg\":\"");
        out.push_str(pkg);
        out.push_str("\",\"ver\":\"");
        json_escape_into(&mut out, ver);
        out.push_str("\"}");
    }
    out.push(']');
    out
}

fn is_test_or_fixture_target(target: &str) -> bool {
    let norm = target.replace('\\', "/").to_ascii_lowercase();
    let padded = format!("/{}", norm.trim_start_matches('/'));
    for seg in ["/tests/", "/__tests__/", "/fixtures/", "/testdata/"] {
        if padded.contains(seg) {
            return true;
        }
    }
    for sfx in [
        "_test.go", "_test.py", ".spec.ts", ".test.ts", ".spec.tsx", ".test.tsx",
        ".spec.js", ".test.js", ".spec.jsx", ".test.jsx", ".spec.mjs", ".test.mjs",
        ".d.ts", ".d.mts", ".d.cts",
    ] {
        if norm.ends_with(sfx) {
            return true;
        }
    }
    false
}

fn strip_html_comments_preserve_lines(src: &str) -> String {
    if !src.contains("<!--") {
        return src.to_string();
    }
    let b = src.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while i < b.len() {
        if b.get(i..i + 4) == Some(b"<!--") {
            out.extend_from_slice(b"    ");
            i += 4;
            while i < b.len() {
                if b.get(i..i + 3) == Some(b"-->") {
                    out.extend_from_slice(b"   ");
                    i += 3;
                    break;
                }
                out.push(if b[i] == b'\n' { b'\n' } else { b' ' });
                i += 1;
            }
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn blank_py_non_f_triple_quotes(src: &str) -> String {
    if !src.contains("\"\"\"") && !src.contains("'''") {
        return src.to_string();
    }
    let b = src.as_bytes();
    let n = b.len();
    let mut out = Vec::with_capacity(n);
    let mut i = 0usize;
    while i < n {
        let ch = b[i];
        if (ch == b'"' || ch == b'\'') && i + 2 < n && b[i + 1] == ch && b[i + 2] == ch {
            let mut is_f = false;
            if i >= 1 && matches!(b[i - 1], b'f' | b'F') {
                is_f = true;
            } else if i >= 2
                && matches!(b[i - 1], b'r' | b'R')
                && matches!(b[i - 2], b'f' | b'F')
            {
                is_f = true;
            }
            let q = ch;
            out.extend_from_slice(&b[i..i + 3]);
            i += 3;
            while i < n {
                if b[i] == b'\\' && i + 1 < n {
                    if is_f {
                        out.push(b[i]);
                        out.push(b[i + 1]);
                    } else {
                        out.push(if b[i] == b'\n' { b'\n' } else { b' ' });
                        out.push(if b[i + 1] == b'\n' { b'\n' } else { b' ' });
                    }
                    i += 2;
                    continue;
                }
                if i + 2 < n && b[i] == q && b[i + 1] == q && b[i + 2] == q {
                    out.extend_from_slice(&b[i..i + 3]);
                    i += 3;
                    break;
                }
                if is_f || b[i] == b'\n' {
                    out.push(b[i]);
                } else {
                    out.push(b' ');
                }
                i += 1;
            }
            continue;
        }
        out.push(ch);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn mask_unquoted_line(line: &str) -> String {
    let b = line.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while i < b.len() {
        let ch = b[i];
        if matches!(ch, b'\'' | b'"' | b'`') {
            let q = ch;
            out.push(q);
            i += 1;
            while i < b.len() {
                if b[i] == b'\\' && i + 1 < b.len() {
                    out.push(b' ');
                    out.push(b' ');
                    i += 2;
                    continue;
                }
                if b[i] == q {
                    out.push(q);
                    i += 1;
                    break;
                }
                out.push(b' ');
                i += 1;
            }
            continue;
        }
        out.push(ch);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn find_word_call_open_paren(
    unq: &str,
    from: usize,
    word_low: &str,
    forbid_dot_prefix: bool,
) -> Option<usize> {
    let ub = unq.as_bytes();
    let wb = word_low.as_bytes();
    if wb.is_empty() || from + wb.len() > ub.len() {
        return None;
    }
    let mut i = from;
    while i + wb.len() <= ub.len() {
        if ub[i..i + wb.len()].eq_ignore_ascii_case(wb) {
            let left_ok = i == 0
                || (!is_word_byte(ub[i - 1])
                    && (!forbid_dot_prefix || !matches!(ub[i - 1], b'.' | b'>' | b':' | b'$')));
            let right_idx = i + wb.len();
            let right_ok = right_idx == ub.len() || !is_word_byte(ub[right_idx]);
            if left_ok && right_ok {
                let mut k = right_idx;
                while k < ub.len() && ub[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k < ub.len() && ub[k] == b'(' {
                    return Some(k);
                }
            }
        }
        i += 1;
    }
    None
}

fn is_static_first_arg_call(line: &str, open_paren: usize, allow_comma_tail: bool) -> bool {
    let b = line.as_bytes();
    let mut k = open_paren + 1;
    while k < b.len() && b[k].is_ascii_whitespace() {
        k += 1;
    }
    if k < b.len() && matches!(b[k], b'b' | b'B' | b'r' | b'R') {
        if k + 1 < b.len() && matches!(b[k + 1], b'\'' | b'"') {
            k += 1;
        }
    }
    if k >= b.len() || !matches!(b[k], b'\'' | b'"') {
        return false;
    }
    let q = b[k];
    k += 1;
    while k < b.len() {
        if b[k] == b'\\' && k + 1 < b.len() {
            k += 2;
            continue;
        }
        if b[k] == q {
            k += 1;
            while k < b.len() && b[k].is_ascii_whitespace() {
                k += 1;
            }
            if k >= b.len() {
                return false;
            }
            if b[k] == b')' {
                let mut t = k + 1;
                while t < b.len() && b[t].is_ascii_whitespace() {
                    t += 1;
                }
                if t < b.len() && matches!(b[t], b'+' | b'%') {
                    return false;
                }
                if b.get(t..t + 7).map(|s| s.eq_ignore_ascii_case(b".format")).unwrap_or(false) {
                    return false;
                }
                return true;
            }
            if allow_comma_tail && b[k] == b',' {
                return true;
            }
            return false;
        }
        if q == b'"' && matches!(b[k], b'$' | b'{') {
            return false;
        }
        k += 1;
    }
    false
}

fn is_parameterized_sql_call_at(line: &str, open_p: usize) -> bool {
    let b = line.as_bytes();
    let mut k = open_p + 1;
    while k < b.len() && b[k].is_ascii_whitespace() {
        k += 1;
    }
    if k >= b.len() || !matches!(b[k], b'\'' | b'"' | b'`') {
        return false;
    }
    let q = b[k];
    k += 1;
    let lit_start = k;
    let mut has_unsafe_interp = false;
    let mut close_q: Option<usize> = None;
    while k < b.len() {
        if b[k] == b'\\' && k + 1 < b.len() {
            k += 2;
            continue;
        }
        if b[k] == q {
            close_q = Some(k);
            break;
        }
        if q == b'`' && b[k] == b'$' && k + 1 < b.len() && b[k + 1] == b'{' {
            has_unsafe_interp = true;
        } else if q == b'"'
            && ((b[k] == b'$'
                && k + 1 < b.len()
                && (b[k + 1].is_ascii_alphabetic() || b[k + 1] == b'_' || b[k + 1] == b'{'))
                || (b[k] == b'{' && k + 1 < b.len() && b[k + 1] == b'$'))
        {
            has_unsafe_interp = true;
        }
        k += 1;
    }
    let Some(end_q) = close_q else {
        return false;
    };
    if has_unsafe_interp {
        return false;
    }
    let lit = line.get(lit_start..end_q).unwrap_or("");
    let lb = lit.as_bytes();
    let has_named_colon = (0..lb.len()).any(|idx| {
        lb[idx] == b':'
            && (idx == 0 || (lb[idx - 1] != b':' && !is_word_byte(lb[idx - 1])))
            && idx + 1 < lb.len()
            && (lb[idx + 1].is_ascii_alphabetic() || lb[idx + 1] == b'_')
    });
    let has_named_at = (0..lb.len()).any(|idx| {
        lb[idx] == b'@'
            && (idx == 0 || (lb[idx - 1] != b'@' && !is_word_byte(lb[idx - 1])))
            && idx + 1 < lb.len()
            && (lb[idx + 1].is_ascii_alphabetic() || lb[idx + 1] == b'_')
    });
    let has_py_named = contains_ci(lit, "%(") && contains_ci(lit, ")s");
    let has_placeholder = contains_ci(lit, "%s")
        || has_py_named
        || lb.contains(&b'?')
        || lb.windows(2).any(|w| w[0] == b'$' && w[1].is_ascii_digit())
        || has_named_colon
        || has_named_at;
    if !has_placeholder {
        return false;
    }
    let mut m = end_q + 1;
    while m < b.len() && b[m].is_ascii_whitespace() {
        m += 1;
    }
    m < b.len() && b[m] == b','
}

fn all_interp_braces_identifier_quoted(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0usize;
    let mut saw_brace = false;
    while i < b.len() {
        if b[i] == b'{' {
            if i + 1 < b.len() && b[i + 1] == b'{' {
                i += 2;
                continue;
            }
            let start = i + 1;
            let mut depth = 1usize;
            let mut j = start;
            while j < b.len() && depth > 0 {
                if b[j] == b'{' {
                    depth += 1;
                } else if b[j] == b'}' {
                    depth -= 1;
                }
                j += 1;
            }
            if depth != 0 {
                return false;
            }
            saw_brace = true;
            let inner = s.get(start..j - 1).unwrap_or("").trim();
            if !(contains_ci(inner, "quote_name(") || contains_ci(inner, "sql.identifier(")) {
                return false;
            }
            i = j;
            continue;
        }
        i += 1;
    }
    saw_brace
}

fn match_baseline_cwe89(unq: &str, line: &str) -> bool {
    if contains_ci(unq, "preparedstatement")
        || contains_ci(unq, "->prepare(")
        || contains_ci(unq, "parameters.addwithvalue")
        || contains_ci(unq, "sqlparameter")
    {
        return false;
    }
    for fn_w in ["execute", "query", "raw"] {
        let mut from = 0usize;
        while let Some(open_p) = find_word_call_open_paren(unq, from, fn_w, false) {
            from = open_p + 1;
            if is_parameterized_sql_call_at(line, open_p) {
                continue;
            }
            let b = line.as_bytes();
            let mut k = open_p + 1;
            while k < b.len() && b[k].is_ascii_whitespace() {
                k += 1;
            }
            let mut is_prefixed_interp = false;
            while k < b.len() && matches!(b[k], b'f' | b'F' | b'r' | b'R' | b'$' | b'@') {
                if matches!(b[k], b'f' | b'F' | b'$') {
                    is_prefixed_interp = true;
                }
                k += 1;
            }
            if k >= b.len() || !matches!(b[k], b'\'' | b'"' | b'`') {
                continue;
            }
            let q = b[k];
            k += 1;
            let lit_start = k;
            while k < b.len() && b[k].is_ascii_whitespace() {
                k += 1;
            }
            let kw_end = {
                let mut e = k;
                while e < b.len() && b[e].is_ascii_alphabetic() {
                    e += 1;
                }
                e
            };
            let kw = line.get(k..kw_end).unwrap_or("");
            if !matches!(
                kw.to_ascii_uppercase().as_str(),
                "SELECT" | "INSERT" | "UPDATE" | "DELETE"
            ) {
                continue;
            }
            let mut scan = lit_start;
            let mut close_q: Option<usize> = None;
            while scan < b.len() {
                if b[scan] == b'\\' && scan + 1 < b.len() {
                    scan += 2;
                    continue;
                }
                if b[scan] == q {
                    close_q = Some(scan);
                    break;
                }
                scan += 1;
            }
            let tail = line.get(kw_end..).unwrap_or("");
            let lit_slice = match close_q {
                Some(eq) if eq >= kw_end => line.get(kw_end..eq).unwrap_or(""),
                _ => tail,
            };
            let lit_b = lit_slice.as_bytes();
            let after_q_raw = match close_q {
                Some(eq) => line.get(eq + 1..).unwrap_or(""),
                None => "",
            };
            let after_semi = after_q_raw.split(';').next().unwrap_or("");
            let after_semi_b = after_semi.as_bytes();
            let mut arg_end = after_semi_b.len();
            let mut p_depth = 0i32;
            let mut in_sq = false;
            let mut in_dq = false;
            let mut z = 0usize;
            while z < after_semi_b.len() {
                let cb = after_semi_b[z];
                if (in_sq || in_dq) && cb == b'\\' {
                    z += 2;
                    continue;
                }
                if !in_dq && cb == b'\'' {
                    in_sq = !in_sq;
                } else if !in_sq && cb == b'"' {
                    in_dq = !in_dq;
                } else if !in_sq && !in_dq {
                    if matches!(cb, b'(' | b'[' | b'{') {
                        p_depth += 1;
                    } else if matches!(cb, b')' | b']' | b'}') {
                        if p_depth == 0 {
                            arg_end = z;
                            break;
                        }
                        p_depth -= 1;
                    } else if cb == b',' && p_depth == 0 {
                        arg_end = z;
                        break;
                    }
                }
                z += 1;
            }
            let after_q = after_semi.get(..arg_end).unwrap_or(after_semi);
            let after_b = after_q.as_bytes();
            let has_format_call = contains_ci(after_q, ".format(");
            let brace_is_interp = if is_prefixed_interp || has_format_call {
                lit_b.contains(&b'{') && !all_interp_braces_identifier_quoted(lit_slice)
            } else if q == b'`' {
                lit_b.windows(2).any(|w| w == b"${")
            } else if q == b'"' {
                lit_b.windows(2).any(|w| {
                    (w[0] == b'$' && (w[1].is_ascii_alphabetic() || w[1] == b'_' || w[1] == b'{'))
                        || (w[0] == b'{' && w[1] == b'$')
                })
            } else {
                false
            };
            let has_php_dot_var = after_b.contains(&b'.')
                && after_b
                    .windows(2)
                    .any(|w| w[0] == b'$' && (w[1].is_ascii_alphabetic() || w[1] == b'_'));
            let has_php_var = (q == b'"'
                && lit_b
                    .windows(2)
                    .any(|w| w[0] == b'$' && (w[1].is_ascii_alphabetic() || w[1] == b'_')))
                || has_php_dot_var;
            let has_concat_or_pct = after_b.contains(&b'+')
                || ((contains_ci(lit_slice, "%s") || (contains_ci(lit_slice, "%(") && contains_ci(lit_slice, ")s")))
                    && after_b.contains(&b'%'));
            if brace_is_interp || has_php_var || has_concat_or_pct {
                return true;
            }
        }
    }
    false
}

fn match_baseline_cwe78(unq: &str, line: &str) -> bool {
    if contains_ci(unq, "shlex.quote(") {
        return false;
    }
    let mut os_from = 0usize;
    while let Some(op) = find_word_call_open_paren(unq, os_from, "os.system", false) {
        os_from = op + 1;
        if !is_static_first_arg_call(line, op, false) {
            return true;
        }
    }
    for sub_fn in ["subprocess.popen", "subprocess.call", "subprocess.run"] {
        let mut sub_from = 0usize;
        while let Some(op) = find_word_call_open_paren(unq, sub_from, sub_fn, false) {
            sub_from = op + 1;
            let tail_all = unq.get(op..).unwrap_or("");
            let tail = tail_all.split(';').next().unwrap_or("");
            let tb = tail.as_bytes();
            let mut i = 0usize;
            let mut has_shell_true = false;
            while i + 5 <= tb.len() {
                if tb[i..i + 5].eq_ignore_ascii_case(b"shell")
                    && (i == 0 || !is_word_byte(tb[i - 1]))
                {
                    let mut m = i + 5;
                    while m < tb.len() && tb[m].is_ascii_whitespace() {
                        m += 1;
                    }
                    if m < tb.len() && tb[m] == b'=' {
                        m += 1;
                        while m < tb.len() && tb[m].is_ascii_whitespace() {
                            m += 1;
                        }
                        if tb.get(m..m + 4).map(|s| s.eq_ignore_ascii_case(b"true")).unwrap_or(false)
                            && (m + 4 == tb.len() || !is_word_byte(tb[m + 4]))
                        {
                            has_shell_true = true;
                            break;
                        }
                    }
                }
                i += 1;
            }
            if has_shell_true && !is_static_first_arg_call(line, op, true) {
                return true;
            }
        }
    }
    let mut exec_from = 0usize;
    while let Some(op) = find_word_call_open_paren(unq, exec_from, "exec", true) {
        exec_from = op + 1;
        let after_exec = unq.get(op + 1..).unwrap_or("").trim_start();
        if after_exec.starts_with("compile(") {
            continue;
        }
        if !is_static_first_arg_call(line, op, false) {
            return true;
        }
    }
    let mut sh_from = 0usize;
    while let Some(op) = find_word_call_open_paren(unq, sh_from, "shell_exec", false) {
        sh_from = op + 1;
        if !is_static_first_arg_call(line, op, false) {
            return true;
        }
    }
    for cp_fn in ["child_process.exec", "child_process.execsync"] {
        let mut cp_from = 0usize;
        while let Some(op) = find_word_call_open_paren(unq, cp_from, cp_fn, false) {
            cp_from = op + 1;
            if !is_static_first_arg_call(line, op, false) {
                return true;
            }
        }
    }
    false
}

fn match_baseline_cwe502(unq: &str, line: &str) -> bool {
    if contains_ci(unq, "pickle.loads") {
        let b = unq.as_bytes();
        for i in 0..=(b.len().saturating_sub(12)) {
            if b.get(i..i + 12).map(|s| s.eq_ignore_ascii_case(b"pickle.loads")).unwrap_or(false) {
                let l_ok = i == 0 || !is_word_byte(b[i - 1]);
                let r_ok = i + 12 == b.len() || !is_word_byte(b[i + 12]);
                if l_ok && r_ok {
                    return true;
                }
            }
        }
    }
    let mut yl_from = 0usize;
    while let Some(op) = find_word_call_open_paren(unq, yl_from, "yaml.load", false) {
        yl_from = op + 1;
        let rest = unq.get(op + 1..).unwrap_or("");
        if let Some(close_rel) = rest.find(')') {
            let inside = rest.get(..close_rel).unwrap_or("");
            if !inside.contains(',') && !inside.trim().is_empty() {
                return true;
            }
        }
    }
    if find_word_call_open_paren(unq, 0, "unserialize", false).is_some() {
        return true;
    }
    let mut ev_from = 0usize;
    while let Some(op) = find_word_call_open_paren(unq, ev_from, "eval", true) {
        ev_from = op + 1;
        if !is_static_first_arg_call(line, op, false) {
            return true;
        }
    }
    false
}

fn match_baseline_cwe798<'a>(unq: &str, line: &'a str) -> Option<&'a str> {
    let ub = unq.as_bytes();
    let lb = line.as_bytes();
    for key in ["api_key", "secret_key", "jwt_secret", "password", "private_key"] {
        let kb = key.as_bytes();
        if ub.len() <= kb.len() {
            continue;
        }
        let mut i = 0usize;
        while i + kb.len() < ub.len() {
            if ub[i..i + kb.len()].eq_ignore_ascii_case(kb) {
                let mut m = i + kb.len();
                while m < ub.len() && ub[m].is_ascii_whitespace() {
                    m += 1;
                }
                if m < ub.len()
                    && ub[m] == b'='
                    && (m + 1 >= ub.len() || ub[m + 1] != b'=')
                {
                    let mut v = m + 1;
                    while v < lb.len() && lb[v].is_ascii_whitespace() {
                        v += 1;
                    }
                    if v < lb.len() && matches!(lb[v], b'\'' | b'"') {
                        let q = lb[v];
                        let s_start = v + 1;
                        let mut s_end = s_start;
                        let ok_char = |c: u8| {
                            c.is_ascii_alphanumeric()
                                || matches!(
                                    c,
                                    b'_' | b'-' | b'.' | b'!' | b'@' | b'#' | b'$' | b'%' | b'^'
                                        | b'&' | b'*'
                                )
                        };
                        while s_end < lb.len() && ok_char(lb[s_end]) {
                            s_end += 1;
                        }
                        if s_end >= s_start + 10 && s_end < lb.len() && lb[s_end] == q {
                            let secret_v = line.get(s_start..s_end).unwrap_or("");
                            let low_v = secret_v.to_ascii_lowercase();
                            let is_dummy = secret_v.starts_with('$')
                                || [
                                    "example",
                                    "placeholder",
                                    "changeme",
                                    "your_",
                                    "your-",
                                    "dummy",
                                    "000000",
                                    "replace_me",
                                    "test_key",
                                    "test_secret",
                                    "password123",
                                ]
                                .iter()
                                .any(|d| low_v.contains(d));
                            if !is_dummy {
                                return Some(secret_v);
                            }
                        }
                    }
                }
            }
            i += 1;
        }
    }
    None
}

fn starts_with_ext_req_source(s: &str) -> bool {
    let t = s.trim_start();
    let b = t.as_bytes();
    for pfx in [
        b"request.".as_slice(),
        b"req.".as_slice(),
        b"$_get".as_slice(),
        b"$_post".as_slice(),
        b"$_request".as_slice(),
        b"params[".as_slice(),
    ] {
        if b.get(..pfx.len()).map(|w| w.eq_ignore_ascii_case(pfx)).unwrap_or(false) {
            return true;
        }
    }
    false
}

fn contains_ext_req_source(s: &str) -> bool {
    for pfx in ["request.", "req.", "$_get", "$_post", "$_request"] {
        if contains_ci(s, pfx) {
            return true;
        }
    }
    false
}

fn match_baseline_cwe918(unq: &str) -> bool {
    for fn_nm in [
        "requests.get",
        "requests.post",
        "requests.request",
        "urllib.request.urlopen",
        "curl_exec",
        "file_get_contents",
        "http.get",
    ] {
        let mut from = 0usize;
        while let Some(op) = find_word_call_open_paren(unq, from, fn_nm, false) {
            from = op + 1;
            if let Some(after) = unq.get(op + 1..) {
                if starts_with_ext_req_source(after) {
                    return true;
                }
            }
        }
    }
    false
}

fn match_baseline_cwe22(unq: &str) -> bool {
    if contains_ci(unq, "basename(") || contains_ci(unq, "realpath(") {
        return false;
    }
    for fn_nm in [
        "send_file",
        "open",
        "include",
        "require",
        "include_once",
        "require_once",
        "readfilesync",
    ] {
        let mut from = 0usize;
        while let Some(op) = find_word_call_open_paren(unq, from, fn_nm, false) {
            from = op + 1;
            if let Some(after) = unq.get(op + 1..) {
                if contains_ext_req_source(after) {
                    return true;
                }
            }
        }
    }
    false
}

fn match_baseline_cwe1336(unq: &str, line: &str) -> bool {
    let trimmed = unq.trim_start();
    if trimmed.starts_with("def ")
        || trimmed.starts_with("async def ")
        || trimmed.starts_with("from ")
        || trimmed.starts_with("import ")
    {
        return false;
    }
    if contains_word_ci(unq, "render_template_string") {
        let mut rts_from = 0usize;
        while let Some(op) =
            find_word_call_open_paren(unq, rts_from, "render_template_string", false)
        {
            rts_from = op + 1;
            if !is_static_first_arg_call(line, op, false) {
                return true;
            }
        }
    }
    let mut tpl_from = 0usize;
    while let Some(op) = find_word_call_open_paren(unq, tpl_from, "template", false) {
        tpl_from = op + 1;
        let after = unq.get(op + 1..).unwrap_or("").trim_start();
        let ab = after.as_bytes();
        if ab.get(..8).map(|s| s.eq_ignore_ascii_case(b"request.")).unwrap_or(false)
            || ab.get(..4).map(|s| s.eq_ignore_ascii_case(b"req.")).unwrap_or(false)
        {
            return true;
        }
    }
    contains_word_ci(unq, "twig_loader_string")
}

fn match_baseline_cwe328(unq: &str, line: &str) -> bool {
    if contains_ci(unq, "usedforsecurity") && contains_ci(unq, "false") {
        return false;
    }
    for hf in ["hashlib.md5", "hashlib.sha1"] {
        let mut hf_from = 0usize;
        while let Some(op) = find_word_call_open_paren(unq, hf_from, hf, false) {
            hf_from = op + 1;
            if !is_static_first_arg_call(line, op, false) {
                return true;
            }
        }
    }
    let mut md5_from = 0usize;
    while let Some(op) = find_word_call_open_paren(unq, md5_from, "md5", false) {
        md5_from = op + 1;
        let after = unq.get(op + 1..).unwrap_or("").trim_start();
        let ab = after.as_bytes();
        for sg in [b"$_post".as_slice(), b"$_get".as_slice(), b"$_request".as_slice()] {
            if ab.get(..sg.len()).map(|w| w.eq_ignore_ascii_case(sg)).unwrap_or(false) {
                return true;
            }
        }
    }
    let mut sha1_from = 0usize;
    while let Some(op) = find_word_call_open_paren(unq, sha1_from, "sha1", false) {
        sha1_from = op + 1;
        let after = unq.get(op + 1..).unwrap_or("").trim_start();
        if after.starts_with("$_") {
            return true;
        }
    }
    false
}

fn is_static_dom_literal_rhs(rhs: &str) -> bool {
    let t = rhs.trim_start();
    let b = t.as_bytes();
    if b.is_empty() || !matches!(b[0], b'\'' | b'"' | b'`') {
        return false;
    }
    let q = b[0];
    let mut k = 1usize;
    while k < b.len() {
        if b[k] == b'\\' && k + 1 < b.len() {
            k += 2;
            continue;
        }
        if b[k] == q {
            let tail = t.get(k + 1..).unwrap_or("").trim();
            if tail.is_empty() {
                return true;
            }
            let tb = tail.as_bytes();
            return matches!(tb[0], b';' | b',' | b')' | b'}') && !tb.contains(&b'+');
        }
        if matches!(b[k], b'$' | b'+' | b'{') {
            return false;
        }
        k += 1;
    }
    false
}

fn match_baseline_cwe79(unq: &str, line: &str) -> bool {
    if has_dom_sanitizer(line) {
        return false;
    }
    let ub = unq.as_bytes();
    for prop in [b".innerhtml".as_slice(), b".outerhtml".as_slice()] {
        if ub.len() >= prop.len() {
            let mut i = 0usize;
            while i + prop.len() <= ub.len() {
                if ub[i..i + prop.len()].eq_ignore_ascii_case(prop) {
                    let right_idx = i + prop.len();
                    if right_idx == ub.len() || !is_word_byte(ub[right_idx]) {
                        let mut k = right_idx;
                        while k < ub.len() && ub[k].is_ascii_whitespace() {
                            k += 1;
                        }
                        let eq_pos = if k + 1 < ub.len() && ub[k] == b'+' && ub[k + 1] == b'=' {
                            Some(k + 1)
                        } else if k < ub.len()
                            && ub[k] == b'='
                            && (k + 1 >= ub.len() || ub[k + 1] != b'=')
                        {
                            Some(k)
                        } else {
                            None
                        };
                        if let Some(ep) = eq_pos {
                            let rhs = line.get(ep + 1..).unwrap_or("");
                            if !is_static_dom_literal_rhs(rhs) {
                                return true;
                            }
                        }
                    }
                }
                i += 1;
            }
        }
    }
    if contains_word_ci(unq, "dangerouslysetinnerhtml")
        && !contains_ci(unq, "dangerouslysetinnerhtml?:")
        && !unq.trim_start().starts_with("interface ")
    {
        let mut is_static_react_html = false;
        if let Some(hpos) = line.find("__html") {
            let after_h = line.get(hpos + 6..).unwrap_or("");
            if let Some(cpos) = after_h.find(':') {
                let mut val_s = after_h.get(cpos + 1..).unwrap_or("").trim();
                while val_s.ends_with('}') || val_s.ends_with('/') || val_s.ends_with('>') || val_s.ends_with(';') {
                    val_s = val_s[..val_s.len() - 1].trim();
                }
                if is_static_dom_literal_rhs(val_s) {
                    is_static_react_html = true;
                }
            }
        }
        if !is_static_react_html {
            return true;
        }
    }
    let mut dw_from = 0usize;
    while let Some(op) = find_word_call_open_paren(unq, dw_from, "document.write", false) {
        dw_from = op + 1;
        let arg_tail_all = line.get(op + 1..).unwrap_or("");
        let arg_tail = arg_tail_all.split(';').next().unwrap_or("");
        if !is_static_dom_literal_rhs(arg_tail) {
            return true;
        }
    }
    if ub.len() >= 6 {
        let mut i = 0usize;
        while i + 6 <= ub.len() {
            if ub[i..i + 6].eq_ignore_ascii_case(b"v-html")
                && (i == 0 || !is_word_byte(ub[i - 1]))
            {
                let mut k = i + 6;
                while k < ub.len() && ub[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k < ub.len() && ub[k] == b'=' {
                    return true;
                }
            }
            i += 1;
        }
    }
    for ng in [
        "bypasssecuritytrusthtml",
        "bypasssecuritytrustscript",
        "bypasssecuritytrustresourceurl",
    ] {
        if contains_word_ci(unq, ng) {
            return true;
        }
    }
    false
}

fn match_baseline_cwe295(unq: &str, line: &str) -> bool {
    let ub = unq.as_bytes();
    let lb = line.as_bytes();
    let isv = b"insecureskipverify";
    if ub.len() >= isv.len() {
        let mut i = 0usize;
        while i + isv.len() <= ub.len() {
            if ub[i..i + isv.len()].eq_ignore_ascii_case(isv)
                && (i == 0 || !is_word_byte(ub[i - 1]))
            {
                let mut k = i + isv.len();
                while k < ub.len() && ub[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k < ub.len() && ub[k] == b':' {
                    k += 1;
                    while k < ub.len() && ub[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if ub.get(k..k + 4).map(|s| s.eq_ignore_ascii_case(b"true")).unwrap_or(false)
                        && (k + 4 == ub.len() || !is_word_byte(ub[k + 4]))
                    {
                        return true;
                    }
                }
            }
            i += 1;
        }
    }
    let ntls = b"node_tls_reject_unauthorized";
    if ub.len() >= ntls.len() {
        let mut i = 0usize;
        while i + ntls.len() <= ub.len() {
            if ub[i..i + ntls.len()].eq_ignore_ascii_case(ntls) {
                let mut k = i + ntls.len();
                while k < ub.len() && ub[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k < ub.len() && ub[k] == b'=' {
                    k += 1;
                    while k < lb.len() && lb[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if lb.get(k..k + 3) == Some(b"'0'") || lb.get(k..k + 3) == Some(b"\"0\"") {
                        return true;
                    }
                }
            }
            i += 1;
        }
    }
    let copt = b"curlopt_ssl_verifypeer";
    if ub.len() >= copt.len() {
        let mut i = 0usize;
        while i + copt.len() <= ub.len() {
            if ub[i..i + copt.len()].eq_ignore_ascii_case(copt) {
                let mut k = i + copt.len();
                while k < ub.len() && ub[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k < ub.len() && ub[k] == b',' {
                    k += 1;
                    while k < ub.len() && ub[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if (ub.get(k..k + 5).map(|s| s.eq_ignore_ascii_case(b"false")).unwrap_or(false)
                        && (k + 5 == ub.len() || !is_word_byte(ub[k + 5])))
                        || (k < ub.len()
                            && ub[k] == b'0'
                            && (k + 1 == ub.len() || !is_word_byte(ub[k + 1])))
                    {
                        return true;
                    }
                }
            }
            i += 1;
        }
    }
    false
}

fn match_baseline_cwe611(unq: &str, line: &str, file_has_defusedxml: bool) -> bool {
    if file_has_defusedxml {
        return false;
    }
    let ub = unq.as_bytes();
    let re_tok = b"resolve_entities";
    if ub.len() >= re_tok.len() {
        let mut i = 0usize;
        while i + re_tok.len() <= ub.len() {
            if ub[i..i + re_tok.len()].eq_ignore_ascii_case(re_tok)
                && (i == 0 || !is_word_byte(ub[i - 1]))
            {
                let mut k = i + re_tok.len();
                while k < ub.len() && ub[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k < ub.len() && ub[k] == b'=' {
                    k += 1;
                    while k < ub.len() && ub[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if ub.get(k..k + 5).map(|s| s.eq_ignore_ascii_case(b"false")).unwrap_or(false) {
                        return false;
                    }
                    if ub.get(k..k + 4).map(|s| s.eq_ignore_ascii_case(b"true")).unwrap_or(false)
                        && (k + 4 == ub.len() || !is_word_byte(ub[k + 4]))
                    {
                        return true;
                    }
                }
            }
            i += 1;
        }
    }
    if contains_word_ci(unq, "libxml_noent") {
        return true;
    }
    let mut sf_from = 0usize;
    while let Some(op) = find_word_call_open_paren(unq, sf_from, "setfeature", false) {
        sf_from = op + 1;
        let call_tail = line.get(op + 1..).unwrap_or("");
        if let Some(close_p) = call_tail.find(')') {
            let inside = call_tail.get(..close_p).unwrap_or("");
            if contains_ci(inside, "disallow-doctype-decl") && contains_word_ci(inside, "false") {
                return true;
            }
        }
    }
    false
}

struct BaselineRuleMeta {
    title: &'static str,
    category: &'static str,
    severity: &'static str,
    cvss: f64,
    vector: &'static str,
    cwe: &'static str,
    owasp: &'static str,
    remediation: &'static str,
}

const BASELINE_RULES_META: [BaselineRuleMeta; 11] = [
    BaselineRuleMeta {
        title: "Potential SQL Injection (Raw Query Concatenation)",
        category: "Injection (SAST)",
        severity: "High",
        cvss: 8.6,
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L",
        cwe: "CWE-89",
        owasp: "A03:2021 - Injection",
        remediation: "Parametrlangan so'rovlar (Prepared Statements / ORM parameter binding) ishlating.",
    },
    BaselineRuleMeta {
        title: "Potential OS Command Injection Sink",
        category: "RCE / Command Injection (SAST)",
        severity: "Critical",
        cvss: 9.8,
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cwe: "CWE-78",
        owasp: "A03:2021 - Injection",
        remediation: "shell=True ishlatmang; foydalanuvchi kiritmasini argumentlar ro'yxati sifatida uzating va oq ro'yxat (allowlist) bilan tekshiring.",
    },
    BaselineRuleMeta {
        title: "Unsafe Deserialization / Code Eval Sink",
        category: "Insecure Deserialization (SAST)",
        severity: "High",
        cvss: 8.8,
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L",
        cwe: "CWE-502",
        owasp: "A08:2021 - Software and Data Integrity Failures",
        remediation: "yaml.safe_load() yoki JSON formatidan foydalaning; ishonchsiz ma'lumotlarda eval/pickle ishlatmang.",
    },
    BaselineRuleMeta {
        title: "Hardcoded Credential or Secret Key in Source",
        category: "Cryptographic / Secret Exposure (SAST)",
        severity: "High",
        cvss: 7.5,
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        cwe: "CWE-798",
        owasp: "A07:2021 - Identification and Authentication Failures",
        remediation: "Maxfiy kalitlarni kod ichida emas, Environment Variables (.env / Vault) orqali yuklang.",
    },
    BaselineRuleMeta {
        title: "Potential Server-Side Request Forgery (SSRF) Sink",
        category: "SSRF (SAST)",
        severity: "High",
        cvss: 8.2,
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N",
        cwe: "CWE-918",
        owasp: "A10:2021 - Server-Side Request Forgery",
        remediation: "Foydalanuvchi kiritgan URL manzillarini oq ro'yxat (allowlist) bilan tekshiring va ichki IP (127.0.0.1, 169.254.169.254, RFC1918) manzillarni bloklang.",
    },
    BaselineRuleMeta {
        title: "Potential Local File Inclusion / Path Traversal Sink",
        category: "LFI / Path Traversal (SAST)",
        severity: "High",
        cvss: 7.8,
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        cwe: "CWE-22",
        owasp: "A01:2021 - Broken Access Control",
        remediation: "Fayl yo'llarini os.path.basename() yoki realpath() orqali asosiy katalog ichida ekanligini tekshiring.",
    },
    BaselineRuleMeta {
        title: "Server-Side Template Injection (SSTI) Sink",
        category: "Injection / SSTI (SAST)",
        severity: "Critical",
        cvss: 9.3,
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cwe: "CWE-1336",
        owasp: "A03:2021 - Injection",
        remediation: "Foydalanuvchi kiritmasini shablon kodi sifatida kompilatsiya qilmang; statik shablon fayllariga kontekst o'zgaruvchisi sifatida uzating.",
    },
    BaselineRuleMeta {
        title: "Weak Cryptographic Hash Algorithm (MD5 / SHA1) for Security",
        category: "Cryptographic Failure (SAST)",
        severity: "Medium",
        cvss: 5.3,
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        cwe: "CWE-328",
        owasp: "A02:2021 - Cryptographic Failures",
        remediation: "Parollar uchun Argon2id yoki bcrypt, xeshlar uchun SHA-256 / SHA-3 ishlating.",
    },
    BaselineRuleMeta {
        title: "DOM-Based XSS Sink in Source Code (innerHTML / dangerouslySetInnerHTML)",
        category: "Cross-Site Scripting (SAST)",
        severity: "High",
        cvss: 7.5,
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        cwe: "CWE-79",
        owasp: "A03:2021 - Injection",
        remediation: "innerHTML o'rniga textContent ishlating yoki DOMPurify orqali HTML kiritmani sanitizatsiya qiling.",
    },
    BaselineRuleMeta {
        title: "Disabled TLS Certificate Verification in Application Code",
        category: "Cryptographic Failure (SAST)",
        severity: "Medium",
        cvss: 5.9,
        vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N",
        cwe: "CWE-295",
        owasp: "A02:2021 - Cryptographic Failures",
        remediation: "Chiquvchi HTTPS ulanishlarda sertifikat tekshiruvini o'chirmang; xususiy CA sertifikat zanjirini yuklang.",
    },
    BaselineRuleMeta {
        title: "Unsafe XML External Entity (XXE) Parser Configuration",
        category: "XXE / Parser Configuration (SAST)",
        severity: "High",
        cvss: 7.5,
        vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        cwe: "CWE-611",
        owasp: "A05:2021 - Security Misconfiguration",
        remediation: "XML parserda tashqi entity (`resolve_entities=False`) va DTD yuklashni o'chiring (`defusedxml` ishlating).",
    },
];

pub fn analyze_baseline_sinks(target: &str, src: &str) -> Vec<SastFinding> {
    if src.is_empty() || is_test_or_fixture_target(target) {
        return Vec::new();
    }
    let ext = target
        .rsplit('.')
        .next()
        .unwrap_or(target)
        .trim_start_matches('.')
        .to_ascii_lowercase();
    let safe_lines: HashSet<usize> = match ext.as_str() {
        "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts" | "vue" => analyze_js_ts_taint(src).1,
        "go" => analyze_go_java_taint(src, true).1,
        "java" => analyze_go_java_taint(src, false).1,
        "php" => analyze_php_cs_taint(src, true).1,
        "cs" => analyze_php_cs_taint(src, false).1,
        _ => HashSet::new(),
    };

    let html_cleaned = strip_html_comments_preserve_lines(src);
    let comment_cleaned = clean_source_by_ext(&html_cleaned, target);
    let effective_src = if matches!(ext.as_str(), "py" | "python") {
        blank_py_non_f_triple_quotes(&comment_cleaned)
    } else {
        comment_cleaned
    };
    let file_has_defusedxml = contains_ci(&effective_src, "defusedxml");

    let mut findings: Vec<SastFinding> = Vec::new();
    let mut rule_counts = [0usize; 11];

    for (idx0, line) in effective_src.lines().enumerate() {
        let lineno = idx0 + 1;
        let s_line = line.trim();
        if s_line.is_empty()
            || s_line.len() > 900
            || s_line.starts_with("//")
            || s_line.starts_with('#')
            || s_line.starts_with("/*")
            || s_line.starts_with('*')
        {
            continue;
        }
        let unq = mask_unquoted_line(line);
        let in_safe = safe_lines.contains(&lineno);

        for r_idx in 0..11usize {
            if rule_counts[r_idx] >= 5 {
                continue;
            }
            if in_safe && (r_idx == 0 || r_idx == 8) {
                continue;
            }
            let cwe798_val = if r_idx == 3 {
                match_baseline_cwe798(&unq, line)
            } else {
                None
            };
            let matched = match r_idx {
                0 => match_baseline_cwe89(&unq, line),
                1 => match_baseline_cwe78(&unq, line),
                2 => match_baseline_cwe502(&unq, line),
                3 => cwe798_val.is_some(),
                4 => match_baseline_cwe918(&unq),
                5 => match_baseline_cwe22(&unq),
                6 => match_baseline_cwe1336(&unq, line),
                7 => match_baseline_cwe328(&unq, line),
                8 => match_baseline_cwe79(&unq, line),
                9 => match_baseline_cwe295(&unq, line),
                10 => match_baseline_cwe611(&unq, line, file_has_defusedxml),
                _ => false,
            };
            if matched {
                rule_counts[r_idx] += 1;
                let is_frontend_ext = matches!(
                    ext.as_str(),
                    "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts" | "vue" | "html" | "htm"
                ) || contains_ci(target, "sourcemaps");
                let aiza_hit = cwe798_val.filter(|sv| {
                    is_frontend_ext
                        && sv.len() == 39
                        && sv.starts_with("AIza")
                        && sv
                            .as_bytes()
                            .get(4..)
                            .map(|r| r.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_'))
                            .unwrap_or(false)
                });
                if let Some(ak) = aiza_hit {
                    let k12 = ak.get(..12).unwrap_or(ak);
                    findings.push(SastFinding {
                        lineno,
                        title: format!("Client-Side Google Browser API Key Restriction Advisory ({k12}...)"),
                        category: "Cloud / API Key Restriction Posture",
                        severity: "Low",
                        cvss: 3.7,
                        vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
                        cwe: "CWE-284",
                        owasp: "A05:2021 - Security Misconfiguration",
                        remediation: "Google Cloud Console -> Credentials bo'limida ushbu API kalit uchun qat'iy HTTP Referrer va API xizmat cheklovlarini yoqing.".to_string(),
                    });
                } else {
                    let meta = &BASELINE_RULES_META[r_idx];
                    findings.push(SastFinding {
                        lineno,
                        title: meta.title.to_string(),
                        category: meta.category,
                        severity: meta.severity,
                        cvss: meta.cvss,
                        vector: meta.vector,
                        cwe: meta.cwe,
                        owasp: meta.owasp,
                        remediation: meta.remediation.to_string(),
                    });
                }
            }
        }
    }
    findings
}
