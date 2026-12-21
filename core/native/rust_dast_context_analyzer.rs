// DEADHAND Memory-Safe HTML5 & JS Output-Encoding Context Verifier (ABI=1000)
// SPDX-License-Identifier: MIT
// Replaces slow Python BeautifulSoup reflection checks with a single-pass lexical
// state machine tracking HTML comments, non-executable JSON scripts (__NEXT_DATA__),
// inert rawtext, quoted/unquoted attributes, URI attributes, and JS string/template literals.

#[derive(Clone, Copy, PartialEq, Eq)]
enum JsSubState {
    Code,
    SingleQuote,
    DoubleQuote,
    TemplateLit,
    LineComment,
    BlockComment,
    RegexLit { in_class: bool },
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ReflectionVerdict {
    pub executable: bool,
    pub severity: &'static str,
    pub cvss: &'static str,
    pub qod: u32,
    pub context: &'static str,
    pub verdict: &'static str,
}

fn json_escape_into(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push(' '),
            c => out.push(c),
        }
    }
}

fn format_verdict_json(v: ReflectionVerdict, in_exec_script: bool, detail: &str) -> String {
    let mut out = String::with_capacity(220 + detail.len());
    out.push_str("{\"executable\":");
    out.push_str(if v.executable { "true" } else { "false" });
    out.push_str(",\"in_exec_script\":");
    out.push_str(if in_exec_script { "true" } else { "false" });
    out.push_str(",\"verdict\":\"");
    out.push_str(v.verdict);
    out.push_str("\",\"context\":\"");
    out.push_str(v.context);
    out.push_str("\",\"severity\":\"");
    out.push_str(v.severity);
    out.push_str("\",\"cvss\":");
    out.push_str(v.cvss);
    out.push_str(",\"qod\":");
    out.push_str(&v.qod.to_string());
    out.push_str(",\"detail\":\"");
    json_escape_into(&mut out, detail);
    out.push_str("\"}");
    out
}

#[inline]
fn eq_ascii_ci(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| x.eq_ignore_ascii_case(y))
}

#[inline]
fn contains_ascii_ci(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || hay.len() < needle.len() {
        return false;
    }
    hay.windows(needle.len()).any(|w| eq_ascii_ci(w, needle))
}

fn is_browser_renderable_mime(ctype_hdr: &[u8], body: &[u8]) -> bool {
    if contains_ascii_ci(ctype_hdr, b"attachment") {
        return false;
    }
    let mime_part = match ctype_hdr.iter().position(|&b| b == b'|' || b == b';') {
        Some(idx) => &ctype_hdr[..idx],
        None => ctype_hdr,
    };
    let trimmed = super::trim_ascii(mime_part);
    if trimmed.is_empty() {
        let head = super::trim_ascii(&body[..body.len().min(256)]);
        return head.starts_with(b"<") && (contains_ascii_ci(head, b"<html") || contains_ascii_ci(head, b"<!doctype html"));
    }
    contains_ascii_ci(trimmed, b"text/html")
        || contains_ascii_ci(trimmed, b"application/xhtml")
        || contains_ascii_ci(trimmed, b"image/svg+xml")
}

fn classify_script_tag_is_exec(attr_bytes: &[u8]) -> bool {
    if contains_ascii_ci(attr_bytes, b"__next_data__")
        || contains_ascii_ci(attr_bytes, b"__nuxt_data__")
        || contains_ascii_ci(attr_bytes, b"application/json")
        || contains_ascii_ci(attr_bytes, b"application/ld+json")
        || contains_ascii_ci(attr_bytes, b"importmap")
        || contains_ascii_ci(attr_bytes, b"speculationrules")
        || contains_ascii_ci(attr_bytes, b"text/template")
        || contains_ascii_ci(attr_bytes, b"text/x-template")
        || contains_ascii_ci(attr_bytes, b"text/plain")
    {
        return false;
    }
    true
}

fn is_inert_rawtext_tag(tag: &[u8]) -> bool {
    eq_ascii_ci(tag, b"textarea")
        || eq_ascii_ci(tag, b"title")
        || eq_ascii_ci(tag, b"style")
        || eq_ascii_ci(tag, b"noscript")
        || eq_ascii_ci(tag, b"xmp")
        || eq_ascii_ci(tag, b"noembed")
}

fn is_uri_nav_attr(attr_name: &[u8]) -> bool {
    eq_ascii_ci(attr_name, b"href")
        || eq_ascii_ci(attr_name, b"src")
        || eq_ascii_ci(attr_name, b"action")
        || eq_ascii_ci(attr_name, b"formaction")
        || eq_ascii_ci(attr_name, b"data")
}

fn is_event_handler_attr(attr_name: &[u8]) -> bool {
    attr_name.len() >= 4 && eq_ascii_ci(&attr_name[..2], b"on") && attr_name[2].is_ascii_alphabetic()
}

fn rank_verdict(v: ReflectionVerdict) -> u32 {
    if !v.executable {
        return 0;
    }
    if v.severity == "High" {
        200 + v.qod
    } else if v.severity == "Medium" {
        100 + v.qod
    } else {
        50 + v.qod
    }
}

fn pick_higher(cur: Option<ReflectionVerdict>, cand: ReflectionVerdict) -> Option<ReflectionVerdict> {
    match cur {
        None => Some(cand),
        Some(prev) => {
            if rank_verdict(cand) > rank_verdict(prev) {
                Some(cand)
            } else {
                Some(prev)
            }
        }
    }
}

fn has_post_quote_residue(after_quote: &[u8]) -> bool {
    if after_quote.is_empty() {
        return false;
    }
    let first = after_quote[0];
    if first == b'>' || first == b'/' || first.is_ascii_whitespace() {
        return false;
    }
    true
}

fn decode_html_attr_entities_rs(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == b'&' {
            let rem = &raw[i..];
            if rem.len() >= 6 && eq_ascii_ci(&rem[..6], b"&quot;") {
                out.push(b'"');
                i += 6;
                continue;
            }
            if rem.len() >= 6 && eq_ascii_ci(&rem[..6], b"&apos;") {
                out.push(b'\'');
                i += 6;
                continue;
            }
            if rem.len() >= 5 && (eq_ascii_ci(&rem[..5], b"&#39;") || eq_ascii_ci(&rem[..5], b"&#34;")) {
                out.push(if rem[3] == b'9' { b'\'' } else { b'"' });
                i += 5;
                continue;
            }
            if rem.len() >= 6 && (eq_ascii_ci(&rem[..6], b"&#x27;") || eq_ascii_ci(&rem[..6], b"&#x22;") || eq_ascii_ci(&rem[..6], b"&#x60;")) {
                let ch = match rem[4].to_ascii_lowercase() {
                    b'7' => b'\'',
                    b'2' => b'"',
                    _ => b'`',
                };
                out.push(ch);
                i += 6;
                continue;
            }
            if rem.len() >= 5 && eq_ascii_ci(&rem[..5], b"&#96;") {
                out.push(b'`');
                i += 5;
                continue;
            }
            if rem.len() >= 4 && eq_ascii_ci(&rem[..4], b"&lt;") {
                out.push(b'<');
                i += 4;
                continue;
            }
            if rem.len() >= 4 && eq_ascii_ci(&rem[..4], b"&gt;") {
                out.push(b'>');
                i += 4;
                continue;
            }
            if rem.len() >= 5 && eq_ascii_ci(&rem[..5], b"&amp;") {
                out.push(b'&');
                i += 5;
                continue;
            }
        }
        out.push(raw[i]);
        i += 1;
    }
    out
}

fn lex_js_attr_quote_state(src: &[u8]) -> (Option<u8>, bool) {
    let mut active_q: Option<u8> = None;
    let mut escaped = false;
    let mut i = 0usize;
    while i < src.len() {
        let b = src[i];
        if let Some(q) = active_q {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                active_q = None;
            }
            i += 1;
            continue;
        }
        if i + 1 < src.len() && b == b'/' && src[i + 1] == b'/' {
            while i < src.len() && src[i] != b'\n' && src[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        if i + 1 < src.len() && b == b'/' && src[i + 1] == b'*' {
            i += 2;
            while i + 1 < src.len() && !(src[i] == b'*' && src[i + 1] == b'/') {
                i += 1;
            }
            if i + 1 >= src.len() {
                return (Some(b'/'), false);
            }
            i += 2;
            continue;
        }
        if b == b'\'' || b == b'"' || b == b'`' {
            active_q = Some(b);
            escaped = false;
        }
        i += 1;
    }
    (active_q, escaped)
}

fn verify_event_handler_js_breakout(val_slice: &[u8], m_rel: usize, m_end: usize) -> bool {
    let raw_rem = &val_slice[m_end..];
    if raw_rem.is_empty() {
        return false;
    }
    if raw_rem.len() >= 3 && raw_rem[0] == b'%' && raw_rem[1].is_ascii_hexdigit() && raw_rem[2].is_ascii_hexdigit() {
        return false;
    }
    let before_dec = decode_html_attr_entities_rs(&val_slice[..m_rel]);
    let after_dec = decode_html_attr_entities_rs(raw_rem);
    if after_dec.is_empty() {
        return false;
    }
    let (pre_state, trailing_bs) = lex_js_attr_quote_state(&before_dec);
    if pre_state == Some(b'/') {
        return false;
    }
    let mut tail_end = 0usize;
    while tail_end < after_dec.len() && tail_end < 16 {
        let c = after_dec[tail_end];
        if matches!(c, b'"' | b'\'' | b'`' | b'<' | b'>' | b'/' | b'\\' | b';' | b'(' | b')') {
            tail_end += 1;
        } else {
            break;
        }
    }
    let probe_tail = &after_dec[..tail_end];
    if probe_tail.is_empty() {
        return false;
    }

    match pre_state {
        None => {
            let boundary_ok = before_dec.is_empty() || {
                let prev = before_dec[before_dec.len() - 1];
                !(prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'$')
            };
            boundary_ok
                && probe_tail
                    .iter()
                    .any(|&c| matches!(c, b'\'' | b'"' | b'`' | b';' | b'(' | b')' | b'<'))
        }
        Some(js_q) => {
            let mut esc = trailing_bs && m_rel == m_end;
            let mut broke_at: Option<usize> = None;
            for (idx, &c) in probe_tail.iter().enumerate() {
                if esc {
                    esc = false;
                    continue;
                }
                if c == b'\\' {
                    esc = true;
                    continue;
                }
                if c == js_q || (js_q == b'`' && c == b'$' && after_dec.get(idx + 1) == Some(&b'{')) {
                    broke_at = Some(idx);
                    break;
                }
            }
            let Some(b_idx) = broke_at else {
                return false;
            };
            let rest_probe = &probe_tail[b_idx + 1..];
            let has_extra_probe_canary = rest_probe
                .iter()
                .any(|&c| matches!(c, b'"' | b'\'' | b'`' | b'<' | b'>'));
            if has_extra_probe_canary {
                return true;
            }
            let mut full_dec = before_dec;
            full_dec.extend_from_slice(&val_slice[m_rel..m_end]);
            full_dec.extend_from_slice(&after_dec);
            let (end_state, _) = lex_js_attr_quote_state(&full_dec);
            end_state.is_some()
        }
    }
}

fn eval_quoted_attr_hit(
    attr_name: &[u8],
    val_slice: &[u8],
    after_q: &[u8],
    q: u8,
    marker: &[u8],
) -> Option<ReflectionVerdict> {
    let m_rel = val_slice.windows(marker.len()).position(|w| eq_ascii_ci(w, marker))?;
    let m_end = m_rel + marker.len();
    let rem_in_val = &val_slice[m_end..];
    let only_delims_in_rem = rem_in_val.len() <= 14
        && rem_in_val.iter().all(|&c| {
            c.is_ascii_alphanumeric()
                || matches!(c, b'"' | b'\'' | b'`' | b'<' | b'>' | b'/' | b'\\' | b'&' | b';' | b'#')
        });
    if only_delims_in_rem && has_post_quote_residue(after_q) {
        let (ctx, v_id) = if q == b'"' {
            ("html_attr_dq", "HTML_ATTR_DQ_BREAKOUT")
        } else {
            ("html_attr_sq", "HTML_ATTR_SQ_BREAKOUT")
        };
        return Some(ReflectionVerdict {
            executable: true,
            severity: "High",
            cvss: "7.2",
            qod: 99,
            context: ctx,
            verdict: v_id,
        });
    }
    if is_uri_nav_attr(attr_name) && super::trim_ascii(&val_slice[..m_rel]).is_empty() {
        let full_from_marker = &val_slice[m_rel..];
        if let Some(colon_idx) = full_from_marker.iter().position(|&c| c == b':') {
            let scheme_cand = &full_from_marker[..colon_idx];
            let valid_rfc3986_scheme = !scheme_cand.is_empty()
                && scheme_cand[0].is_ascii_alphabetic()
                && scheme_cand
                    .iter()
                    .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'));
            if valid_rfc3986_scheme {
                return Some(ReflectionVerdict {
                    executable: true,
                    severity: "High",
                    cvss: "7.1",
                    qod: 96,
                    context: "html_uri_attr",
                    verdict: "URI_ATTR_SCHEME_CONTROL",
                });
            }
        }
    }
    if is_event_handler_attr(attr_name) && verify_event_handler_js_breakout(val_slice, m_rel, m_end) {
        return Some(ReflectionVerdict {
            executable: true,
            severity: "High",
            cvss: "7.4",
            qod: 98,
            context: "html_event_attr",
            verdict: "EVENT_HANDLER_ATTR_BREAKOUT",
        });
    }
    None
}

fn inspect_tag_attributes(tag_bytes: &[u8], marker: &[u8]) -> Option<ReflectionVerdict> {
    if marker.is_empty() || tag_bytes.len() < marker.len() {
        return None;
    }
    let mut best: Option<ReflectionVerdict> = None;
    let mut i = 0usize;
    while i < tag_bytes.len() && !tag_bytes[i].is_ascii_whitespace() && tag_bytes[i] != b'/' && tag_bytes[i] != b'>' {
        i += 1;
    }
    while i < tag_bytes.len() {
        while i < tag_bytes.len() && (tag_bytes[i].is_ascii_whitespace() || tag_bytes[i] == b'/') {
            i += 1;
        }
        if i >= tag_bytes.len() || tag_bytes[i] == b'>' {
            break;
        }
        let name_start = i;
        while i < tag_bytes.len() && !tag_bytes[i].is_ascii_whitespace() && tag_bytes[i] != b'=' && tag_bytes[i] != b'>' {
            i += 1;
        }
        let attr_name = &tag_bytes[name_start..i];
        if contains_ascii_ci(attr_name, marker) {
            best = pick_higher(
                best,
                ReflectionVerdict {
                    executable: true,
                    severity: "High",
                    cvss: "7.2",
                    qod: 98,
                    context: "html_attr_name",
                    verdict: "HTML_ATTR_NAME_INJECTION",
                },
            );
        }
        while i < tag_bytes.len() && tag_bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= tag_bytes.len() || tag_bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < tag_bytes.len() && tag_bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= tag_bytes.len() {
            break;
        }
        let q = tag_bytes[i];
        if q == b'"' || q == b'\'' {
            i += 1;
            let val_start = i;
            while i < tag_bytes.len() && tag_bytes[i] != q {
                i += 1;
            }
            let val_slice = &tag_bytes[val_start..i];
            let after_q = if i + 1 < tag_bytes.len() { &tag_bytes[i + 1..] } else { &[][..] };
            if let Some(hit) = eval_quoted_attr_hit(attr_name, val_slice, after_q, q, marker) {
                best = pick_higher(best, hit);
            }
            if i < tag_bytes.len() && tag_bytes[i] == q {
                i += 1;
            }
        } else {
            let val_start = i;
            while i < tag_bytes.len() && !tag_bytes[i].is_ascii_whitespace() && tag_bytes[i] != b'>' {
                i += 1;
            }
            let val_slice = &tag_bytes[val_start..i];
            let after_u = if i < tag_bytes.len() { &tag_bytes[i..] } else { &[][..] };
            if let Some(m_rel) = val_slice.windows(marker.len()).position(|w| eq_ascii_ci(w, marker)) {
                let rem = &val_slice[m_rel + marker.len()..];
                let has_delim = rem.iter().any(|&c| c == b'"' || c == b'\'' || c == b'<' || c == b'`' || c == b'=');
                let ws_break = rem.is_empty() && after_u.starts_with(b" ") && after_u.len() > 1 && (after_u[1] == b'"' || after_u[1] == b'\'' || after_u[1] == b'<');
                if has_delim || ws_break {
                    best = pick_higher(
                        best,
                        ReflectionVerdict {
                            executable: true,
                            severity: "High",
                            cvss: "7.2",
                            qod: 98,
                            context: "html_attr_unquoted",
                            verdict: "HTML_ATTR_UNQUOTED_BREAKOUT",
                        },
                    );
                }
            }
        }
    }
    best
}

#[inline]
fn is_js_stmt_end(b: u8) -> bool {
    matches!(b, b';' | b',' | b')' | b']' | b'}' | b'+' | b':' | b'\r' | b'\n')
}

fn check_js_quote_breakout(after: &[u8], q: u8) -> bool {
    let lim = after.len().min(14);
    let mut k = 0usize;
    while k < lim {
        let c = after[k];
        if c == b'\\' {
            k += 2;
            continue;
        }
        if c == q {
            let mut nxt_idx = k + 1;
            while nxt_idx < after.len() && (after[nxt_idx] == b' ' || after[nxt_idx] == b'\t') {
                nxt_idx += 1;
            }
            if nxt_idx >= after.len() {
                return false;
            }
            return !is_js_stmt_end(after[nxt_idx]);
        }
        k += 1;
    }
    false
}

#[inline]
fn has_raw_close_delims(after: &[u8]) -> bool {
    let win = &after[..after.len().min(12)];
    if let Some(lt) = win.iter().position(|&b| b == b'<') {
        let rem = &win[lt + 1..];
        if let Some(sl) = rem.iter().position(|&b| b == b'/') {
            return rem[sl + 1..].contains(&b'>');
        }
    }
    false
}

fn eval_js_state_at_marker(
    st: JsSubState,
    after: &[u8],
    closed_immediately_after_marker: bool,
) -> Option<ReflectionVerdict> {
    let raw_close = (after.is_empty() && closed_immediately_after_marker)
        || has_raw_close_delims(after);
    if raw_close {
        return Some(ReflectionVerdict {
            executable: true,
            severity: "High",
            cvss: "7.2",
            qod: 99,
            context: "inline_script_tag_close",
            verdict: "SCRIPT_CLOSE_TAG_BREAKOUT",
        });
    }
    match st {
        JsSubState::Code => Some(ReflectionVerdict {
            executable: true,
            severity: "High",
            cvss: "7.5",
            qod: 99,
            context: "inline_script_code",
            verdict: "JS_CODE_EXPRESSION",
        }),
        JsSubState::DoubleQuote if check_js_quote_breakout(after, b'"') => Some(ReflectionVerdict {
            executable: true,
            severity: "High",
            cvss: "7.2",
            qod: 98,
            context: "inline_script_dq",
            verdict: "JS_DQ_STRING_BREAKOUT",
        }),
        JsSubState::SingleQuote if check_js_quote_breakout(after, b'\'') => Some(ReflectionVerdict {
            executable: true,
            severity: "High",
            cvss: "7.2",
            qod: 98,
            context: "inline_script_sq",
            verdict: "JS_SQ_STRING_BREAKOUT",
        }),
        JsSubState::TemplateLit
            if check_js_quote_breakout(after, b'`')
                || after[..after.len().min(10)].windows(2).any(|w| w == b"${") =>
        {
            Some(ReflectionVerdict {
                executable: true,
                severity: "High",
                cvss: "7.4",
                qod: 98,
                context: "inline_script_template",
                verdict: "JS_TEMPLATE_LITERAL_BREAKOUT",
            })
        }
        _ => None,
    }
}

fn inspect_exec_script_slice(
    script_bytes: &[u8],
    marker: &[u8],
    closed_immediately_after_marker: bool,
) -> (bool, Option<ReflectionVerdict>) {
    if marker.is_empty() || script_bytes.len() < marker.len() {
        return (false, None);
    }
    let mut found_canary = false;
    let mut best: Option<ReflectionVerdict> = None;
    let mut st = JsSubState::Code;
    let mut prev_non_ws: u8 = 0;
    let mut last_ident: Vec<u8> = Vec::new();
    let mut cur_ident: Vec<u8> = Vec::new();
    let mut tpl_brace_stack: Vec<usize> = Vec::new();
    let mut i = 0usize;
    while i < script_bytes.len() {
        if i + marker.len() <= script_bytes.len() && eq_ascii_ci(&script_bytes[i..i + marker.len()], marker) {
            if st != JsSubState::LineComment && st != JsSubState::BlockComment {
                found_canary = true;
            }
            let after = &script_bytes[i + marker.len()..];
            if let Some(hit) = eval_js_state_at_marker(st, after, closed_immediately_after_marker) {
                best = pick_higher(best, hit);
            }
        }
        let c = script_bytes[i];
        match st {
            JsSubState::Code => {
                if c.is_ascii_alphanumeric() || c == b'_' || c == b'$' {
                    if cur_ident.len() < 24 {
                        cur_ident.push(c);
                    }
                    prev_non_ws = c;
                    i += 1;
                    continue;
                }
                if !cur_ident.is_empty() {
                    last_ident.clear();
                    last_ident.extend_from_slice(&cur_ident);
                    cur_ident.clear();
                } else if !c.is_ascii_whitespace() {
                    last_ident.clear();
                }
                if c == b'/' && i + 1 < script_bytes.len() && script_bytes[i + 1] == b'/' {
                    st = JsSubState::LineComment;
                    i += 2;
                    continue;
                }
                if c == b'/' && i + 1 < script_bytes.len() && script_bytes[i + 1] == b'*' {
                    st = JsSubState::BlockComment;
                    i += 2;
                    continue;
                }
                if c == b'/' && crate::rust_sast_lexer_engine::can_start_js_regex(prev_non_ws, &last_ident) {
                    st = JsSubState::RegexLit { in_class: false };
                    prev_non_ws = b'/';
                    i += 1;
                    continue;
                }
                if c == b'\'' {
                    st = JsSubState::SingleQuote;
                    prev_non_ws = c;
                } else if c == b'"' {
                    st = JsSubState::DoubleQuote;
                    prev_non_ws = c;
                } else if c == b'`' {
                    st = JsSubState::TemplateLit;
                    prev_non_ws = c;
                } else if c == b'{' {
                    if let Some(depth) = tpl_brace_stack.last_mut() {
                        *depth += 1;
                    }
                    prev_non_ws = c;
                } else if c == b'}' {
                    if let Some(depth) = tpl_brace_stack.last_mut() {
                        if *depth == 0 {
                            tpl_brace_stack.pop();
                            st = JsSubState::TemplateLit;
                        } else {
                            *depth -= 1;
                        }
                    }
                    prev_non_ws = c;
                } else if !c.is_ascii_whitespace() {
                    prev_non_ws = c;
                }
            }
            JsSubState::SingleQuote => {
                if c == b'\\' {
                    if i + 1 + marker.len() <= script_bytes.len()
                        && eq_ascii_ci(&script_bytes[i + 1..i + 1 + marker.len()], marker)
                    {
                        found_canary = true;
                        let after = &script_bytes[i + 1 + marker.len()..];
                        if let Some(hit) = eval_js_state_at_marker(st, after, closed_immediately_after_marker) {
                            best = pick_higher(best, hit);
                        }
                    }
                    i += 2;
                    continue;
                }
                if c == b'\'' {
                    st = JsSubState::Code;
                    prev_non_ws = b'\'';
                }
            }
            JsSubState::DoubleQuote => {
                if c == b'\\' {
                    if i + 1 + marker.len() <= script_bytes.len()
                        && eq_ascii_ci(&script_bytes[i + 1..i + 1 + marker.len()], marker)
                    {
                        found_canary = true;
                        let after = &script_bytes[i + 1 + marker.len()..];
                        if let Some(hit) = eval_js_state_at_marker(st, after, closed_immediately_after_marker) {
                            best = pick_higher(best, hit);
                        }
                    }
                    i += 2;
                    continue;
                }
                if c == b'"' {
                    st = JsSubState::Code;
                    prev_non_ws = b'"';
                }
            }
            JsSubState::TemplateLit => {
                if c == b'\\' {
                    if i + 1 + marker.len() <= script_bytes.len()
                        && eq_ascii_ci(&script_bytes[i + 1..i + 1 + marker.len()], marker)
                    {
                        found_canary = true;
                        let after = &script_bytes[i + 1 + marker.len()..];
                        if let Some(hit) = eval_js_state_at_marker(st, after, closed_immediately_after_marker) {
                            best = pick_higher(best, hit);
                        }
                    }
                    i += 2;
                    continue;
                }
                if c == b'$' && i + 1 < script_bytes.len() && script_bytes[i + 1] == b'{' {
                    tpl_brace_stack.push(0);
                    st = JsSubState::Code;
                    prev_non_ws = b'{';
                    i += 2;
                    continue;
                }
                if c == b'`' {
                    st = JsSubState::Code;
                    prev_non_ws = b'`';
                }
            }
            JsSubState::LineComment => {
                if c == b'\n' || c == b'\r' {
                    st = JsSubState::Code;
                }
            }
            JsSubState::BlockComment => {
                if c == b'*' && i + 1 < script_bytes.len() && script_bytes[i + 1] == b'/' {
                    st = JsSubState::Code;
                    i += 2;
                    continue;
                }
            }
            JsSubState::RegexLit { in_class } => {
                if c == b'\n' || c == b'\r' {
                    st = JsSubState::Code;
                } else if c == b'\\' {
                    if i + 1 < script_bytes.len()
                        && (script_bytes[i + 1] == b'\n' || script_bytes[i + 1] == b'\r')
                    {
                        st = JsSubState::Code;
                    } else {
                        i += 2;
                        continue;
                    }
                } else if c == b'[' && !in_class {
                    st = JsSubState::RegexLit { in_class: true };
                } else if c == b']' && in_class {
                    st = JsSubState::RegexLit { in_class: false };
                } else if c == b'/' && !in_class {
                    st = JsSubState::Code;
                    prev_non_ws = b'/';
                }
            }
        }
        i += 1;
    }
    (found_canary, best)
}

fn find_closing_tag_ci(hay: &[u8], tag_name: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0usize;
    while i + 2 + tag_name.len() < hay.len() {
        if hay[i] == b'<' && hay[i + 1] == b'/' && eq_ascii_ci(&hay[i + 2..i + 2 + tag_name.len()], tag_name) {
            let after_t = i + 2 + tag_name.len();
            let nxt = hay[after_t];
            if nxt == b'>' || nxt == b'/' || nxt.is_ascii_whitespace() {
                let mut end_gt = after_t;
                while end_gt < hay.len() && hay[end_gt] != b'>' {
                    end_gt += 1;
                }
                let resume = if end_gt < hay.len() { end_gt + 1 } else { hay.len() };
                return Some((i, resume));
            }
        }
        i += 1;
    }
    None
}

fn has_duplicate_closing_tag_before_reopen(hay: &[u8], tag_name: &[u8]) -> bool {
    let Some((close_idx, _)) = find_closing_tag_ci(hay, tag_name) else {
        return false;
    };
    let mut i = 0usize;
    while i + 1 + tag_name.len() < close_idx {
        if hay[i] == b'<' && eq_ascii_ci(&hay[i + 1..i + 1 + tag_name.len()], tag_name) {
            let after_t = i + 1 + tag_name.len();
            let nxt = hay[after_t];
            if nxt == b'>' || nxt == b'/' || nxt.is_ascii_whitespace() {
                return false;
            }
        }
        i += 1;
    }
    true
}

fn find_tag_end_quoted(bytes: &[u8], start_after_lt: usize) -> usize {
    let mut i = start_after_lt;
    let mut in_q: u8 = 0;
    let mut after_eq = false;
    while i < bytes.len() {
        let c = bytes[i];
        if in_q != 0 {
            if c == in_q {
                in_q = 0;
            }
        } else if c == b'>' {
            return i;
        } else if c == b'=' {
            after_eq = true;
        } else if (c == b'"' || c == b'\'') && after_eq {
            in_q = c;
            after_eq = false;
        } else if !c.is_ascii_whitespace() {
            after_eq = false;
        }
        i += 1;
    }
    bytes.len()
}

pub struct ContextScanSummary {
    pub seen_any: bool,
    pub in_exec_script: bool,
    pub last_safe_verdict: &'static str,
    pub last_safe_ctx: &'static str,
    pub best_hit: Option<ReflectionVerdict>,
}

fn handle_script_element(
    data: &[u8],
    start_idx: usize,
    tag_inner: &[u8],
    marker: &[u8],
    sum: &mut ContextScanSummary,
) -> usize {
    let is_exec = classify_script_tag_is_exec(tag_inner);
    let rem_s = &data[start_idx..];
    let (s_end, next_i) = match find_closing_tag_ci(rem_s, b"script") {
        Some((ce, r_i)) => (ce, start_idx + r_i),
        None => (rem_s.len(), data.len()),
    };
    let s_body = &rem_s[..s_end];
    let closed_right_after = s_body.len() >= marker.len()
        && eq_ascii_ci(&s_body[s_body.len() - marker.len()..], marker)
        && next_i < data.len()
        && has_duplicate_closing_tag_before_reopen(&data[next_i..], b"script");
    if is_exec {
        let (has_c, js_hit) = inspect_exec_script_slice(s_body, marker, closed_right_after);
        if has_c {
            sum.seen_any = true;
            sum.in_exec_script = true;
            sum.last_safe_verdict = "SAFE_JS_ESCAPED";
            sum.last_safe_ctx = "inline_script_escaped";
        }
        if let Some(jh) = js_hit {
            sum.best_hit = pick_higher(sum.best_hit, jh);
        }
    } else if let Some(m_pos) = s_body.windows(marker.len()).position(|w| eq_ascii_ci(w, marker)) {
        sum.seen_any = true;
        let after_m = &s_body[m_pos + marker.len()..];
        if closed_right_after || has_raw_close_delims(after_m) {
            sum.best_hit = pick_higher(
                sum.best_hit,
                ReflectionVerdict {
                    executable: true,
                    severity: "High",
                    cvss: "7.2",
                    qod: 99,
                    context: "json_script_tag_close",
                    verdict: "JSON_SCRIPT_CLOSE_TAG_BREAKOUT",
                },
            );
        } else {
            sum.last_safe_verdict = "SAFE_INERT_JSON_SCRIPT";
            sum.last_safe_ctx = "json_data_script";
        }
    }
    next_i
}

fn handle_rawtext_element(
    data: &[u8],
    start_idx: usize,
    tag_name: &[u8],
    marker: &[u8],
    sum: &mut ContextScanSummary,
) -> usize {
    let rem_r = &data[start_idx..];
    let (r_end, next_i) = match find_closing_tag_ci(rem_r, tag_name) {
        Some((ce, r_i)) => (ce, start_idx + r_i),
        None => (rem_r.len(), data.len()),
    };
    let r_body = &rem_r[..r_end];
    if let Some(m_pos) = r_body.windows(marker.len()).position(|w| eq_ascii_ci(w, marker)) {
        sum.seen_any = true;
        let after_m = &s_slice_after(r_body, m_pos + marker.len());
        let broke_close = r_body.len() == m_pos + marker.len()
            && next_i < data.len()
            && has_duplicate_closing_tag_before_reopen(&data[next_i..], tag_name);
        if broke_close || has_raw_close_delims(after_m) {
            sum.best_hit = pick_higher(
                sum.best_hit,
                ReflectionVerdict {
                    executable: true,
                    severity: "High",
                    cvss: "7.2",
                    qod: 98,
                    context: "rawtext_tag_close",
                    verdict: "RAWTEXT_CLOSE_TAG_BREAKOUT",
                },
            );
        } else {
            sum.last_safe_verdict = "SAFE_INERT_RAWTEXT";
            sum.last_safe_ctx = "inert_rawtext";
        }
    }
    next_i
}

#[inline]
fn s_slice_after(buf: &[u8], idx: usize) -> &[u8] {
    if idx < buf.len() { &buf[idx..] } else { &[][..] }
}

fn handle_comment_block(
    data: &[u8],
    start_idx: usize,
    marker: &[u8],
    sum: &mut ContextScanSummary,
) -> usize {
    let rem_c = &data[start_idx..];
    let (c_end, next_i) = match rem_c.windows(3).position(|w| w == b"-->") {
        Some(ce) => (ce, start_idx + ce + 3),
        None => (rem_c.len(), data.len()),
    };
    let c_body = &rem_c[..c_end];
    if let Some(m_pos) = c_body.windows(marker.len()).position(|w| eq_ascii_ci(w, marker)) {
        sum.seen_any = true;
        if m_pos + marker.len() == c_body.len() && next_i < data.len() && data[next_i..].starts_with(b"<") {
            sum.best_hit = pick_higher(
                sum.best_hit,
                ReflectionVerdict {
                    executable: true,
                    severity: "High",
                    cvss: "7.2",
                    qod: 98,
                    context: "html_comment_breakout",
                    verdict: "HTML_COMMENT_BREAKOUT",
                },
            );
        } else {
            sum.last_safe_verdict = "SAFE_HTML_COMMENT";
            sum.last_safe_ctx = "html_comment";
        }
    }
    next_i
}

pub fn scan_html_contexts(body: &[u8], marker: &[u8]) -> ContextScanSummary {
    let mut sum = ContextScanSummary {
        seen_any: false,
        in_exec_script: false,
        last_safe_verdict: "SAFE_NOT_REFLECTED",
        last_safe_ctx: "none",
        best_hit: None,
    };
    if marker.is_empty() || body.len() < marker.len() {
        return sum;
    }
    let data = &body[..body.len().min(262_144)];
    let mut i = 0usize;
    while i < data.len() {
        if i + 4 <= data.len() && &data[i..i + 4] == b"<!--" {
            i = handle_comment_block(data, i + 4, marker, &mut sum);
            continue;
        }
        if data[i] == b'<' && i + 1 < data.len() {
            let nxt = data[i + 1];
            if nxt.is_ascii_alphabetic() || nxt == b'/' || nxt == b'!' || nxt == b'?' {
                if i + 1 + marker.len() <= data.len() && eq_ascii_ci(&data[i + 1..i + 1 + marker.len()], marker) {
                    sum.seen_any = true;
                    sum.best_hit = pick_higher(
                        sum.best_hit,
                        ReflectionVerdict {
                            executable: true,
                            severity: "High",
                            cvss: "7.2",
                            qod: 99,
                            context: "text/html body",
                            verdict: "HTML_TAG_INJECTION",
                        },
                    );
                }
                let tag_end = find_tag_end_quoted(data, i + 1);
                let tag_inner = &data[i + 1..tag_end];
                let is_closing = tag_inner.first() == Some(&b'/');
                let name_slice = if is_closing { &tag_inner[1..] } else { tag_inner };
                let mut n_len = 0usize;
                while n_len < name_slice.len() && !name_slice[n_len].is_ascii_whitespace() && name_slice[n_len] != b'/' {
                    n_len += 1;
                }
                let tag_name = &name_slice[..n_len];
                if !is_closing && contains_ascii_ci(tag_inner, marker) {
                    sum.seen_any = true;
                    if let Some(attr_hit) = inspect_tag_attributes(tag_inner, marker) {
                        sum.best_hit = pick_higher(sum.best_hit, attr_hit);
                    } else {
                        sum.last_safe_verdict = "SAFE_ENCODED_ATTR";
                        sum.last_safe_ctx = "html_attr_encoded";
                    }
                }
                i = if tag_end < data.len() { tag_end + 1 } else { data.len() };
                if !is_closing && !tag_inner.ends_with(b"/") {
                    if eq_ascii_ci(tag_name, b"script") {
                        i = handle_script_element(data, i, tag_inner, marker, &mut sum);
                    } else if is_inert_rawtext_tag(tag_name) {
                        i = handle_rawtext_element(data, i, tag_name, marker, &mut sum);
                    }
                }
                continue;
            }
        }
        if i + marker.len() <= data.len() && eq_ascii_ci(&data[i..i + marker.len()], marker) {
            sum.seen_any = true;
            let after = &data[i + marker.len()..];
            if after[..after.len().min(12)].contains(&b'<') {
                sum.best_hit = pick_higher(
                    sum.best_hit,
                    ReflectionVerdict {
                        executable: true,
                        severity: "High",
                        cvss: "7.2",
                        qod: 99,
                        context: "text/html body",
                        verdict: "HTML_TAG_INJECTION",
                    },
                );
            } else {
                sum.last_safe_verdict = "SAFE_HTML_ENCODED";
                sum.last_safe_ctx = "text/html encoded";
            }
            i += marker.len();
            continue;
        }
        i += 1;
    }
    sum
}

pub fn analyze_reflection_context_json(
    body: &[u8],
    content_type_hdr: &[u8],
    marker: &[u8],
) -> String {
    if !is_browser_renderable_mime(content_type_hdr, body) {
        let safe_mime = ReflectionVerdict {
            executable: false,
            severity: "None",
            cvss: "0.0",
            qod: 100,
            context: "non_html_mime",
            verdict: "SAFE_MIME",
        };
        return format_verdict_json(safe_mime, false, "Non-executable MIME or Content-Disposition attachment");
    }
    let clean_m = super::trim_ascii(marker);
    if clean_m.is_empty() || clean_m.len() > 256 {
        let empty_v = ReflectionVerdict {
            executable: false,
            severity: "None",
            cvss: "0.0",
            qod: 0,
            context: "none",
            verdict: "SAFE_EMPTY_MARKER",
        };
        return format_verdict_json(empty_v, false, "Empty diagnostic marker");
    }
    let sum = scan_html_contexts(body, clean_m);
    if let Some(hit) = sum.best_hit {
        return format_verdict_json(hit, sum.in_exec_script, "Unescaped context delimiter verified by HTML5/JS state machine");
    }
    let safe_v = ReflectionVerdict {
        executable: false,
        severity: "None",
        cvss: "0.0",
        qod: if sum.seen_any { 95 } else { 0 },
        context: sum.last_safe_ctx,
        verdict: sum.last_safe_verdict,
    };
    let msg = if sum.seen_any {
        "Reflected marker is properly entity/backslash encoded or inside inert container"
    } else {
        "Marker not present in response body"
    };
    format_verdict_json(safe_v, sum.in_exec_script, msg)
}








