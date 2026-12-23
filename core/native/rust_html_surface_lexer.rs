// DEADHAND Memory-Safe Single-Pass HTML5 Surface Lexer (`ABI=1000`)
// SPDX-License-Identifier: MIT
// Replaces BeautifulSoup in Recon Stage 3 & Stage 4 with a deterministic,
// panic-free UTF-8 lexical state machine over HTML documents (`<= 80 KB`).

use std::collections::BTreeSet;

struct AnchorItem {
    tag: &'static str,
    href: String,
    rel: String,
}

struct FormItem {
    action: String,
    method: String,
    inputs: Vec<String>,
    formactions: Vec<String>,
    csrf_missing: bool,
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

#[inline]
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn has_comment_keyword(text: &[u8]) -> bool {
    const KEYWORDS: &[&[u8]] = &[
        b"todo",
        b"fixme",
        b"hack",
        b"xxx",
        b"api_key",
        b"apikey",
        b"secret",
        b"token",
        b"password",
        b"passwd",
        b"debug",
        b"staging",
        b"internal",
        b"decommissioned",
        b"legacy",
    ];
    for kw in KEYWORDS {
        let klen = kw.len();
        if text.len() < klen {
            continue;
        }
        for pos in 0..=(text.len() - klen) {
            if !eq_ascii_ci(&text[pos..pos + klen], kw) {
                continue;
            }
            let left_ok = pos == 0 || !is_word_byte(text[pos - 1]);
            let right_ok = pos + klen == text.len() || !is_word_byte(text[pos + klen]);
            if left_ok && right_ok {
                return true;
            }
        }
    }
    false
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

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    json_escape_into(out, s);
    out.push('"');
}

fn push_json_str_array(out: &mut String, items: &[String]) {
    out.push('[');
    for (idx, it) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_str(out, it);
    }
    out.push(']');
}

fn decode_html_entities(raw: &[u8]) -> String {
    let s = std::str::from_utf8(raw).unwrap_or("");
    if !s.as_bytes().contains(&b'&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut iter = s.char_indices();
    while let Some((idx, ch)) = iter.next() {
        if ch != '&' {
            out.push(ch);
            continue;
        }
        let rest = s.get(idx + 1..).unwrap_or("");
        let rbytes = rest.as_bytes();
        let mut matched: Option<(char, usize)> = None;
        if rbytes.len() >= 4 && eq_ascii_ci(&rbytes[..4], b"amp;") {
            matched = Some(('&', 4));
        } else if rbytes.len() >= 3 && eq_ascii_ci(&rbytes[..3], b"lt;") {
            matched = Some(('<', 3));
        } else if rbytes.len() >= 3 && eq_ascii_ci(&rbytes[..3], b"gt;") {
            matched = Some(('>', 3));
        } else if rbytes.len() >= 5 && eq_ascii_ci(&rbytes[..5], b"quot;") {
            matched = Some(('"', 5));
        } else if rbytes.len() >= 5 && eq_ascii_ci(&rbytes[..5], b"apos;") {
            matched = Some(('\'', 5));
        } else if rbytes.len() >= 5 && eq_ascii_ci(&rbytes[..5], b"nbsp;") {
            matched = Some((' ', 5));
        } else if rbytes.starts_with(b"#x") || rbytes.starts_with(b"#X") {
            let mut k = 2usize;
            let mut val = 0u32;
            while k < rbytes.len() && k < 8 && rbytes[k].is_ascii_hexdigit() {
                let d = match rbytes[k] {
                    b'0'..=b'9' => (rbytes[k] - b'0') as u32,
                    b'a'..=b'f' => (rbytes[k] - b'a' + 10) as u32,
                    b'A'..=b'F' => (rbytes[k] - b'A' + 10) as u32,
                    _ => 0,
                };
                val = val.saturating_mul(16).saturating_add(d);
                k += 1;
            }
            if k > 2 {
                let consumed = if k < rbytes.len() && rbytes[k] == b';' { k + 1 } else { k };
                if val > 0 {
                    if let Some(decoded) = char::from_u32(val) {
                        matched = Some((decoded, consumed));
                    }
                }
            }
        } else if rbytes.starts_with(b"#") {
            let mut k = 1usize;
            let mut val = 0u32;
            while k < rbytes.len() && k < 9 && rbytes[k].is_ascii_digit() {
                val = val.saturating_mul(10).saturating_add((rbytes[k] - b'0') as u32);
                k += 1;
            }
            if k > 1 {
                let consumed = if k < rbytes.len() && rbytes[k] == b';' { k + 1 } else { k };
                if val > 0 {
                    if let Some(decoded) = char::from_u32(val) {
                        matched = Some((decoded, consumed));
                    }
                }
            }
        }
        if let Some((dec_ch, skip_bytes)) = matched {
            out.push(dec_ch);
            let target_idx = idx + 1 + skip_bytes;
            while let Some(&(n_idx, _)) = iter.clone().next().as_ref() {
                if n_idx < target_idx {
                    let _ = iter.next();
                } else {
                    break;
                }
            }
        } else {
            out.push('&');
        }
    }
    out
}

fn normalize_script_basename(src: &str) -> Option<String> {
    let trimmed = src.trim();
    if trimmed.is_empty() {
        return None;
    }
    let no_frag = trimmed.split('#').next().unwrap_or("");
    let no_qs = no_frag.split('?').next().unwrap_or("");
    let nb = no_qs.as_bytes();
    if nb.len() < 4 || !eq_ascii_ci(&nb[nb.len() - 3..], b".js") {
        return None;
    }
    let fname = no_qs.rsplit('/').next().unwrap_or("");
    let fb = fname.as_bytes();
    if fb.len() < 4 || !eq_ascii_ci(&fb[fb.len() - 3..], b".js") {
        return None;
    }
    let stem = fname.get(..fname.len() - 3).unwrap_or("");
    let ext = fname.get(fname.len() - 3..).unwrap_or(".js");
    let sb = stem.as_bytes();
    for sep in 0..sb.len() {
        if matches!(sb[sep], b'-' | b'_' | b'.') {
            let tail = &sb[sep + 1..];
            let has_digit = tail.iter().any(|&c| c.is_ascii_digit());
            let has_mixed_case = tail.iter().any(|&c| c.is_ascii_uppercase())
                && tail.iter().any(|&c| c.is_ascii_lowercase());
            let is_hex_hash = tail.len() >= 8 && tail.iter().all(|&c| c.is_ascii_hexdigit());
            if (6..=16).contains(&tail.len())
                && tail.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
                && (has_digit || has_mixed_case || is_hex_hash)
            {
                let prefix = stem.get(..sep).unwrap_or("");
                let mut res = String::with_capacity(prefix.len() + ext.len());
                res.push_str(prefix);
                res.push_str(ext);
                return Some(res);
            }
        }
    }
    Some(fname.to_string())
}

fn extract_meta_refresh_url(content: &str) -> Option<String> {
    let cb = content.as_bytes();
    let n = cb.len();
    let mut i = 0usize;
    while i + 4 <= n {
        if eq_ascii_ci(&cb[i..i + 3], b"url") {
            let left_ok = i == 0 || cb[i - 1].is_ascii_whitespace() || cb[i - 1] == b';' || cb[i - 1] == b',';
            if left_ok {
                let mut k = i + 3;
                while k < n && cb[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k < n && cb[k] == b'=' {
                    k += 1;
                    while k < n && cb[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    let mut quote = 0u8;
                    if k < n && (cb[k] == b'\'' || cb[k] == b'"') {
                        quote = cb[k];
                        k += 1;
                    }
                    let u_start = k;
                    while k < n {
                        let b = cb[k];
                        if (quote != 0 && b == quote)
                            || b == b'\''
                            || b == b'"'
                            || b.is_ascii_whitespace()
                            || b == b';'
                            || b == b'>'
                        {
                            break;
                        }
                        k += 1;
                    }
                    if k > u_start {
                        if let Some(u_s) = content.get(u_start..k) {
                            return Some(u_s.to_string());
                        }
                    }
                }
            }
        }
        i += 1;
    }
    None
}

#[inline]
fn is_inline_route_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(b, b'_' | b'-' | b'/' | b'.' | b'?' | b'=' | b'&' | b'{' | b'}' | b'$' | b':')
}

fn match_inline_route_prefix(rem: &[u8]) -> Option<usize> {
    if rem.starts_with(b"/api/v") {
        let mut d = 6usize;
        while d < rem.len() && rem[d].is_ascii_digit() {
            d += 1;
        }
        if d > 6 && d < rem.len() && rem[d] == b'/' {
            return Some(d + 1);
        }
    }
    for pfx in [
        &b"/api/"[..],
        &b"/v1/"[..],
        &b"/v2/"[..],
        &b"/v3/"[..],
        &b"/graphql"[..],
        &b"/auth/"[..],
        &b"/admin/"[..],
        &b"/internal/"[..],
    ] {
        if rem.starts_with(pfx) {
            return Some(pfx.len());
        }
    }
    None
}

fn extract_inline_routes(script_bytes: &[u8], out: &mut Vec<String>) {
    let lim = script_bytes.len().min(60_000);
    if lim <= 15 {
        return;
    }
    let slice = &script_bytes[..lim];
    let mut i = 0usize;
    while i + 6 < lim {
        let q = slice[i];
        if q == b'\'' || q == b'"' || q == b'`' {
            let rem = &slice[i + 1..];
            if let Some(pfx_len) = match_inline_route_prefix(rem) {
                let mut r_end = pfx_len;
                while r_end < rem.len() && is_inline_route_byte(rem[r_end]) {
                    r_end += 1;
                }
                let has_tail = r_end > pfx_len || rem.starts_with(b"/graphql");
                if has_tail && r_end < rem.len() {
                    let close_q = rem[r_end];
                    if close_q == b'\'' || close_q == b'"' || close_q == b'`' {
                        if let Ok(route_s) = std::str::from_utf8(&rem[..r_end]) {
                            if out.len() < 120 {
                                out.push(route_s.to_string());
                            }
                        }
                        i += 1 + r_end;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }
}

fn parse_open_tag(
    bytes: &[u8],
    start_after_lt: usize,
) -> (Vec<u8>, Vec<(String, Option<String>)>, bool, usize) {
    let n = bytes.len();
    let mut p = start_after_lt;
    let mut tag_lower = Vec::with_capacity(12);
    while p < n
        && (bytes[p].is_ascii_alphanumeric()
            || bytes[p] == b'-'
            || bytes[p] == b':'
            || bytes[p] == b'_')
    {
        tag_lower.push(bytes[p].to_ascii_lowercase());
        p += 1;
    }
    let mut attrs: Vec<(String, Option<String>)> = Vec::new();
    let mut self_closing = false;
    while p < n {
        while p < n && bytes[p].is_ascii_whitespace() {
            p += 1;
        }
        if p >= n {
            break;
        }
        if bytes[p] == b'>' {
            p += 1;
            break;
        }
        if bytes[p] == b'/' {
            p += 1;
            if p < n && bytes[p] == b'>' {
                self_closing = true;
                p += 1;
                break;
            }
            continue;
        }
        if bytes[p] == b'<' {
            break;
        }
        let a_start = p;
        while p < n
            && !bytes[p].is_ascii_whitespace()
            && !matches!(bytes[p], b'=' | b'>' | b'/' | b'<' | b'"' | b'\'')
        {
            p += 1;
        }
        if p == a_start {
            p += 1;
            continue;
        }
        let a_name = std::str::from_utf8(&bytes[a_start..p])
            .unwrap_or("")
            .to_ascii_lowercase();
        while p < n && bytes[p].is_ascii_whitespace() {
            p += 1;
        }
        if p < n && bytes[p] == b'=' {
            p += 1;
            while p < n && bytes[p].is_ascii_whitespace() {
                p += 1;
            }
            if p < n && (bytes[p] == b'"' || bytes[p] == b'\'') {
                let q = bytes[p];
                p += 1;
                let v_start = p;
                while p < n && bytes[p] != q {
                    p += 1;
                }
                let val = decode_html_entities(&bytes[v_start..p]);
                if p < n && bytes[p] == q {
                    p += 1;
                }
                if attrs.len() < 32 {
                    attrs.push((a_name, Some(val)));
                }
            } else {
                let v_start = p;
                while p < n
                    && !bytes[p].is_ascii_whitespace()
                    && bytes[p] != b'>'
                    && bytes[p] != b'<'
                {
                    if bytes[p] == b'/' && p + 1 < n && bytes[p + 1] == b'>' {
                        break;
                    }
                    p += 1;
                }
                let val = decode_html_entities(&bytes[v_start..p]);
                if attrs.len() < 32 {
                    attrs.push((a_name, Some(val)));
                }
            }
        } else if attrs.len() < 32 {
            attrs.push((a_name, None));
        }
    }
    (tag_lower, attrs, self_closing, p)
}

fn find_rawtext_close(
    bytes: &[u8],
    start: usize,
    tag_lower: &[u8],
    stop_on_next_tag: bool,
) -> (usize, usize) {
    let n = bytes.len();
    let tlen = tag_lower.len();
    let mut k = start;
    while k < n {
        if bytes[k] == b'<' {
            if k + 2 + tlen <= n
                && bytes[k + 1] == b'/'
                && eq_ascii_ci(&bytes[k + 2..k + 2 + tlen], tag_lower)
            {
                let after = k + 2 + tlen;
                if after == n
                    || bytes[after].is_ascii_whitespace()
                    || bytes[after] == b'>'
                    || bytes[after] == b'/'
                {
                    let mut end_p = after;
                    while end_p < n && bytes[end_p] != b'>' {
                        end_p += 1;
                    }
                    if end_p < n {
                        end_p += 1;
                    }
                    return (k, end_p);
                }
            }
            if stop_on_next_tag
                && k + 1 < n
                && (bytes[k + 1].is_ascii_alphabetic()
                    || bytes[k + 1] == b'/'
                    || bytes[k + 1] == b'!')
            {
                return (k, k);
            }
        }
        k += 1;
    }
    (n, n)
}

fn get_attr<'a>(attrs: &'a [(String, Option<String>)], key: &str) -> Option<&'a str> {
    for (k, v) in attrs {
        if k == key {
            return Some(v.as_deref().unwrap_or(""));
        }
    }
    None
}

fn finalize_form(mut f: FormItem) -> FormItem {
    const CSRF_MARKERS: &[&str] = &[
        "csrf",
        "xsrf",
        "_token",
        "authenticity_token",
        "requestverificationtoken",
        "nonce",
    ];
    if f.method == "POST" && !f.inputs.is_empty() {
        let has_csrf = f.inputs.iter().any(|inp| {
            let low = inp.to_ascii_lowercase();
            CSRF_MARKERS.iter().any(|m| low.contains(m))
        });
        f.csrf_missing = !has_csrf;
    }
    f
}

fn sanitize_meta_text(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut prev_ws = true;
    let mut count = 0usize;
    for ch in raw.trim().chars() {
        if (ch as u32) < 0x20 || ch == '<' || ch == '>' {
            continue;
        }
        if ch.is_whitespace() {
            if !prev_ws && count < max_chars {
                out.push(' ');
                count += 1;
                prev_ws = true;
            }
            continue;
        }
        if count >= max_chars {
            break;
        }
        out.push(ch);
        count += 1;
        prev_ws = false;
    }
    out.trim().to_string()
}

fn find_ascii_ci_from(hay: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if needle.is_empty() || start + needle.len() > hay.len() {
        return None;
    }
    let sub = &hay[start..];
    for off in 0..=(sub.len() - needle.len()) {
        if eq_ascii_ci(&sub[off..off + needle.len()], needle) {
            return Some(start + off);
        }
    }
    None
}

fn parse_dom_semver_digits(
    hay: &[u8],
    mut idx: usize,
    require_patch: bool,
    allow_jenkins_weekly: bool,
) -> Option<String> {
    while idx < hay.len() && (hay[idx].is_ascii_whitespace() || matches!(hay[idx], b'"' | b'\'' | b'=' | b':')) {
        idx += 1;
    }
    if idx < hay.len() && (hay[idx] == b'v' || hay[idx] == b'V') {
        idx += 1;
    }
    let v_start = idx;
    let s1 = idx;
    while idx < hay.len() && hay[idx].is_ascii_digit() && idx - s1 <= 4 {
        idx += 1;
    }
    if idx == s1 || idx - s1 > 4 || idx >= hay.len() || hay[idx] != b'.' {
        return None;
    }
    idx += 1;
    let s2 = idx;
    while idx < hay.len() && hay[idx].is_ascii_digit() && idx - s2 <= 4 {
        idx += 1;
    }
    let min_digits = idx - s2;
    if min_digits == 0 || min_digits > 4 {
        return None;
    }
    let mut has_patch = false;
    if idx + 1 < hay.len() && hay[idx] == b'.' && hay[idx + 1].is_ascii_digit() {
        idx += 1;
        let s3 = idx;
        while idx < hay.len() && hay[idx].is_ascii_digit() && idx - s3 <= 4 {
            idx += 1;
        }
        if idx == s3 || idx - s3 > 4 {
            return None;
        }
        has_patch = true;
    }
    if idx < hay.len() && (hay[idx] == b'.' || hay[idx].is_ascii_digit()) {
        return None;
    }
    if require_patch && !has_patch && !(allow_jenkins_weekly && min_digits >= 3) {
        return None;
    }
    std::str::from_utf8(&hay[v_start..idx]).ok().map(|s| s.to_string())
}

fn push_unique_dom_tech(out: &mut Vec<String>, val: String) {
    if !val.is_empty() && out.len() < 24 && !out.iter().any(|x| x == &val) {
        out.push(val);
    }
}

fn extract_dom_tech_versions(no_title: &[u8], ajs_ver: &str, out: &mut Vec<String>) {
    if !ajs_ver.is_empty() {
        let lbl = if contains_ascii_ci(no_title, b"jira") { "Jira" } else { "Confluence" };
        push_unique_dom_tech(out, format!("{}/{}", lbl, ajs_ver));
    }
    let mut pos = 0usize;
    while let Some(hit) = find_ascii_ci_from(no_title, b"grafanabootdata", pos) {
        let win_end = (hit + 1600).min(no_title.len());
        let win = &no_title[hit..win_end];
        for v_kw in [&b"\"version\""[..], &b"'version'"[..]] {
            if let Some(vp) = find_ascii_ci_from(win, v_kw, 0) {
                if let Some(v) = parse_dom_semver_digits(win, vp + v_kw.len(), true, false) {
                    push_unique_dom_tech(out, format!("Grafana/{}", v));
                    break;
                }
            }
        }
        pos = hit + 15;
    }
    pos = 0;
    while let Some(hit) = find_ascii_ci_from(no_title, b"gon.version", pos) {
        if let Some(v) = parse_dom_semver_digits(no_title, hit + 11, true, false) {
            push_unique_dom_tech(out, format!("GitLab/{}", v));
        }
        pos = hit + 11;
    }
    pos = 0;
    while let Some(hit) = find_ascii_ci_from(no_title, b"window.gon", pos) {
        let win_end = (hit + 600).min(no_title.len());
        let win = &no_title[hit..win_end];
        if let Some(vp) = find_ascii_ci_from(win, b"\"version\"", 0) {
            if let Some(v) = parse_dom_semver_digits(win, vp + 9, true, false) {
                push_unique_dom_tech(out, format!("GitLab/{}", v));
            }
        }
        pos = hit + 10;
    }
    if contains_ascii_ci(no_title, b"jenkins") || contains_ascii_ci(no_title, b"hudson") {
        pos = 0;
        while let Some(hit) = find_ascii_ci_from(no_title, b"data-version=", pos) {
            if let Some(v) = parse_dom_semver_digits(no_title, hit + 13, true, true) {
                push_unique_dom_tech(out, format!("Jenkins/{}", v));
            }
            pos = hit + 13;
        }
        for j_kw in [&b"jenkins ver."[..], &b"jenkins ver "[..]] {
            let mut jp = 0usize;
            while let Some(hit) = find_ascii_ci_from(no_title, j_kw, jp) {
                if let Some(v) = parse_dom_semver_digits(no_title, hit + j_kw.len(), true, true) {
                    push_unique_dom_tech(out, format!("Jenkins/{}", v));
                }
                jp = hit + j_kw.len();
            }
        }
    }
    for (kw, prefix, req_patch) in [
        (&b"roundcube webmail"[..], "Roundcube/", true),
        (&b"zabbix "[..], "Zabbix/", true),
        (&b"proxmox virtual environment"[..], "Proxmox VE ", false),
        (&b"routeros "[..], "RouterOS ", false),
    ] {
        let mut kp = 0usize;
        while let Some(hit) = find_ascii_ci_from(no_title, kw, kp) {
            let left_ok = hit == 0 || !is_word_byte(no_title[hit - 1]);
            if left_ok {
                if let Some(v) = parse_dom_semver_digits(no_title, hit + kw.len(), req_patch, false) {
                    push_unique_dom_tech(out, format!("{}{}", prefix, v));
                }
            }
            kp = hit + kw.len();
        }
    }
}

pub fn extract_html_surface_json(html_s: &str) -> String {
    let mut cap_len = html_s.len().min(80_000);
    while cap_len > 0 && !html_s.is_char_boundary(cap_len) {
        cap_len -= 1;
    }
    let bytes = &html_s.as_bytes()[..cap_len];
    let n = bytes.len();

    let mut title = String::new();
    let mut generator = String::new();
    let mut generator_full = String::new();
    let mut ajs_ver = String::new();
    let mut title_spans: Vec<(usize, usize)> = Vec::new();
    let mut norm_scripts_set: BTreeSet<String> = BTreeSet::new();
    let mut anchors: Vec<AnchorItem> = Vec::new();
    let mut preload_scripts: Vec<String> = Vec::new();
    let mut meta_refreshes: Vec<String> = Vec::new();
    let mut forms: Vec<FormItem> = Vec::new();
    let mut current_form: Option<FormItem> = None;
    let mut hidden_inputs: Vec<String> = Vec::new();
    let mut scripts: Vec<(String, String)> = Vec::new();
    let mut inline_routes: Vec<String> = Vec::new();
    let mut comments: Vec<String> = Vec::new();

    let mut i = 0usize;
    while i < n {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        if i + 4 <= n && &bytes[i..i + 4] == b"<!--" {
            let c_start = i + 4;
            let mut k = c_start;
            let mut found_end = false;
            while k + 3 <= n {
                if &bytes[k..k + 3] == b"-->" {
                    found_end = true;
                    break;
                }
                k += 1;
            }
            let c_end = if found_end { k } else { n };
            if comments.len() < 6 {
                let raw_c = std::str::from_utf8(&bytes[c_start..c_end]).unwrap_or("");
                let trimmed = raw_c.trim();
                if has_comment_keyword(trimmed.as_bytes())
                    && crate::rust_attack_graph_scorer::is_actionable_html_dev_comment_rs(trimmed)
                {
                    comments.push(trimmed.chars().take(140).collect::<String>());
                }
            }
            i = if found_end { k + 3 } else { n };
            continue;
        }
        if i + 2 <= n && (bytes[i + 1] == b'!' || bytes[i + 1] == b'?') {
            let mut k = i + 2;
            while k < n && bytes[k] != b'>' {
                k += 1;
            }
            i = if k < n { k + 1 } else { n };
            continue;
        }
        if i + 2 < n && bytes[i + 1] == b'/' && bytes[i + 2].is_ascii_alphabetic() {
            let mut k = i + 2;
            let name_start = k;
            while k < n && (bytes[k].is_ascii_alphanumeric() || bytes[k] == b'-' || bytes[k] == b':') {
                k += 1;
            }
            let close_name = &bytes[name_start..k];
            while k < n && bytes[k] != b'>' && bytes[k] != b'<' {
                k += 1;
            }
            if eq_ascii_ci(close_name, b"form") {
                if let Some(f) = current_form.take() {
                    if forms.len() < 60 {
                        forms.push(finalize_form(f));
                    }
                }
            }
            i = if k < n && bytes[k] == b'>' { k + 1 } else { k };
            continue;
        }
        if i + 1 >= n || !bytes[i + 1].is_ascii_alphabetic() {
            i += 1;
            continue;
        }

        let (tag, attrs, self_closing, after_open) = parse_open_tag(bytes, i + 1);
        i = if after_open > i { after_open } else { i + 1 };

        match tag.as_slice() {
            b"title" => {
                if !self_closing {
                    let (b_end, next_i) = find_rawtext_close(bytes, i, b"title", true);
                    if b_end > i {
                        title_spans.push((i, b_end.min(n)));
                    }
                    if title.is_empty() && b_end >= i {
                        let decoded = decode_html_entities(&bytes[i..b_end]);
                        let trimmed = decoded.trim();
                        if !trimmed.is_empty() {
                            title = trimmed.chars().take(160).collect::<String>();
                        }
                    }
                    i = next_i.max(i);
                }
            }
            b"style" => {
                if !self_closing {
                    let (_, next_i) = find_rawtext_close(bytes, i, b"style", false);
                    i = next_i.max(i);
                }
            }
            b"script" => {
                let src_opt = get_attr(&attrs, "src");
                if let Some(src_val) = src_opt {
                    let s_trim = src_val.trim();
                    if !s_trim.is_empty() {
                        if let Some(norm_b) = normalize_script_basename(s_trim) {
                            norm_scripts_set.insert(norm_b);
                        }
                        if scripts.len() < 120 {
                            let integ_val = get_attr(&attrs, "integrity").unwrap_or("").trim().to_string();
                            scripts.push((s_trim.to_string(), integ_val));
                        }
                    }
                }
                if !self_closing {
                    let (b_end, next_i) = find_rawtext_close(bytes, i, b"script", false);
                    if src_opt.is_none() && b_end > i {
                        extract_inline_routes(&bytes[i..b_end], &mut inline_routes);
                    }
                    i = next_i.max(i);
                }
            }
            b"a" | b"link" => {
                if let Some(href_val) = get_attr(&attrs, "href") {
                    let rel_val = get_attr(&attrs, "rel").unwrap_or("").trim().to_ascii_lowercase();
                    let is_a = tag.as_slice() == b"a";
                    if anchors.len() < 180 {
                        anchors.push(AnchorItem {
                            tag: if is_a { "a" } else { "link" },
                            href: href_val.to_string(),
                            rel: rel_val.clone(),
                        });
                    }
                    if !is_a {
                        let h_trim = href_val.trim();
                        let h_low = h_trim.to_ascii_lowercase();
                        if (rel_val.contains("modulepreload")
                            || rel_val.contains("preload")
                            || h_low.ends_with(".js"))
                            && h_low.contains(".js")
                            && preload_scripts.len() < 80
                        {
                            preload_scripts.push(h_trim.to_string());
                        }
                    }
                }
            }
            b"meta" => {
                if let Some(content_val) = get_attr(&attrs, "content") {
                    let m_name = get_attr(&attrs, "name").unwrap_or("").trim();
                    if eq_ascii_ci(m_name.as_bytes(), b"generator") {
                        if generator.is_empty() {
                            let c_low = content_val.trim().to_lowercase();
                            if let Some(first_w) = c_low.split_whitespace().next() {
                                generator = first_w.chars().take(24).collect::<String>();
                            }
                        }
                        if generator_full.is_empty() {
                            generator_full = sanitize_meta_text(content_val, 96);
                        }
                    } else if ajs_ver.is_empty()
                        && eq_ascii_ci(m_name.as_bytes(), b"ajs-version-number")
                    {
                        if let Some(v) = parse_dom_semver_digits(content_val.as_bytes(), 0, true, false) {
                            ajs_ver = v;
                        }
                    }
                    let is_http_refresh = get_attr(&attrs, "http-equiv")
                        .map(|v| eq_ascii_ci(v.trim().as_bytes(), b"refresh"))
                        .unwrap_or(false);
                    if is_http_refresh && meta_refreshes.len() < 16 {
                        if let Some(ref_u) = extract_meta_refresh_url(content_val) {
                            meta_refreshes.push(ref_u);
                        }
                    }
                }
            }
            b"form" => {
                if let Some(prev_f) = current_form.take() {
                    if forms.len() < 60 {
                        forms.push(finalize_form(prev_f));
                    }
                }
                let action = get_attr(&attrs, "action").unwrap_or("").trim().to_string();
                let m_raw = get_attr(&attrs, "method").unwrap_or("GET").trim();
                let method = if m_raw.is_empty() {
                    "GET".to_string()
                } else {
                    m_raw.to_ascii_uppercase()
                };
                current_form = Some(FormItem {
                    action,
                    method,
                    inputs: Vec::new(),
                    formactions: Vec::new(),
                    csrf_missing: false,
                });
            }
            b"input" | b"select" | b"textarea" | b"button" => {
                let is_btn = tag.as_slice() == b"button";
                let is_input = tag.as_slice() == b"input";
                let is_textarea = tag.as_slice() == b"textarea";
                if !is_btn {
                    if let Some(nm) = get_attr(&attrs, "name") {
                        let nm_t = nm.trim();
                        if !nm_t.is_empty() {
                            if let Some(ref mut f) = current_form {
                                if f.inputs.len() < 120 {
                                    f.inputs.push(nm_t.to_string());
                                }
                            }
                            if is_input {
                                let t_val = get_attr(&attrs, "type").unwrap_or("");
                                if eq_ascii_ci(t_val.trim().as_bytes(), b"hidden")
                                    && hidden_inputs.len() < 120
                                {
                                    hidden_inputs.push(nm_t.to_string());
                                }
                            }
                        }
                    }
                }
                if is_btn || is_input {
                    if let Some(fa) = get_attr(&attrs, "formaction") {
                        let fa_t = fa.trim();
                        if !fa_t.is_empty() {
                            if let Some(ref mut f) = current_form {
                                if f.formactions.len() < 32 {
                                    f.formactions.push(fa_t.to_string());
                                }
                            }
                        }
                    }
                }
                if is_textarea && !self_closing {
                    let (_, next_i) = find_rawtext_close(bytes, i, b"textarea", false);
                    i = next_i.max(i);
                }
            }
            _ => {}
        }
    }

    if let Some(rem_f) = current_form.take() {
        if forms.len() < 60 {
            forms.push(finalize_form(rem_f));
        }
    }

    let mut no_title = bytes.to_vec();
    for (ts, te) in title_spans {
        for slot in &mut no_title[ts..te] {
            *slot = b' ';
        }
    }
    let mut dom_tech_versions: Vec<String> = Vec::new();
    extract_dom_tech_versions(&no_title, &ajs_ver, &mut dom_tech_versions);

    let html_utf8 = std::str::from_utf8(bytes).unwrap_or("");
    let spa_rep = crate::rust_spa_rsc_auditor::audit_spa_document_and_rsc(html_utf8, "", &[]);
    let next_actions: Vec<String> = spa_rep.next_actions.into_iter().take(32).collect();
    let hydration_frameworks: Vec<String> = spa_rep.frameworks.into_iter().collect();

    let norm_scripts: Vec<String> = norm_scripts_set.into_iter().take(4).collect();
    let mut out = String::with_capacity(640 + anchors.len() * 48 + scripts.len() * 32);
    out.push_str("{\"title\":");
    push_json_str(&mut out, &title);
    out.push_str(",\"generator\":");
    push_json_str(&mut out, &generator);
    out.push_str(",\"generator_full\":");
    push_json_str(&mut out, &generator_full);
    out.push_str(",\"dom_tech_versions\":");
    push_json_str_array(&mut out, &dom_tech_versions);
    out.push_str(",\"norm_scripts\":");
    push_json_str_array(&mut out, &norm_scripts);
    out.push_str(",\"anchors\":[");
    for (idx, a) in anchors.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"tag\":\"");
        out.push_str(a.tag);
        out.push_str("\",\"href\":");
        push_json_str(&mut out, &a.href);
        out.push_str(",\"rel\":");
        push_json_str(&mut out, &a.rel);
        out.push('}');
    }
    out.push_str("],\"preload_scripts\":");
    push_json_str_array(&mut out, &preload_scripts);
    out.push_str(",\"meta_refreshes\":");
    push_json_str_array(&mut out, &meta_refreshes);
    out.push_str(",\"forms\":[");
    for (idx, f) in forms.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"action\":");
        push_json_str(&mut out, &f.action);
        out.push_str(",\"method\":");
        push_json_str(&mut out, &f.method);
        out.push_str(",\"inputs\":");
        push_json_str_array(&mut out, &f.inputs);
        out.push_str(",\"formactions\":");
        push_json_str_array(&mut out, &f.formactions);
        out.push_str(",\"csrf_missing\":");
        out.push_str(if f.csrf_missing { "true" } else { "false" });
        out.push('}');
    }
    out.push_str("],\"hidden_inputs\":");
    push_json_str_array(&mut out, &hidden_inputs);
    out.push_str(",\"scripts\":[");
    for (idx, (sc, integ)) in scripts.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"src\":");
        push_json_str(&mut out, sc);
        out.push_str(",\"integrity\":");
        push_json_str(&mut out, integ);
        out.push('}');
    }
    out.push_str("],\"inline_routes\":");
    push_json_str_array(&mut out, &inline_routes);
    out.push_str(",\"next_actions\":");
    push_json_str_array(&mut out, &next_actions);
    out.push_str(",\"hydration_frameworks\":");
    push_json_str_array(&mut out, &hydration_frameworks);
    out.push_str(",\"comments\":");
    push_json_str_array(&mut out, &comments);
    out.push('}');
    out
}
