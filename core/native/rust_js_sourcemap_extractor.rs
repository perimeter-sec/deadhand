// DEADHAND Memory-Safe JS & SourceMap Lexical/AST Surface Extractor (ABI v1000)
// SPDX-License-Identifier: MIT
// Comment-immune JS/TS lexical scanner, template-route normalizer, dynamic DOM sink
// verifier, high-entropy credential detector, and CWE-22-safe SourceMap parser.

use std::collections::{BTreeMap, BTreeSet};

#[inline]
fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$'
}

#[inline]
fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

pub fn escape_json_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let v = c as u32;
                let hx = b"0123456789abcdef";
                out.push_str("\\u00");
                out.push(hx[((v >> 4) & 0xF) as usize] as char);
                out.push(hx[(v & 0xF) as usize] as char);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_json_str_array(items: &BTreeSet<String>, out: &mut String) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        escape_json_str(item, out);
    }
    out.push(']');
}

fn write_json_str_map(items: &BTreeMap<String, String>, out: &mut String) {
    out.push('{');
    for (idx, (rk, mv)) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        escape_json_str(rk, out);
        out.push(':');
        escape_json_str(mv, out);
    }
    out.push('}');
}

pub fn shannon_entropy_bytes(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let n = data.len() as f64;
    let mut ent = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / n;
            ent -= p * p.log2();
        }
    }
    ent
}

fn has_vendor_stem_token(fname: &str, tok: &str) -> bool {
    let fb = fname.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = fname.get(start..).and_then(|s| s.find(tok)) {
        let pos = start + rel;
        let end = pos + tok.len();
        let left_ok = pos == 0 || matches!(fb[pos - 1], b'-' | b'.' | b'_');
        let right_ok = end == fb.len() || matches!(fb[end], b'.' | b'-' | b'_');
        if left_ok && right_ok {
            return true;
        }
        start = pos + 1;
    }
    false
}

pub fn is_vendor_js_asset(js_url: &str) -> bool {
    let norm = js_url.trim().replace('\\', "/").to_ascii_lowercase();
    let mut path_part = norm.split('?').next().unwrap_or(&norm);
    path_part = path_part.split('#').next().unwrap_or(path_part);
    for pref in [
        "webpack-internal:///", "webpack:///", "webpack://",
        "turbopack:///", "turbopack://", "vite://", "ng://", "file://",
    ] {
        if let Some(rest) = path_part.strip_prefix(pref) {
            path_part = rest;
            break;
        }
    }
    let rel_clean = path_part.trim_start_matches("./");
    let mut rel_trim = rel_clean;
    while let Some(rest) = rel_trim.strip_prefix("../") {
        rel_trim = rest;
    }
    const VENDOR_PATH_SEGS: &[&str] = &[
        "/vendor/", "/vendors/", "/node_modules/", "/.pnpm/", "/wp-includes/",
        "/wp-admin/js/", "/libs/", "/bower_components/", "/.s/src/", "/livewire/",
        "/javascript/jsw/", "/jsw/", "/adminlte/", "/roundcube/", "/program/js/",
        "/tinymce/", "/ckeditor/",
    ];
    for seg in VENDOR_PATH_SEGS {
        let bare = seg.trim_start_matches('/');
        if path_part.contains(seg) || rel_trim.starts_with(bare) {
            return true;
        }
    }
    if let Some(after_scheme) = path_part
        .strip_prefix("https://")
        .or_else(|| path_part.strip_prefix("http://"))
    {
        if let Some(slash_idx) = after_scheme.find('/') {
            let url_path = &after_scheme[slash_idx..];
            if url_path.starts_with("/lib/") && (url_path.ends_with(".js") || url_path.ends_with(".mjs") || url_path.ends_with(".cjs")) {
                return true;
            }
        }
    }
    let fname = path_part.rsplit('/').next().unwrap_or(path_part);
    if fname.ends_with(".vue") {
        return false;
    }
    for pref in [
        "vendor-", "vendor.", "vendors-", "vendors.", "chunk-vendors",
        "runtime-", "runtime.", "polyfills-", "polyfills.",
    ] {
        if fname.starts_with(pref) {
            return true;
        }
    }
    if path_part.contains("/_next/static/chunks/") {
        for pref in ["framework-", "framework.", "main-", "main.", "webpack-", "webpack.", "polyfills-", "polyfills."] {
            if fname.starts_with(pref) {
                return true;
            }
        }
    }
    const VENDOR_STEMS: &[&str] = &[
        "livewire", "jquery", "bootstrap", "alpine", "alpinejs", "vue", "vue-router",
        "react-dom", "axios", "popper", "popperjs", "swiper", "chart", "chartjs",
        "lodash", "moment", "sweetalert", "sweetalert2", "select2", "datatables",
        "daterangepicker", "tinymce", "ckeditor", "ckeditor5", "polyfill", "polyfills", "htmx",
        "modernizr", "videojs", "playerjs", "jwplayer", "plyr", "shaka-player",
        "clappr", "dplayer", "fontawesome", "fancybox", "gsap",
        "adminlte", "jsw", "require", "requirejs", "prototype", "mootools",
        "underscore", "backbone", "handlebars", "mustache", "zepto", "knockout",
        "ext-all", "plupload", "jstree", "fullcalendar", "codemirror", "ace",
        "monaco", "prism", "highlight",
    ];
    for tok in VENDOR_STEMS {
        if has_vendor_stem_token(fname, tok) {
            return true;
        }
    }
    for sub in ["require.min", "uwnd.min", "video.min", "hls.min", "dash.all", "owl.carousel"] {
        if fname.contains(sub) {
            return true;
        }
    }
    false
}


fn is_static_asset_url(u: &str) -> bool {
    let low = u.to_ascii_lowercase();
    let path_only = low.split('?').next().unwrap_or(&low).split('#').next().unwrap_or(&low);
    const EXTS: &[&str] = &[
        ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".css",
        ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".webm", ".m3u8",
        ".mpd", ".m4s", ".aac", ".avi", ".pdf",
    ];
    EXTS.iter().any(|ext| path_only.ends_with(ext)) || path_only.ends_with("/api/player.js")
}

fn is_ignored_external_url(u: &str) -> bool {
    let low = u.to_ascii_lowercase();
    const IGNORED: &[&str] = &[
        "w3.org/", "schema.org", "reactjs.org", "vuejs.org", "mozilla.org",
        "npmjs.com", "googletagmanager.com", "google-analytics.com",
        "mc.yandex.ru", "connect.facebook.net", "doubleclick.net",
        "cloudflareinsights.com", "hotjar.com", "example.com", "localhost",
        "127.0.0.1", "0.0.0.0", "[::1]",
    ];
    IGNORED.iter().any(|ig| low.contains(ig))
}

fn is_valid_param_ident(s: &str) -> bool {
    if s.len() < 2 || s.len() > 36 {
        return false;
    }
    let bytes = s.as_bytes();
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return false;
    }
    if !bytes[1..].iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-') {
        return false;
    }
    let low = s.to_ascii_lowercase();
    !matches!(
        low.as_str(),
        "null" | "undefined" | "true" | "false" | "http" | "https" | "window"
            | "document" | "this" | "self" | "origin" | "location" | "href"
            | "pathname" | "host" | "hostname" | "protocol" | "process" | "env"
            | "string" | "number" | "boolean" | "object" | "function" | "return"
            | "headers" | "method" | "signal" | "credentials" | "mode" | "cache"
            | "baseurl" | "base_url" | "apiurl" | "api_url" | "encodeuricomponent"
    )
}

fn extract_query_params(route_s: &str, params_out: &mut BTreeSet<String>) {
    if let Some((_, qs)) = route_s.split_once('?') {
        let qs_clean = qs.split('#').next().unwrap_or(qs);
        for pair in qs_clean.split('&') {
            let key = pair.split('=').next().unwrap_or("").trim();
            if is_valid_param_ident(key) {
                params_out.insert(key.to_string());
            }
        }
    }
}

fn classify_chunk_or_route(
    raw_lit: &str,
    call_hint: &str,
    routes: &mut BTreeSet<String>,
    methods: &mut BTreeMap<String, String>,
    chunks: &mut BTreeSet<String>,
    params: &mut BTreeSet<String>,
) {
    let trimmed = raw_lit
        .trim()
        .trim_end_matches(|c: char| matches!(c, ',' | ';' | ')' | '\'' | '"' | '`'));
    if trimmed.len() < 3 || trimmed.len() > 260 || trimmed.chars().any(|c| c.is_whitespace()) {
        return;
    }
    if trimmed.contains("{param}{param}") || trimmed == "/{param}" || trimmed == "/{param}/" {
        return;
    }
    let low = trimmed.to_ascii_lowercase();
    let is_chunk = (low.starts_with("assets/")
        || low.starts_with("/assets/")
        || low.starts_with("static/js/")
        || low.starts_with("/static/js/")
        || low.starts_with("_next/static/chunks/")
        || low.starts_with("/_next/static/chunks/")
        || low.starts_with("_nuxt/")
        || low.starts_with("/_nuxt/"))
        && low.split('?').next().unwrap_or("").ends_with(".js");
    if is_chunk {
        chunks.insert(trimmed.to_string());
        return;
    }
    if is_static_asset_url(trimmed) {
        return;
    }
    let is_full_url = low.starts_with("https://")
        || low.starts_with("http://")
        || low.starts_with("wss://")
        || low.starts_with("ws://");
    if is_full_url {
        if !is_ignored_external_url(trimmed) {
            extract_query_params(trimmed, params);
            routes.insert(trimmed.to_string());
            if !call_hint.is_empty() && call_hint != "FETCH" {
                methods.insert(trimmed.to_string(), call_hint.to_string());
            }
        }
        return;
    }
    if !trimmed.starts_with('/') || trimmed.starts_with("//") {
        return;
    }
    const ROUTE_PREFIXES: &[&str] = &[
        "/api/", "/v1/", "/v2/", "/v3/", "/v4/", "/graphql", "/gql", "/auth/",
        "/oauth/", "/sso/", "/admin/", "/internal/", "/actuator", "/swagger",
        "/openapi", "/ws/", "/live/", "/stream/", "/rpc/", "/trpc/", "/_next/data/",
    ];
    let has_route_pref = ROUTE_PREFIXES.iter().any(|p| low.starts_with(p));
    let has_call_ctx = !call_hint.is_empty();
    if (has_route_pref || has_call_ctx) && trimmed.len() >= 4 {
        if !trimmed.contains('<') && !trimmed.contains('>') && !low.starts_with("/text/") && !low.starts_with("/application/") && !low.starts_with("/image/") {
            extract_query_params(trimmed, params);
            routes.insert(trimmed.to_string());
            if has_call_ctx && call_hint != "FETCH" {
                methods.insert(trimmed.to_string(), call_hint.to_string());
            }
        }
    }
}

fn is_secret_key_hint(k: &str) -> bool {
    let low = k.to_ascii_lowercase();
    if low.starts_with("vite_") || low.starts_with("next_public_") {
        return low.contains("key") || low.contains("secret") || low.contains("token");
    }
    matches!(
        low.as_str(),
        "api_key" | "apikey" | "api-key" | "secret_key" | "secretkey" | "secret-key"
            | "access_token" | "accesstoken" | "access-token" | "client_secret"
            | "private_key" | "auth_token" | "authorization" | "payme_key"
            | "paycom_key" | "payme_secret" | "click_secret_key" | "uzum_secret"
            | "uzum_api_key" | "supabase_service_role_key" | "service_role_key"
    )
}

fn check_secret_candidate(key_hint: &str, raw_val: &str, secrets: &mut BTreeSet<String>) {
    let v = raw_val.trim();
    if v.len() < 12 || v.len() > 180 {
        return;
    }
    let low = v.to_ascii_lowercase();
    const PLACEHOLDERS: &[&str] = &[
        "no_base_url", "undefined", "null", "localhost", "127.0.0.1", "[::1]", "example.com",
        "custom-authorized", "changeme", "placeholder", "dummy", "your_", "xxxx",
        "sample", "test_key", "test-key", "replace_me",
    ];
    if PLACEHOLDERS.iter().any(|p| low.contains(p)) {
        return;
    }
    if low.starts_with("http://")
        || low.starts_with("https://")
        || low.starts_with('/')
        || low.starts_with("mailto:")
        || low.starts_with("tg://")
        || low.starts_with("viber://")
    {
        return;
    }

    let vb = v.as_bytes();
    let is_aws = (v.starts_with("AKIA") || v.starts_with("ASIA") || v.starts_with("ABIA") || v.starts_with("ACCA"))
        && v.len() == 20
        && vb[4..].iter().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
    let is_gcp = v.starts_with("AIza")
        && v.len() == 39
        && vb[4..].iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_');
    let is_gh = (v.starts_with("ghp_") || v.starts_with("gho_") || v.starts_with("ghs_") || v.starts_with("ghr_"))
        && v.len() >= 36
        && vb[4..].iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_');
    let is_stripe = (v.starts_with("sk_live_") || v.starts_with("rk_live_"))
        && v.len() >= 32
        && vb[8..].iter().all(|b| b.is_ascii_alphanumeric());
    let is_slack = (v.starts_with("xoxb-") || v.starts_with("xoxp-") || v.starts_with("xoxa-"))
        && v.len() >= 20;
    let is_tg = if let Some((bot_id, tok_part)) = v.split_once(":AA") {
        bot_id.len() >= 8
            && bot_id.len() <= 10
            && bot_id.bytes().all(|b| b.is_ascii_digit())
            && tok_part.len() == 33
            && tok_part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    } else {
        false
    };
    let is_bearer = vb.get(..7).map(|p| p.eq_ignore_ascii_case(b"bearer ")).unwrap_or(false)
        && vb.len() >= 27
        && !vb[7..].contains(&b' ')
        && shannon_entropy_bytes(&vb[7..]) >= 3.4;

    if is_aws || is_gcp || is_gh || is_stripe || is_slack || is_tg || is_bearer {
        let label = if key_hint.is_empty() {
            v.chars().take(120).collect::<String>()
        } else {
            format!("{}=\"{}\"", key_hint, v.chars().take(100).collect::<String>())
        };
        secrets.insert(label);
        return;
    }

    if !key_hint.is_empty() && is_secret_key_hint(key_hint) && !v.contains(' ') {
        const GITLEAKS_STOPWORDS: &[&str] = &[
            "webpack", "cloudflare", "cf-beacon", "skeleton", "bootstrap", "swagger-ui",
            "fontawesome", "sha256-", "sha384-", "sha512-", "sourcemappingurl",
            "node_modules", "polyfill", "application/", "text/html",
        ];
        if GITLEAKS_STOPWORDS.iter().any(|sw| low.contains(sw)) {
            return;
        }
        let ent = shannon_entropy_bytes(vb);
        if ent >= 3.25 {
            secrets.insert(format!("{}=\"{}\"", key_hint, v.chars().take(100).collect::<String>()));
        }
    }
}

fn is_static_rhs_expr(src: &[u8], mut pos: usize) -> bool {
    let n = src.len();
    while pos < n && src[pos].is_ascii_whitespace() {
        pos += 1;
    }
    if pos >= n {
        return true;
    }
    let q = src[pos];
    if q != b'"' && q != b'\'' && q != b'`' {
        return false;
    }
    pos += 1;
    while pos < n {
        let c = src[pos];
        if c == b'\\' {
            pos += 2;
            continue;
        }
        if q == b'`' && c == b'$' && pos + 1 < n && src[pos + 1] == b'{' {
            return false;
        }
        if c == q {
            pos += 1;
            while pos < n && src[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos >= n {
                return true;
            }
            return matches!(src[pos], b';' | b',' | b')' | b'}' | b']' | b'\n');
        }
        pos += 1;
    }
    false
}

#[derive(Default)]
pub struct JsApiSchema {
    pub methods: BTreeSet<String>,
    pub body_keys: BTreeSet<String>,
    pub headers: BTreeSet<String>,
}

#[derive(Default)]
pub struct JsSurfaceAcc {
    pub routes: BTreeSet<String>,
    pub methods: BTreeMap<String, String>,
    pub params: BTreeSet<String>,
    pub chunks: BTreeSet<String>,
    pub sinks: BTreeSet<String>,
    pub secrets: BTreeSet<String>,
    pub sourcemaps: BTreeSet<String>,
    pub api_schemas: BTreeMap<String, JsApiSchema>,
    pub next_actions: BTreeSet<String>,
    pub trpc_procedures: BTreeMap<String, String>,
    pub grpc_web_routes: BTreeSet<String>,
}

fn can_start_regex_js(prev_non_ws: u8, last_ident: &str) -> bool {
    if matches!(
        prev_non_ws,
        0 | b'(' | b',' | b'=' | b':' | b'[' | b'!' | b'&' | b'|' | b'?'
            | b'{' | b'}' | b';' | b'\n' | b'+' | b'-' | b'*' | b'%' | b'~' | b'^' | b'>'
    ) {
        return true;
    }
    matches!(
        last_ident,
        "return" | "case" | "throw" | "typeof" | "delete" | "void"
            | "in" | "of" | "instanceof" | "new" | "await" | "yield" | "else" | "do"
    )
}

fn extract_sourcemap_directive(comment_bytes: &[u8], out: &mut BTreeSet<String>) {
    let Ok(s) = std::str::from_utf8(comment_bytes) else {
        return;
    };
    let low = s.to_ascii_lowercase();
    if let Some(idx) = low.find("sourcemappingurl=") {
        let rest = s[idx + 17..].trim();
        let val = rest
            .split(|c: char| c.is_whitespace() || c == '*' || c == '\'' || c == '"' || c == '`')
            .next()
            .unwrap_or("")
            .trim();
        if !val.is_empty() && !val.to_ascii_lowercase().starts_with("data:") && val.len() <= 240 {
            out.insert(val.to_string());
        }
    }
}

fn skip_js_regex_literal(src: &[u8], mut i: usize) -> usize {
    let n = src.len();
    i += 1; // skip opening '/'
    let mut in_class = false;
    while i < n {
        let c = src[i];
        if c == b'\n' || c == b'\r' {
            break;
        }
        if c == b'\\' {
            i += 2;
            continue;
        }
        if c == b'[' {
            in_class = true;
        } else if c == b']' {
            in_class = false;
        } else if c == b'/' && !in_class {
            i += 1;
            while i < n && src[i].is_ascii_alphabetic() {
                i += 1;
            }
            return i;
        }
        i += 1;
    }
    i
}

fn utf8_valid_prefix(bytes: &[u8]) -> &str {
    match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(e) => std::str::from_utf8(&bytes[..e.valid_up_to()]).unwrap_or(""),
    }
}

fn sniff_fetch_options_method(src: &[u8], mut pos: usize) -> Option<&'static str> {
    let end = (pos + 220).min(src.len());
    while pos < end && src[pos].is_ascii_whitespace() {
        pos += 1;
    }
    if pos >= end || src[pos] != b',' {
        return None;
    }
    let slice_s = utf8_valid_prefix(&src[pos..end]);
    let low = slice_s.to_ascii_lowercase();
    if let Some(m_idx) = low.find("method") {
        let after = low[m_idx + 6..].trim_start();
        if let Some(after_colon) = after.strip_prefix(':') {
            let v = after_colon.trim_start().trim_start_matches(|c| c == '"' || c == '\'' || c == '`');
            for (kw, verb) in [
                ("post", "POST"),
                ("put", "PUT"),
                ("delete", "DELETE"),
                ("patch", "PATCH"),
                ("get", "GET"),
            ] {
                if v.starts_with(kw) {
                    return Some(verb);
                }
            }
        }
    }
    None
}

fn extract_object_keys_into_params(src: &[u8], brace_pos: usize, out: &mut BTreeSet<String>) {
    let n = src.len();
    if brace_pos >= n || src[brace_pos] != b'{' {
        return;
    }
    let end = (brace_pos + 320).min(n);
    let mut i = brace_pos + 1;
    let mut depth = 1i32;
    let mut expect_key = true;
    while i < end && depth > 0 {
        let c = src[i];
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if c == b'/' && i + 1 < end && src[i + 1] == b'/' {
            while i < end && src[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c == b'/' && i + 1 < end && src[i + 1] == b'*' {
            i += 2;
            while i + 1 < end && !(src[i] == b'*' && src[i + 1] == b'/') {
                i += 1;
            }
            i += 2;
            continue;
        }
        if c == b'{' {
            depth += 1;
            i += 1;
            continue;
        }
        if c == b'}' {
            depth -= 1;
            i += 1;
            continue;
        }
        if depth == 1 && c == b',' {
            expect_key = true;
            i += 1;
            continue;
        }
        if c == b'"' || c == b'\'' {
            let q = c;
            let ks = i + 1;
            i += 1;
            while i < end && src[i] != q {
                if src[i] == b'\\' {
                    i += 1;
                }
                i += 1;
            }
            let ke = i.min(end);
            i += 1;
            if depth == 1 && expect_key {
                let mut k_after = i;
                while k_after < end && src[k_after].is_ascii_whitespace() {
                    k_after += 1;
                }
                if k_after < end && src[k_after] == b':' {
                    if let Ok(ks_str) = std::str::from_utf8(&src[ks..ke]) {
                        if is_valid_param_ident(ks_str) {
                            out.insert(ks_str.to_string());
                        }
                    }
                }
                expect_key = false;
            }
            continue;
        }
        if depth == 1 && expect_key && is_ident_start(c) {
            let ks = i;
            while i < end && is_ident_continue(src[i]) {
                i += 1;
            }
            let mut k_after = i;
            while k_after < end && src[k_after].is_ascii_whitespace() {
                k_after += 1;
            }
            if k_after < end && (src[k_after] == b':' || src[k_after] == b',' || src[k_after] == b'}') {
                if let Ok(ks_str) = std::str::from_utf8(&src[ks..i]) {
                    if is_valid_param_ident(ks_str) {
                        out.insert(ks_str.to_string());
                    }
                }
            }
            expect_key = false;
            continue;
        }
        expect_key = false;
        i += 1;
    }
}

fn is_custom_api_header_name(h: &str) -> bool {
    if h.len() < 3 || h.len() > 64 {
        return false;
    }
    if !h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return false;
    }
    let low = h.to_ascii_lowercase();
    if matches!(
        low.as_str(),
        "content-type" | "accept" | "authorization" | "user-agent" | "cache-control"
            | "pragma" | "accept-language" | "accept-encoding" | "connection" | "cookie"
            | "origin" | "referer" | "host" | "content-length" | "if-none-match"
            | "if-modified-since" | "x-requested-with" | "x-csrf-token" | "x-xsrf-token"
    ) {
        return false;
    }
    low.starts_with("x-")
        || low.starts_with("tenant-")
        || low.starts_with("org-")
        || low.starts_with("workspace-")
        || low.starts_with("account-")
        || low.ends_with("-tenant-id")
        || low.ends_with("-org-id")
        || low.ends_with("-workspace-id")
        || low.ends_with("-account-id")
        || matches!(
            low.as_str(),
            "tenant_id" | "org_id" | "workspace_id" | "account_id"
                | "next-action" | "x-grpc-web" | "grpc-timeout" | "connect-protocol-version"
        )
}

fn is_valid_next_action_hex(s: &str) -> bool {
    let t = s.trim();
    (32..=64).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_hexdigit())
}

fn extract_action_id_dollar_lit(s: &str, out: &mut BTreeSet<String>) {
    let mut rem = s;
    while let Some(idx) = rem.find("$ACTION_ID_") {
        let Some(after) = rem.get(idx + 11..) else {
            break;
        };
        let hex_len = after.bytes().take_while(|b| b.is_ascii_hexdigit()).count();
        let next_ok = after
            .as_bytes()
            .get(hex_len)
            .map(|b| !b.is_ascii_alphanumeric())
            .unwrap_or(true);
        if (32..=64).contains(&hex_len) && next_ok {
            if let Some(hid) = after.get(..hex_len) {
                out.insert(hid.to_ascii_lowercase());
            }
        }
        let step = if hex_len > 0 {
            hex_len
        } else {
            after.chars().next().map_or(1, char::len_utf8)
        };
        rem = after.get(step..).unwrap_or("");
    }
}

fn is_valid_trpc_proc_name(s: &str) -> bool {
    let t = s.trim();
    if !(2..=96).contains(&t.len()) || t.starts_with('.') || t.ends_with('.') || t.contains("..") {
        return false;
    }
    t.split('.').all(|seg| {
        !seg.is_empty()
            && seg
                .as_bytes()
                .first()
                .map(|b| b.is_ascii_alphabetic() || *b == b'_')
                .unwrap_or(false)
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    })
}

fn record_trpc_procedure(trpc_map: &mut BTreeMap<String, String>, proc_name: &str, verb: &str) {
    let clean = proc_name.trim();
    if !is_valid_trpc_proc_name(clean) {
        return;
    }
    if verb == "POST" || !trpc_map.contains_key(clean) {
        trpc_map.insert(clean.to_string(), verb.to_string());
    }
}

fn extract_trpc_from_route_lit(lit: &str, eff_verb: &str, trpc_map: &mut BTreeMap<String, String>) {
    let trimmed = lit.trim();
    let low = trimmed.to_ascii_lowercase();
    if (low.starts_with("http://") || low.starts_with("https://")) && is_ignored_external_url(trimmed) {
        return;
    }
    let no_q = trimmed
        .split('?')
        .next()
        .unwrap_or(trimmed)
        .split('#')
        .next()
        .unwrap_or(trimmed);
    let no_q_low = no_q.to_ascii_lowercase();
    let tail_opt = if let Some(idx) = no_q_low.find("/api/trpc/") {
        no_q.get(idx + 10..)
    } else if no_q_low.starts_with("/trpc/") {
        no_q.get(6..)
    } else {
        None
    };
    let Some(tail) = tail_opt else {
        return;
    };
    let verb = if eff_verb == "POST" { "POST" } else { "GET" };
    for item in tail.split(',') {
        let p = item.trim().trim_matches('/');
        if !p.is_empty() && !p.contains('/') && !p.contains('{') {
            record_trpc_procedure(trpc_map, p, verb);
        }
    }
}

pub fn is_grpc_web_service_path(s: &str) -> bool {
    let t = s.trim();
    if !(8..=180).contains(&t.len()) || !t.starts_with('/') || t.starts_with("//") {
        return false;
    }
    if t.bytes()
        .any(|b| b.is_ascii_whitespace() || matches!(b, b'?' | b'#' | b'{' | b'}' | b'<' | b'>'))
    {
        return false;
    }
    if is_static_asset_url(t) {
        return false;
    }
    let Some(body) = t.get(1..) else {
        return false;
    };
    let mut sp = body.split('/');
    let (Some(svc), Some(meth), None) = (sp.next(), sp.next(), sp.next()) else {
        return false;
    };
    if !(5..=120).contains(&svc.len()) || !svc.contains('.') || !(3..=65).contains(&meth.len()) {
        return false;
    }
    let svc_low = svc.to_ascii_lowercase();
    const BAD_SVC_PREFS: &[&str] = &[
        "application", "text", "image", "audio", "video", "font", "multipart",
        "_next", "_nuxt", "static", "assets", "public", "dist", "build",
        "chunks", "node_modules", "webpack", "vite",
    ];
    if BAD_SVC_PREFS
        .iter()
        .any(|p| svc_low == *p || svc_low.starts_with(&format!("{}.", p)))
    {
        return false;
    }
    let valid_svc = svc.split('.').all(|seg| {
        !seg.is_empty()
            && seg.as_bytes().first().map(|b| b.is_ascii_alphabetic()).unwrap_or(false)
            && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    });
    if !valid_svc {
        return false;
    }
    let mb = meth.as_bytes();
    let valid_meth = mb.first().map(|b| b.is_ascii_uppercase()).unwrap_or(false)
        && mb
            .get(1..)
            .map(|r| (2..=64).contains(&r.len()) && r.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_'))
            .unwrap_or(false);
    valid_meth
}

fn extract_grpc_web_from_lit(lit: &str, out: &mut BTreeSet<String>) {
    let t = lit.trim();
    if t.starts_with('/') && is_grpc_web_service_path(t) {
        out.insert(t.to_string());
        return;
    }
    let low = t.to_ascii_lowercase();
    if (low.starts_with("https://") || low.starts_with("http://")) && !is_ignored_external_url(t) {
        if let Some((_, after_sch)) = t.split_once("://") {
            if let Some(slash_i) = after_sch.find('/') {
                if let Some(path_s) = after_sch.get(slash_i..) {
                    let path_no_q = path_s.split('?').next().unwrap_or(path_s);
                    if is_grpc_web_service_path(path_no_q) {
                        out.insert(path_no_q.to_string());
                    }
                }
            }
        }
    }
}

fn skip_js_string_or_comment_at(src: &[u8], pos: usize, end: usize) -> usize {
    if pos >= end {
        return end;
    }
    let c = src[pos];
    if c == b'/' && pos + 1 < end && src[pos + 1] == b'/' {
        let mut i = pos + 2;
        while i < end && src[i] != b'\n' {
            i += 1;
        }
        return i;
    }
    if c == b'/' && pos + 1 < end && src[pos + 1] == b'*' {
        let mut i = pos + 2;
        while i + 1 < end && !(src[i] == b'*' && src[i + 1] == b'/') {
            i += 1;
        }
        return (i + 2).min(end);
    }
    if c == b'\'' || c == b'"' || c == b'`' {
        let mut i = pos + 1;
        while i < end {
            if src[i] == b'\\' {
                i = (i + 2).min(end);
                continue;
            }
            if src[i] == c {
                return i + 1;
            }
            i += 1;
        }
        return end;
    }
    pos + 1
}

fn read_js_str_or_tpl_at(src: &[u8], pos: usize, end: usize) -> Option<(usize, String)> {
    let mut i = pos;
    while i < end && src[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= end {
        return None;
    }
    let q = src[i];
    if q == b'`' {
        let (nxt, norm, _) = read_template_literal(&src[..end], i);
        return Some((nxt.min(end), norm));
    }
    if q != b'\'' && q != b'"' {
        return None;
    }
    i += 1;
    let mut buf = Vec::with_capacity(48);
    while i < end && src[i] != q {
        if src[i] == b'\\' && i + 1 < end {
            i = decode_js_escape_at(&src[..end], i, &mut buf, 280);
            continue;
        }
        if src[i] == b'\n' || src[i] == b'\r' {
            break;
        }
        if buf.len() < 280 {
            buf.push(src[i]);
        }
        i += 1;
    }
    if i < end && src[i] == q {
        i += 1;
    }
    Some((i, String::from_utf8_lossy(&buf).into_owned()))
}

fn extract_custom_headers_from_obj(src: &[u8], brace_pos: usize, end: usize, out: &mut BTreeSet<String>) {
    if brace_pos >= end || src[brace_pos] != b'{' {
        return;
    }
    let lim = (brace_pos + 420).min(end);
    let mut i = brace_pos + 1;
    let mut depth = 1i32;
    let mut expect_key = true;
    while i < lim && depth > 0 {
        let c = src[i];
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if c == b'/' && i + 1 < lim && (src[i + 1] == b'/' || src[i + 1] == b'*') {
            i = skip_js_string_or_comment_at(src, i, lim);
            continue;
        }
        if c == b'{' {
            depth += 1;
            i += 1;
            continue;
        }
        if c == b'}' {
            depth -= 1;
            i += 1;
            continue;
        }
        if depth == 1 && c == b',' {
            expect_key = true;
            i += 1;
            continue;
        }
        if depth == 1 && expect_key && (c == b'"' || c == b'\'') {
            if let Some((nxt, key_s)) = read_js_str_or_tpl_at(src, i, lim) {
                let mut ka = nxt;
                while ka < lim && src[ka].is_ascii_whitespace() {
                    ka += 1;
                }
                if ka < lim && src[ka] == b':' && is_custom_api_header_name(&key_s) {
                    out.insert(key_s);
                }
                expect_key = false;
                i = nxt.max(i + 1);
                continue;
            }
        }
        if depth == 1 && expect_key && is_ident_start(c) {
            let ks = i;
            while i < lim && (is_ident_continue(src[i]) || src[i] == b'-') {
                i += 1;
            }
            let mut ka = i;
            while ka < lim && src[ka].is_ascii_whitespace() {
                ka += 1;
            }
            if ka < lim && src[ka] == b':' {
                if let Ok(key_s) = std::str::from_utf8(&src[ks..i]) {
                    if is_custom_api_header_name(key_s) {
                        out.insert(key_s.to_string());
                    }
                }
            }
            expect_key = false;
            continue;
        }
        if c == b'\'' || c == b'"' || c == b'`' {
            i = skip_js_string_or_comment_at(src, i, lim);
        } else {
            i += 1;
        }
        expect_key = false;
    }
}

fn extract_body_expr_keys(src: &[u8], mut pos: usize, end: usize, out: &mut BTreeSet<String>) {
    while pos < end && src[pos].is_ascii_whitespace() {
        pos += 1;
    }
    if pos >= end {
        return;
    }
    if src[pos] == b'{' {
        extract_object_keys_into_params(&src[..end], pos, out);
        return;
    }
    let rem = &src[pos..end];
    if rem.len() >= 15 && rem.get(..14).map(|p| p.eq_ignore_ascii_case(b"json.stringify")).unwrap_or(false) {
        let mut p = pos + 14;
        while p < end && src[p].is_ascii_whitespace() {
            p += 1;
        }
        if p < end && src[p] == b'(' {
            p += 1;
            while p < end && src[p].is_ascii_whitespace() {
                p += 1;
            }
            if p < end && src[p] == b'{' {
                extract_object_keys_into_params(&src[..end], p, out);
            }
        }
    }
}

fn scan_options_obj_schema(
    src: &[u8],
    brace_pos: usize,
    end: usize,
    route_out: &mut String,
    method_out: &mut String,
    body_keys: &mut BTreeSet<String>,
    cust_headers: &mut BTreeSet<String>,
) {
    if brace_pos >= end || src[brace_pos] != b'{' {
        return;
    }
    let lim = (brace_pos + 860).min(end);
    let mut i = brace_pos + 1;
    let mut depth = 1i32;
    let mut p_depth = 0i32;
    let mut expect_key = true;
    while i < lim && depth > 0 {
        let c = src[i];
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if c == b'/' && i + 1 < lim && (src[i + 1] == b'/' || src[i + 1] == b'*') {
            i = skip_js_string_or_comment_at(src, i, lim);
            continue;
        }
        if depth == 1 && p_depth == 0 && expect_key && (c == b'\'' || c == b'"' || is_ident_start(c)) {
            let (after_k, key_name) = if c == b'\'' || c == b'"' {
                match read_js_str_or_tpl_at(src, i, lim) {
                    Some((nxt, ks)) => (nxt, ks),
                    None => (i + 1, String::new()),
                }
            } else {
                let ks = i;
                let mut ke = i;
                while ke < lim && is_ident_continue(src[ke]) {
                    ke += 1;
                }
                (ke, std::str::from_utf8(&src[ks..ke]).unwrap_or("").to_string())
            };
            i = after_k.max(i + 1);
            while i < lim && src[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < lim && src[i] == b':' {
                i += 1;
                let kl = key_name.to_ascii_lowercase();
                if matches!(kl.as_str(), "url" | "endpoint" | "path" | "uri") && route_out.is_empty() {
                    if let Some((nxt, rv)) = read_js_str_or_tpl_at(src, i, lim) {
                        *route_out = rv;
                        i = nxt.max(i);
                    }
                } else if matches!(kl.as_str(), "method" | "type") {
                    if let Some((nxt, mv)) = read_js_str_or_tpl_at(src, i, lim) {
                        let up = mv.trim().to_ascii_uppercase();
                        if matches!(up.as_str(), "GET" | "POST" | "PUT" | "DELETE" | "PATCH") {
                            *method_out = up;
                        }
                        i = nxt.max(i);
                    }
                } else if kl == "headers" {
                    let mut hp = i;
                    while hp < lim && src[hp].is_ascii_whitespace() {
                        hp += 1;
                    }
                    if hp + 12 < lim && src.get(hp..hp + 11).map(|p| p.eq_ignore_ascii_case(b"new headers")).unwrap_or(false) {
                        hp += 11;
                        while hp < lim && (src[hp].is_ascii_whitespace() || src[hp] == b'(') {
                            hp += 1;
                        }
                    }
                    if hp < lim && src[hp] == b'{' {
                        extract_custom_headers_from_obj(src, hp, lim, cust_headers);
                    }
                } else if matches!(kl.as_str(), "body" | "data" | "json" | "payload" | "variables") {
                    extract_body_expr_keys(src, i, lim, body_keys);
                }
            }
            expect_key = false;
            continue;
        }
        if c == b'\'' || c == b'"' || c == b'`' {
            i = skip_js_string_or_comment_at(src, i, lim);
            expect_key = false;
            continue;
        }
        match c {
            b'{' => depth += 1,
            b'}' => depth -= 1,
            b'(' | b'[' => p_depth += 1,
            b')' | b']' => p_depth = (p_depth - 1).max(0),
            b',' if depth == 1 && p_depth == 0 => {
                expect_key = true;
                i += 1;
                continue;
            }
            _ => {}
        }
        expect_key = false;
        i += 1;
    }
}

fn normalize_schema_route(raw_lit: &str) -> Option<String> {
    let t = raw_lit
        .trim()
        .trim_end_matches(|c: char| matches!(c, ',' | ';' | ')' | '\'' | '"' | '`'));
    if t.len() < 4 || t.len() > 260 || t.chars().any(|c| c.is_whitespace()) {
        return None;
    }
    if t.contains("{param}{param}") || t == "/{param}" || t == "/{param}/" || is_static_asset_url(t) {
        return None;
    }
    let low = t.to_ascii_lowercase();
    if low.starts_with("https://") || low.starts_with("http://") {
        if is_ignored_external_url(t) {
            return None;
        }
        return Some(t.to_string());
    }
    if t.starts_with('/') && !t.starts_with("//") && !t.contains('<') && !t.contains('>')
        && !low.starts_with("/text/") && !low.starts_with("/application/") && !low.starts_with("/image/")
    {
        return Some(t.to_string());
    }
    None
}

fn inspect_http_call_window(src: &[u8], open_paren: usize, hint_verb: &str, acc: &mut JsSurfaceAcc) {
    let n = src.len();
    if open_paren >= n || src[open_paren] != b'(' {
        return;
    }
    let max_end = (open_paren + 1024).min(n);
    let mut i = open_paren + 1;
    let mut p_depth = 1i32;
    let mut b_depth = 0i32;
    let mut k_depth = 0i32;
    let mut arg_spans: Vec<(usize, usize)> = Vec::new();
    let mut arg_start = i;
    while i < max_end && p_depth > 0 {
        let c = src[i];
        if (c == b'/' && i + 1 < max_end && (src[i + 1] == b'/' || src[i + 1] == b'*'))
            || c == b'\'' || c == b'"' || c == b'`'
        {
            i = skip_js_string_or_comment_at(src, i, max_end);
            continue;
        }
        if c == b'(' {
            p_depth += 1;
        } else if c == b')' {
            p_depth -= 1;
            if p_depth == 0 {
                if arg_spans.len() < 4 {
                    arg_spans.push((arg_start, i));
                }
                break;
            }
        } else if c == b'{' {
            b_depth += 1;
        } else if c == b'}' {
            b_depth = (b_depth - 1).max(0);
        } else if c == b'[' {
            k_depth += 1;
        } else if c == b']' {
            k_depth = (k_depth - 1).max(0);
        } else if c == b',' && p_depth == 1 && b_depth == 0 && k_depth == 0 {
            if arg_spans.len() < 4 {
                arg_spans.push((arg_start, i));
            }
            arg_start = i + 1;
        }
        i += 1;
    }
    if p_depth > 0 && arg_spans.is_empty() && arg_start < max_end {
        arg_spans.push((arg_start, max_end));
    }
    if arg_spans.is_empty() {
        return;
    }

    let mut found_route = String::new();
    let mut found_method = String::new();
    let mut body_keys: BTreeSet<String> = BTreeSet::new();
    let mut cust_headers: BTreeSet<String> = BTreeSet::new();

    let (mut a0s, a0e) = arg_spans[0];
    while a0s < a0e && src[a0s].is_ascii_whitespace() {
        a0s += 1;
    }
    if a0s < a0e && src[a0s] == b'{' {
        scan_options_obj_schema(
            src, a0s, a0e, &mut found_route, &mut found_method, &mut body_keys, &mut cust_headers,
        );
    } else if let Some((_, r_str)) = read_js_str_or_tpl_at(src, a0s, a0e) {
        found_route = r_str;
        let is_body_second = matches!(hint_verb, "POST" | "PUT" | "PATCH");
        for (idx, &(mut as_i, ae_i)) in arg_spans.iter().enumerate().skip(1) {
            while as_i < ae_i && src[as_i].is_ascii_whitespace() {
                as_i += 1;
            }
            if as_i >= ae_i {
                continue;
            }
            if idx == 1 && is_body_second {
                extract_body_expr_keys(src, as_i, ae_i, &mut body_keys);
                if src[as_i] == b'{' {
                    scan_options_obj_schema(
                        src, as_i, ae_i, &mut found_route, &mut found_method, &mut body_keys, &mut cust_headers,
                    );
                }
            } else if src[as_i] == b'{' {
                scan_options_obj_schema(
                    src, as_i, ae_i, &mut found_route, &mut found_method, &mut body_keys, &mut cust_headers,
                );
            }
        }
    }

    let Some(clean_route) = normalize_schema_route(&found_route) else {
        return;
    };
    let eff_method = if !found_method.is_empty() {
        found_method
    } else if !hint_verb.is_empty() && hint_verb != "FETCH" && hint_verb != "XHR_OPEN" {
        hint_verb.to_string()
    } else if !body_keys.is_empty() {
        "POST".to_string()
    } else {
        "GET".to_string()
    };

    if !body_keys.is_empty() || !cust_headers.is_empty() || eff_method != "GET" {
        acc.routes.insert(clean_route.clone());
        if eff_method != "GET" {
            acc.methods.insert(clean_route.clone(), eff_method.clone());
        }
        for bk in &body_keys {
            acc.params.insert(bk.clone());
        }
        let entry = acc.api_schemas.entry(clean_route).or_default();
        entry.methods.insert(eff_method);
        for bk in body_keys {
            entry.body_keys.insert(bk);
        }
        for ch in cust_headers {
            entry.headers.insert(ch);
        }
    }
}

fn hex_nibble_js(b: u8) -> Option<u32> {
    match b {
        b'0'..=b'9' => Some((b - b'0') as u32),
        b'a'..=b'f' => Some((b - b'a' + 10) as u32),
        b'A'..=b'F' => Some((b - b'A' + 10) as u32),
        _ => None,
    }
}

fn push_char_utf8_capped(out: &mut Vec<u8>, cp: u32, cap: usize) -> bool {
    if let Some(ch) = char::from_u32(cp) {
        let mut buf = [0u8; 4];
        let enc = ch.encode_utf8(&mut buf);
        if out.len() + enc.len() <= cap {
            out.extend_from_slice(enc.as_bytes());
        }
        return true;
    }
    false
}

fn decode_js_escape_at(src: &[u8], bs_pos: usize, out: &mut Vec<u8>, cap: usize) -> usize {
    let n = src.len();
    if bs_pos + 1 >= n {
        return n;
    }
    let esc_c = src[bs_pos + 1];
    match esc_c {
        b'n' => { if out.len() < cap { out.push(b'\n'); } bs_pos + 2 }
        b'r' => { if out.len() < cap { out.push(b'\r'); } bs_pos + 2 }
        b't' => { if out.len() < cap { out.push(b'\t'); } bs_pos + 2 }
        b'/' | b'"' | b'\'' | b'\\' | b'`' => { if out.len() < cap { out.push(esc_c); } bs_pos + 2 }
        b'x' if bs_pos + 3 < n => {
            if let (Some(h1), Some(h2)) = (hex_nibble_js(src[bs_pos + 2]), hex_nibble_js(src[bs_pos + 3])) {
                let _ = push_char_utf8_capped(out, (h1 << 4) | h2, cap);
                return bs_pos + 4;
            }
            bs_pos + 2
        }
        b'u' if bs_pos + 3 < n && src[bs_pos + 2] == b'{' => {
            let mut p = bs_pos + 3;
            let mut acc = 0u32;
            let mut digits = 0usize;
            while p < n && src[p] != b'}' && digits < 6 {
                if let Some(hv) = hex_nibble_js(src[p]) {
                    acc = (acc << 4) | hv;
                    digits += 1;
                    p += 1;
                } else {
                    break;
                }
            }
            if digits > 0 && p < n && src[p] == b'}' && push_char_utf8_capped(out, acc, cap) {
                return p + 1;
            }
            bs_pos + 2
        }
        b'u' if bs_pos + 5 < n => {
            if let (Some(d0), Some(d1), Some(d2), Some(d3)) = (
                hex_nibble_js(src[bs_pos + 2]), hex_nibble_js(src[bs_pos + 3]),
                hex_nibble_js(src[bs_pos + 4]), hex_nibble_js(src[bs_pos + 5]),
            ) {
                let hi = (d0 << 12) | (d1 << 8) | (d2 << 4) | d3;
                if (0xD800..=0xDBFF).contains(&hi) && bs_pos + 11 < n && src[bs_pos + 6] == b'\\' && src[bs_pos + 7] == b'u' {
                    if let (Some(l0), Some(l1), Some(l2), Some(l3)) = (
                        hex_nibble_js(src[bs_pos + 8]), hex_nibble_js(src[bs_pos + 9]),
                        hex_nibble_js(src[bs_pos + 10]), hex_nibble_js(src[bs_pos + 11]),
                    ) {
                        let lo = (l0 << 12) | (l1 << 8) | (l2 << 4) | l3;
                        if (0xDC00..=0xDFFF).contains(&lo) {
                            let full_cp = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                            if push_char_utf8_capped(out, full_cp, cap) {
                                return bs_pos + 12;
                            }
                        }
                    }
                }
                if push_char_utf8_capped(out, hi, cap) {
                    return bs_pos + 6;
                }
            }
            bs_pos + 2
        }
        _ => {
            if out.len() + 2 <= cap {
                out.push(b'\\');
                out.push(esc_c);
            }
            bs_pos + 2
        }
    }
}

fn try_decode_b64_route_js(lit: &str, is_atob_ctx: bool) -> Option<String> {
    let t = lit.trim();
    if t.len() < 12 || t.len() > 200 || (t.len() % 4 != 0 && !is_atob_ctx) {
        return None;
    }
    const B64_ROUTE_PREFS: &[&str] = &[
        "L2FwaS", "L3YxLw", "L3YyLw", "L3YzLw", "L2FkbWlu", "L2dyYXBocWw",
        "L2ludGVybmFs", "L2F1dGgv", "aHR0cHM6Ly", "aHR0cDov", "d3NzOi8v",
    ];
    if !is_atob_ctx && !B64_ROUTE_PREFS.iter().any(|p| t.starts_with(p)) {
        return None;
    }
    let mut vals = Vec::with_capacity(t.len());
    for &b in t.as_bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => continue,
            _ => return None,
        };
        vals.push(v);
    }
    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    let mut idx = 0usize;
    while idx + 1 < vals.len() {
        out.push((vals[idx] << 2) | (vals[idx + 1] >> 4));
        if idx + 2 < vals.len() {
            out.push(((vals[idx + 1] & 0x0f) << 4) | (vals[idx + 2] >> 2));
        }
        if idx + 3 < vals.len() {
            out.push(((vals[idx + 2] & 0x03) << 6) | vals[idx + 3]);
        }
        idx += 4;
    }
    if out.len() < 4 || !out.iter().all(|&c| (0x21..=0x7e).contains(&c)) {
        return None;
    }
    std::str::from_utf8(&out).ok().map(|s| s.to_string())
}

fn read_template_literal(src: &[u8], start_bt: usize) -> (usize, String, Vec<String>) {
    let n = src.len();
    let mut i = start_bt + 1;
    let mut norm_bytes: Vec<u8> = Vec::with_capacity(64);
    let mut tpl_params = Vec::new();
    while i < n {
        let c = src[i];
        if c == b'\\' {
            i = decode_js_escape_at(src, i, &mut norm_bytes, 320);
            continue;
        }
        if c == b'`' {
            let norm = String::from_utf8_lossy(&norm_bytes).into_owned();
            return (i + 1, norm, tpl_params);
        }
        if c == b'$' && i + 1 < n && src[i + 1] == b'{' {
            i += 2;
            let expr_start = i;
            let mut depth = 1i32;
            while i < n && depth > 0 {
                let ec = src[i];
                if ec == b'\'' || ec == b'"' || ec == b'`' {
                    let eq = ec;
                    i += 1;
                    while i < n && src[i] != eq {
                        if src[i] == b'\\' {
                            i += 1;
                        }
                        i += 1;
                    }
                } else if ec == b'{' {
                    depth += 1;
                } else if ec == b'}' {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                i += 1;
            }
            let expr_end = i.min(n);
            if i < n && src[i] == b'}' {
                i += 1;
            }
            if norm_bytes.is_empty() && i < n && src[i] == b'/' {
                // Leading `${API_BASE}/api/...` -> normalize directly to `/api/...`
            } else {
                norm_bytes.extend_from_slice(b"{param}");
                let expr_bytes = &src[expr_start..expr_end];
                let mut k = 0usize;
                let mut last_tok = "";
                while k < expr_bytes.len() {
                    if is_ident_start(expr_bytes[k]) {
                        let ts = k;
                        while k < expr_bytes.len() && is_ident_continue(expr_bytes[k]) {
                            k += 1;
                        }
                        if let Ok(ts_str) = std::str::from_utf8(&expr_bytes[ts..k]) {
                            last_tok = ts_str;
                        }
                    } else {
                        k += 1;
                    }
                }
                if is_valid_param_ident(last_tok) {
                    tpl_params.push(last_tok.to_string());
                }
            }
            continue;
        }
        if norm_bytes.len() < 320 {
            norm_bytes.push(c);
        }
        i += 1;
    }
    (i, String::from_utf8_lossy(&norm_bytes).into_owned(), tpl_params)
}

fn scan_server_reference_call(src: &[u8], open_paren: usize, out: &mut BTreeSet<String>) {
    let n = src.len();
    if open_paren >= n || src[open_paren] != b'(' {
        return;
    }
    let lim = (open_paren + 320).min(n);
    let mut p = open_paren + 1;
    let mut depth = 1i32;
    while p < lim && depth > 0 {
        let c = src[p];
        if c.is_ascii_whitespace() {
            p += 1;
            continue;
        }
        if c == b'/' && p + 1 < lim && (src[p + 1] == b'/' || src[p + 1] == b'*') {
            p = skip_js_string_or_comment_at(src, p, lim);
            continue;
        }
        if c == b'\'' || c == b'"' || c == b'`' {
            if let Some((nxt, lit_s)) = read_js_str_or_tpl_at(src, p, lim) {
                if is_valid_next_action_hex(&lit_s) {
                    out.insert(lit_s.trim().to_ascii_lowercase());
                }
                p = nxt.max(p + 1);
                continue;
            }
        }
        if c == b'(' {
            depth += 1;
        } else if c == b')' {
            depth -= 1;
            if depth == 0 {
                break;
            }
        }
        p += 1;
    }
}

pub fn extract_js_surface_into(src: &[u8], is_vendor: bool, acc: &mut JsSurfaceAcc) {
    let n = src.len();
    let mut i = 0usize;
    let mut prev_non_ws = 0u8;
    let mut prev_was_dot = false;
    let mut prev_obj_ident = String::new();
    let mut last_ident = String::new();
    let mut assign_key = String::new();
    let mut call_verb = String::new();
    let mut obj_method_hint = String::new();
    let mut dot_chain: Vec<String> = Vec::with_capacity(6);

    while i < n {
        let c = src[i];
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if c == b'/' && i + 1 < n && src[i + 1] == b'/' {
            let cs = i;
            i += 2;
            while i < n && src[i] != b'\n' {
                i += 1;
            }
            extract_sourcemap_directive(&src[cs..i], &mut acc.sourcemaps);
            continue;
        }
        if c == b'/' && i + 1 < n && src[i + 1] == b'*' {
            let cs = i;
            i += 2;
            while i + 1 < n && !(src[i] == b'*' && src[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(n);
            extract_sourcemap_directive(&src[cs..i], &mut acc.sourcemaps);
            continue;
        }
        if c == b'/' && can_start_regex_js(prev_non_ws, &last_ident) {
            i = skip_js_regex_literal(src, i);
            prev_non_ws = b'/';
            prev_was_dot = false;
            last_ident.clear();
            dot_chain.clear();
            continue;
        }
        if c == b'\'' || c == b'"' {
            let q = c;
            i += 1;
            let mut lit_bytes: Vec<u8> = Vec::with_capacity(48);
            while i < n && src[i] != q {
                if src[i] == b'\\' && i + 1 < n {
                    i = decode_js_escape_at(src, i, &mut lit_bytes, 320);
                    continue;
                }
                if src[i] == b'\n' || src[i] == b'\r' {
                    break;
                }
                if lit_bytes.len() < 320 {
                    lit_bytes.push(src[i]);
                }
                i += 1;
            }
            if i < n && src[i] == q {
                i += 1;
            }
            let lit = String::from_utf8_lossy(&lit_bytes).into_owned();
            let mut k = i;
            while k < n && src[k].is_ascii_whitespace() {
                k += 1;
            }
            if k < n && src[k] == b':' {
                assign_key = lit.clone();
                if matches!(lit.to_ascii_lowercase().as_str(), "url" | "endpoint" | "path" | "uri") {
                    call_verb = if !obj_method_hint.is_empty() {
                        obj_method_hint.clone()
                    } else {
                        "FETCH".to_string()
                    };
                }
                prev_non_ws = q;
                prev_was_dot = false;
                last_ident.clear();
                dot_chain.clear();
                continue;
            }
            if matches!(assign_key.to_ascii_lowercase().as_str(), "method" | "type") {
                let up_m = lit.trim().to_ascii_uppercase();
                if matches!(up_m.as_str(), "GET" | "POST" | "PUT" | "DELETE" | "PATCH") {
                    obj_method_hint = up_m;
                }
            }
            if call_verb == "XHR_OPEN" && k < n && src[k] == b',' {
                let up_v = lit.trim().to_ascii_uppercase();
                if matches!(up_v.as_str(), "GET" | "POST" | "PUT" | "DELETE" | "PATCH") {
                    call_verb = up_v;
                    prev_non_ws = q;
                    prev_was_dot = false;
                    last_ident.clear();
                    dot_chain.clear();
                    continue;
                }
            }
            let eff_verb = if call_verb == "FETCH" {
                sniff_fetch_options_method(src, i)
                    .or(if !obj_method_hint.is_empty() { Some(obj_method_hint.as_str()) } else { None })
                    .unwrap_or("FETCH")
            } else {
                call_verb.as_str()
            };
            classify_chunk_or_route(&lit, eff_verb, &mut acc.routes, &mut acc.methods, &mut acc.chunks, &mut acc.params);
            let is_atob = last_ident.eq_ignore_ascii_case("atob");
            if let Some(dec_s) = try_decode_b64_route_js(&lit, is_atob) {
                classify_chunk_or_route(&dec_s, eff_verb, &mut acc.routes, &mut acc.methods, &mut acc.chunks, &mut acc.params);
                if !is_vendor {
                    extract_trpc_from_route_lit(&dec_s, eff_verb, &mut acc.trpc_procedures);
                    extract_grpc_web_from_lit(&dec_s, &mut acc.grpc_web_routes);
                }
            }
            if !is_vendor {
                check_secret_candidate(&assign_key, &lit, &mut acc.secrets);
                if assign_key.eq_ignore_ascii_case("next-action") && is_valid_next_action_hex(&lit) {
                    acc.next_actions.insert(lit.trim().to_ascii_lowercase());
                }
                extract_action_id_dollar_lit(&lit, &mut acc.next_actions);
                extract_trpc_from_route_lit(&lit, eff_verb, &mut acc.trpc_procedures);
                extract_grpc_web_from_lit(&lit, &mut acc.grpc_web_routes);
            }
            assign_key.clear();
            if k >= n || src[k] != b',' {
                call_verb.clear();
            }
            prev_non_ws = q;
            prev_was_dot = false;
            last_ident.clear();
            dot_chain.clear();
            continue;
        }
        if c == b'`' {
            let (next_i, norm_tpl, tpl_params) = read_template_literal(src, i);
            i = next_i;
            let eff_verb = if call_verb == "FETCH" {
                sniff_fetch_options_method(src, i)
                    .or(if !obj_method_hint.is_empty() { Some(obj_method_hint.as_str()) } else { None })
                    .unwrap_or("FETCH")
            } else {
                call_verb.as_str()
            };
            classify_chunk_or_route(&norm_tpl, eff_verb, &mut acc.routes, &mut acc.methods, &mut acc.chunks, &mut acc.params);
            if acc.routes.contains(&norm_tpl) || norm_tpl.starts_with('/') {
                for tp in &tpl_params {
                    acc.params.insert(tp.clone());
                }
            }
            if !is_vendor {
                if tpl_params.is_empty() {
                    check_secret_candidate(&assign_key, &norm_tpl, &mut acc.secrets);
                    if assign_key.eq_ignore_ascii_case("next-action") && is_valid_next_action_hex(&norm_tpl) {
                        acc.next_actions.insert(norm_tpl.trim().to_ascii_lowercase());
                    }
                }
                extract_action_id_dollar_lit(&norm_tpl, &mut acc.next_actions);
                extract_trpc_from_route_lit(&norm_tpl, eff_verb, &mut acc.trpc_procedures);
                extract_grpc_web_from_lit(&norm_tpl, &mut acc.grpc_web_routes);
            }
            assign_key.clear();
            call_verb.clear();
            prev_non_ws = b'`';
            prev_was_dot = false;
            last_ident.clear();
            dot_chain.clear();
            continue;
        }
        if is_ident_start(c) {
            let s_idx = i;
            while i < n && is_ident_continue(src[i]) {
                i += 1;
            }
            let ident = std::str::from_utf8(&src[s_idx..i]).unwrap_or("");
            let ident_low = ident.to_ascii_lowercase();
            if prev_was_dot {
                if dot_chain.len() < 8 {
                    dot_chain.push(ident.to_string());
                }
            } else {
                dot_chain.clear();
                dot_chain.push(ident.to_string());
            }
            let mut k = i;
            while k < n && src[k].is_ascii_whitespace() {
                k += 1;
            }
            let next_b = if k < n { src[k] } else { 0 };

            let is_srv_ref_fn = ident == "createServerReference"
                || ident == "registerServerReference"
                || ident.starts_with("createServerReference$")
                || ident.starts_with("registerServerReference$");
            if !is_vendor && is_srv_ref_fn {
                if next_b == b'(' {
                    scan_server_reference_call(src, k, &mut acc.next_actions);
                } else if next_b == b')' {
                    // Webpack/SWC indirect module call: `(0, s.createServerReference)("7f9a...", ...)`
                    let mut k2 = k + 1;
                    while k2 < n && src[k2].is_ascii_whitespace() {
                        k2 += 1;
                    }
                    if k2 < n && src[k2] == b'(' {
                        scan_server_reference_call(src, k2, &mut acc.next_actions);
                    }
                }
            }

            if prev_was_dot && next_b == b'(' {
                if !is_vendor && dot_chain.len() >= 3 {
                    let root_low = dot_chain[0].to_ascii_lowercase();
                    let is_trpc_root = matches!(root_low.as_str(), "trpc" | "api" | "client" | "rpc")
                        || root_low.ends_with("trpc");
                    let trpc_verb = match ident {
                        "useQuery" | "useSuspenseQuery" | "useInfiniteQuery" => Some("GET"),
                        "query" if root_low.contains("trpc") || dot_chain.len() >= 4 => Some("GET"),
                        "useMutation" | "mutate" | "mutateAsync" => Some("POST"),
                        _ => None,
                    };
                    if is_trpc_root {
                        if let Some(tv) = trpc_verb {
                            let proc_name = dot_chain[1..dot_chain.len() - 1].join(".");
                            record_trpc_procedure(&mut acc.trpc_procedures, &proc_name, tv);
                            let mut qa = k + 1;
                            while qa < n && src[qa].is_ascii_whitespace() {
                                qa += 1;
                            }
                            if qa < n && src[qa] == b'{' {
                                extract_object_keys_into_params(src, qa, &mut acc.params);
                            }
                        }
                    }
                }
                if matches!(ident_low.as_str(), "get" | "post" | "put" | "delete" | "patch") {
                    call_verb = ident.to_ascii_uppercase();
                    if !is_vendor {
                        inspect_http_call_window(src, k, &call_verb, acc);
                    }
                } else if ident_low == "open" {
                    call_verb = "XHR_OPEN".to_string();
                }
            } else if !prev_was_dot && next_b == b'(' {
                if matches!(ident_low.as_str(), "fetch" | "axios" | "eventsource" | "websocket") {
                    call_verb = "FETCH".to_string();
                    if !is_vendor && (ident_low == "fetch" || ident_low == "axios") {
                        inspect_http_call_window(src, k, "FETCH", acc);
                    }
                }
            }

            if next_b == b':' || (next_b == b'=' && (k + 1 >= n || src[k + 1] != b'=')) {
                assign_key = ident.to_string();
                if matches!(ident_low.as_str(), "url" | "endpoint" | "path" | "uri") {
                    call_verb = if !obj_method_hint.is_empty() {
                        obj_method_hint.clone()
                    } else {
                        "FETCH".to_string()
                    };
                }
                if matches!(ident_low.as_str(), "params" | "query" | "body" | "data" | "variables" | "payload") {
                    let mut kb = k + 1;
                    while kb < n && src[kb].is_ascii_whitespace() {
                        kb += 1;
                    }
                    if kb < n && src[kb] == b'{' {
                        extract_object_keys_into_params(src, kb, &mut acc.params);
                    }
                }
            }

            if !is_vendor {
                if prev_was_dot && (ident == "innerHTML" || ident == "outerHTML") {
                    if next_b == b'=' && (k + 1 >= n || src[k + 1] != b'=') {
                        if !is_static_rhs_expr(src, k + 1) {
                            acc.sinks.insert(ident.to_string());
                        }
                    } else if next_b == b'+' && k + 1 < n && src[k + 1] == b'=' {
                        if !is_static_rhs_expr(src, k + 2) {
                            acc.sinks.insert(ident.to_string());
                        }
                    }
                } else if prev_was_dot
                    && prev_obj_ident == "document"
                    && (ident == "write" || ident == "writeln")
                    && next_b == b'('
                {
                    if !is_static_rhs_expr(src, k + 1) {
                        acc.sinks.insert("document.write".to_string());
                    }
                } else if !prev_was_dot && ident == "eval" && next_b == b'(' {
                    if !is_static_rhs_expr(src, k + 1) {
                        acc.sinks.insert("eval".to_string());
                    }
                } else if ident == "dangerouslySetInnerHTML" {
                    let win_end = (i + 100).min(n);
                    if let Some(h_pos) = src[i..win_end].windows(6).position(|w| w == b"__html") {
                        let mut hc = i + h_pos + 6;
                        while hc < win_end && src[hc].is_ascii_whitespace() {
                            hc += 1;
                        }
                        if hc < win_end && src[hc] == b':' && !is_static_rhs_expr(src, hc + 1) {
                            acc.sinks.insert("dangerouslySetInnerHTML".to_string());
                        }
                    }
                } else if (ident == "setTimeout" || ident == "setInterval") && next_b == b'(' {
                    let mut qa = k + 1;
                    while qa < n && src[qa].is_ascii_whitespace() {
                        qa += 1;
                    }
                    if qa < n && (src[qa] == b'"' || src[qa] == b'\'') {
                        acc.sinks.insert("setTimeout".to_string());
                    }
                } else if ident == "postMessage" && next_b == b'(' {
                    acc.sinks.insert("postMessage(".to_string());
                }
            }

            prev_obj_ident = ident.to_string();
            if prev_was_dot {
                last_ident.clear();
            } else {
                last_ident = ident.to_string();
            }
            prev_was_dot = false;
            prev_non_ws = b'a';
            continue;
        }
        if c == b'.' {
            prev_was_dot = true;
            prev_non_ws = b'.';
            last_ident.clear();
            i += 1;
            continue;
        }
        prev_was_dot = false;
        last_ident.clear();
        dot_chain.clear();
        if c == b'}' || c == b';' {
            obj_method_hint.clear();
        }
        if c != b'(' && matches!(c, b';' | b')' | b'}') {
            call_verb.clear();
            assign_key.clear();
        }
        prev_non_ws = c;
        i += 1;
    }
}

fn write_api_schemas_json(schemas: &BTreeMap<String, JsApiSchema>, out: &mut String) {
    out.push('{');
    for (idx, (rk, sch)) in schemas.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        escape_json_str(rk, out);
        out.push_str(":{\"methods\":");
        write_json_str_array(&sch.methods, out);
        out.push_str(",\"body_keys\":");
        write_json_str_array(&sch.body_keys, out);
        out.push_str(",\"headers\":");
        write_json_str_array(&sch.headers, out);
        out.push('}');
    }
    out.push('}');
}

pub fn serialize_js_surface_acc(acc: &JsSurfaceAcc, is_vendor: bool) -> String {
    let mut out = String::with_capacity(512);
    out.push_str("{\"is_vendor\":");
    out.push_str(if is_vendor { "true" } else { "false" });
    out.push_str(",\"routes\":");
    write_json_str_array(&acc.routes, &mut out);
    out.push_str(",\"methods\":{");
    for (idx, (rk, mv)) in acc.methods.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        escape_json_str(rk, &mut out);
        out.push(':');
        escape_json_str(mv, &mut out);
    }
    out.push_str("},\"params\":");
    write_json_str_array(&acc.params, &mut out);
    out.push_str(",\"chunks\":");
    write_json_str_array(&acc.chunks, &mut out);
    out.push_str(",\"sinks\":");
    write_json_str_array(&acc.sinks, &mut out);
    out.push_str(",\"secrets\":");
    write_json_str_array(&acc.secrets, &mut out);
    out.push_str(",\"sourcemaps\":");
    write_json_str_array(&acc.sourcemaps, &mut out);
    out.push_str(",\"api_schemas\":");
    write_api_schemas_json(&acc.api_schemas, &mut out);
    out.push_str(",\"next_actions\":");
    write_json_str_array(&acc.next_actions, &mut out);
    out.push_str(",\"trpc_procedures\":");
    write_json_str_map(&acc.trpc_procedures, &mut out);
    out.push_str(",\"grpc_web_routes\":");
    write_json_str_array(&acc.grpc_web_routes, &mut out);
    out.push('}');
    out
}

pub fn extract_js_surface_json(src: &[u8], js_url: &str) -> String {
    let is_vendor = is_vendor_js_asset(js_url);
    if is_vendor {
        return serialize_js_surface_acc(&JsSurfaceAcc::default(), true);
    }
    let mut acc = JsSurfaceAcc::default();
    extract_js_surface_into(src, false, &mut acc);
    serialize_js_surface_acc(&acc, false)
}

pub fn sanitize_sourcemap_rel_path(raw: &str, fallback_idx: usize) -> String {
    let mut s = raw.trim();
    for pref in [
        "webpack-internal:///", "webpack:///", "webpack://",
        "turbopack:///", "turbopack://", "vite://", "ng://", "file://",
    ] {
        if let Some(rest) = s.strip_prefix(pref) {
            s = rest;
            break;
        }
    }
    let mut segs: Vec<String> = Vec::new();
    for part in s.split(|c| c == '/' || c == '\\') {
        let pt = part.trim();
        if pt.is_empty() || pt == "." || pt == ".." || pt.bytes().all(|b| b == b'.') {
            continue;
        }
        let mut clean = String::with_capacity(pt.len().min(72));
        for ch in pt.chars().take(72) {
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.' {
                clean.push(ch);
            } else {
                clean.push('_');
            }
        }
        let trimmed = clean.trim_matches('.');
        if !trimmed.is_empty() && trimmed != "." && trimmed != ".." {
            segs.push(trimmed.to_string());
            if segs.len() >= 10 {
                break;
            }
        }
    }
    if segs.is_empty() {
        format!("unpacked_{}.ts", fallback_idx)
    } else {
        segs.join("/")
    }
}

fn extract_pnpm_packages_from_path(raw_path: &str, pkgs: &mut BTreeSet<(String, String)>) {
    let norm = raw_path.replace('\\', "/").replace('+', "/");
    for marker in [".pnpm/", "node_modules/"] {
        let mut rest = norm.as_str();
        while let Some(pos) = rest.find(marker) {
            rest = &rest[pos + marker.len()..];
            let mut r_chars = rest.chars();
            if let Some(first_ch) = r_chars.next() {
                let tail = r_chars.as_str();
                if let Some(at_rel) = tail.find('@') {
                    let at_idx = first_ch.len_utf8() + at_rel;
                    let pkg_part = rest[..at_idx].trim_matches('/');
                    let after_at = &rest[at_idx + 1..];
                    let ver_end = after_at
                        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_'))
                        .unwrap_or(after_at.len());
                    let ver_part = &after_at[..ver_end];
                    let valid_ver = ver_part.len() >= 5
                        && ver_part.as_bytes()[0].is_ascii_digit()
                        && ver_part.contains('.');
                    let valid_pkg = !pkg_part.is_empty()
                        && pkg_part.len() <= 80
                        && pkg_part.split('/').count() <= 2
                        && pkg_part.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'/' | b'.' | b'_' | b'-'));
                    if valid_pkg && valid_ver {
                        pkgs.insert((pkg_part.to_ascii_lowercase(), ver_part.to_string()));
                    }
                }
            }
        }
    }
}

fn read_json_str_at(src: &[u8], start_q: usize, max_chars: usize) -> Option<(usize, String)> {
    let n = src.len();
    if start_q >= n || src[start_q] != b'"' {
        return None;
    }
    let mut i = start_q + 1;
    let mut out = String::new();
    while i < n {
        let c = src[i];
        if c == b'"' {
            return Some((i + 1, out));
        }
        if c == b'\\' && i + 1 < n {
            let esc = src[i + 1];
            match esc {
                b'"' | b'\\' | b'/' => {
                    if out.len() < max_chars {
                        out.push(esc as char);
                    }
                    i += 2;
                }
                b'b' => {
                    if out.len() < max_chars {
                        out.push('\x08');
                    }
                    i += 2;
                }
                b'f' => {
                    if out.len() < max_chars {
                        out.push('\x0c');
                    }
                    i += 2;
                }
                b'n' => {
                    if out.len() < max_chars {
                        out.push('\n');
                    }
                    i += 2;
                }
                b'r' => {
                    if out.len() < max_chars {
                        out.push('\r');
                    }
                    i += 2;
                }
                b't' => {
                    if out.len() < max_chars {
                        out.push('\t');
                    }
                    i += 2;
                }
                b'u' if i + 5 < n => {
                    let mut step = 6usize;
                    if let Ok(hex_s) = std::str::from_utf8(&src[i + 2..i + 6]) {
                        if let Ok(code) = u16::from_str_radix(hex_s, 16) {
                            let hi = code as u32;
                            let mut pushed = false;
                            if (0xD800..=0xDBFF).contains(&hi) && i + 11 < n && src[i + 6] == b'\\' && src[i + 7] == b'u' {
                                if let Ok(lo_hex) = std::str::from_utf8(&src[i + 8..i + 12]) {
                                    if let Ok(lo_u16) = u16::from_str_radix(lo_hex, 16) {
                                        let lo = lo_u16 as u32;
                                        if (0xDC00..=0xDFFF).contains(&lo) {
                                            let full_cp = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                                            if let Some(ch) = char::from_u32(full_cp) {
                                                if out.len() < max_chars {
                                                    out.push(ch);
                                                }
                                                step = 12;
                                                pushed = true;
                                            }
                                        }
                                    }
                                }
                            }
                            if !pushed {
                                if let Some(ch) = char::from_u32(hi) {
                                    if out.len() < max_chars {
                                        out.push(ch);
                                    }
                                }
                            }
                        }
                    }
                    i += step;
                }
                _ => {
                    i += 2;
                }
            }
            continue;
        }
        if out.len() < max_chars {
            if c.is_ascii() {
                out.push(c as char);
                i += 1;
            } else {
                let rem = &src[i..(i + 4).min(n)];
                let s_chunk = match std::str::from_utf8(rem) {
                    Ok(valid) => valid.chars().next(),
                    Err(e) => {
                        let vp = e.valid_up_to();
                        if vp > 0 {
                            std::str::from_utf8(&rem[..vp]).ok().and_then(|v| v.chars().next())
                        } else {
                            None
                        }
                    }
                };
                if let Some(ch) = s_chunk {
                    out.push(ch);
                    i += ch.len_utf8();
                } else {
                    i += 1;
                }
            }
        } else {
            i += 1;
        }
    }
    None
}

fn skip_json_val_at(src: &[u8], mut i: usize) -> usize {
    let n = src.len();
    while i < n && src[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= n {
        return n;
    }
    match src[i] {
        b'"' => {
            i += 1;
            while i < n {
                if src[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if src[i] == b'"' {
                    return i + 1;
                }
                i += 1;
            }
            n
        }
        b'{' | b'[' => {
            let open_b = src[i];
            let close_b = if open_b == b'{' { b'}' } else { b']' };
            let mut depth = 1i32;
            i += 1;
            while i < n && depth > 0 {
                if src[i] == b'"' {
                    i = skip_json_val_at(src, i);
                    continue;
                }
                if src[i] == open_b {
                    depth += 1;
                } else if src[i] == close_b {
                    depth -= 1;
                }
                i += 1;
            }
            i
        }
        _ => {
            while i < n && !matches!(src[i], b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n') {
                i += 1;
            }
            i
        }
    }
}

fn read_json_opt_str_array(src: &[u8], mut i: usize, max_items: usize, max_chars: usize) -> (usize, Vec<Option<String>>) {
    let n = src.len();
    let mut items = Vec::new();
    while i < n && src[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= n || src[i] != b'[' {
        return (skip_json_val_at(src, i), items);
    }
    i += 1;
    while i < n {
        while i < n && src[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= n {
            break;
        }
        let c = src[i];
        if c == b']' {
            return (i + 1, items);
        }
        if c == b'}' {
            return (i, items);
        }
        if c == b',' {
            i += 1;
            continue;
        }
        if c == b'"' {
            if items.len() < max_items {
                if let Some((nxt, val)) = read_json_str_at(src, i, max_chars) {
                    items.push(Some(val));
                    i = if nxt > i { nxt } else { i + 1 };
                    continue;
                }
            }
            let nxt = skip_json_val_at(src, i);
            i = if nxt > i { nxt } else { i + 1 };
            continue;
        }
        let nxt = skip_json_val_at(src, i);
        i = if nxt > i { nxt } else { i + 1 };
        if items.len() < max_items {
            items.push(None);
        }
    }
    (i, items)
}

pub fn parse_sourcemap_bundle_json(map_bytes: &[u8]) -> String {
    let n = map_bytes.len();
    let mut i = 0usize;
    while i < n && map_bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= n || map_bytes[i] != b'{' {
        return "{\"valid\":false}".to_string();
    }
    i += 1;
    let mut has_version = false;
    let mut source_root = String::new();
    let mut raw_sources: Vec<Option<String>> = Vec::new();
    let mut raw_contents: Vec<Option<String>> = Vec::new();

    while i < n {
        while i < n && map_bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= n || map_bytes[i] == b'}' {
            break;
        }
        if map_bytes[i] == b',' {
            i += 1;
            continue;
        }
        if map_bytes[i] != b'"' {
            i += 1;
            continue;
        }
        let Some((after_k, key_name)) = read_json_str_at(map_bytes, i, 64) else {
            break;
        };
        i = after_k;
        while i < n && map_bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= n || map_bytes[i] != b':' {
            continue;
        }
        i += 1;
        match key_name.as_str() {
            "version" => {
                while i < n && map_bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i < n && map_bytes[i] == b'3' {
                    let nxt_b = map_bytes.get(i + 1).copied().unwrap_or(b',');
                    if !nxt_b.is_ascii_digit() && nxt_b != b'.' {
                        has_version = true;
                    }
                }
                i = skip_json_val_at(map_bytes, i);
            }
            "sourceRoot" => {
                while i < n && map_bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i < n && map_bytes[i] == b'"' {
                    if let Some((nxt, sr)) = read_json_str_at(map_bytes, i, 256) {
                        source_root = sr;
                        i = nxt;
                    } else {
                        i = skip_json_val_at(map_bytes, i);
                    }
                } else {
                    i = skip_json_val_at(map_bytes, i);
                }
            }
            "sources" => {
                let (nxt, arr) = read_json_opt_str_array(map_bytes, i, 400, 320);
                raw_sources = arr;
                i = nxt;
            }
            "sourcesContent" => {
                let (nxt, arr) = read_json_opt_str_array(map_bytes, i, 400, 320_000);
                raw_contents = arr;
                i = nxt;
            }
            _ => {
                i = skip_json_val_at(map_bytes, i);
            }
        }
    }

    if !has_version || raw_sources.is_empty() {
        return "{\"valid\":false}".to_string();
    }

    let mut safe_sources: Vec<String> = Vec::new();
    let mut pnpm_pkgs: BTreeSet<(String, String)> = BTreeSet::new();
    let mut acc = JsSurfaceAcc::default();
    let mut non_empty_sources = 0usize;
    let mut all_sources_vendor = true;
    let mut scanned_app_files = 0usize;

    for (idx, opt_s) in raw_sources.iter().enumerate() {
        let raw_s = opt_s.as_deref().unwrap_or("");
        let full_s = if source_root.is_empty() || raw_s.is_empty() {
            raw_s.to_string()
        } else {
            format!("{}/{}", source_root.trim_end_matches('/'), raw_s.trim_start_matches('/'))
        };
        let src_is_vendor = if !raw_s.is_empty() {
            non_empty_sources += 1;
            extract_pnpm_packages_from_path(&full_s, &mut pnpm_pkgs);
            let v = is_vendor_js_asset(&full_s);
            if !v {
                all_sources_vendor = false;
            }
            v
        } else {
            false
        };
        let safe_p = sanitize_sourcemap_rel_path(raw_s, idx);
        safe_sources.push(safe_p);
        if scanned_app_files < 60 && !src_is_vendor && !raw_s.contains("node_modules") && !raw_s.contains(".pnpm") {
            if let Some(Some(code_s)) = raw_contents.get(idx) {
                if !code_s.is_empty() {
                    scanned_app_files += 1;
                    extract_js_surface_into(code_s.as_bytes(), false, &mut acc);
                }
            }
        }
    }
    let vendor_only = non_empty_sources > 0 && all_sources_vendor;

    let mut out = String::with_capacity(1024);
    out.push_str("{\"valid\":true,\"vendor_only\":");
    out.push_str(if vendor_only { "true" } else { "false" });
    out.push_str(",\"sources_count\":");
    out.push_str(&raw_sources.len().to_string());
    out.push_str(",\"safe_sources\":[");
    for (idx, sp) in safe_sources.iter().take(120).enumerate() {
        if idx > 0 {
            out.push(',');
        }
        escape_json_str(sp, &mut out);
    }
    out.push_str("],\"pnpm_packages\":[");
    for (idx, (pkg, ver)) in pnpm_pkgs.iter().take(120).enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('[');
        escape_json_str(pkg, &mut out);
        out.push(',');
        escape_json_str(ver, &mut out);
        out.push(']');
    }
    out.push_str("],\"routes\":");
    write_json_str_array(&acc.routes, &mut out);
    out.push_str(",\"methods\":{");
    for (idx, (rk, mv)) in acc.methods.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        escape_json_str(rk, &mut out);
        out.push(':');
        escape_json_str(mv, &mut out);
    }
    out.push_str("},\"params\":");
    write_json_str_array(&acc.params, &mut out);
    out.push_str(",\"sinks\":");
    write_json_str_array(&acc.sinks, &mut out);
    out.push_str(",\"secrets\":");
    write_json_str_array(&acc.secrets, &mut out);
    out.push_str(",\"api_schemas\":");
    write_api_schemas_json(&acc.api_schemas, &mut out);
    out.push_str(",\"next_actions\":");
    write_json_str_array(&acc.next_actions, &mut out);
    out.push_str(",\"trpc_procedures\":");
    write_json_str_map(&acc.trpc_procedures, &mut out);
    out.push_str(",\"grpc_web_routes\":");
    write_json_str_array(&acc.grpc_web_routes, &mut out);
    out.push('}');
    out
}









