// DEADHAND Rust Deep JSON Ownership, Multi-Role BOLA/BFLA Differential Verifier
// & Memory-Safe JWT / OIDC Cryptographic Posture Analyzer (ABI v1000)
// SPDX-License-Identifier: MIT

fn json_escape_authz(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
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
    out
}

fn decode_base64url_bytes(input: &[u8]) -> Option<Vec<u8>> {
    let mut clean = Vec::with_capacity(input.len());
    for &b in input {
        if b == b'=' || b.is_ascii_whitespace() {
            continue;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return None,
        };
        clean.push(v);
    }
    if clean.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((clean.len() * 3) / 4 + 2);
    let mut i = 0usize;
    while i + 4 <= clean.len() {
        let n = ((clean[i] as u32) << 18)
            | ((clean[i + 1] as u32) << 12)
            | ((clean[i + 2] as u32) << 6)
            | (clean[i + 3] as u32);
        out.push(((n >> 16) & 0xFF) as u8);
        out.push(((n >> 8) & 0xFF) as u8);
        out.push((n & 0xFF) as u8);
        i += 4;
    }
    let rem = clean.len() - i;
    if rem == 2 {
        let n = ((clean[i] as u32) << 18) | ((clean[i + 1] as u32) << 12);
        out.push(((n >> 16) & 0xFF) as u8);
    } else if rem == 3 {
        let n = ((clean[i] as u32) << 18)
            | ((clean[i + 1] as u32) << 12)
            | ((clean[i + 2] as u32) << 6);
        out.push(((n >> 16) & 0xFF) as u8);
        out.push(((n >> 8) & 0xFF) as u8);
    }
    Some(out)
}


fn unescape_json_str_slice(raw: &str) -> String {
    if !raw.contains('\\') {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            Some('/') => out.push('/'),
            Some('b') => out.push('\x08'),
            Some('f') => out.push('\x0c'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('u') => {
                let mut hex = String::with_capacity(4);
                for _ in 0..4 {
                    if let Some(hc) = chars.next() {
                        hex.push(hc);
                    }
                }
                if hex.len() == 4 {
                    if let Ok(code) = u32::from_str_radix(&hex, 16) {
                        if (0xD800..=0xDBFF).contains(&code) {
                            let saved = chars.clone();
                            if chars.next() == Some('\\') && chars.next() == Some('u') {
                                let mut low_hex = String::with_capacity(4);
                                for _ in 0..4 {
                                    if let Some(lc) = chars.next() {
                                        low_hex.push(lc);
                                    }
                                }
                                if low_hex.len() == 4 {
                                    if let Ok(low_code) = u32::from_str_radix(&low_hex, 16) {
                                        if (0xDC00..=0xDFFF).contains(&low_code) {
                                            let full_cp =
                                                0x10000 + ((code - 0xD800) << 10) + (low_code - 0xDC00);
                                            if let Some(uc) = char::from_u32(full_cp) {
                                                out.push(uc);
                                                continue;
                                            }
                                        }
                                    }
                                }
                            }
                            chars = saved;
                        }
                        if let Some(uc) = char::from_u32(code) {
                            out.push(uc);
                            continue;
                        }
                    }
                }
                out.push_str("\\u");
                out.push_str(&hex);
            }
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

fn extract_json_scalar_pairs(body: &str) -> Vec<(String, String)> {
    let bytes = body.as_bytes();
    let mut out: Vec<(String, String)> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'"' {
            i += 1;
            continue;
        }
        let ks = i + 1;
        let mut ke = ks;
        while ke < bytes.len() && bytes[ke] != b'"' {
            if bytes[ke] == b'\\' {
                ke += 1;
            }
            ke += 1;
        }
        if ke >= bytes.len() {
            break;
        }
        let key_s = match std::str::from_utf8(&bytes[ks..ke]) {
            Ok(s) => unescape_json_str_slice(s),
            Err(_) => {
                i = ke + 1;
                continue;
            }
        };
        i = ke + 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b':' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'"' {
            let vs = i + 1;
            let mut ve = vs;
            while ve < bytes.len() && bytes[ve] != b'"' {
                if bytes[ve] == b'\\' {
                    ve += 1;
                }
                ve += 1;
            }
            if ve < bytes.len() {
                if let Ok(val_s) = std::str::from_utf8(&bytes[vs..ve]) {
                    out.push((key_s, unescape_json_str_slice(val_s)));
                }
                i = ve + 1;
                continue;
            } else {
                break;
            }
        } else if bytes[i].is_ascii_digit() || (bytes[i] == b'-' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit()) {
            let vs = i;
            let mut ve = vs + 1;
            while ve < bytes.len() && (bytes[ve].is_ascii_digit() || bytes[ve] == b'.') {
                ve += 1;
            }
            if let Ok(val_s) = std::str::from_utf8(&bytes[vs..ve]) {
                out.push((key_s.to_string(), val_s.to_string()));
            }
            i = ve;
            continue;
        } else if bytes[i..].starts_with(b"true") && is_json_delim_after(bytes, i + 4) {
            out.push((key_s.to_string(), "true".to_string()));
            i += 4;
            continue;
        } else if bytes[i..].starts_with(b"false") && is_json_delim_after(bytes, i + 5) {
            out.push((key_s.to_string(), "false".to_string()));
            i += 5;
            continue;
        } else if bytes[i..].starts_with(b"null") && is_json_delim_after(bytes, i + 4) {
            out.push((key_s.to_string(), "null".to_string()));
            i += 4;
            continue;
        }
    }
    out
}

fn is_json_delim_after(bytes: &[u8], pos: usize) -> bool {
    pos >= bytes.len() || bytes[pos].is_ascii_whitespace() || matches!(bytes[pos], b',' | b'}' | b']')
}


fn extract_json_top_level_pairs(body: &str) -> Vec<(String, String)> {
    let bytes = body.as_bytes();
    let mut out: Vec<(String, String)> = Vec::new();
    let mut i = 0usize;
    let mut brace_depth = 0i32;
    let mut bracket_depth = 0i32;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'{' {
            brace_depth += 1;
            i += 1;
            continue;
        }
        if b == b'}' {
            brace_depth -= 1;
            i += 1;
            continue;
        }
        if b == b'[' {
            bracket_depth += 1;
            i += 1;
            continue;
        }
        if b == b']' {
            bracket_depth -= 1;
            i += 1;
            continue;
        }
        if b != b'"' {
            i += 1;
            continue;
        }
        let ks = i + 1;
        let mut ke = ks;
        while ke < bytes.len() && bytes[ke] != b'"' {
            if bytes[ke] == b'\\' {
                ke += 1;
            }
            ke += 1;
        }
        if ke >= bytes.len() {
            break;
        }
        if brace_depth != 1 || bracket_depth != 0 {
            i = ke + 1;
            continue;
        }
        let key_s = match std::str::from_utf8(&bytes[ks..ke]) {
            Ok(s) => unescape_json_str_slice(s),
            Err(_) => {
                i = ke + 1;
                continue;
            }
        };
        i = ke + 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b':' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'"' {
            let vs = i + 1;
            let mut ve = vs;
            while ve < bytes.len() && bytes[ve] != b'"' {
                if bytes[ve] == b'\\' {
                    ve += 1;
                }
                ve += 1;
            }
            if ve < bytes.len() {
                if let Ok(val_s) = std::str::from_utf8(&bytes[vs..ve]) {
                    out.push((key_s, unescape_json_str_slice(val_s)));
                }
                i = ve + 1;
                continue;
            } else {
                break;
            }
        } else if bytes[i].is_ascii_digit() || (bytes[i] == b'-' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit()) {
            let vs = i;
            let mut ve = vs + 1;
            while ve < bytes.len() && (bytes[ve].is_ascii_digit() || bytes[ve] == b'.') {
                ve += 1;
            }
            if let Ok(val_s) = std::str::from_utf8(&bytes[vs..ve]) {
                out.push((key_s, val_s.to_string()));
            }
            i = ve;
            continue;
        } else if bytes[i..].starts_with(b"true") && is_json_delim_after(bytes, i + 4) {
            out.push((key_s, "true".to_string()));
            i += 4;
            continue;
        } else if bytes[i..].starts_with(b"false") && is_json_delim_after(bytes, i + 5) {
            out.push((key_s, "false".to_string()));
            i += 5;
            continue;
        } else if bytes[i..].starts_with(b"null") && is_json_delim_after(bytes, i + 4) {
            out.push((key_s, "null".to_string()));
            i += 4;
            continue;
        }
    }
    out
}

fn is_known_federated_idp_host_rs(h: &str) -> bool {
    let hl = h.trim().trim_end_matches('.').to_ascii_lowercase();
    if hl.is_empty() {
        return false;
    }
    matches!(hl.as_str(), "accounts.google.com" | "appleid.apple.com" | "login.live.com")
        || [
            ".auth0.com",
            ".okta.com",
            ".oktapreview.com",
            ".okta-emea.com",
            ".microsoftonline.com",
            ".windows.net",
            ".b2clogin.com",
            ".googleapis.com",
            ".amazonaws.com",
            ".amazoncognito.com",
            ".cloudflareaccess.com",
            ".clerk.accounts.dev",
        ]
        .iter()
        .any(|sfx| hl.ends_with(sfx))
}

fn is_sensitive_jwt_claim_pair_rs(key: &str, val: &str) -> bool {
    let vt = val.trim();
    if vt.is_empty() || matches!(vt.to_ascii_lowercase().as_str(), "true" | "false" | "null" | "0" | "1") {
        return false;
    }
    let mut words: Vec<String> = Vec::new();
    let mut cur = String::new();
    for ch in key.chars() {
        if matches!(ch, '_' | '-' | '.' | ':' | '/') {
            if !cur.is_empty() {
                words.push(cur.to_ascii_lowercase());
                cur.clear();
            }
        } else if ch.is_ascii_uppercase() {
            if !cur.is_empty() && cur.bytes().last().map(|b| b.is_ascii_lowercase() || b.is_ascii_digit()).unwrap_or(false) {
                words.push(cur.to_ascii_lowercase());
                cur.clear();
            }
            cur.push(ch);
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        words.push(cur.to_ascii_lowercase());
    }
    if words.is_empty() {
        return false;
    }
    let first = words[0].as_str();
    let last = words[words.len() - 1].as_str();
    if matches!(first, "has" | "is" | "can" | "require" | "requires" | "allow" | "needs")
        || matches!(last, "at" | "time" | "date" | "ts" | "timestamp" | "expired" | "expires" | "enabled" | "disabled" | "required" | "set" | "changed" | "updated" | "age" | "count" | "policy")
    {
        return false;
    }
    let has_single = words.iter().any(|w| matches!(w.as_str(), "password" | "passwd" | "secret" | "ssn" | "cvv"));
    let has_pair = words.windows(2).any(|w| {
        (w[0] == "private" && w[1] == "key")
            || (w[0] == "api" && w[1] == "key")
            || (w[0] == "pin" && w[1] == "code")
            || (w[0] == "client" && w[1] == "secret")
    });
    has_single || has_pair
}

fn extract_json_array_strings(body: &str, target_key: &str) -> Vec<String> {
    if let Some((root, _)) = crate::rust_k8s_posture_auditor::parse_j_val(body.as_bytes(), 0, 0) {
        if let Some(arr) = root.get(target_key).and_then(|v| v.as_arr()) {
            return arr
                .iter()
                .filter_map(|item| item.as_str().map(|s| s.to_string()))
                .collect();
        }
        return Vec::new();
    }
    let bytes = body.as_bytes();
    let mut out: Vec<String> = Vec::new();
    let needle = format!("\"{}\"", target_key);
    let mut search_from = 0usize;
    while search_from < body.len() {
        let Some(rel_pos) = body[search_from..].find(&needle) else {
            break;
        };
        let pos = search_from + rel_pos;
        if pos > 0 && bytes[pos - 1] == b'\\' {
            search_from = pos + needle.len();
            continue;
        }
        let mut i = pos + needle.len();
        search_from = i;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b':' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'[' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i] != b']' {
            if bytes[i] == b'"' {
                let vs = i + 1;
                let mut ve = vs;
                while ve < bytes.len() && bytes[ve] != b'"' {
                    if bytes[ve] == b'\\' {
                        ve += 1;
                    }
                    ve += 1;
                }
                if ve < bytes.len() {
                    if let Ok(s) = std::str::from_utf8(&bytes[vs..ve]) {
                        out.push(unescape_json_str_slice(s));
                    }
                    i = ve + 1;
                    continue;
                }
                break;
            }
            i += 1;
        }
        return out;
    }
    out
}

fn is_valid_non_error_json_body(body: &str) -> bool {
    let trimmed = body.trim();
    if trimmed.len() < 20 {
        return false;
    }
    let fb = trimmed.as_bytes()[0];
    if fb != b'{' && fb != b'[' {
        return false;
    }
    let compact: String = trimmed.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let compact_low = compact.to_ascii_lowercase();
    if matches!(
        compact_low.as_str(),
        "{}" | "[]" | "{\"data\":[]}" | "{\"items\":[]}" | "{\"results\":[]}" | "{\"data\":null}" | "{\"result\":null}"
    ) {
        return false;
    }
    for c_err in &[
        "\"status\":401",
        "\"status\":403",
        "\"status\":404",
        "\"code\":401",
        "\"code\":403",
        "\"code\":404",
        "\"error\":true",
        "\"success\":false",
        "\"ok\":false",
    ] {
        if compact_low.contains(c_err) {
            return false;
        }
    }
    let low = trimmed.to_ascii_lowercase();
    for dec in &[
        "welcome to nginx!",
        "<!doctype",
        "<html",
        "<meta http-equiv=\"refresh\"",
        "\"unauthorized\"",
        "\"unauthenticated\"",
        "\"forbidden\"",
        "\"access denied\"",
        "\"permission denied\"",
        "\"not authorized\"",
        "\"insufficient_scope\"",
        "\"invalid_grant\"",
        "\"login required\"",
        "\"authentication required\"",
        "\"invalid token\"",
        "\"token expired\"",
        "\"not found\"",
    ] {
        if low.contains(dec) {
            return false;
        }
    }
    true
}

fn extract_path_and_query_rs(route: &str) -> &str {
    let trimmed = route.trim();
    if let Some((_, after_scheme)) = trimmed.split_once("://") {
        if let Some(slash_idx) = after_scheme.find('/') {
            return &after_scheme[slash_idx..];
        }
        return "/";
    }
    trimmed
}

fn is_public_or_catalog_route(route: &str) -> bool {
    let pq = extract_path_and_query_rs(route);
    let low = pq.split('?').next().unwrap_or("").to_ascii_lowercase();
    for p in &[
        "/health",
        "/ping",
        "/version",
        "/status",
        "/public",
        "/openapi",
        "/swagger",
        "/i18n",
        "/locale",
        "/products",
        "/catalog",
        "/categories",
        "/articles",
        "/posts",
        "/news",
        "/countries",
        "/currencies",
        "/plans",
        "/faq",
        "/docs",
        "/.well-known/",
    ] {
        if low.contains(p) {
            return true;
        }
    }
    false
}

fn is_privileged_admin_route(route: &str, method: &str) -> bool {
    let pq = extract_path_and_query_rs(route);
    let low = pq.split('?').next().unwrap_or("").to_ascii_lowercase();
    for p in &[
        "/admin",
        "/internal",
        "/manage",
        "/staff",
        "/superuser",
        "/moderation",
        "/audit-log",
        "/audit_log",
        "/actuator",
        "/_cluster",
        "/console",
    ] {
        if low.contains(p) {
            return true;
        }
    }
    let m = method.trim().to_ascii_uppercase();
    if matches!(m.as_str(), "DELETE" | "PUT" | "PATCH") {
        for p in &["/users", "/roles", "/permissions", "/tenants", "/policies"] {
            if low.contains(p) {
                return true;
            }
        }
    }
    false
}

fn is_private_resource_route(route: &str) -> bool {
    let pq = extract_path_and_query_rs(route);
    let low = pq.split('?').next().unwrap_or("").to_ascii_lowercase();
    for p in &[
        "/orders",
        "/invoices",
        "/users",
        "/accounts",
        "/wallets",
        "/payments",
        "/transactions",
        "/messages",
        "/tickets",
        "/documents",
        "/keys",
        "/tokens",
        "/sessions",
        "/profile",
        "/customers",
        "/patients",
        "/baza/",
        "/export",
        "/backup",
    ] {
        if low.contains(p) {
            return true;
        }
    }
    false
}

fn route_has_object_identifier(route: &str) -> bool {
    let pq = extract_path_and_query_rs(route);
    let (path_part, query_part) = match pq.split_once('?') {
        Some((p, q)) => (p, q),
        None => (pq, ""),
    };
    for seg in path_part.split('/') {
        let st = seg.trim();
        if st.is_empty() {
            continue;
        }
        let low_seg = st.to_ascii_lowercase();
        if matches!(
            low_seg.as_str(),
            "oauth2" | "oauth1" | "web-v1" | "web-v2" | "api-v1" | "api-v2" | "api-v3" | "s3" | "k8s" | "utf-8" | "http2"
        ) || low_seg.ends_with("-v1")
            || low_seg.ends_with("-v2")
            || low_seg.ends_with("-v3")
            || low_seg.starts_with("oauth2-")
        {
            continue;
        }
        if st == "{param}" || st == "{id}" || st.starts_with(':') {
            return true;
        }
        let sb = st.as_bytes();
        if (sb[0] == b'v' || sb[0] == b'V')
            && sb.len() >= 2
            && sb[1..].iter().all(|c| c.is_ascii_digit() || *c == b'.')
        {
            continue;
        }
        if sb.len() <= 20 && sb.iter().all(|c| c.is_ascii_digit()) {
            return true;
        }
        if sb.len() >= 8
            && sb.iter().any(|c| c.is_ascii_digit())
            && sb.iter().all(|c| c.is_ascii_hexdigit() || *c == b'-')
        {
            return true;
        }
        if sb.len() >= 8
            && sb.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'-')
            && sb.iter().filter(|c| c.is_ascii_digit()).count() >= 2
        {
            return true;
        }
        if sb.len() >= 4
            && (st.contains('_') || st.contains('-'))
            && sb[sb.len() - 1].is_ascii_digit()
            && sb.iter().filter(|c| c.is_ascii_digit()).count() >= 2
        {
            return true;
        }
    }
    if !query_part.is_empty() {
        for kv in query_part.split('&') {
            if let Some((k, v)) = kv.split_once('=') {
                let kl = k.trim().to_ascii_lowercase();
                let vt = v.trim();
                if !vt.is_empty()
                    && (kl == "id"
                        || kl == "uuid"
                        || kl.ends_with("_id")
                        || (kl.ends_with("id")
                            && !matches!(
                                kl.as_str(),
                                "valid" | "invalid" | "paid" | "unpaid" | "void" | "grid" | "fluid" | "hybrid" | "vivid" | "rapid" | "solid" | "android"
                            )))
                    && vt.bytes().any(|b| b.is_ascii_digit())
                {
                    return true;
                }
            }
        }
    }
    false
}

fn skip_json_string_end(bytes: &[u8], quote_idx: usize) -> usize {
    let mut j = quote_idx + 1;
    while j < bytes.len() {
        if bytes[j] == b'\\' {
            j += 2;
            continue;
        }
        if bytes[j] == b'"' {
            return j;
        }
        j += 1;
    }
    bytes.len()
}

fn extract_top_generic_ids(body: &str) -> Vec<(String, String)> {
    const GENERIC_KEYS: &[&str] = &["id", "uuid", "_id"];
    const ENVELOPE_KEYS: &[&str] = &[
        "data", "result", "item", "record", "order", "user", "account", "profile", "payload",
    ];
    let bytes = body.as_bytes();
    let mut out: Vec<(String, String)> = Vec::new();
    let mut brace_depth: i32 = 0;
    let mut bracket_depth: i32 = 0;
    let mut in_single_envelope = false;
    let mut last_root_key = String::new();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                brace_depth += 1;
                if brace_depth == 2 && bracket_depth == 0 {
                    in_single_envelope = ENVELOPE_KEYS.iter().any(|k| *k == last_root_key.as_str());
                }
                i += 1;
            }
            b'}' => {
                if brace_depth == 2 {
                    in_single_envelope = false;
                }
                brace_depth = (brace_depth - 1).max(0);
                i += 1;
            }
            b'[' => {
                bracket_depth += 1;
                i += 1;
            }
            b']' => {
                bracket_depth = (bracket_depth - 1).max(0);
                i += 1;
            }
            b'"' => {
                let ke = skip_json_string_end(bytes, i);
                if ke >= bytes.len() {
                    break;
                }
                let tok_s = std::str::from_utf8(&bytes[(i + 1)..ke]).unwrap_or("");
                let mut cur = ke + 1;
                while cur < bytes.len() && bytes[cur].is_ascii_whitespace() {
                    cur += 1;
                }
                if cur < bytes.len() && bytes[cur] == b':' {
                    if brace_depth == 1 && bracket_depth == 0 {
                        last_root_key = tok_s.to_string();
                    }
                    let allow_generic = bracket_depth == 0
                        && (brace_depth == 1 || (brace_depth == 2 && in_single_envelope))
                        && GENERIC_KEYS.iter().any(|k| *k == tok_s);
                    cur += 1;
                    while cur < bytes.len() && bytes[cur].is_ascii_whitespace() {
                        cur += 1;
                    }
                    if allow_generic && cur < bytes.len() {
                        if bytes[cur] == b'"' {
                            let ve = skip_json_string_end(bytes, cur);
                            if ve < bytes.len() {
                                if let Ok(vs_s) = std::str::from_utf8(&bytes[(cur + 1)..ve]) {
                                    out.push((tok_s.to_string(), unescape_json_str_slice(vs_s)));
                                }
                                i = ve + 1;
                                continue;
                            }
                        } else if bytes[cur].is_ascii_digit() {
                            let vs = cur;
                            let mut ve = vs + 1;
                            while ve < bytes.len() && bytes[ve].is_ascii_digit() {
                                ve += 1;
                            }
                            if let Ok(vs_s) = std::str::from_utf8(&bytes[vs..ve]) {
                                out.push((tok_s.to_string(), vs_s.to_string()));
                            }
                            i = ve;
                            continue;
                        }
                    }
                    i = cur;
                } else {
                    i = cur;
                }
            }
            _ => {
                i += 1;
            }
        }
    }
    out
}

fn json_skeleton_signature(body: &str) -> u64 {
    let pairs = extract_json_scalar_pairs(body);
    if pairs.is_empty() {
        return 0;
    }
    let mut keys: Vec<String> = pairs
        .into_iter()
        .map(|(k, _)| k)
        .filter(|k| {
            !matches!(
                k.as_str(),
                "timestamp" | "server_time" | "request_id" | "requestId" | "trace_id" | "traceId" | "nonce"
            )
        })
        .collect();
    keys.sort();
    keys.dedup();
    if keys.is_empty() {
        return 0;
    }
    let mut h: u64 = 14695981039346656037;
    for k in keys {
        for &b in k.as_bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(1099511628211);
        }
        h ^= b'|' as u64;
        h = h.wrapping_mul(1099511628211);
    }
    h
}

fn matching_owner_identity(body_a: &str, body_b: &str, private_route: bool) -> Option<String> {
    const EXPLICIT_OWNER_KEYS: &[&str] = &[
        "owner_id",
        "ownerId",
        "user_id",
        "userId",
        "account_id",
        "accountId",
        "customer_id",
        "customerId",
        "created_by",
        "createdBy",
        "order_id",
        "orderId",
        "invoice_id",
        "invoiceId",
        "wallet_id",
        "walletId",
        "email",
        "phone",
        "iban",
        "ssn",
        "passport",
        "tax_id",
    ];

    let pairs_a = extract_json_scalar_pairs(body_a);
    let pairs_b = extract_json_scalar_pairs(body_b);
    if pairs_a.is_empty() || pairs_b.is_empty() {
        return None;
    }

    let top_a = extract_top_generic_ids(body_a);
    let top_b = extract_top_generic_ids(body_b);
    let mut matched_top: Option<String> = None;
    for (ka, va) in &top_a {
        if va.is_empty() || va == "null" || va == "0" {
            continue;
        }
        if let Some((_, vb)) = top_b.iter().find(|(kb, _)| kb == ka) {
            if vb != va {
                return None;
            }
            if matched_top.is_none() {
                matched_top = Some(format!("{}={}", ka, va));
            }
        }
    }

    let mut matched_explicit: Option<String> = None;
    for (ka, va) in &pairs_a {
        if va.is_empty() || va == "null" || va == "0" || va == "false" {
            continue;
        }
        if EXPLICIT_OWNER_KEYS.iter().any(|k| *k == ka.as_str()) {
            if let Some((_, vb)) = pairs_b.iter().find(|(kb, _)| kb == ka) {
                if vb != va {
                    return None;
                }
                if matched_explicit.is_none() {
                    matched_explicit = Some(format!("{}={}", ka, va));
                }
            }
        }
    }
    if matched_explicit.is_some() {
        return matched_explicit;
    }
    if private_route {
        return matched_top;
    }
    None
}

fn dual_baseline_tol(base_len: usize, jitter: usize) -> usize {
    let j4 = jitter.saturating_mul(4);
    let p12 = (base_len.saturating_mul(12)) / 100;
    500usize.max(j4).max(p12)
}

fn decode_opt_b64_utf8(col: &str) -> String {
    let trimmed = col.trim();
    if trimmed.is_empty() || trimmed == "-" {
        return String::new();
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return trimmed.to_string();
    }
    if let Some(raw) = decode_base64url_bytes(trimmed.as_bytes()) {
        if let Ok(s) = std::str::from_utf8(&raw) {
            let st = s.trim_start();
            if st.starts_with('{') || st.starts_with('[') || st.starts_with('<') {
                return s.to_string();
            }
        }
    }
    trimmed.to_string()
}

pub fn verify_authz_ownership_tsv_json(tsv: &str) -> String {
    let mut items: Vec<String> = Vec::new();
    for line in tsv.lines() {
        let lt = line.trim();
        if lt.is_empty() {
            continue;
        }
        let cols: Vec<&str> = lt.splitn(11, '\t').collect();
        if cols.len() < 11 {
            continue;
        }
        let method = if cols[0].trim().is_empty() { "GET" } else { cols[0].trim() };
        let endpoint = cols[1].trim();
        let admin_st = cols[2].trim().parse::<i32>().unwrap_or(0);
        let user_a_st = cols[3].trim().parse::<i32>().unwrap_or(0);
        let user_b_st = cols[4].trim().parse::<i32>().unwrap_or(0);
        let anon_st = cols[5].trim().parse::<i32>().unwrap_or(0);
        let jitter = cols[6].trim().parse::<usize>().unwrap_or(0);
        let admin_body = decode_opt_b64_utf8(cols[7]);
        let user_a_body = decode_opt_b64_utf8(cols[8]);
        let user_b_body = decode_opt_b64_utf8(cols[9]);
        let anon_body = decode_opt_b64_utf8(cols[10]);

        let is_priv = is_privileged_admin_route(endpoint, method);
        let is_pub_cat = is_public_or_catalog_route(endpoint);
        let is_priv_res = is_private_resource_route(endpoint);
        if is_pub_cat && !is_priv {
            continue;
        }
        if let Some(hit) = eval_single_authz_row(
            method,
            endpoint,
            is_priv,
            is_pub_cat,
            is_priv_res,
            admin_st,
            user_a_st,
            user_b_st,
            anon_st,
            jitter,
            &admin_body,
            &user_a_body,
            &user_b_body,
            &anon_body,
        ) {
            items.push(hit);
        }
    }
    format!("[{}]", items.join(","))
}

#[allow(clippy::too_many_arguments)]
fn eval_single_authz_row(
    method: &str,
    endpoint: &str,
    is_priv: bool,
    is_pub_cat: bool,
    is_priv_res: bool,
    admin_st: i32,
    user_a_st: i32,
    user_b_st: i32,
    anon_st: i32,
    jitter: usize,
    admin_body: &str,
    user_a_body: &str,
    user_b_body: &str,
    anon_body: &str,
) -> Option<String> {
    let m_up = method.to_ascii_uppercase();
    let ep_esc = json_escape_authz(endpoint);
    let anon_valid = anon_st == 200 && is_valid_non_error_json_body(anon_body);
    if anon_valid && (is_priv || is_priv_res) {
        let anon_sig = json_skeleton_signature(anon_body);
        let mut confirmed_unauth = false;
        if admin_st == 200 && is_valid_non_error_json_body(admin_body) {
            let tol = dual_baseline_tol(admin_body.len(), jitter);
            if anon_sig != 0
                && anon_sig == json_skeleton_signature(admin_body)
                && admin_body.len().abs_diff(anon_body.len()) <= tol
            {
                confirmed_unauth = true;
            }
        } else if user_a_st == 200 && is_valid_non_error_json_body(user_a_body) {
            let tol = dual_baseline_tol(user_a_body.len(), jitter);
            if anon_sig != 0
                && anon_sig == json_skeleton_signature(user_a_body)
                && user_a_body.len().abs_diff(anon_body.len()) <= tol
            {
                confirmed_unauth = true;
            }
        }
        if confirmed_unauth {
            let sev = if is_priv { "Critical" } else { "High" };
            let det = format!("Guest HTTP 200 JSON ({}B) matched protected resource skeleton", anon_body.len());
            return Some(format!(
                "{{\"endpoint\":\"{}\",\"method\":\"{}\",\"class\":\"UNAUTHENTICATED_PRIVILEGED_BYPASS\",\"cwe\":\"CWE-306\",\"severity\":\"{}\",\"qod\":95,\"detail\":\"{}\"}}",
                ep_esc,
                json_escape_authz(&m_up),
                sev,
                json_escape_authz(&det),
            ));
        }
    }

    if anon_valid {
        return None;
    }

    if is_priv && admin_st == 200 && is_valid_non_error_json_body(admin_body) {
        let admin_sig = json_skeleton_signature(admin_body);
        let tol = dual_baseline_tol(admin_body.len(), jitter);
        for (role_lbl, r_st, lb) in [("Role-A", user_a_st, user_a_body), ("Role-B", user_b_st, user_b_body)] {
            if r_st == 200
                && is_valid_non_error_json_body(lb)
                && admin_sig != 0
                && admin_sig == json_skeleton_signature(lb)
                && admin_body.len().abs_diff(lb.len()) <= tol
            {
                let det = format!(
                    "Guest={} | Admin=200 ({}B) | {}=200 ({}B) matched privileged schema",
                    anon_st,
                    admin_body.len(),
                    role_lbl,
                    lb.len()
                );
                return Some(format!(
                    "{{\"endpoint\":\"{}\",\"method\":\"{}\",\"class\":\"VERTICAL_BFLA\",\"cwe\":\"CWE-285\",\"severity\":\"High\",\"qod\":94,\"detail\":\"{}\"}}",
                    ep_esc,
                    json_escape_authz(&m_up),
                    json_escape_authz(&det),
                ));
            }
        }
    }

    let is_state_mut = matches!(m_up.as_str(), "DELETE" | "PUT" | "PATCH");
    if is_priv && matches!(anon_st, 401 | 403) {
        if user_b_st == 200 && is_valid_non_error_json_body(user_b_body) && (admin_st == 0 || admin_st == 404) {
            let det = format!(
                "Guest={} | Role-B=200 ({}B) succeeded on privileged {} route",
                anon_st,
                user_b_body.len(),
                m_up
            );
            return Some(format!(
                "{{\"endpoint\":\"{}\",\"method\":\"{}\",\"class\":\"VERTICAL_BFLA\",\"cwe\":\"CWE-285\",\"severity\":\"High\",\"qod\":93,\"detail\":\"{}\"}}",
                ep_esc,
                json_escape_authz(&m_up),
                json_escape_authz(&det),
            ));
        }
        if user_b_st == 403
            && user_a_st == 200
            && is_valid_non_error_json_body(user_a_body)
            && (admin_st == 0 || (is_state_mut && admin_st == 404))
        {
            let det = format!(
                "Guest={} | Role-B=403 | Role-A=200 ({}B) succeeded on privileged {} route",
                anon_st,
                user_a_body.len(),
                m_up
            );
            return Some(format!(
                "{{\"endpoint\":\"{}\",\"method\":\"{}\",\"class\":\"VERTICAL_BFLA\",\"cwe\":\"CWE-285\",\"severity\":\"High\",\"qod\":93,\"detail\":\"{}\"}}",
                ep_esc,
                json_escape_authz(&m_up),
                json_escape_authz(&det),
            ));
        }
    }

    if !is_pub_cat
        && is_priv_res
        && is_state_mut
        && route_has_object_identifier(endpoint)
        && matches!(anon_st, 401 | 403)
        && user_b_st == 200
        && is_valid_non_error_json_body(user_b_body)
        && user_a_st == 404
    {
        let det = format!(
            "Guest={} | Role-B=200 ({}B) mutated target object before Role-A=404",
            anon_st,
            user_b_body.len()
        );
        return Some(format!(
            "{{\"endpoint\":\"{}\",\"method\":\"{}\",\"class\":\"HORIZONTAL_BOLA\",\"cwe\":\"CWE-639\",\"severity\":\"High\",\"qod\":94,\"detail\":\"{}\"}}",
            ep_esc,
            json_escape_authz(&m_up),
            json_escape_authz(&det),
        ));
    }

    if !is_pub_cat
        && route_has_object_identifier(endpoint)
        && user_a_st == 200
        && user_b_st == 200
        && is_valid_non_error_json_body(user_a_body)
        && is_valid_non_error_json_body(user_b_body)
    {
        let sig_a = json_skeleton_signature(user_a_body);
        let tol = dual_baseline_tol(user_a_body.len(), jitter);
        if sig_a != 0
            && sig_a == json_skeleton_signature(user_b_body)
            && user_a_body.len().abs_diff(user_b_body.len()) <= tol
        {
            if let Some(owner_match) = matching_owner_identity(user_a_body, user_b_body, is_priv_res) {
                let det = format!(
                    "Guest={} | Role-A=200 ({}B) | Role-B=200 ({}B) shared {}",
                    anon_st,
                    user_a_body.len(),
                    user_b_body.len(),
                    owner_match
                );
                return Some(format!(
                    "{{\"endpoint\":\"{}\",\"method\":\"{}\",\"class\":\"HORIZONTAL_BOLA\",\"cwe\":\"CWE-639\",\"severity\":\"High\",\"qod\":96,\"detail\":\"{}\"}}",
                    ep_esc,
                    json_escape_authz(&m_up),
                    json_escape_authz(&det),
                ));
            }
        }
    }
    None
}

fn extract_host_from_url_rs(u: &str) -> &str {
    let trimmed = u.trim();
    let after_scheme = match trimmed.split_once("://") {
        Some((_, rest)) => rest,
        None => {
            if !trimmed.starts_with('/') && trimmed.contains('.') {
                trimmed
            } else {
                ""
            }
        }
    };
    let end_auth = after_scheme
        .find(|c| matches!(c, '/' | '?' | '#' | '\\'))
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..end_auth];
    let host_port = match authority.rsplit_once('@') {
        Some((_, hp)) => hp,
        None => authority,
    };
    if host_port.starts_with('[') {
        if let Some(end_b) = host_port.find(']') {
            return &host_port[..=end_b];
        }
    }
    host_port.split(':').next().unwrap_or("")
}

fn is_trusted_same_org_host_rs(cand_host: &str, ref_host: &str) -> bool {
    let c = cand_host.trim().trim_matches('.').to_ascii_lowercase();
    let r = ref_host.trim().trim_matches('.').to_ascii_lowercase();
    if c.is_empty() || r.is_empty() {
        return false;
    }
    if c == r {
        return true;
    }
    if c.bytes().all(|b| b.is_ascii_digit() || b == b'.') || c.contains(':') {
        return false;
    }
    let cl: Vec<&str> = c.split('.').collect();
    let rl: Vec<&str> = r.split('.').collect();
    if cl.len() < 2 || rl.len() < 2 {
        return false;
    }
    let suffix2 = format!("{}.{}", cl[cl.len() - 2], cl[cl.len() - 1]);
    let is_shared_paas = matches!(
        suffix2.as_str(),
        "vercel.app"
            | "herokuapp.com"
            | "github.io"
            | "azurewebsites.net"
            | "pages.dev"
            | "workers.dev"
            | "run.app"
            | "appspot.com"
            | "cloudfront.net"
            | "supabase.co"
            | "netlify.app"
    );
    let min_labels = if is_shared_paas
        || (matches!(
            cl[cl.len() - 2],
            "co" | "com" | "org" | "net" | "gov" | "edu" | "ac"
        ) && cl[cl.len() - 1].len() == 2)
    {
        3usize
    } else {
        2usize
    };
    if cl.len() < min_labels || rl.len() < min_labels {
        return false;
    }
    cl[cl.len() - min_labels..] == rl[rl.len() - min_labels..]
}

fn audit_jwt_token_posture(asset: &str, token: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() < 2 || parts.len() > 3 {
        return out;
    }
    let Some(hdr_bytes) = decode_base64url_bytes(parts[0].as_bytes()) else {
        return out;
    };
    let Some(pay_bytes) = decode_base64url_bytes(parts[1].as_bytes()) else {
        return out;
    };
    let (Ok(hdr_s), Ok(pay_s)) = (std::str::from_utf8(&hdr_bytes), std::str::from_utf8(&pay_bytes)) else {
        return out;
    };
    if !hdr_s.trim_start().starts_with('{') || !pay_s.trim_start().starts_with('{') {
        return out;
    }
    let hdr_pairs = extract_json_top_level_pairs(hdr_s);
    let pay_pairs = extract_json_top_level_pairs(pay_s);
    let all_pay_pairs = extract_json_scalar_pairs(pay_s);
    let asset_esc = json_escape_authz(asset);

    let role_val = pay_pairs
        .iter()
        .find(|(k, _)| k == "role")
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    let is_public_anon = matches!(role_val, "anon" | "public" | "guest_public");
    if role_val == "service_role" {
        out.push(format!(
            "{{\"asset\":\"{}\",\"rule\":\"SUPABASE_SERVICE_ROLE_JWT\",\"cwe\":\"CWE-798\",\"severity\":\"Critical\",\"qod\":98,\"detail\":\"Privileged BaaS service_role JWT exposed in client surface\"}}",
            asset_esc
        ));
    }

    let alg_val = hdr_pairs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("alg"))
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    let sig_part = if parts.len() >= 3 { parts[2].trim() } else { "" };
    if alg_val.is_empty() || alg_val.eq_ignore_ascii_case("none") || sig_part.is_empty() {
        let det = format!("alg='{}', signature_len={}", alg_val, sig_part.len());
        out.push(format!(
            "{{\"asset\":\"{}\",\"rule\":\"JWT_ALG_NONE_OR_UNSIGNED\",\"cwe\":\"CWE-347\",\"severity\":\"Critical\",\"qod\":97,\"detail\":\"{}\"}}",
            asset_esc,
            json_escape_authz(&det)
        ));
    }

    let asset_host = extract_host_from_url_rs(asset);
    let iss_host = pay_pairs
        .iter()
        .find(|(k, _)| k == "iss")
        .map(|(_, v)| extract_host_from_url_rs(v))
        .unwrap_or("");
    let has_embedded_jwk = if let Some((hdr_ast, _)) = crate::rust_k8s_posture_auditor::parse_j_val(hdr_s.as_bytes(), 0, 0) {
        hdr_ast
            .get("jwk")
            .and_then(|j| j.get("kty"))
            .and_then(|k| k.as_str())
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false)
    } else {
        hdr_s.contains("\"jwk\"") && hdr_s.contains("\"kty\"")
    };
    if has_embedded_jwk {
        out.push(format!(
            "{{\"asset\":\"{}\",\"rule\":\"JWT_EMBEDDED_JWK_HEADER\",\"cwe\":\"CWE-347\",\"severity\":\"Critical\",\"qod\":95,\"detail\":\"JWT header embeds inline JWK key material\"}}",
            asset_esc
        ));
    }
    for (hk, hv) in &hdr_pairs {
        if hk.eq_ignore_ascii_case("jku") || hk.eq_ignore_ascii_case("x5u") {
            let h_low = hv.to_ascii_lowercase();
            let has_spoof_sep = hv.contains('@') || hv.contains('\\');
            let u_host = extract_host_from_url_rs(hv);
            let trusted_asset = !asset_host.is_empty() && is_trusted_same_org_host_rs(u_host, asset_host);
            let trusted_iss = !iss_host.is_empty()
                && is_trusted_same_org_host_rs(u_host, iss_host)
                && ((!asset_host.is_empty() && is_trusted_same_org_host_rs(iss_host, asset_host))
                    || is_known_federated_idp_host_rs(iss_host));
            if has_spoof_sep || !h_low.starts_with("https://") || (!trusted_iss && !trusted_asset) {
                let det = format!("{}='{}' (issuer_host='{}', asset_host='{}')", hk, hv, iss_host, asset_host);
                out.push(format!(
                    "{{\"asset\":\"{}\",\"rule\":\"JWT_UNTRUSTED_KEY_URL\",\"cwe\":\"CWE-347\",\"severity\":\"Critical\",\"qod\":95,\"detail\":\"{}\"}}",
                    asset_esc,
                    json_escape_authz(&det)
                ));
            }
        } else if hk.eq_ignore_ascii_case("kid")
            && (hv.contains("../")
                || hv.contains("..\\")
                || hv.contains("/dev/null")
                || hv.contains('\'')
                || hv.contains('"')
                || hv.contains(';')
                || hv.contains("--"))
        {
            let det = format!("Suspicious kid header value: '{}'", hv);
            out.push(format!(
                "{{\"asset\":\"{}\",\"rule\":\"JWT_KID_INJECTION_RISK\",\"cwe\":\"CWE-22\",\"severity\":\"High\",\"qod\":93,\"detail\":\"{}\"}}",
                asset_esc,
                json_escape_authz(&det)
            ));
        }
    }

    let mut sens_keys: Vec<&str> = Vec::new();
    for (pk, pv) in &all_pay_pairs {
        if is_sensitive_jwt_claim_pair_rs(pk, pv) && !sens_keys.contains(&pk.as_str()) {
            sens_keys.push(pk.as_str());
        }
    }
    if !sens_keys.is_empty() {
        let det = format!("Sensitive cleartext JWT claims: {}", sens_keys.join(", "));
        out.push(format!(
            "{{\"asset\":\"{}\",\"rule\":\"JWT_SENSITIVE_CLAIM_EXPOSURE\",\"cwe\":\"CWE-312\",\"severity\":\"High\",\"qod\":92,\"detail\":\"{}\"}}",
            asset_esc,
            json_escape_authz(&det)
        ));
    }

    let has_exp = pay_pairs
        .iter()
        .any(|(k, v)| k == "exp" && !v.trim().is_empty() && !v.trim().eq_ignore_ascii_case("null"));
    if !is_public_anon && !has_exp {
        out.push(format!(
            "{{\"asset\":\"{}\",\"rule\":\"JWT_MISSING_EXPIRATION\",\"cwe\":\"CWE-613\",\"severity\":\"Medium\",\"qod\":88,\"detail\":\"Session JWT omits 'exp' lifetime claim\"}}",
            asset_esc
        ));
    }
    out
}

fn is_non_loopback_http_url(u: &str) -> bool {
    let low = u.trim().to_ascii_lowercase();
    if !low.starts_with("http://") {
        return false;
    }
    let h = extract_host_from_url_rs(&low);
    !matches!(h, "localhost" | "127.0.0.1" | "::1" | "[::1]")
}

fn audit_oidc_config_posture(asset: &str, oidc_json: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let trimmed = oidc_json.trim();
    if !trimmed.starts_with('{') || !trimmed.contains("\"issuer\"") {
        return out;
    }
    let asset_esc = json_escape_authz(asset);
    let pairs = extract_json_scalar_pairs(trimmed);
    let grants = extract_json_array_strings(trimmed, "grant_types_supported");
    let pkce_methods = extract_json_array_strings(trimmed, "code_challenge_methods_supported");

    for (k, v) in &pairs {
        if matches!(k.as_str(), "authorization_endpoint" | "token_endpoint" | "userinfo_endpoint")
            && is_non_loopback_http_url(v)
        {
            let det = format!("{} uses cleartext HTTP: {}", k, v);
            out.push(format!(
                "{{\"asset\":\"{}\",\"rule\":\"OIDC_CLEARTEXT_ENDPOINT\",\"cwe\":\"CWE-319\",\"severity\":\"High\",\"qod\":94,\"detail\":\"{}\"}}",
                asset_esc,
                json_escape_authz(&det)
            ));
            break;
        }
    }

    let has_password_grant = grants.iter().any(|g| g == "password");
    let has_auth_code = grants.is_empty() || grants.iter().any(|g| g == "authorization_code");
    let has_s256 = pkce_methods.iter().any(|m| m.eq_ignore_ascii_case("S256"));
    let only_plain_pkce = !pkce_methods.is_empty() && !has_s256;
    if has_password_grant || (has_auth_code && only_plain_pkce) {
        let det = format!(
            "grants=[{}], pkce_methods=[{}]",
            grants.join(","),
            pkce_methods.join(",")
        );
        out.push(format!(
            "{{\"asset\":\"{}\",\"rule\":\"OIDC_WEAK_GRANT_OR_PKCE\",\"cwe\":\"CWE-287\",\"severity\":\"Medium\",\"qod\":90,\"detail\":\"{}\"}}",
            asset_esc,
            json_escape_authz(&det)
        ));
    }
    out
}

pub fn audit_jwt_and_oidc_tsv_json(tsv: &str) -> String {
    let mut items: Vec<String> = Vec::new();
    for line in tsv.lines() {
        let lt = line.trim();
        if lt.is_empty() {
            continue;
        }
        let cols: Vec<&str> = lt.splitn(3, '\t').collect();
        if cols.len() < 3 {
            continue;
        }
        let kind = cols[0].trim();
        let asset = cols[1].trim();
        let raw_val = cols[2].trim();
        if kind.eq_ignore_ascii_case("JWT") {
            items.extend(audit_jwt_token_posture(asset, raw_val));
        } else if kind.eq_ignore_ascii_case("OIDC") {
            let decoded = decode_opt_b64_utf8(raw_val);
            items.extend(audit_oidc_config_posture(asset, &decoded));
        }
    }
    format!("[{}]", items.join(","))
}






