// DEADHAND Rust Native Vulnerability Posture, Port/Data-Store & JS Consolidator Engine (ABI v1000)
// SPDX-License-Identifier: MIT

use std::collections::{HashMap, HashSet};
use crate::rust_js_sourcemap_extractor::is_vendor_js_asset;

const QOD_ACTIVE: &str = "Confirmed-PoC (QoD: 99%)";
const QOD_PROTO: &str = "Confirmed-PoC (QoD: 95%)";
const QOD_HEADER: &str = "High (QoD: 90%)";
const QOD_SAST: &str = "Static-SAST (QoD: 80%)";

fn json_esc(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let b = c as u8;
                const HEX: &[u8; 16] = b"0123456789abcdef";
                out.push_str("\\u00");
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0f) as usize] as char);
            }
            c => out.push(c),
        }
    }
    out
}

fn b64u_dec(input: &str) -> String {
    let s = input.trim();
    if s.is_empty() || s == "-" {
        return String::new();
    }
    let mut clean = Vec::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b == b'=' || b.is_ascii_whitespace() {
            continue;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return String::new(),
        };
        clean.push(v);
    }
    if clean.len() % 4 == 1 {
        return String::new();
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
    String::from_utf8_lossy(&out).into_owned()
}
fn read_json_str(bytes: &[u8], start: usize) -> Option<(String, usize)> {
    if start >= bytes.len() || bytes[start] != b'"' {
        return None;
    }
    let mut i = start + 1;
    let mut raw = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            return Some((String::from_utf8_lossy(&raw).into_owned(), i + 1));
        }
        if b == b'\\' && i + 1 < bytes.len() {
            i += 1;
            match bytes[i] {
                b'"' => raw.push(b'"'),
                b'\\' => raw.push(b'\\'),
                b'/' => raw.push(b'/'),
                b'n' => raw.push(b'\n'),
                b'r' => raw.push(b'\r'),
                b't' => raw.push(b'\t'),
                b'b' => raw.push(0x08),
                b'f' => raw.push(0x0C),
                b'u' if i + 4 < bytes.len() => {
                    if let Ok(hs) = std::str::from_utf8(&bytes[i + 1..i + 5]) {
                        if let Ok(cp) = u32::from_str_radix(hs, 16) {
                            if (0xD800..=0xDBFF).contains(&cp)
                                && i + 10 < bytes.len()
                                && bytes[i + 5] == b'\\'
                                && bytes[i + 6] == b'u'
                            {
                                if let Ok(ls) = std::str::from_utf8(&bytes[i + 7..i + 11]) {
                                    if let Ok(lcp) = u32::from_str_radix(ls, 16) {
                                        if (0xDC00..=0xDFFF).contains(&lcp) {
                                            let full = 0x10000 + ((cp - 0xD800) << 10) + (lcp - 0xDC00);
                                            if let Some(ch) = char::from_u32(full) {
                                                let mut ubuf = [0u8; 4];
                                                raw.extend_from_slice(ch.encode_utf8(&mut ubuf).as_bytes());
                                                i += 11;
                                                continue;
                                            }
                                        }
                                    }
                                }
                            }
                            if let Some(ch) = char::from_u32(cp) {
                                let mut ubuf = [0u8; 4];
                                raw.extend_from_slice(ch.encode_utf8(&mut ubuf).as_bytes());
                            } else {
                                raw.extend_from_slice("\u{FFFD}".as_bytes());
                            }
                            i += 5;
                            continue;
                        }
                    }
                    raw.push(b'u');
                }
                other => raw.push(other),
            }
            i += 1;
            continue;
        }
        raw.push(b);
        i += 1;
    }
    None
}

fn parse_flat_json_map(src: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let bytes = src.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            if let Some((key, next_i)) = read_json_str(bytes, i) {
                i = next_i;
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i < bytes.len() && bytes[i] == b':' {
                    i += 1;
                    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                        i += 1;
                    }
                    if i < bytes.len() {
                        if bytes[i] == b'"' {
                            if let Some((val, after_v)) = read_json_str(bytes, i) {
                                map.insert(key, val);
                                i = after_v;
                                continue;
                            }
                        } else if bytes[i] == b'{' || bytes[i] == b'[' {
                            let (open_b, close_b) = if bytes[i] == b'{' { (b'{', b'}') } else { (b'[', b']') };
                            let mut depth = 1i32;
                            i += 1;
                            while i < bytes.len() && depth > 0 {
                                if bytes[i] == b'"' {
                                    if let Some((_, sk)) = read_json_str(bytes, i) {
                                        i = sk;
                                        continue;
                                    } else {
                                        i = bytes.len();
                                        break;
                                    }
                                } else if bytes[i] == open_b {
                                    depth += 1;
                                } else if bytes[i] == close_b {
                                    depth -= 1;
                                }
                                i += 1;
                            }
                            continue;
                        } else {
                            let v_start = i;
                            while i < bytes.len() && !matches!(bytes[i], b',' | b'}' | b']') {
                                i += 1;
                            }
                            let lit = String::from_utf8_lossy(&bytes[v_start..i]).trim().to_string();
                            if lit != "null" {
                                map.insert(key, lit);
                            }
                            continue;
                        }
                    }
                }
                continue;
            }
        }
        i += 1;
    }
    map
}

fn parse_json_obj_list(src: &str) -> Vec<HashMap<String, String>> {
    let mut out = Vec::new();
    let bytes = src.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            let start = i;
            let mut depth = 1i32;
            i += 1;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'"' {
                    if let Some((_, sk)) = read_json_str(bytes, i) {
                        i = sk;
                        continue;
                    } else {
                        i = bytes.len();
                        break;
                    }
                } else if bytes[i] == b'{' {
                    depth += 1;
                } else if bytes[i] == b'}' {
                    depth -= 1;
                }
                i += 1;
            }
            if depth == 0 {
                let slice_s = String::from_utf8_lossy(&bytes[start..i]);
                let raw_m = parse_flat_json_map(&slice_s);
                let mut low_m = HashMap::with_capacity(raw_m.len());
                for (k, v) in raw_m {
                    low_m.insert(k.to_ascii_lowercase(), v);
                }
                out.push(low_m);
                continue;
            }
        }
        i += 1;
    }
    out
}

fn parse_json_str_list(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = src.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            if let Some((s, next_i)) = read_json_str(bytes, i) {
                if !s.is_empty() {
                    out.push(s);
                }
                i = next_i;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn extract_netloc_and_host(url: &str) -> (String, String) {
    let trimmed = url.trim();
    let after_scheme = if let Some(idx) = trimmed.find("://") {
        &trimmed[idx + 3..]
    } else {
        trimmed
    };
    let netloc = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme)
        .trim();
    let host_raw = if netloc.starts_with('[') {
        netloc.split(']').next().unwrap_or(netloc).trim_start_matches('[')
    } else {
        netloc.split(':').next().unwrap_or(netloc)
    };
    (netloc.to_string(), host_raw.to_ascii_lowercase())
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let yr = y - if m <= 2 { 1 } else { 0 };
    let era = if yr >= 0 { yr } else { yr - 399 } / 400;
    let yoe = yr - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn parse_asn1_gmt_epoch(s: &str) -> Option<i64> {
    let trimmed = s.trim();
    if trimmed.len() >= 10 && trimmed.as_bytes().get(4) == Some(&b'-') && trimmed.as_bytes().get(7) == Some(&b'-') {
        let year = trimmed.get(0..4)?.parse::<i64>().ok()?;
        let mon = trimmed.get(5..7)?.parse::<i64>().ok()?;
        let day = trimmed.get(8..10)?.parse::<i64>().ok()?;
        if !(1970..=9999).contains(&year) || !(1..=12).contains(&mon) || !(1..=31).contains(&day) {
            return None;
        }
        let (mut hh, mut mm, mut ss) = (0i64, 0i64, 0i64);
        if trimmed.len() >= 19 && matches!(trimmed.as_bytes().get(10), Some(b'T' | b't' | b' ')) {
            hh = trimmed.get(11..13)?.parse::<i64>().ok()?;
            mm = trimmed.get(14..16)?.parse::<i64>().ok()?;
            ss = trimmed.get(17..19)?.parse::<i64>().ok()?;
            if !(0..=23).contains(&hh) || !(0..=59).contains(&mm) || !(0..=60).contains(&ss) {
                return None;
            }
        }
        return Some(days_from_civil(year, mon, day) * 86400 + hh * 3600 + mm * 60 + ss);
    }
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.len() < 4 {
        return None;
    }
    let mon = match parts[0] {
        "Jan" => 1, "Feb" => 2, "Mar" => 3, "Apr" => 4,
        "May" => 5, "Jun" => 6, "Jul" => 7, "Aug" => 8,
        "Sep" => 9, "Oct" => 10, "Nov" => 11, "Dec" => 12,
        _ => return None,
    };
    let day = parts[1].parse::<i64>().ok()?;
    let mut hms = parts[2].split(':');
    let hh = hms.next()?.parse::<i64>().ok()?;
    let mm = hms.next()?.parse::<i64>().ok()?;
    let ss = hms.next()?.parse::<i64>().ok()?;
    let year = parts[3].parse::<i64>().ok()?;
    if !(1970..=9999).contains(&year)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hh)
        || !(0..=59).contains(&mm)
        || !(0..=60).contains(&ss)
    {
        return None;
    }
    Some(days_from_civil(year, mon, day) * 86400 + hh * 3600 + mm * 60 + ss)
}

fn make_finding_json(
    agent: &str,
    title: &str,
    category: &str,
    severity: &str,
    cvss: f64,
    vector: &str,
    cwe: &str,
    owasp: &str,
    asset: &str,
    evidence: &str,
    root_cause: &str,
    remediation: &str,
    confidence: &str,
) -> String {
    format!(
        concat!(
            "{{\"agent\":\"{}\",\"title\":\"{}\",\"category\":\"{}\",\"severity\":\"{}\",",
            "\"cvss\":{:.1},\"vector\":\"{}\",\"cwe\":\"{}\",\"owasp\":\"{}\",\"asset\":\"{}\",",
            "\"evidence\":\"{}\",\"root_cause\":\"{}\",\"remediation\":\"{}\",\"confidence\":\"{}\"}}"
        ),
        json_esc(agent),
        json_esc(title),
        json_esc(category),
        json_esc(severity),
        cvss,
        json_esc(vector),
        json_esc(cwe),
        json_esc(owasp),
        json_esc(asset),
        json_esc(evidence),
        json_esc(root_cause),
        json_esc(remediation),
        json_esc(confidence),
    )
}

fn normalize_server_profile_key(srv: &str) -> String {
    let trimmed = srv.trim();
    let parts: Vec<&str> = trimmed.rsplitn(3, '-').collect();
    if parts.len() == 3 {
        let pod_id = parts[0];
        let rs_id = parts[1];
        if pod_id.len() == 5
            && (6..=10).contains(&rs_id.len())
            && pod_id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && rs_id.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return parts[2].to_ascii_lowercase();
        }
    }
    trimmed.to_ascii_lowercase()
}

fn has_major_minor_digits(s: &str) -> bool {
    let b = s.as_bytes();
    for i in 1..b.len().saturating_sub(1) {
        if b[i] == b'.' && b[i - 1].is_ascii_digit() && b[i + 1].is_ascii_digit() {
            return true;
        }
    }
    false
}

fn is_b64url_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

fn extract_jwt_token_str(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i + 20 < bytes.len() {
        if bytes[i..].starts_with(b"eyJ") && (i == 0 || !is_b64url_char(bytes[i - 1])) {
            let mut p1 = i + 3;
            while p1 < bytes.len() && is_b64url_char(bytes[p1]) {
                p1 += 1;
            }
            if p1 - i >= 11 && p1 + 12 <= bytes.len() && bytes[p1] == b'.' && bytes[p1 + 1..].starts_with(b"eyJ") {
                let mut p2 = p1 + 4;
                while p2 < bytes.len() && is_b64url_char(bytes[p2]) {
                    p2 += 1;
                }
                if p2 - (p1 + 1) >= 11 && p2 < bytes.len() && bytes[p2] == b'.' {
                    let mut p3 = p2 + 1;
                    while p3 < bytes.len() && is_b64url_char(bytes[p3]) {
                        p3 += 1;
                    }
                    return Some(String::from_utf8_lossy(&bytes[i..p3]).into_owned());
                }
            }
            i = p1 + 1;
            continue;
        }
        i += 1;
    }
    None
}

struct HttpSvcRow {
    mode: String,
    url: String,
    scode: i32,
    server: String,
    sec_json: String,
    hdr_json: String,
    cookies_json: String,
    tls_json: String,
    now_epoch: i64,
    title: String,
}

const ANALYTICS_CK_PREFIXES: &[&str] = &[
    "_ym_", "_ga", "_gid", "_gat", "_fbp", "_fbc", "_gcl_", "__utm", "_pk_",
    "mp_", "amplitude_", "cf_", "__cf", "_cf", "intercom-", "_hj", "_clck", "_clsk",
    "__ddg", "_ddg", "qrator_", "incap_ses_", "visid_incap_", "nlbi_", "ak_bmsc", "bm_sz",
    "_abck", "bm_sv", "bm_mi", "datadome",
    "cachestatus", "x-cache", "lang", "locale", "theme", "currency", "timezone",
    "cookie_consent", "cookieconsent",
];

const CSRF_CK_TOKENS: &[&str] = &[
    "xsrf-token", "xsrf_token", "xsrftoken", "_xsrf", "-xsrf", "csrftoken", "_csrf", "csrf_token", "csrf-token", "-csrf", "antiforgery",
];

pub fn is_exempt_cookie_name_rs(ck_name: &str) -> bool {
    let ck_low = ck_name.trim().to_ascii_lowercase();
    if ck_low.is_empty() {
        return false;
    }
    matches!(ck_low.as_str(), "csrf" | "xsrf")
        || ANALYTICS_CK_PREFIXES.iter().any(|pref| ck_low.starts_with(pref))
        || CSRF_CK_TOKENS.iter().any(|ct| ck_low.contains(ct))
}

fn raw_cookie_has_attr_rs(ck_raw_low: &str, attr_low: &str) -> bool {
    ck_raw_low
        .split(';')
        .skip(1)
        .any(|seg| seg.trim() == attr_low)
}

pub fn audit_http_and_tls_posture_tsv_json(tsv: &str) -> String {
    let mut rows: Vec<HttpSvcRow> = Vec::new();
    for line in tsv.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('\t').collect();
        if cols.len() < 9 {
            continue;
        }
        rows.push(HttpSvcRow {
            mode: cols[0].trim().to_ascii_uppercase(),
            url: cols[1].trim().to_string(),
            scode: cols[2].trim().parse::<i32>().unwrap_or(0),
            server: b64u_dec(cols[3]),
            sec_json: b64u_dec(cols[4]),
            hdr_json: b64u_dec(cols[5]),
            cookies_json: b64u_dec(cols[6]),
            tls_json: b64u_dec(cols[7]),
            now_epoch: cols[8].trim().parse::<i64>().unwrap_or(1_764_547_200),
            title: if cols.len() >= 10 { b64u_dec(cols[9]) } else { String::new() },
        });
    }
    let mut findings: Vec<String> = Vec::new();
    let mut jwt_cookies: Vec<String> = Vec::new();
    if rows.is_empty() {
        return "{\"findings\":[],\"jwt_cookies\":[]}".to_string();
    }

    let (mut http_rows, tls_rows): (Vec<HttpSvcRow>, Vec<HttpSvcRow>) =
        rows.into_iter().partition(|r| r.mode == "HTTP");

    if !http_rows.is_empty() {
        let rows = &mut http_rows;
        rows.sort_by_key(|r| {
            let (_, h) = extract_netloc_and_host(&r.url);
            if h.starts_with("www.") { 1u8 } else { 0u8 }
        });
        let mut seen_hdr_sigs: HashSet<(String, String)> = HashSet::new();
        let mut missing_items: Vec<(String, Vec<String>)> = Vec::new();
        let mut srv_disc_items: Vec<(String, String)> = Vec::new();
        let mut seen_ck: HashSet<String> = HashSet::new();

        for svc in rows.iter() {
            let srv_prof = normalize_server_profile_key(&svc.server);
            let sec_raw = parse_flat_json_map(&svc.sec_json);
            let mut sec: HashMap<String, String> = HashMap::with_capacity(sec_raw.len());
            for (k, v) in sec_raw {
                sec.insert(k.to_ascii_lowercase(), v);
            }
            let acao = sec.get("access-control-allow-origin").cloned().unwrap_or_default();
            let acac = sec.get("access-control-allow-credentials").cloned().unwrap_or_default().to_ascii_lowercase();
            if acao == "*" && acac == "true" && seen_hdr_sigs.insert(("cors_wc_cred".to_string(), srv_prof.clone())) {
                findings.push(make_finding_json(
                    "DEADHAND-Origin",
                    "Critical CORS Misconfiguration (Wildcard + Credentials)",
                    "CORS / Access Control", "High", 8.1,
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
                    "CWE-942", "A05:2021 - Security Misconfiguration", &svc.url,
                    &format!("Access-Control-Allow-Origin: {} | Allow-Credentials: {}", acao, acac),
                    "Server barcha tashqi domenlarga autentifikatsiya ma'lumotlari bilan so'rov yuborishga ruxsat bermoqda.",
                    "Access-Control-Allow-Origin qiymatini faqat ishonchli domenlar oq ro'yxati bilan cheklang.",
                    QOD_HEADER,
                ));
            } else if acao == "*" && seen_hdr_sigs.insert(("cors_star".to_string(), srv_prof.clone())) {
                findings.push(make_finding_json(
                    "DEADHAND-Origin",
                    "Permissive CORS Policy (Access-Control-Allow-Origin: *)",
                    "Security Misconfiguration", "Low", 3.7,
                    "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
                    "CWE-942", "A05:2021 - Security Misconfiguration", &svc.url,
                    "Header: Access-Control-Allow-Origin: *",
                    "Barcha tashqi originlar uchun javoblarni o'qish ruxsat etilgan.",
                    "Agar API ommaviy bo'lmasa, ruxsat berilgan originlarni qat'iy belgilang.",
                    QOD_HEADER,
                ));
            }
            let t_low = svc.title.to_ascii_lowercase();
            let is_default_welcome = [
                "welcome to nginx!",
                "apache2 ubuntu default page",
                "apache2 debian default page",
                "test page for the http server",
                " is ready. the content is to be added",
                "web server's default page",
                "domain default page",
                "default web site page",
                "cgi-sys/defaultwebpage.cgi",
                "site successfully created",
            ]
            .iter()
            .any(|w| t_low.contains(w));
            if matches!(svc.scode, 301 | 302 | 303 | 307 | 308 | 400 | 404 | 410 | 502 | 503 | 504 | 520..=530)
                || (svc.scode == 403 && (svc.server.to_ascii_lowercase().contains("cloudflare") || t_low.is_empty() || t_low == "403 forbidden"))
            {
                continue;
            }

            let mut mh_vec: Vec<String> = Vec::new();
            if !is_default_welcome {
                for h_req in [
                    "Strict-Transport-Security",
                    "Content-Security-Policy",
                    "X-Frame-Options",
                    "X-Content-Type-Options",
                ] {
                    if sec.get(&h_req.to_ascii_lowercase()).map(|v| v.is_empty()).unwrap_or(true) {
                        mh_vec.push(h_req.to_string());
                    }
                }
            }
            if !mh_vec.is_empty() && seen_hdr_sigs.insert((srv_prof.clone(), mh_vec.join(","))) {
                missing_items.push((svc.url.clone(), mh_vec));
            }

            let is_https = svc.url.to_ascii_lowercase().starts_with("https://");
            for ck in parse_json_obj_list(&svc.cookies_json) {
                let ck_name = ck.get("name").cloned().filter(|s| !s.is_empty()).unwrap_or_else(|| "session".to_string());
                let ck_raw = ck.get("raw").cloned().unwrap_or_default();
                if let Some(jwt_tok) = extract_jwt_token_str(&ck_raw) {
                    if seen_ck.insert(format!("jwt:{}", ck_name)) {
                        jwt_cookies.push(format!(
                            "{{\"url\":\"{}\",\"name\":\"{}\",\"jwt\":\"{}\"}}",
                            json_esc(&svc.url), json_esc(&ck_name), json_esc(&jwt_tok)
                        ));
                    }
                }
                if is_exempt_cookie_name_rs(&ck_name) || crate::rust_attack_graph_scorer::is_deletion_or_empty_cookie_rs(&ck_raw) {
                    continue;
                }
                let ck_raw_low = ck_raw.to_ascii_lowercase();
                let httponly = ck.get("httponly").map(|v| v.eq_ignore_ascii_case("true") || v == "1").unwrap_or(false)
                    || raw_cookie_has_attr_rs(&ck_raw_low, "httponly");
                let secure = ck.get("secure").map(|v| v.eq_ignore_ascii_case("true") || v == "1").unwrap_or(false)
                    || raw_cookie_has_attr_rs(&ck_raw_low, "secure");
                let needs_flag = !httponly || (is_https && !secure);
                if needs_flag && seen_ck.insert(ck_name.clone()) {
                    let rc_msg = match (!httponly, is_https && !secure) {
                        (true, true) => "Session cookie'da HttpOnly va Secure bayroqlari o'rnatilmagan.",
                        (true, false) => "Session cookie'da HttpOnly bayrog'i o'rnatilmagan.",
                        _ => "Session cookie'da Secure bayrog'i o'rnatilmagan (HttpOnly mavjud).",
                    };
                    findings.push(make_finding_json(
                        "DEADHAND-Web",
                        &format!("Insecure Cookie Flags ({})", ck_name),
                        "Session Management", "Medium", 5.3,
                        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
                        "CWE-614", "A07:2021 - Identification and Authentication Failures", &svc.url,
                        &format!("Cookie: {}", ck_raw),
                        rc_msg,
                        "Set-Cookie headeriga 'HttpOnly; Secure; SameSite=Strict' atributlarini qo'shing.",
                        QOD_HEADER,
                    ));
                }
            }

            let srv = svc.server.trim();
            let srv_low = srv.to_ascii_lowercase();
            let is_family_only = srv_low == "microsoft-iis/10.0" || srv_low == "microsoft-iis/8.5";
            if !srv.is_empty() && !is_family_only && has_major_minor_digits(srv)
                && seen_hdr_sigs.insert(("srv_disc".to_string(), srv_prof))
            {
                srv_disc_items.push((svc.url.clone(), srv.to_string()));
            }
        }

        if !srv_disc_items.is_empty() {
            let (first_u, first_sv) = &srv_disc_items[0];
            let (sv_title, sv_ev) = if srv_disc_items.len() == 1 {
                (
                    format!("Web Server Version Information Disclosure ({})", first_sv),
                    format!("Server Header: {}", first_sv),
                )
            } else {
                let parts: Vec<String> = srv_disc_items.iter().take(8).map(|(u_s, s_v)| {
                    let (nl, _) = extract_netloc_and_host(u_s);
                    format!("{}: {}", if nl.is_empty() { u_s.as_str() } else { nl.as_str() }, s_v)
                }).collect();
                (
                    format!("Web Server Version Information Disclosure ({} Server Profiles)", srv_disc_items.len()),
                    parts.join(" | "),
                )
            };
            findings.push(make_finding_json(
                "DEADHAND-Web", &sv_title, "Information Disclosure", "Low", 3.1,
                "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", "CWE-200",
                "A05:2021 - Security Misconfiguration", first_u, &sv_ev,
                "Veb-server o'zining aniq versiyasini HTTP javob headerida oshkor qilmoqda.",
                "Nginx da 'server_tokens off;' yoki Apache da 'ServerTokens Prod' sozlamasini yoqing.",
                QOD_HEADER,
            ));
        }

        if !missing_items.is_empty() {
            let (first_u, first_mh) = &missing_items[0];
            let (mh_title, mh_ev) = if missing_items.len() == 1 {
                (
                    "Missing HTTP Security Hardening Headers".to_string(),
                    format!("Yetishmayotgan headerlar: {}", first_mh.join(", ")),
                )
            } else {
                let parts: Vec<String> = missing_items.iter().take(6).map(|(u_i, mh_i)| {
                    let (nl, _) = extract_netloc_and_host(u_i);
                    format!("{}: {}", if nl.is_empty() { u_i.as_str() } else { nl.as_str() }, mh_i.join(", "))
                }).collect();
                (
                    format!("Missing HTTP Security Hardening Headers ({} Service Profiles)", missing_items.len()),
                    parts.join(" | "),
                )
            };
            findings.push(make_finding_json(
                "DEADHAND-Web", &mh_title, "Security Misconfiguration", "Low", 3.1,
                "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N", "CWE-693",
                "A05:2021 - Security Misconfiguration", first_u, &mh_ev,
                "Veb-server javobida himoya headerlari (CSP, HSTS, XFO, XCTO) sozlanmagan.",
                "Nginx/Apache yoki ilova darajasida HSTS, CSP, X-Frame-Options: DENY va X-Content-Type-Options: nosniff qo'shing.",
                QOD_HEADER,
            ));
        }
    }
    if !tls_rows.is_empty() {
        audit_tls_mode_rows(&tls_rows, &mut findings);
    }

    format!(
        "{{\"findings\":[{}],\"jwt_cookies\":[{}]}}",
        findings.join(","),
        jwt_cookies.join(",")
    )
}

fn audit_tls_mode_rows(rows: &[HttpSvcRow], findings: &mut Vec<String>) {
    let mut seen_tls: HashSet<String> = HashSet::new();
    for svc in rows {
        let (_, host_k) = extract_netloc_and_host(&svc.url);
        let host_lbl = if host_k.is_empty() { svc.url.to_ascii_lowercase() } else { host_k };
        let tls = parse_flat_json_map(&svc.tls_json);
        let raw_hdrs = parse_flat_json_map(&svc.hdr_json);
        let mut hdrs: HashMap<String, String> = HashMap::new();
        for (k, v) in raw_hdrs {
            hdrs.insert(k.to_ascii_lowercase(), v);
        }
        let proto_ver = tls
            .get("protocol")
            .or_else(|| tls.get("version"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let cipher_s = tls.get("cipher").map(|s| s.trim().to_string()).unwrap_or_default();
        let proto_up = proto_ver.to_ascii_uppercase();
        if matches!(proto_up.as_str(), "SSLV2" | "SSLV3" | "TLSV1" | "TLSV1.0" | "TLSV1.1")
            && seen_tls.insert(host_lbl.clone())
        {
            findings.push(make_finding_json(
                "DEADHAND-Protocol",
                &format!("[CONFIRMED] Deprecated TLS Protocol Negotiated ({})", proto_ver),
                "Cryptographic Failure", "Medium", 6.5,
                "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N", "CWE-326",
                "A02:2021 - Cryptographic Failures", &svc.url,
                &format!("Negotiated TLS Version: {}", proto_ver),
                "Server eskirgan TLSv1.0/TLSv1.1 yoki SSL protokolini qo'llab-quvvatlamoqda.",
                "Faqat TLSv1.2 va TLSv1.3 protokollarini qoldiring (`ssl_protocols TLSv1.2 TLSv1.3;`).",
                QOD_PROTO,
            ));
        }
        let cip_up = cipher_s.to_ascii_uppercase();
        if !cipher_s.is_empty()
            && ["RC4", "3DES", "DES-CBC3", "NULL", "EXPORT"].iter().any(|w| cip_up.contains(w))
            && seen_tls.insert(format!("cip:{}", host_lbl))
        {
            findings.push(make_finding_json(
                "DEADHAND-Protocol",
                &format!("[CONFIRMED] Weak TLS Cipher Suite Negotiated ({})", cipher_s),
                "Cryptographic Failure", "Medium", 5.9,
                "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", "CWE-327",
                "A02:2021 - Cryptographic Failures", &svc.url,
                &format!("Negotiated Cipher: {} ({})", cipher_s, proto_ver),
                "TLS seansida kriptografik jihatdan eskirgan RC4/3DES/NULL shifr oilasi tanlandi.",
                "Serverda faqat AEAD (AES-GCM, ChaCha20-Poly1305) shifrlar to'plamini qoldiring.",
                QOD_PROTO,
            ));
        }

        let acao = hdrs.get("access-control-allow-origin").cloned().unwrap_or_default();
        let vary = hdrs.get("vary").cloned().unwrap_or_default();
        let cc_low = hdrs.get("cache-control").map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        let cs_low = hdrs
            .get("cf-cache-status")
            .or_else(|| hdrs.get("x-cache"))
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        let is_uncached = ["no-store", "no-cache", "private"].iter().any(|k| cc_low.contains(k))
            || ["dynamic", "bypass"].iter().any(|k| cs_low.contains(k));
        if !acao.is_empty()
            && acao != "*"
            && !is_uncached
            && !vary.to_ascii_lowercase().contains("origin")
            && seen_tls.insert(format!("vary_cors:{}", host_lbl))
        {
            let vary_ev = if vary.is_empty() { "(missing)" } else { vary.as_str() };
            findings.push(make_finding_json(
                "DEADHAND-Protocol",
                "Dynamic CORS Header Without 'Vary: Origin' Cache Isolation",
                "Cache & CORS Misconfiguration", "Medium", 5.3,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N", "CWE-525",
                "A05:2021 - Security Misconfiguration", &svc.url,
                &format!("Access-Control-Allow-Origin: {} | Vary: {}", acao, vary_ev),
                "Dinamik ACAO sarlavhasi qaytarilganda 'Vary: Origin' ko'rsatilmagan — kesh noto'g'ri Origin javobini saqlab qolishi mumkin.",
                "Dinamik CORS javoblariga har doim 'Vary: Origin' sarlavhasini qo'shing.",
                QOD_HEADER,
            ));
        }
        let pna = hdrs.get("access-control-allow-private-network").cloned().unwrap_or_default().to_ascii_lowercase();
        if pna == "true" && (acao == "*" || acao == "null") && seen_tls.insert(format!("pna:{}", host_lbl)) {
            findings.push(make_finding_json(
                "DEADHAND-Origin",
                &format!("Permissive Private Network Access CORS Header ({})", host_lbl),
                "CORS / Private Network Exposure", "High", 7.1,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "CWE-942",
                "A05:2021 - Security Misconfiguration", &svc.url,
                &format!("Access-Control-Allow-Private-Network: true with ACAO: {}", acao),
                "Tashqi veb-sahifalarga foydalanuvchi brauzeri orqali lokal/ichki tarmoq resursiga murojaat qilishga ruxsat berilgan.",
                "`Access-Control-Allow-Private-Network` sarlavhasini faqat aniq ichki korporativ Origin bilan cheklang.",
                QOD_HEADER,
            ));
        }
        let xfo = hdrs.get("x-frame-options").cloned().unwrap_or_default().to_ascii_uppercase();
        if xfo.contains("ALLOWALL") && seen_tls.insert(format!("xfo:{}", host_lbl)) {
            findings.push(make_finding_json(
                "DEADHAND-Web",
                &format!("Explicitly Disabled Clickjacking Protection (X-Frame-Options: ALLOWALL on {})", host_lbl),
                "UI Redressing / Clickjacking", "Medium", 4.7,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N", "CWE-1021",
                "A05:2021 - Security Misconfiguration", &svc.url,
                &format!("X-Frame-Options: {}", xfo),
                "Ilova `X-Frame-Options: ALLOWALL` orqali har qanday uchinchi tomon iframe ichida ochilishga ochiq ruxsat bermoqda.",
                "`X-Frame-Options: SAMEORIGIN` yoki `CSP: frame-ancestors 'self'` o'rnating.",
                QOD_HEADER,
            ));
        }
        let not_after = tls
            .get("notAfter")
            .or_else(|| tls.get("not_after"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        if !not_after.is_empty() && !seen_tls.contains(&format!("exp:{}", host_lbl)) {
            if let Some(exp_epoch) = parse_asn1_gmt_epoch(&not_after) {
                let days_rem = exp_epoch.saturating_sub(svc.now_epoch).div_euclid(86400);
                if days_rem < 0 {
                    seen_tls.insert(format!("exp:{}", host_lbl));
                    findings.push(make_finding_json(
                        "DEADHAND-Protocol",
                        &format!("[CONFIRMED] Expired X.509 TLS Certificate ({})", host_lbl),
                        "Cryptographic / Certificate Misconfiguration", "Medium", 5.3,
                        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N", "CWE-298",
                        "A02:2021 - Cryptographic Failures", &svc.url,
                        &format!("Certificate notAfter: {} (expired {} days ago)", not_after, days_rem.saturating_neg()),
                        "Xizmatning X.509 TLS sertifikati amal qilish muddati tugagan.",
                        "ACME/Certbot avtomatik yangilash xizmatini sozlang va sertifikatni yangilang.",
                        QOD_PROTO,
                    ));
                }
            }
        }
    }
}

fn trunc_chars(s: &str, max_c: usize) -> String {
    s.chars().take(max_c).collect()
}

fn fmt_host_port_rs(h: &str, port: i32) -> String {
    let clean = h.trim().trim_matches(|c| c == '[' || c == ']');
    if clean.contains(':') {
        format!("[{}]:{}", clean, port)
    } else {
        format!("{}:{}", clean, port)
    }
}

struct PortInputRow {
    raw_h: String,
    pt_ip: String,
    pnum: i32,
    proto: String,
    svc: String,
    b_full: String,
}

pub fn audit_open_ports_posture_tsv_json(tsv: &str) -> String {
    let mut doms: Vec<(String, String, String)> = Vec::new();
    let mut socket_nvt_hp: HashSet<(String, i32)> = HashSet::new();
    let mut ports: Vec<PortInputRow> = Vec::new();

    for line in tsv.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('\t').collect();
        match cols[0] {
            "DOM" if cols.len() >= 4 => {
                let d = cols[1].trim().to_ascii_lowercase();
                let ip = cols[2].trim().to_string();
                let cdn = b64u_dec(cols[3]);
                if !d.is_empty() && !ip.is_empty() {
                    doms.push((d, ip, cdn));
                }
            }
            "SNVT" if cols.len() >= 3 => {
                let h = cols[1].trim().trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
                let p = cols[2].trim().parse::<i32>().unwrap_or(0);
                if !h.is_empty() && p > 0 {
                    socket_nvt_hp.insert((h, p));
                }
            }
            "PORT" if cols.len() >= 8 => {
                let pnum = cols[3].trim().parse::<i32>().unwrap_or(0);
                let raw_h = cols[1].trim().trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
                if raw_h.is_empty() || pnum <= 0 {
                    continue;
                }
                let svc_s = b64u_dec(cols[5]);
                let ver_s = b64u_dec(cols[6]);
                let ban_s = b64u_dec(cols[7]);
                let mut parts: Vec<&str> = Vec::new();
                if !svc_s.is_empty() { parts.push(&svc_s); }
                if !ver_s.is_empty() { parts.push(&ver_s); }
                if !ban_s.is_empty() { parts.push(&ban_s); }
                ports.push(PortInputRow {
                    raw_h,
                    pt_ip: cols[2].trim().to_string(),
                    pnum,
                    proto: cols[4].trim().to_ascii_lowercase(),
                    svc: svc_s.trim().to_ascii_lowercase(),
                    b_full: parts.join(" ").trim().to_string(),
                });
            }
            _ => {}
        }
    }

    doms.sort_by(|a, b| {
        let wa = if a.0.starts_with("www.") { 1u8 } else { 0u8 };
        let wb = if b.0.starts_with("www.") { 1u8 } else { 0u8 };
        (wa, a.0.len(), &a.0).cmp(&(wb, b.0.len(), &b.0))
    });
    let mut any_dom_ip: HashMap<String, String> = HashMap::new();
    let mut non_cdn_dom_ip: HashMap<String, String> = HashMap::new();
    let mut ip_to_primary_dom: HashMap<String, String> = HashMap::new();
    for (dom, dip, cdn) in doms {
        any_dom_ip.insert(dom.clone(), dip.clone());
        ip_to_primary_dom.entry(dip.clone()).or_insert_with(|| dom.clone());
        if cdn.trim().is_empty() {
            non_cdn_dom_ip.insert(dom, dip);
        }
    }
    let mut port_hosts_sorted: Vec<(&str, &str)> = ports
        .iter()
        .filter(|p| !p.pt_ip.is_empty() && !p.raw_h.is_empty() && p.raw_h != p.pt_ip)
        .map(|p| (p.raw_h.as_str(), p.pt_ip.as_str()))
        .collect();
    port_hosts_sorted.sort_by(|a, b| {
        let wa = if a.0.starts_with("www.") { 1u8 } else { 0u8 };
        let wb = if b.0.starts_with("www.") { 1u8 } else { 0u8 };
        (wa, a.0.len(), a.0).cmp(&(wb, b.0.len(), b.0))
    });
    for (rh, pip) in port_hosts_sorted {
        ip_to_primary_dom.entry(pip.to_string()).or_insert_with(|| rh.to_string());
    }

    let mut findings: Vec<String> = Vec::new();
    let mut seen_checks: HashSet<(String, String, i32, String)> = HashSet::new();
    let mut seen_ssh_disp: HashSet<(String, i32, String)> = HashSet::new();
    let mut ssh_items: Vec<(String, i32, String, String)> = Vec::new();
    let mut weak_ssh_items: Vec<(String, i32, String)> = Vec::new();
    let mut cleartext_order: Vec<String> = Vec::new();
    let mut cleartext_by_proto: HashMap<String, Vec<(String, i32, String, String)>> = HashMap::new();
    let mut seen_cleartext_disp: HashSet<(String, String, i32)> = HashSet::new();
    let mut smb_weak_keys: HashSet<String> = HashSet::new();
    for pt_pre in &ports {
        let is_smb_pre = matches!(pt_pre.pnum, 137 | 139 | 445)
            || matches!(pt_pre.svc.as_str(), "smb" | "microsoft-ds" | "netbios-ssn" | "cifs");
        if is_smb_pre {
            let b_pre = pt_pre.b_full.to_ascii_lowercase();
            let weak_smb_pre = ["signing:false", "message signing enabled but not required", "smbv1", "nt lm 0.12"];
            if weak_smb_pre.iter().any(|sk| b_pre.contains(sk)) {
                let r_ip = non_cdn_dom_ip
                    .get(&pt_pre.raw_h)
                    .cloned()
                    .or_else(|| any_dom_ip.get(&pt_pre.raw_h).cloned())
                    .or_else(|| if !pt_pre.pt_ip.is_empty() { Some(pt_pre.pt_ip.clone()) } else { None })
                    .unwrap_or_default();
                let d_h = if !r_ip.is_empty() {
                    ip_to_primary_dom.get(&r_ip).cloned().unwrap_or_else(|| pt_pre.raw_h.clone())
                } else {
                    ip_to_primary_dom.get(&pt_pre.raw_h).cloned().unwrap_or_else(|| pt_pre.raw_h.clone())
                };
                smb_weak_keys.insert(if !r_ip.is_empty() { r_ip } else { d_h.to_ascii_lowercase() });
            }
        }
    }

    for pt in &ports {
        let resolved_ip = non_cdn_dom_ip
            .get(&pt.raw_h)
            .cloned()
            .filter(|s| !s.is_empty())
            .or_else(|| any_dom_ip.get(&pt.raw_h).cloned().filter(|s| !s.is_empty()))
            .or_else(|| if !pt.pt_ip.is_empty() { Some(pt.pt_ip.clone()) } else { None })
            .unwrap_or_default();
        let disp_host = if !resolved_ip.is_empty() {
            ip_to_primary_dom.get(&resolved_ip).cloned().unwrap_or_else(|| pt.raw_h.clone())
        } else {
            ip_to_primary_dom.get(&pt.raw_h).cloned().unwrap_or_else(|| pt.raw_h.clone())
        };
        let dedup_k = if !resolved_ip.is_empty() {
            resolved_ip.clone()
        } else {
            disp_host.to_ascii_lowercase()
        };
        let b_low = pt.b_full.to_ascii_lowercase();
        let pnum = pt.pnum;
        let proto = if pt.proto.is_empty() { "tcp" } else { pt.proto.as_str() };

        let svc_low = pt.svc.as_str();
        if proto == "udp" && (pnum == 161 || svc_low == "snmp") {
            if socket_nvt_hp.contains(&(disp_host.clone(), pnum)) || socket_nvt_hp.contains(&(pt.raw_h.clone(), pnum)) {
                continue;
            }
            if seen_checks.insert((dedup_k.clone(), proto.to_string(), pnum, "udp_snmp".to_string())) {
                let hp_udp = format!("{}/udp", fmt_host_port_rs(&disp_host, pnum));
                findings.push(make_finding_json(
                    "DEADHAND-Socket-NVT",
                    &format!("Exposed UDP SNMP Management Service ({})", hp_udp),
                    "Network Exposure", "High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                    "CWE-284", "A05:2021 - Security Misconfiguration", &hp_udp,
                    &format!("Port {}/udp open | Info: {}", pnum, trunc_chars(&pt.b_full, 160)),
                    "UDP 161 (SNMP) monitoring xizmati tashqi tarmoq uchun ochiq qoldirilgan.",
                    "SNMP portini tashqi interfeysdan Firewall orqali yoping va SNMPv3 autentifikatsiyasiga o'ting.",
                    QOD_PROTO,
                ));
            }
            continue;
        }

        let is_ssh_svc = pnum == 22
            || pnum == 1022
            || svc_low == "ssh"
            || svc_low.starts_with("ssh/")
            || b_low.starts_with("ssh-2.0-")
            || b_low.starts_with("ssh-1.");
        if is_ssh_svc {
            if seen_checks.insert((dedup_k.clone(), proto.to_string(), pnum, "ssh_exposed".to_string()))
                && seen_ssh_disp.insert((disp_host.to_ascii_lowercase(), pnum, proto.to_string()))
            {
                ssh_items.push((disp_host.clone(), pnum, proto.to_string(), trunc_chars(&pt.b_full, 120)));
            }
            let has_ssh_snvt = socket_nvt_hp.contains(&(disp_host.clone(), pnum))
                || socket_nvt_hp.contains(&(pt.raw_h.clone(), pnum))
                || socket_nvt_hp.contains(&(dedup_k.to_ascii_lowercase(), pnum));
            let weak_ssh = [
                "ssh-1.99", "ssh-1.5", "arcfour", "diffie-hellman-group1-sha1",
                "diffie-hellman-group14-sha1", "ssh-dss", "3des-cbc", "hmac-md5",
            ];
            if !has_ssh_snvt
                && weak_ssh.iter().any(|wk| b_low.contains(wk))
                && seen_checks.insert((dedup_k.clone(), proto.to_string(), pnum, "ssh_weak_algo".to_string()))
            {
                weak_ssh_items.push((disp_host.clone(), pnum, trunc_chars(&pt.b_full, 160)));
            }
            continue;
        }

        let ds_opt = match svc_low {
            "mysql" | "mariadb" => Some("MySQL"),
            "postgresql" | "postgres" | "pgsql" => Some("PostgreSQL"),
            "redis" | "rediss" | "redis-tls" => Some("Redis"),
            "memcached" | "memcache" => Some("Memcached"),
            "mongodb" | "mongod" | "mongos" => Some("MongoDB"),
            "elasticsearch" | "opensearch" => Some("Elasticsearch"),
            _ => match pnum {
                3306 => Some("MySQL"),
                5432 => Some("PostgreSQL"),
                6379 | 6380 => Some("Redis"),
                11211 => Some("Memcached"),
                27017 => Some("MongoDB"),
                9200 => Some("Elasticsearch"),
                _ => None,
            },
        };
        if let Some(ds_name) = ds_opt {
            if socket_nvt_hp.contains(&(disp_host.clone(), pnum)) || socket_nvt_hp.contains(&(pt.raw_h.clone(), pnum)) {
                continue;
            }
            let unauth_markers = [
                "redis_version:", "+pong", "\"cluster_name\"", "stat pid",
                "mongodb server information", "authentication: disabled", "pg authcode=0",
            ];
            if unauth_markers.iter().any(|um| b_low.contains(um)) {
                if seen_checks.insert((dedup_k.clone(), proto.to_string(), pnum, "ds_unauth".to_string())) {
                    let hp_ds = fmt_host_port_rs(&disp_host, pnum);
                    findings.push(make_finding_json(
                        "DEADHAND-Socket-NVT",
                        &format!("[CONFIRMED] Unauthenticated Backend Data Store Access ({} on {})", ds_name, hp_ds),
                        "Database / Cache Exposure", "Critical", 9.4, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                        "CWE-306", "A05:2021 - Security Misconfiguration", &hp_ds,
                        &format!("Port {}/{} ({}) unauthenticated metadata: {}", pnum, proto, ds_name, trunc_chars(&pt.b_full, 160)),
                        &format!("{} ma'lumotlar ombori autentifikatsiyasiz tizim ma'lumotlarini qaytarmoqda.", ds_name),
                        &format!("{} xizmatida kuchli parol/ACL yoqing va portni faqat `127.0.0.1` / ichki VPC ga bog'lang.", ds_name),
                        QOD_ACTIVE,
                    ));
                }
            } else if seen_checks.insert((dedup_k.clone(), proto.to_string(), pnum, "ds_exposed".to_string())) {
                let hp_ds = fmt_host_port_rs(&disp_host, pnum);
                findings.push(make_finding_json(
                    "DEADHAND-Socket-NVT",
                    &format!("Exposed Backend Data Store Port ({} on {})", ds_name, hp_ds),
                    "Database / Cache Exposure", "High", 8.2, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                    "CWE-284", "A05:2021 - Security Misconfiguration", &hp_ds,
                    &format!("Port {}/{} ({}) open | Banner: {}", pnum, proto, ds_name, trunc_chars(&pt.b_full, 160)),
                    &format!("{} ma'lumotlar ombori porti tashqi tarmoq interfeysida ochiq qoldirilgan.", ds_name),
                    &format!("{} xizmatini `127.0.0.1` / ichki VPC ga bog'lang, kuchli autentifikatsiya va TLS yoqing.", ds_name),
                    QOD_PROTO,
                ));
            }
            continue;
        }

        let is_smb_svc = matches!(pnum, 137 | 139 | 445)
            || matches!(svc_low, "smb" | "microsoft-ds" | "netbios-ssn" | "cifs");
        let has_smb_snvt = [137, 139, 445, pnum].iter().any(|sp| {
            socket_nvt_hp.contains(&(disp_host.clone(), *sp))
                || socket_nvt_hp.contains(&(pt.raw_h.clone(), *sp))
                || socket_nvt_hp.contains(&(dedup_k.to_ascii_lowercase(), *sp))
        });
        if is_smb_svc && has_smb_snvt {
            continue;
        }

        let legacy_proto = match svc_low {
            "ftp" => Some("FTP"),
            "telnet" => Some("Telnet"),
            "rsync" | "rsyncd" => Some("Rsync"),
            _ => match pnum {
                21 => Some("FTP"),
                23 => Some("Telnet"),
                873 => Some("Rsync"),
                _ => None,
            },
        };
        if let Some(pr_name) = legacy_proto {
            if pr_name == "FTP"
                && (b_low.contains("anonymous ftp login allowed")
                    || (b_low.contains("ftp-anon") && b_low.contains("allowed"))
                    || b_low.contains("230 anonymous"))
                && seen_checks.insert((dedup_k.clone(), proto.to_string(), pnum, "ftp_anon".to_string()))
            {
                let hp_ftp = fmt_host_port_rs(&disp_host, pnum);
                findings.push(make_finding_json(
                    "DEADHAND-Socket-NVT",
                    &format!("[CONFIRMED] Anonymous FTP Access Enabled ({})", hp_ftp),
                    "Authentication Bypass", "High", 8.2, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                    "CWE-287", "A07:2021 - Identification and Authentication Failures", &hp_ftp,
                    &format!("FTP Banner / NSE: {}", trunc_chars(&pt.b_full, 160)),
                    "FTP serverda parolsiz anonim kirish (Anonymous Login) yoqib qo'yilgan.",
                    "FTP konfiguratsiyasida `anonymous_enable=NO` o'rnating va SFTP ga o'ting.",
                    QOD_ACTIVE,
                ));
            }
            if seen_checks.insert((dedup_k.clone(), proto.to_string(), pnum, "cleartext_legacy".to_string()))
                && seen_cleartext_disp.insert((pr_name.to_string(), disp_host.to_ascii_lowercase(), pnum))
            {
                if !cleartext_by_proto.contains_key(pr_name) {
                    cleartext_order.push(pr_name.to_string());
                }
                cleartext_by_proto
                    .entry(pr_name.to_string())
                    .or_default()
                    .push((disp_host.clone(), pnum, proto.to_string(), trunc_chars(&pt.b_full, 140)));
            }
        } else if matches!(pnum, 25 | 465 | 587) || matches!(svc_low, "smtp" | "esmtp" | "smtps" | "submission") {
            let is_smtps = pnum == 465 || svc_low == "smtps";
            if !is_smtps
                && (b_low.contains("open relay") || (b_low.contains("vrfy") && b_low.contains("250 ")))
                && seen_checks.insert((dedup_k.clone(), proto.to_string(), pnum, "smtp_relay_vrfy".to_string()))
            {
                let hp_sm = fmt_host_port_rs(&disp_host, pnum);
                findings.push(make_finding_json(
                    "DEADHAND-Socket-NVT",
                    &format!("[CONFIRMED] Permissive SMTP VRFY / Relay Configuration ({})", hp_sm),
                    "SMTP Misconfiguration", "High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N",
                    "CWE-200", "A05:2021 - Security Misconfiguration", &hp_sm,
                    &format!("SMTP Info: {}", trunc_chars(&pt.b_full, 160)),
                    "Pochta serverida VRFY foydalanuvchi tekshiruvi yoki ochiq relay konfiguratsiyasi aniqlandi.",
                    "Postfix/Exim da `disable_vrfy_command = yes` va qat'iy `mynetworks` cheklovini o'rnating.",
                    QOD_PROTO,
                ));
            }
            if !is_smtps
                && (b_low.contains("auth plain") || b_low.contains("auth login"))
                && !b_low.contains("starttls")
                && seen_checks.insert((dedup_k.clone(), proto.to_string(), pnum, "smtp_no_starttls".to_string()))
            {
                let hp_sm = fmt_host_port_rs(&disp_host, pnum);
                findings.push(make_finding_json(
                    "DEADHAND-Socket-NVT",
                    &format!("[CONFIRMED] SMTP Cleartext Auth Advertised Without STARTTLS ({})", hp_sm),
                    "Cleartext Transmission", "Medium", 6.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                    "CWE-319", "A02:2021 - Cryptographic Failures", &hp_sm,
                    &format!("SMTP Capabilities: {}", trunc_chars(&pt.b_full, 160)),
                    "SMTP serveri STARTTLS shifrlashsiz ochiq matnda AUTH PLAIN/LOGIN e'lon qilmoqda.",
                    "`smtpd_tls_auth_only = yes` sozlamasini yoqing.",
                    QOD_PROTO,
                ));
            }
        } else if pnum == 53
            && (b_low.contains("axfr") || b_low.contains("recursion enabled") || b_low.contains("open resolver"))
            && seen_checks.insert((dedup_k.clone(), proto.to_string(), pnum, "dns_posture".to_string()))
        {
            let hp_dns = format!("{}/{}", fmt_host_port_rs(&disp_host, 53), proto);
            findings.push(make_finding_json(
                "DEADHAND-Socket-NVT",
                &format!("[CONFIRMED] Permissive DNS Zone Transfer / Open Recursion ({})", hp_dns),
                "DNS Misconfiguration", "High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                "CWE-200", "A05:2021 - Security Misconfiguration", &hp_dns,
                &format!("DNS Service Info: {}", trunc_chars(&pt.b_full, 160)),
                "DNS xizmatida ochiq rekursiya yoki ruxsatsiz zona uzatish (AXFR) belgisi aniqlandi.",
                "`allow-recursion` va `allow-transfer` ro'yxatlarini faqat ichki/ikkilamchi serverlar bilan cheklang.",
                QOD_PROTO,
            ));
        } else if is_smb_svc
            || matches!(pnum, 3389 | 5900)
            || matches!(svc_low, "rdp" | "ms-wbt-server" | "vnc" | "rfb")
        {
            let is_smb_port = is_smb_svc;
            let is_std_smb = matches!(pnum, 137 | 139 | 445);
            let exp_port = if is_std_smb { 445 } else { pnum };
            let disp_port = if is_std_smb && pnum == 137 { 137 } else if is_std_smb { 445 } else { pnum };
            if !(is_smb_port && smb_weak_keys.contains(&dedup_k))
                && seen_checks.insert((dedup_k.clone(), proto.to_string(), exp_port, "mgmt_smb_exposed".to_string()))
            {
                let hp_mg = fmt_host_port_rs(&disp_host, disp_port);
                findings.push(make_finding_json(
                    "DEADHAND-Socket-NVT",
                    &format!("Exposed Critical Management / SMB Port ({})", hp_mg),
                    "Network Exposure", "High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                    "CWE-284", "A05:2021 - Security Misconfiguration", &hp_mg,
                    &format!("Port {}/{} open | Service: {}", pnum, proto, trunc_chars(&pt.b_full, 160)),
                    "SMB/RDP/VNC boshqaruv porti tashqi internet uchun ochiq qoldirilgan.",
                    "Ushbu portni tashqi interfeysdan Firewall orqali yoping (faqat VPN orqali ruxsat bering).",
                    QOD_HEADER,
                ));
            }
            let weak_smb = [
                "signing:false", "message signing enabled but not required", "smbv1", "nt lm 0.12",
            ];
            if is_smb_port
                && weak_smb.iter().any(|sk| b_low.contains(sk))
                && seen_checks.insert((dedup_k.clone(), "tcp".to_string(), exp_port, "smb_signing_weak".to_string()))
            {
                let ip_p = if !resolved_ip.is_empty() { format!("IP: {} | ", resolved_ip) } else { String::new() };
                let hp_smb = fmt_host_port_rs(&disp_host, disp_port);
                findings.push(make_finding_json(
                    "DEADHAND-Socket-NVT",
                    &format!("[CONFIRMED] SMB Signing Not Required / Legacy SMBv1 ({})", hp_smb),
                    "Network Protocol Misconfiguration", "Medium", 6.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                    "CWE-300", "A05:2021 - Security Misconfiguration", &hp_smb,
                    &format!("{}SMB Protocol Info (Port {}): {}", ip_p, pnum, trunc_chars(&pt.b_full, 160)),
                    "SMB xizmatida raqamli imzo (Signing) majburiy emas yoki eskirgan SMBv1 yoqilgan.",
                    "`server signing = mandatory` o'rnating va SMBv1 protokolini o'chiring.",
                    QOD_PROTO,
                ));
            }
        }
    }

    if weak_ssh_items.len() == 1 {
        let (dh, pn, bf) = &weak_ssh_items[0];
        let hp_w = fmt_host_port_rs(dh, *pn);
        findings.push(make_finding_json(
            "DEADHAND-Socket-NVT",
            &format!("[CONFIRMED] Weak / Legacy SSH Protocol or Algorithm ({})", hp_w),
            "Cryptographic Failure", "Medium", 5.9, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "CWE-327", "A02:2021 - Cryptographic Failures", &hp_w,
            &format!("SSH Banner / Negotiated Info: {}", bf),
            "SSH xizmatida eskirgan protokol yoki zaif shifrlash algoritmi yoqilgan.",
            "sshd_config ichida zamonaviy Curve25519 KEX va ChaCha20-Poly1305 / AES-GCM shifrlarini qoldiring.",
            QOD_PROTO,
        ));
    } else if weak_ssh_items.len() > 1 {
        weak_ssh_items.sort_by(|a, b| (&a.0, a.1).cmp(&(&b.0, b.1)));
        let (dh0, pn0, bf0) = &weak_ssh_items[0];
        let hosts_w: Vec<String> = weak_ssh_items.iter().take(10).map(|(dh, pn, _)| fmt_host_port_rs(dh, *pn)).collect();
        let asset_w = format!("{} (+{} hosts)", fmt_host_port_rs(dh0, *pn0), weak_ssh_items.len() - 1);
        findings.push(make_finding_json(
            "DEADHAND-Socket-NVT",
            &format!("[CONFIRMED] Weak / Legacy SSH Protocol or Algorithm (Across {} Hosts)", weak_ssh_items.len()),
            "Cryptographic Failure", "Medium", 5.9, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "CWE-327", "A02:2021 - Cryptographic Failures", &asset_w,
            &format!("Affected SSH Hosts ({}): {} | Sample Info: {}", weak_ssh_items.len(), hosts_w.join(", "), bf0),
            "Bir nechta serverlarda SSH eskirgan protokol yoki zaif shifrlash algoritmi yoqilgan.",
            "sshd_config ichida zamonaviy Curve25519 KEX va ChaCha20-Poly1305 / AES-GCM shifrlarini qoldiring.",
            QOD_PROTO,
        ));
    }

    ssh_items.sort_by(|a, b| (&a.0, a.1).cmp(&(&b.0, b.1)));
    if ssh_items.len() == 1 {
        let (dh, pn, pr, bf) = &ssh_items[0];
        let hp_s = fmt_host_port_rs(dh, *pn);
        findings.push(make_finding_json(
            "DEADHAND-Socket-NVT",
            &format!("Publicly Exposed SSH Service ({})", hp_s),
            "Network Exposure", "Low", 3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
            "CWE-284", "A05:2021 - Security Misconfiguration", &hp_s,
            &format!("Port {}/{} open | Service: {}", pn, pr, bf),
            "SSH boshqaruv porti tashqi internet uchun ochiq qoldirilgan.",
            "SSH portini faqat VPN yoki Firewall allowlist uchun oching va PasswordAuthentication ni o'chiring.",
            QOD_HEADER,
        ));
    } else if ssh_items.len() > 1 {
        let (dh0, pn0, _, bf0) = &ssh_items[0];
        let hosts_s: Vec<String> = ssh_items.iter().take(10).map(|(dh, pn, _, _)| fmt_host_port_rs(dh, *pn)).collect();
        let hp_s0 = fmt_host_port_rs(dh0, *pn0);
        findings.push(make_finding_json(
            "DEADHAND-Socket-NVT",
            &format!("Publicly Exposed SSH Service ({} Cluster Hosts)", ssh_items.len()),
            "Network Exposure", "Low", 3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
            "CWE-284", "A05:2021 - Security Misconfiguration", &hp_s0,
            &format!("Exposed SSH Hosts ({}): {} | Sample: {}", ssh_items.len(), hosts_s.join(", "), bf0),
            "Bir nechta serverlarda SSH boshqaruv porti tashqi internet uchun ochiq qoldirilgan.",
            "SSH portini faqat VPN yoki Bastion Firewall allowlist uchun oching va PasswordAuthentication ni o'chiring.",
            QOD_HEADER,
        ));
    }

    for pr_name in cleartext_order {
        if let Some(c_items) = cleartext_by_proto.get_mut(&pr_name) {
            if c_items.is_empty() {
                continue;
            }
            c_items.sort_by(|a, b| (&a.0, a.1).cmp(&(&b.0, b.1)));
            let (dh0, pn0, pr0, bf0) = &c_items[0];
            let hp_c0 = fmt_host_port_rs(dh0, *pn0);
            let (c_title, c_ev) = if c_items.len() == 1 {
                (
                    format!("Cleartext Legacy Service Exposed ({} on {})", pr_name, hp_c0),
                    format!("Port {}/{} ({}) open | Banner: {}", pn0, pr0, pr_name, bf0),
                )
            } else {
                let hosts_s: Vec<String> = c_items.iter().take(10).map(|(dh, pn, _, _)| fmt_host_port_rs(dh, *pn)).collect();
                (
                    format!("Cleartext Legacy Service Exposed ({} Across {} Hosts)", pr_name, c_items.len()),
                    format!("Affected Hosts ({}): {} | Sample Banner: {}", c_items.len(), hosts_s.join(", "), bf0),
                )
            };
            let (c_sev, c_cvss, c_vec, c_qod) = if pr_name == "FTP" {
                ("Medium", 5.3, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", QOD_HEADER)
            } else {
                ("High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", QOD_PROTO)
            };
            findings.push(make_finding_json(
                "DEADHAND-Socket-NVT", &c_title,
                "Cleartext Transmission / Network Exposure", c_sev, c_cvss,
                c_vec, "CWE-319",
                "A02:2021 - Cryptographic Failures", &hp_c0,
                &c_ev,
                &format!("Shifrlanmagan {} protokoli tashqi tarmoq uchun ochiq qoldirilgan.", pr_name),
                &format!("{} o'rniga SFTP/SSH ishlating va portni tashqi interfeysdan Firewall orqali yoping.", pr_name),
                c_qod,
            ));
        }
    }

    format!("[{}]", findings.join(","))
}

fn extract_long_tokens_48(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'-' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'-') {
                i += 1;
            }
            if i - start >= 20 {
                let end = (start + 48).min(i);
                out.push(String::from_utf8_lossy(&bytes[start..end]).into_owned());
            }
        } else {
            i += 1;
        }
    }
    out
}

pub fn consolidate_js_surface_tsv_json(tsv: &str) -> String {
    let mut existing_sec: HashSet<String> = HashSet::new();
    let mut seen_fnames: HashSet<String> = HashSet::new();
    let mut sink_bundles: Vec<(String, String, Vec<String>)> = Vec::new();
    let mut secret_bundles: Vec<(String, String, Vec<String>)> = Vec::new();

    for line in tsv.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('\t').collect();
        match cols[0] {
            "EXSEC" if cols.len() >= 2 => {
                let t = cols[1].trim();
                if !t.is_empty() {
                    existing_sec.insert(t.chars().take(48).collect());
                }
            }
            "JS" if cols.len() >= 4 => {
                let js_u = b64u_dec(cols[1]);
                if js_u.is_empty() || is_vendor_js_asset(&js_u) {
                    continue;
                }
                let path_no_q = js_u.split('?').next().unwrap_or(&js_u);
                let fname = path_no_q.rsplit('/').next().filter(|s| !s.is_empty()).unwrap_or(&js_u).to_string();
                if !seen_fnames.insert(fname.clone()) {
                    continue;
                }
                let sinks = parse_json_str_list(&b64u_dec(cols[2]));
                let secrets = parse_json_str_list(&b64u_dec(cols[3]));
                if !sinks.is_empty() {
                    sink_bundles.push((fname.clone(), js_u.clone(), sinks));
                }
                if !secrets.is_empty() {
                    let novel: Vec<String> = secrets
                        .into_iter()
                        .filter(|sc| !extract_long_tokens_48(sc).iter().any(|tk| existing_sec.contains(tk)))
                        .collect();
                    if !novel.is_empty() {
                        secret_bundles.push((fname, js_u, novel));
                    }
                }
            }
            _ => {}
        }
    }

    let mut findings: Vec<String> = Vec::new();
    if sink_bundles.len() == 1 {
        let (fname, js_u, sinks) = &sink_bundles[0];
        findings.push(make_finding_json(
            "DEADHAND-SAST",
            &format!("DOM XSS Sink in {}", fname),
            "Cross-Site Scripting (DOM Review)", "Medium", 6.1,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "CWE-79", "A03:2021 - Injection",
            js_u, &format!("Topilgan xavfli DOM sinklar: {}", sinks.join(", ")),
            "JavaScript faylda ma'lumotlarni DOM ga xavfsiz tozalashsiz yozishi mumkin bo'lgan metodlar ishlatilgan.",
            "innerHTML/document.write o'rniga textContent ishlating yoki DOMPurify orqali sanitizatsiya qiling.",
            QOD_SAST,
        ));
    } else if sink_bundles.len() > 1 {
        let ev_parts: Vec<String> = sink_bundles.iter().take(10).map(|(fn_s, _, sk)| {
            let sk_top: Vec<&str> = sk.iter().take(4).map(|x| x.as_str()).collect();
            format!("{} ({})", fn_s, sk_top.join(", "))
        }).collect();
        findings.push(make_finding_json(
            "DEADHAND-SAST",
            &format!("DOM XSS Sinks Identified Across {} JS Bundles", sink_bundles.len()),
            "Cross-Site Scripting (DOM Review)", "Medium", 6.1,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "CWE-79", "A03:2021 - Injection",
            &sink_bundles[0].1,
            &format!("Topilgan JS paketlar ({}): {}", sink_bundles.len(), ev_parts.join(" | ")),
            "Bir nechta JavaScript paketlarda ma'lumotlarni DOM ga xavfsiz tozalashsiz yozishi mumkin bo'lgan metodlar aniqlandi.",
            "innerHTML/document.write/dangerouslySetInnerHTML o'rniga textContent ishlating yoki DOMPurify orqali sanitizatsiya qiling.",
            QOD_SAST,
        ));
    }

    if secret_bundles.len() == 1 {
        let (fname, js_u, secrets) = &secret_bundles[0];
        let sc_top: Vec<&str> = secrets.iter().take(5).map(|x| x.as_str()).collect();
        findings.push(make_finding_json(
            "DEADHAND-SAST",
            &format!("Sensitive Config / API Key Pattern in {}", fname),
            "Sensitive Data Exposure in JS", "Medium", 5.8,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N", "CWE-312", "A02:2021 - Cryptographic Failures",
            js_u, &format!("Topilgan kalit/konfiguratsiya satrlari: {}", sc_top.join(", ")),
            "Mijozga yuklanadigan JS bundle ichida API baseURL, token yoki konfiguratsiya kalitlari aniqlandi.",
            "JS bundle ichida maxfiy tokenlar yo'qligini tekshiring va ularni backend proksi orqali yashiring.",
            QOD_SAST,
        ));
    } else if secret_bundles.len() > 1 {
        let ev_parts: Vec<String> = secret_bundles.iter().take(8).map(|(fn_s, _, sc)| {
            let sc_top: Vec<&str> = sc.iter().take(3).map(|x| x.as_str()).collect();
            format!("{} ({})", fn_s, sc_top.join(", "))
        }).collect();
        findings.push(make_finding_json(
            "DEADHAND-SAST",
            &format!("Sensitive Config / API Key Patterns Across {} JS Bundles", secret_bundles.len()),
            "Sensitive Data Exposure in JS", "Medium", 5.8,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N", "CWE-312", "A02:2021 - Cryptographic Failures",
            &secret_bundles[0].1,
            &format!("Topilgan JS paketlar ({}): {}", secret_bundles.len(), ev_parts.join(" | ")),
            "Mijozga yuklanadigan bir nechta JS bundle ichida API baseURL, token yoki konfiguratsiya kalitlari aniqlandi.",
            "JS bundle ichida maxfiy tokenlar yo'qligini tekshiring va ularni backend proksi orqali yashiring.",
            QOD_SAST,
        ));
    }

    format!("[{}]", findings.join(","))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64u_enc_test(raw: &[u8]) -> String {
        const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        let mut i = 0usize;
        while i < raw.len() {
            let b0 = raw[i];
            let b1 = if i + 1 < raw.len() { raw[i + 1] } else { 0 };
            let b2 = if i + 2 < raw.len() { raw[i + 2] } else { 0 };
            out.push(TBL[(b0 >> 2) as usize] as char);
            out.push(TBL[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if i + 1 < raw.len() {
                out.push(TBL[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
            }
            if i + 2 < raw.len() {
                out.push(TBL[(b2 & 0x3f) as usize] as char);
            }
            i += 3;
        }
        out
    }

    #[test]
    fn test_k8s_pod_server_profile_normalization() {
        assert_eq!(
            normalize_server_profile_key("mw-web.eqiad.main-796cdc65f4-ck7zf"),
            "mw-web.eqiad.main"
        );
        assert_eq!(
            normalize_server_profile_key("mw-web.eqiad.main-975fdd55c-vzwj2"),
            "mw-web.eqiad.main"
        );
        assert_eq!(normalize_server_profile_key("istio-envoy"), "istio-envoy");
    }

    #[test]
    fn test_law8_csrf_cookie_exclusion_and_httponly_root_cause() {
        let cks = concat!(
            "[{\"name\":\"csrftoken\",\"httponly\":false,\"secure\":false,\"raw\":\"csrftoken=a1; Path=/\"},",
            "{\"name\":\"PHPSESSID\",\"httponly\":true,\"secure\":false,\"raw\":\"PHPSESSID=s9; Path=/; HttpOnly\"}]"
        );
        let row_ok = format!(
            "HTTP\thttps://portal.example.org\t200\t{}\t{}\t{}\t{}\t{}\t1764547200\t{}",
            b64u_enc_test(b"istio-envoy"),
            b64u_enc_test(b"{}"),
            b64u_enc_test(b"{}"),
            b64u_enc_test(cks.as_bytes()),
            b64u_enc_test(b"{}"),
            b64u_enc_test(b"Portal")
        );
        let row_403 = format!(
            "HTTP\thttps://stub.example.org\t403\t{}\t{}\t{}\t{}\t{}\t1764547200\t{}",
            b64u_enc_test(b"istio-envoy"),
            b64u_enc_test(b"{}"),
            b64u_enc_test(b"{}"),
            b64u_enc_test(b"[]"),
            b64u_enc_test(b"{}"),
            b64u_enc_test(b"")
        );
        let out = audit_http_and_tls_posture_tsv_json(&format!("{}\n{}\n", row_ok, row_403));
        assert!(!out.contains("csrftoken"));
        assert!(!out.contains("stub.example.org"));
        assert!(out.contains("Insecure Cookie Flags (PHPSESSID)"));
        assert!(out.contains("HttpOnly mavjud"));
    }

    #[test]
    fn test_vendor_js_sink_suppression() {
        let js_vendor = format!(
            "JS\t{}\t{}\t{}",
            b64u_enc_test(b"https://cdn.example.org/assets/vendor-88a1b2c3.js"),
            b64u_enc_test(b"[\"innerHTML\"]"),
            b64u_enc_test(b"[]")
        );
        let js_app = format!(
            "JS\t{}\t{}\t{}",
            b64u_enc_test(b"https://cdn.example.org/assets/checkout.js"),
            b64u_enc_test(b"[\"innerHTML\"]"),
            b64u_enc_test(b"[]")
        );
        let res = consolidate_js_surface_tsv_json(&format!("{}\n{}\n", js_vendor, js_app));
        assert!(!res.contains("vendor-88a1b2c3.js"));
        assert!(res.contains("DOM XSS Sink in checkout.js"));
    }

    #[test]
    fn test_ftp_cleartext_medium_calibration_and_ssh_cluster_grouping() {
        let ftp_row = format!(
            "PORT\tmail.example.org\t198.51.100.25\t21\ttcp\t{}\t{}\t{}",
            b64u_enc_test(b"ftp"),
            b64u_enc_test(b"vsftpd 3.0.5"),
            b64u_enc_test(b"220 Welcome")
        );
        let ssh1 = format!(
            "PORT\tnode1.example.org\t198.51.100.31\t22\ttcp\t{}\t{}\t{}",
            b64u_enc_test(b"ssh"),
            b64u_enc_test(b"OpenSSH 9.2p1"),
            b64u_enc_test(b"SSH-2.0-OpenSSH_9.2p1 Debian-2")
        );
        let ssh2 = format!(
            "PORT\tnode2.example.org\t198.51.100.32\t22\ttcp\t{}\t{}\t{}",
            b64u_enc_test(b"ssh"),
            b64u_enc_test(b"OpenSSH 9.2p1"),
            b64u_enc_test(b"SSH-2.0-OpenSSH_9.2p1 Debian-2")
        );
        let out = audit_open_ports_posture_tsv_json(&format!("{}\n{}\n{}\n", ftp_row, ssh1, ssh2));
        assert!(out.contains("Cleartext Legacy Service Exposed (FTP on mail.example.org:21)"));
        assert!(out.contains("\"cvss\":5.3"));
        assert!(out.contains("Publicly Exposed SSH Service (2 Cluster Hosts)"));
    }

    #[test]
    fn test_uncached_dynamic_vary_origin_suppression() {
        let dyn_hdrs = concat!(
            "{\"Access-Control-Allow-Origin\":\"https://app.example.org\",",
            "\"CF-Cache-Status\":\"DYNAMIC\",\"Cache-Control\":\"no-store\"}"
        );
        let row_tls = format!(
            "TLS\thttps://api.example.org\t200\t{}\t{}\t{}\t{}\t{}\t1764547200\t{}",
            b64u_enc_test(b"cloudflare"),
            b64u_enc_test(b"{}"),
            b64u_enc_test(dyn_hdrs.as_bytes()),
            b64u_enc_test(b"[]"),
            b64u_enc_test(b"{\"protocol\":\"TLSv1.3\",\"cipher\":\"TLS_AES_256_GCM_SHA384\"}"),
            b64u_enc_test(b"API")
        );
        let res = audit_http_and_tls_posture_tsv_json(&row_tls);
        assert!(!res.contains("Vary: Origin"));
    }
}


