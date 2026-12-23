// DEADHAND Native Rust Modern SPA Hydration, Next.js RSC Flight-Stream & Server-Actions Auditor (ABI=1000)
// SPDX-License-Identifier: MIT
// Parses Next.js App Router RSC Flight streams (`self.__next_f.push([...])` & `text/x-component`),
// `__NEXT_DATA__`, Nuxt 2/3 (`window.__NUXT__` & `__NUXT_DATA__` devalue arrays), SvelteKit `data:[...]`,
// and Remix/React-Router (`__remixContext` / `__reactRouterContext`) hydration trees.
// Enforces ancestor-aware i18n/UI-copy/public-config immunity (`0%` public bundle FP) and redacts leaked values.

use std::collections::BTreeSet;

use crate::rust_js_sourcemap_extractor::{escape_json_str, shannon_entropy_bytes};

#[derive(Clone)]
pub struct SpaHydrationFinding {
    pub rule_id: &'static str,
    pub framework: &'static str,
    pub cwe: &'static str,
    pub severity: &'static str,
    pub cvss: f64,
    pub qod: u32,
    pub key_path: String,
    pub redacted_preview: String,
    pub reason: String,
}

#[derive(Default)]
pub struct SpaHydrationAuditReport {
    pub frameworks: BTreeSet<String>,
    pub next_actions: BTreeSet<String>,
    pub routes: BTreeSet<String>,
    pub findings: Vec<SpaHydrationFinding>,
}

#[inline]
fn eq_ci(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| x.eq_ignore_ascii_case(y))
}

fn find_ci_from(hay: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if needle.is_empty() || start + needle.len() > hay.len() {
        return None;
    }
    let sub = &hay[start..];
    for off in 0..=(sub.len() - needle.len()) {
        if eq_ci(&sub[off..off + needle.len()], needle) {
            return Some(start + off);
        }
    }
    None
}

#[inline]
pub fn is_hex_action_id(s: &str) -> bool {
    let t = s.trim();
    (32..=64).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_hexdigit())
}

fn redact_sensitive_value(val: &str) -> String {
    let trimmed = val.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    let n = chars.len();
    if n <= 8 {
        return "<REDACTED>".to_string();
    }
    if n <= 16 {
        return format!("<REDACTED> (len={})", n);
    }
    if n <= 24 {
        let pre3: String = chars.iter().take(3).collect();
        return format!("{}*** (len={})", pre3, n);
    }
    let pre: String = chars.iter().take(4).collect();
    let suf: String = chars.iter().skip(n.saturating_sub(3)).collect();
    format!("{}...{} (len={})", pre, suf, n)
}

fn redact_pii_value(val: &str) -> String {
    let n = val.trim().chars().count();
    format!("<REDACTED_PII> (len={})", n)
}

fn is_i18n_or_ui_ancestor_segment(seg_low: &str) -> bool {
    matches!(
        seg_low,
        "i18n" | "intl" | "locale" | "locales" | "lang" | "languages" | "translations"
            | "translation" | "messages" | "dictionary" | "dict" | "labels" | "placeholders"
            | "copy" | "strings" | "errors" | "validation" | "formerrors" | "fielderrors"
            | "help" | "tooltips" | "seo" | "meta" | "opengraph" | "theme" | "palette"
            | "icons" | "navigation" | "menu" | "breadcrumbs" | "faq" | "nextjsi18n"
            | "_nexti18next" | "initiali18nstore"
    )
}

fn path_has_i18n_ancestor(ancestors: &[String]) -> bool {
    for anc in ancestors {
        let low = anc.to_ascii_lowercase();
        if is_i18n_or_ui_ancestor_segment(&low) {
            return true;
        }
        for part in low.split(|c: char| !c.is_ascii_alphanumeric()) {
            if !part.is_empty() && is_i18n_or_ui_ancestor_segment(part) {
                return true;
            }
        }
    }
    false
}

fn is_benign_public_key_name(key_low: &str) -> bool {
    if key_low.starts_with("next_public_")
        || key_low.starts_with("public_")
        || key_low.starts_with("vite_public_")
        || key_low.starts_with("nuxt_public_")
        || key_low.starts_with("react_app_public_")
    {
        return true;
    }
    let norm: String = key_low.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    matches!(
        norm.as_str(),
        "publishablekey" | "stripepublishablekey" | "sitekey" | "recaptchasitekey"
            | "turnstilesitekey" | "clientid" | "oauthclientid" | "googleclientid"
            | "githubclientid" | "appid" | "firebaseappid" | "measurementid" | "trackingid"
            | "gaid" | "gtm" | "csrftoken" | "xsrftoken" | "csrf" | "xsrf" | "nonce"
            | "cspnonce" | "state" | "pkce" | "buildid" | "deploymentid" | "assetprefix"
            | "version" | "appversion" | "anonkey" | "supabaseanonkey" | "publickey"
            | "vapidpublickey" | "sentrydsn" | "posthogkey" | "algoliaapikey" | "searchonlyapikey"
    )
}

fn is_placeholder_or_prose_value(val: &str) -> bool {
    let v = val.trim();
    if v.len() < 10 || v.len() > 4096 {
        return true;
    }
    let low = v.to_ascii_lowercase();
    if low.contains("-----begin ") && low.contains("private key-----") {
        return false;
    }
    if v.chars().any(|c| c.is_whitespace()) {
        return true;
    }
    if matches!(low.as_str(), "undefined" | "null" | "true" | "false") {
        return true;
    }
    if low.starts_with("pk_live_") || low.starts_with("pk_test_") || low.starts_with("sk_test_") || low.starts_with("rk_test_") {
        return true;
    }
    const MARKERS: &[&str] = &[
        "example", "placeholder", "dummy", "changeme", "your_", "xxxx", "000000",
        "redacted", "***", "todo", "sample", "test_key", "test-key", "replace_me",
        "mock_", "fake_", "/_next/", "/static/", "/assets/", "sha256-", "sha384-", "sha512-",
    ];
    MARKERS.iter().any(|m| low.contains(m))
}

fn decode_b64url_ascii(seg: &str) -> Option<Vec<u8>> {
    if seg.len() < 8 || seg.len() > 2048 {
        return None;
    }
    let mut vals = Vec::with_capacity(seg.len());
    for b in seg.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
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
    Some(out)
}

fn is_supabase_service_role_jwt(val: &str) -> bool {
    if !val.starts_with("eyJ") {
        return false;
    }
    let mut parts = val.split('.');
    let (Some(_h), Some(payload), Some(sig), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    if sig.len() < 8 {
        return false;
    }
    let Some(dec) = decode_b64url_ascii(payload) else {
        return false;
    };
    let Ok(s) = std::str::from_utf8(&dec) else {
        return false;
    };
    let compact: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    compact.contains("\"role\":\"service_role\"")
}

fn is_placeholder_db_password(user: &str, pw: &str) -> bool {
    let p = pw.trim();
    if p.len() < 5 || p.contains('*') || p.starts_with('<') || p.starts_with('$') || p.starts_with('{') {
        return true;
    }
    let pl = p.to_ascii_lowercase();
    if !user.is_empty() && pl == user.trim().to_ascii_lowercase() {
        return true;
    }
    if matches!(pl.as_str(), "password" | "passwd" | "secret" | "postgres" | "root" | "admin" | "guest" | "redis") {
        return true;
    }
    const PW_PLACEHOLDERS: &[&str] = &[
        "example", "placeholder", "dummy", "changeme", "your_", "xxxx", "000000", "replace_me", "redacted",
    ];
    PW_PLACEHOLDERS.iter().any(|m| pl.contains(m))
}

fn is_credentialed_db_uri(val: &str) -> Option<&'static str> {
    let v = val.trim();
    if v.len() < 14 || v.len() > 4096 || v.chars().any(|c| c.is_whitespace()) {
        return None;
    }
    let low = v.to_ascii_lowercase();
    let schemes: &[(&str, &str)] = &[
        ("postgres://", "PostgreSQL DSN"),
        ("postgresql://", "PostgreSQL DSN"),
        ("mongodb://", "MongoDB DSN"),
        ("mongodb+srv://", "MongoDB Atlas DSN"),
        ("mysql://", "MySQL DSN"),
        ("mariadb://", "MariaDB DSN"),
        ("redis://", "Redis DSN"),
        ("rediss://", "Redis TLS DSN"),
        ("amqp://", "AMQP Broker DSN"),
        ("amqps://", "AMQPS Broker DSN"),
    ];
    for &(pfx, label) in schemes {
        if low.starts_with(pfx) {
            if let Some(rest) = v.get(pfx.len()..) {
                let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
                if let Some((userinfo, hostpart)) = authority.rsplit_once('@') {
                    let h_low = hostpart.to_ascii_lowercase();
                    if !hostpart.is_empty() && !h_low.contains("example.") && !h_low.ends_with(".example") {
                        if let Some((u, pw)) = userinfo.split_once(':') {
                            if !is_placeholder_db_password(u, pw) {
                                return Some(label);
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

fn detect_authentic_secret_format(val: &str) -> Option<&'static str> {
    let v = val.trim();
    let vb = v.as_bytes();
    let low = v.to_ascii_lowercase();
    if low.contains("-----begin ") && low.contains("private key-----") && v.len() >= 64 {
        return Some("PEM Private Key");
    }
    if let Some(dsn_lbl) = is_credentialed_db_uri(v) {
        return Some(dsn_lbl);
    }
    if is_supabase_service_role_jwt(v) {
        return Some("Supabase service_role Admin JWT");
    }
    if (v.starts_with("sk_live_") || v.starts_with("rk_live_")) && v.len() >= 28 && vb[8..].iter().all(|b| b.is_ascii_alphanumeric()) {
        return Some("Stripe Live Secret Key");
    }
    if v.starts_with("sk-ant-api03-") && v.len() >= 36 {
        return Some("Anthropic API Secret Key");
    }
    if v.starts_with("sk-proj-") && v.len() >= 32 {
        return Some("OpenAI Project Secret Key");
    }
    if (v.starts_with("AKIA") || v.starts_with("ASIA"))
        && v.len() == 20
        && vb[4..].iter().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return Some("AWS IAM Access Key ID");
    }
    if (v.starts_with("ghp_") || v.starts_with("ghs_") || v.starts_with("gho_"))
        && v.len() >= 36
        && vb[4..].iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return Some("GitHub Access Token");
    }
    if (v.starts_with("xoxb-") || v.starts_with("xoxp-")) && v.len() >= 24 {
        return Some("Slack Bot/User Token");
    }
    None
}

fn is_password_hash_value(val: &str) -> Option<&'static str> {
    let v = val.trim();
    if (v.starts_with("$2a$") || v.starts_with("$2b$") || v.starts_with("$2y$")) && v.len() >= 59 && v.len() <= 64 {
        return Some("bcrypt password hash");
    }
    if (v.starts_with("$argon2id$") || v.starts_with("$argon2i$")) && v.len() >= 48 {
        return Some("Argon2 password hash");
    }
    if v.starts_with("$scrypt$") && v.len() >= 40 {
        return Some("scrypt password hash");
    }
    if v.starts_with("pbkdf2_sha256$") && v.split('$').count() >= 4 && v.len() >= 48 {
        return Some("Django PBKDF2-SHA256 password hash");
    }
    None
}

fn is_server_only_secret_key(key_low: &str) -> bool {
    let norm: String = key_low.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    matches!(
        norm.as_str(),
        "databaseurl" | "dburl" | "dbpassword" | "databasepassword" | "redisurl"
            | "jwtsecret" | "authsecret" | "nextauthsecret" | "sessionsecret"
            | "signingsecret" | "clientsecret" | "oauthclientsecret" | "stripesecret"
            | "stripesecretkey" | "webhooksecret" | "privatekey" | "masterkey"
            | "encryptionkey" | "internalapikey" | "adminapikey" | "servicerolekey"
            | "supabaseservicerolekey" | "awssecretaccesskey" | "smtppassword"
            | "sendgridapikey" | "openaiapikey" | "anthropicapikey"
    )
}

fn is_user_cred_or_mfa_key(key_low: &str) -> bool {
    let norm: String = key_low.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    matches!(
        norm.as_str(),
        "passwordhash" | "hashedpassword" | "passwdhash" | "encryptedpassword"
            | "passworddigest" | "totpsecret" | "mfasecret" | "twofactorsecret"
            | "otpsecret" | "passwordresettoken" | "resetpasswordtoken" | "magiclinktoken"
            | "recoverycode" | "recoverysecret"
    )
}

fn is_strict_pii_value(key_low: &str, val: &str) -> Option<&'static str> {
    let norm: String = key_low.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    let vb = val.trim().as_bytes();
    match norm.as_str() {
        "ssn" | "socialsecuritynumber" => {
            if vb.len() == 11
                && vb[0].is_ascii_digit()
                && vb[1].is_ascii_digit()
                && vb[2].is_ascii_digit()
                && vb[3] == b'-'
                && vb[4].is_ascii_digit()
                && vb[5].is_ascii_digit()
                && vb[6] == b'-'
                && vb[7..11].iter().all(|b| b.is_ascii_digit())
                && &vb[0..3] != b"000"
                && &vb[4..6] != b"00"
            {
                return Some("US SSN serialized in client hydration state");
            }
        }
        "iban" => {
            if (15..=34).contains(&vb.len())
                && vb[0].is_ascii_uppercase()
                && vb[1].is_ascii_uppercase()
                && vb[2].is_ascii_digit()
                && vb[3].is_ascii_digit()
                && vb[4..].iter().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                return Some("Bank IBAN serialized in client hydration state");
            }
        }
        _ => {}
    }
    None
}

fn evaluate_prop_kv(
    framework: &'static str,
    ancestors: &[String],
    key: &str,
    val: &str,
    allow_flight_ref_id: bool,
    seen_paths: &mut BTreeSet<String>,
    rep: &mut SpaHydrationAuditReport,
) {
    let v_trim = val.trim();
    let key_trim = key.trim();
    if key_trim.is_empty() || v_trim.is_empty() {
        return;
    }
    // Extract embedded Next.js Server Action IDs & internal API routes even before secret checks
    if let Some(after) = v_trim.strip_prefix("$ACTION_ID_") {
        if is_hex_action_id(after) {
            rep.next_actions.insert(after.to_ascii_lowercase());
        }
    } else if (key_trim.eq_ignore_ascii_case("actionId")
        || key_trim.eq_ignore_ascii_case("serverActionId")
        || key_trim.eq_ignore_ascii_case("next-action"))
        && is_hex_action_id(v_trim)
    {
        rep.next_actions.insert(v_trim.to_ascii_lowercase());
    } else if allow_flight_ref_id
        && key_trim == "id"
        && (v_trim.len() == 40 || v_trim.len() == 42 || v_trim.len() == 64)
        && is_hex_action_id(v_trim)
    {
        rep.next_actions.insert(v_trim.to_ascii_lowercase());
    }
    if v_trim.starts_with("/api/") && v_trim.len() <= 180 && !v_trim.chars().any(|c| c.is_whitespace()) {
        rep.routes.insert(v_trim.to_string());
    }

    if path_has_i18n_ancestor(ancestors) {
        return;
    }
    let key_low = key_trim.to_ascii_lowercase();
    if is_i18n_or_ui_ancestor_segment(&key_low) {
        return;
    }

    let full_path = if ancestors.is_empty() {
        key_trim.to_string()
    } else {
        format!("{}.{}", ancestors.join("."), key_trim)
    };

    // Class A0: Credentialed DB URIs checked before generic substring placeholder markers
    // so query params like `?retryWrites=true`, `?parseTime=true`, `?ssl=false`, or `@localhost` are never dropped.
    if let Some(dsn_kind) = is_credentialed_db_uri(v_trim) {
        let dedup_k = format!("A1:{}:{}", framework, full_path);
        if rep.findings.len() < 32 && seen_paths.insert(dedup_k) {
            rep.findings.push(SpaHydrationFinding {
                rule_id: "RSC_SERVER_SECRET_EXPOSURE",
                framework,
                cwe: "CWE-200",
                severity: "Critical",
                cvss: 9.1,
                qod: 97,
                key_path: full_path,
                redacted_preview: redact_sensitive_value(v_trim),
                reason: format!("{} serialized into public {} hydration/Flight payload", dsn_kind, framework),
            });
        }
        return;
    }

    // Class A1: Explicit authentic server secret formats (caught even if developer mistakenly prefixed NEXT_PUBLIC_)
    if !is_placeholder_or_prose_value(v_trim) {
        if let Some(sec_kind) = detect_authentic_secret_format(v_trim) {
            let dedup_k = format!("A1:{}:{}", framework, full_path);
            if rep.findings.len() < 32 && seen_paths.insert(dedup_k) {
                rep.findings.push(SpaHydrationFinding {
                    rule_id: "RSC_SERVER_SECRET_EXPOSURE",
                    framework,
                    cwe: "CWE-200",
                    severity: "Critical",
                    cvss: 9.1,
                    qod: 97,
                    key_path: full_path,
                    redacted_preview: redact_sensitive_value(v_trim),
                    reason: format!("{} serialized into public {} hydration/Flight payload", sec_kind, framework),
                });
            }
            return;
        }
        if let Some(hash_kind) = is_password_hash_value(v_trim) {
            let dedup_k = format!("B1:{}:{}", framework, full_path);
            if rep.findings.len() < 32 && seen_paths.insert(dedup_k) {
                rep.findings.push(SpaHydrationFinding {
                    rule_id: "RSC_USER_CREDENTIAL_HASH_LEAK",
                    framework,
                    cwe: "CWE-359",
                    severity: "High",
                    cvss: 8.6,
                    qod: 97,
                    key_path: full_path,
                    redacted_preview: redact_sensitive_value(v_trim),
                    reason: format!("{} leaked via ORM object over-serialization in {}", hash_kind, framework),
                });
            }
            return;
        }
    }

    if is_benign_public_key_name(&key_low) {
        return;
    }

    if let Some(pii_reason) = is_strict_pii_value(&key_low, v_trim) {
        let dedup_k = format!("C1:{}:{}", framework, full_path);
        if rep.findings.len() < 32 && seen_paths.insert(dedup_k) {
            rep.findings.push(SpaHydrationFinding {
                rule_id: "RSC_SENSITIVE_PII_PROP_OVEREXPOSURE",
                framework,
                cwe: "CWE-359",
                severity: "High",
                cvss: 7.5,
                qod: 94,
                key_path: full_path,
                redacted_preview: redact_pii_value(v_trim),
                reason: pii_reason.to_string(),
            });
        }
        return;
    }

    if is_placeholder_or_prose_value(v_trim) {
        return;
    }

    let vb = v_trim.as_bytes();
    let has_alpha = vb.iter().any(|b| b.is_ascii_alphabetic());
    let has_digit_or_sym = vb.iter().any(|b| b.is_ascii_digit() || matches!(*b, b'_' | b'-' | b'+' | b'/' | b'='));
    let ent = shannon_entropy_bytes(vb);

    if is_server_only_secret_key(&key_low) && v_trim.len() >= 16 && has_alpha && has_digit_or_sym && ent >= 3.35 {
        let dedup_k = format!("A2:{}:{}", framework, full_path);
        if rep.findings.len() < 32 && seen_paths.insert(dedup_k) {
            rep.findings.push(SpaHydrationFinding {
                rule_id: "RSC_SERVER_SECRET_EXPOSURE",
                framework,
                cwe: "CWE-200",
                severity: "Critical",
                cvss: 9.1,
                qod: 96,
                key_path: full_path,
                redacted_preview: redact_sensitive_value(v_trim),
                reason: format!("Server-only secret property '{}' serialized into {} client payload", key_trim, framework),
            });
        }
        return;
    }

    if is_user_cred_or_mfa_key(&key_low) && v_trim.len() >= 14 && has_alpha && ent >= 3.10 {
        let dedup_k = format!("B2:{}:{}", framework, full_path);
        if rep.findings.len() < 32 && seen_paths.insert(dedup_k) {
            rep.findings.push(SpaHydrationFinding {
                rule_id: "RSC_USER_CREDENTIAL_HASH_LEAK",
                framework,
                cwe: "CWE-359",
                severity: "High",
                cvss: 8.4,
                qod: 95,
                key_path: full_path,
                redacted_preview: redact_sensitive_value(v_trim),
                reason: format!("Sensitive authentication/MFA field '{}' serialized into {} client props", key_trim, framework),
            });
        }
    }
}

// ============================================================================
// Bounded Zero-Panic JSON / JS-Object Recursive Walker (`depth <= 24`)
// Handles both strict JSON (`"key": "val"`) and JS object literals (`key: 'val'`)
// used by Nuxt 2 `window.__NUXT__` and SvelteKit `devalue.uneval`.
// ============================================================================

fn decode_quoted_js_or_json_str(src: &[u8], start_q: usize, max_bytes: usize) -> Option<(usize, String)> {
    let n = src.len();
    if start_q >= n {
        return None;
    }
    let q = src[start_q];
    if q != b'"' && q != b'\'' {
        return None;
    }
    let mut i = start_q + 1;
    let mut out = String::new();
    while i < n {
        let c = src[i];
        if c == q {
            return Some((i + 1, out));
        }
        if c == b'\\' && i + 1 < n {
            let esc = src[i + 1];
            match esc {
                b'"' | b'\'' | b'\\' | b'/' => {
                    if out.len() < max_bytes {
                        out.push(esc as char);
                    }
                    i += 2;
                }
                b'n' => {
                    if out.len() < max_bytes {
                        out.push('\n');
                    }
                    i += 2;
                }
                b'r' => {
                    if out.len() < max_bytes {
                        out.push('\r');
                    }
                    i += 2;
                }
                b't' => {
                    if out.len() < max_bytes {
                        out.push('\t');
                    }
                    i += 2;
                }
                b'x' if i + 3 < n => {
                    if let Ok(hs) = std::str::from_utf8(&src[i + 2..i + 4]) {
                        if let Ok(bv) = u8::from_str_radix(hs, 16) {
                            if out.len() < max_bytes {
                                out.push(bv as char);
                            }
                        }
                    }
                    i += 4;
                }
                b'u' if i + 5 < n => {
                    let mut step = 6usize;
                    if let Ok(hs) = std::str::from_utf8(&src[i + 2..i + 6]) {
                        if let Ok(code) = u16::from_str_radix(hs, 16) {
                            let hi = code as u32;
                            let mut pushed = false;
                            if (0xD800..=0xDBFF).contains(&hi) && i + 11 < n && src[i + 6] == b'\\' && src[i + 7] == b'u' {
                                if let Ok(lhs) = std::str::from_utf8(&src[i + 8..i + 12]) {
                                    if let Ok(lo_u16) = u16::from_str_radix(lhs, 16) {
                                        let lo = lo_u16 as u32;
                                        if (0xDC00..=0xDFFF).contains(&lo) {
                                            let cp = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                                            if let Some(ch) = char::from_u32(cp) {
                                                if out.len() < max_bytes {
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
                                    if out.len() < max_bytes {
                                        out.push(ch);
                                    }
                                }
                            }
                        }
                    }
                    i += step;
                }
                _ => {
                    if out.len() < max_bytes && esc.is_ascii() {
                        out.push(esc as char);
                    }
                    i += 2;
                }
            }
            continue;
        }
        if out.len() < max_bytes {
            if c.is_ascii() {
                out.push(c as char);
                i += 1;
            } else {
                let rem = &src[i..(i + 4).min(n)];
                let ch_opt = match std::str::from_utf8(rem) {
                    Ok(v) => v.chars().next(),
                    Err(e) => {
                        let vp = e.valid_up_to();
                        if vp > 0 {
                            std::str::from_utf8(&rem[..vp]).ok().and_then(|v| v.chars().next())
                        } else {
                            None
                        }
                    }
                };
                if let Some(ch) = ch_opt {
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

fn skip_ws_and_js_comments(src: &[u8], mut i: usize) -> usize {
    let n = src.len();
    while i < n {
        if src[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if i + 1 < n && src[i] == b'/' && src[i + 1] == b'/' {
            i += 2;
            while i < n && src[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < n && src[i] == b'/' && src[i + 1] == b'*' {
            i += 2;
            while i + 1 < n && !(src[i] == b'*' && src[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(n);
            continue;
        }
        break;
    }
    i
}

#[inline]
fn is_js_key_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$'
}

#[inline]
fn is_js_key_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b == b'-'
}

struct HydrationWalkerCtx<'a> {
    framework: &'static str,
    allow_flight_ref_id: bool,
    seen_paths: &'a mut BTreeSet<String>,
    rep: &'a mut SpaHydrationAuditReport,
    budget: usize,
}

fn walk_js_or_json_value(
    src: &[u8],
    start: usize,
    depth: usize,
    ancestors: &mut Vec<String>,
    current_key: Option<&str>,
    ctx: &mut HydrationWalkerCtx<'_>,
) -> usize {
    let n = src.len();
    let mut i = skip_ws_and_js_comments(src, start);
    if i >= n || depth > 24 || ctx.budget == 0 {
        return n;
    }
    ctx.budget = ctx.budget.saturating_sub(1);

    let b = src[i];
    if b == b'"' || b == b'\'' {
        if let Some((nxt, val_s)) = decode_quoted_js_or_json_str(src, i, 2048) {
            if let Some(k_name) = current_key {
                evaluate_prop_kv(
                    ctx.framework,
                    ancestors,
                    k_name,
                    &val_s,
                    ctx.allow_flight_ref_id,
                    ctx.seen_paths,
                    ctx.rep,
                );
            } else if let Some(after) = val_s.strip_prefix("$ACTION_ID_") {
                if is_hex_action_id(after) {
                    ctx.rep.next_actions.insert(after.to_ascii_lowercase());
                }
            }
            return nxt;
        }
        return i + 1;
    }
    if b == b'{' {
        i += 1;
        while i < n && ctx.budget > 0 {
            i = skip_ws_and_js_comments(src, i);
            if i >= n {
                break;
            }
            if src[i] == b'}' {
                return i + 1;
            }
            if src[i] == b',' {
                i += 1;
                continue;
            }
            let key_opt: Option<(usize, String)> = if src[i] == b'"' || src[i] == b'\'' {
                decode_quoted_js_or_json_str(src, i, 128)
            } else if is_js_key_start(src[i]) {
                let ks = i;
                let mut ke = i + 1;
                while ke < n && is_js_key_cont(src[ke]) {
                    ke += 1;
                }
                std::str::from_utf8(&src[ks..ke]).ok().map(|s| (ke, s.to_string()))
            } else {
                None
            };
            let Some((after_k, key_name)) = key_opt else {
                i += 1;
                continue;
            };
            i = skip_ws_and_js_comments(src, after_k);
            if i >= n || src[i] != b':' {
                continue;
            }
            i = skip_ws_and_js_comments(src, i + 1);
            if i < n && (src[i] == b'{' || src[i] == b'[') {
                ancestors.push(key_name);
                let nxt = walk_js_or_json_value(src, i, depth + 1, ancestors, None, ctx);
                let _ = ancestors.pop();
                i = nxt.max(i + 1);
            } else {
                let nxt = walk_js_or_json_value(src, i, depth + 1, ancestors, Some(&key_name), ctx);
                i = nxt.max(i + 1);
            }
        }
        return i;
    }
    if b == b'[' {
        i += 1;
        while i < n && ctx.budget > 0 {
            i = skip_ws_and_js_comments(src, i);
            if i >= n {
                break;
            }
            if src[i] == b']' {
                return i + 1;
            }
            if src[i] == b',' {
                i += 1;
                continue;
            }
            let nxt = walk_js_or_json_value(src, i, depth + 1, ancestors, None, ctx);
            i = nxt.max(i + 1);
        }
        return i;
    }
    // Primitive identifier / number / call expression (e.g. `new Date(...)` or `void 0`)
    let mut paren_depth = 0i32;
    while i < n {
        let c = src[i];
        if c == b'"' || c == b'\'' {
            if let Some((nxt, _)) = decode_quoted_js_or_json_str(src, i, 256) {
                i = nxt;
                continue;
            }
        }
        if c == b'(' {
            paren_depth += 1;
        } else if c == b')' {
            if paren_depth > 0 {
                paren_depth -= 1;
            } else {
                break;
            }
        } else if paren_depth == 0 && (c == b',' || c == b'}' || c == b']') {
            break;
        }
        i += 1;
    }
    i
}

// Resolves Nuxt 3 `<script id="__NUXT_DATA__" type="application/json">[...]</script>` flat devalue arrays
// where object/array entries map field names or Reactive tuples to integer indices in the root array.
fn audit_nuxt3_devalue_array(raw_json: &[u8], seen_paths: &mut BTreeSet<String>, rep: &mut SpaHydrationAuditReport) {
    let n = raw_json.len();
    let mut i = skip_ws_and_js_comments(raw_json, 0);
    if i >= n || raw_json[i] != b'[' {
        return;
    }
    #[derive(Clone)]
    enum NuxtFieldVal {
        Ref(usize),
        InlineStr(String),
    }
    #[derive(Clone)]
    enum NuxtSlot {
        Str(String),
        Obj(Vec<(String, NuxtFieldVal)>),
        Arr(Vec<usize>),
        Other,
    }
    let mut slots: Vec<NuxtSlot> = Vec::new();
    i += 1;
    while i < n && slots.len() < 2048 {
        i = skip_ws_and_js_comments(raw_json, i);
        if i >= n || raw_json[i] == b']' {
            break;
        }
        if raw_json[i] == b',' {
            i += 1;
            continue;
        }
        if raw_json[i] == b'"' {
            if let Some((nxt, s)) = decode_quoted_js_or_json_str(raw_json, i, 2048) {
                slots.push(NuxtSlot::Str(s));
                i = nxt;
                continue;
            }
        }
        if raw_json[i] == b'[' {
            let mut refs: Vec<usize> = Vec::new();
            let mut p = i + 1;
            let mut depth = 1i32;
            while p < n && depth > 0 {
                p = skip_ws_and_js_comments(raw_json, p);
                if p >= n {
                    break;
                }
                if raw_json[p] == b']' {
                    depth -= 1;
                    p += 1;
                    if depth == 0 {
                        break;
                    }
                    continue;
                }
                if raw_json[p] == b',' {
                    p += 1;
                    continue;
                }
                if depth == 1 && raw_json[p].is_ascii_digit() {
                    let ds = p;
                    while p < n && raw_json[p].is_ascii_digit() {
                        p += 1;
                    }
                    if let Ok(ds_s) = std::str::from_utf8(&raw_json[ds..p]) {
                        if let Ok(idx_v) = ds_s.parse::<usize>() {
                            if refs.len() < 128 {
                                refs.push(idx_v);
                            }
                            continue;
                        }
                    }
                }
                if raw_json[p] == b'"' {
                    if let Some((nxt, _)) = decode_quoted_js_or_json_str(raw_json, p, 256) {
                        p = nxt;
                        continue;
                    }
                } else if raw_json[p] == b'[' || raw_json[p] == b'{' {
                    depth += 1;
                } else if raw_json[p] == b'}' {
                    depth -= 1;
                }
                p += 1;
            }
            slots.push(NuxtSlot::Arr(refs));
            i = p.max(i + 1);
            continue;
        }
        if raw_json[i] == b'{' {
            let mut pairs: Vec<(String, NuxtFieldVal)> = Vec::new();
            let mut p = i + 1;
            let mut depth = 1i32;
            while p < n && depth > 0 {
                p = skip_ws_and_js_comments(raw_json, p);
                if p >= n {
                    break;
                }
                if raw_json[p] == b'}' {
                    depth -= 1;
                    p += 1;
                    if depth == 0 {
                        break;
                    }
                    continue;
                }
                if raw_json[p] == b',' {
                    p += 1;
                    continue;
                }
                if depth == 1 && raw_json[p] == b'"' {
                    if let Some((ak, k_str)) = decode_quoted_js_or_json_str(raw_json, p, 128) {
                        p = skip_ws_and_js_comments(raw_json, ak);
                        if p < n && raw_json[p] == b':' {
                            p = skip_ws_and_js_comments(raw_json, p + 1);
                            if p < n && raw_json[p].is_ascii_digit() {
                                let ds = p;
                                while p < n && raw_json[p].is_ascii_digit() {
                                    p += 1;
                                }
                                if let Ok(ds_s) = std::str::from_utf8(&raw_json[ds..p]) {
                                    if let Ok(idx_v) = ds_s.parse::<usize>() {
                                        if pairs.len() < 128 {
                                            pairs.push((k_str, NuxtFieldVal::Ref(idx_v)));
                                        }
                                        continue;
                                    }
                                }
                            } else if p < n && raw_json[p] == b'"' {
                                if let Some((av, v_str)) = decode_quoted_js_or_json_str(raw_json, p, 2048) {
                                    if pairs.len() < 128 {
                                        pairs.push((k_str, NuxtFieldVal::InlineStr(v_str)));
                                    }
                                    p = av;
                                    continue;
                                }
                            }
                        }
                    }
                }
                if raw_json[p] == b'"' {
                    if let Some((nxt, _)) = decode_quoted_js_or_json_str(raw_json, p, 256) {
                        p = nxt;
                        continue;
                    }
                } else if raw_json[p] == b'{' || raw_json[p] == b'[' {
                    depth += 1;
                } else if raw_json[p] == b']' {
                    depth -= 1;
                }
                p += 1;
            }
            slots.push(NuxtSlot::Obj(pairs));
            i = p.max(i + 1);
            continue;
        }
        // Advance past primitive literal slot (number / boolean / null)
        let mut p = i;
        while p < n && raw_json[p] != b',' && raw_json[p] != b']' {
            p += 1;
        }
        slots.push(NuxtSlot::Other);
        i = p.max(i + 1);
    }

    // Pass 1: Build parent-reference set and transitive i18n-tainted slot closure
    let mut has_parent: BTreeSet<usize> = BTreeSet::new();
    let mut i18n_queue: Vec<usize> = Vec::new();
    let mut i18n_tainted: BTreeSet<usize> = BTreeSet::new();
    for slot in &slots {
        match slot {
            NuxtSlot::Obj(pairs) => {
                for (k, fv) in pairs {
                    if let NuxtFieldVal::Ref(t_idx) = fv {
                        if *t_idx < slots.len() {
                            has_parent.insert(*t_idx);
                            if path_has_i18n_ancestor(std::slice::from_ref(k)) && i18n_tainted.insert(*t_idx) {
                                i18n_queue.push(*t_idx);
                            }
                        }
                    }
                }
            }
            NuxtSlot::Arr(refs) => {
                for &r_idx in refs {
                    if r_idx < slots.len() {
                        has_parent.insert(r_idx);
                    }
                }
            }
            _ => {}
        }
    }
    while let Some(cur) = i18n_queue.pop() {
        match slots.get(cur) {
            Some(NuxtSlot::Obj(pairs)) => {
                for (_k, fv) in pairs {
                    if let NuxtFieldVal::Ref(c_idx) = fv {
                        if *c_idx < slots.len() && i18n_tainted.insert(*c_idx) {
                            i18n_queue.push(*c_idx);
                        }
                    }
                }
            }
            Some(NuxtSlot::Arr(refs)) => {
                for &c_idx in refs {
                    if c_idx < slots.len() && i18n_tainted.insert(c_idx) {
                        i18n_queue.push(c_idx);
                    }
                }
            }
            _ => {}
        }
    }

    // Pass 2: Walk strictly from root (unreferenced / index-0) non-i18n slots and deduplicate by value slot
    struct NuxtWalkCtx<'a> {
        slots: &'a [NuxtSlot],
        i18n_tainted: &'a BTreeSet<usize>,
        evaluated_val_slots: BTreeSet<usize>,
        seen_paths: &'a mut BTreeSet<String>,
        rep: &'a mut SpaHydrationAuditReport,
    }

    fn walk_nuxt_slot(
        slot_idx: usize,
        depth: usize,
        anc: &mut Vec<String>,
        active_slots: &mut BTreeSet<usize>,
        ctx: &mut NuxtWalkCtx<'_>,
    ) {
        if depth > 14
            || slot_idx >= ctx.slots.len()
            || ctx.i18n_tainted.contains(&slot_idx)
            || !active_slots.insert(slot_idx)
        {
            return;
        }
        match &ctx.slots[slot_idx] {
            NuxtSlot::Obj(pairs) => {
                for (k, fv) in pairs {
                    if path_has_i18n_ancestor(std::slice::from_ref(k)) {
                        continue;
                    }
                    match fv {
                        NuxtFieldVal::InlineStr(val_s) => {
                            evaluate_prop_kv("Nuxt3-Devalue", anc, k, val_s, false, ctx.seen_paths, ctx.rep);
                        }
                        NuxtFieldVal::Ref(target_idx) => {
                            if ctx.i18n_tainted.contains(target_idx) {
                                continue;
                            }
                            if let Some(target) = ctx.slots.get(*target_idx) {
                                match target {
                                    NuxtSlot::Str(val_s) => {
                                        if ctx.evaluated_val_slots.insert(*target_idx) {
                                            evaluate_prop_kv("Nuxt3-Devalue", anc, k, val_s, false, ctx.seen_paths, ctx.rep);
                                        }
                                    }
                                    NuxtSlot::Obj(_) | NuxtSlot::Arr(_) => {
                                        anc.push(k.clone());
                                        walk_nuxt_slot(*target_idx, depth + 1, anc, active_slots, ctx);
                                        let _ = anc.pop();
                                    }
                                    NuxtSlot::Other => {}
                                }
                            }
                        }
                    }
                }
            }
            NuxtSlot::Arr(refs) => {
                for &r_idx in refs {
                    if !ctx.i18n_tainted.contains(&r_idx) {
                        walk_nuxt_slot(r_idx, depth + 1, anc, active_slots, ctx);
                    }
                }
            }
            _ => {}
        }
        let _ = active_slots.remove(&slot_idx);
    }

    let mut wctx = NuxtWalkCtx {
        slots: &slots,
        i18n_tainted: &i18n_tainted,
        evaluated_val_slots: BTreeSet::new(),
        seen_paths,
        rep,
    };
    let mut anc = Vec::new();
    let mut active_slots = BTreeSet::new();
    for idx in 0..slots.len() {
        if (idx == 0 || !has_parent.contains(&idx)) && !i18n_tainted.contains(&idx) {
            walk_nuxt_slot(idx, 0, &mut anc, &mut active_slots, &mut wctx);
        }
    }
}

fn looks_like_rsc_row_start(chunk: &str) -> bool {
    let t = chunk.trim_start_matches([' ', '\t', '\r']);
    let Some((id_p, rest)) = t.split_once(':') else {
        return false;
    };
    if id_p.is_empty() || id_p.len() > 10 || !id_p.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let rb = rest.trim_start().as_bytes();
    matches!(rb.first().copied(), Some(b'[' | b'{' | b'"' | b'I' | b'H' | b'T' | b'E' | b'D' | b'J' | b'W'))
}

// Reassembles Next.js App Router `self.__next_f.push([tag, "chunk"])` Flight stream segments
// and parses RSC rows (`<hex_id>:<tag_or_json>`).
pub fn extract_rsc_flight_chunks_from_html(html_bytes: &[u8], out_stream: &mut String, actions_out: &mut BTreeSet<String>) {
    let mut pos = 0usize;
    while let Some(hit) = find_ci_from(html_bytes, b"__next_f", pos) {
        let win_end = (hit + 65536).min(html_bytes.len());
        let win = &html_bytes[hit..win_end];
        if let Some(push_off) = find_ci_from(win, b"push(", 0) {
            let mut p = hit + push_off + 5;
            p = skip_ws_and_js_comments(html_bytes, p);
            if p < html_bytes.len() && html_bytes[p] == b'[' {
                p = skip_ws_and_js_comments(html_bytes, p + 1);
                // Read optional numeric chunk type (e.g. `1, "..."`)
                while p < html_bytes.len() && html_bytes[p].is_ascii_digit() {
                    p += 1;
                }
                p = skip_ws_and_js_comments(html_bytes, p);
                if p < html_bytes.len() && html_bytes[p] == b',' {
                    p = skip_ws_and_js_comments(html_bytes, p + 1);
                    if p < html_bytes.len() && (html_bytes[p] == b'"' || html_bytes[p] == b'\'') {
                        if let Some((after_str, chunk_s)) = decode_quoted_js_or_json_str(html_bytes, p, 65536) {
                            if out_stream.len() + chunk_s.len() < 262_144 {
                                if !out_stream.is_empty() && !out_stream.ends_with('\n') && looks_like_rsc_row_start(&chunk_s) {
                                    out_stream.push('\n');
                                }
                                out_stream.push_str(&chunk_s);
                            }
                            pos = after_str;
                            continue;
                        }
                    }
                }
            }
        }
        pos = hit + 8;
    }

    // Also harvest HTML progressive-enhancement Server Action inputs (`name="$ACTION_ID_<hex>"` or `$ACTION_...`)
    let mut ipos = 0usize;
    while let Some(ahit) = find_ci_from(html_bytes, b"$action_", ipos) {
        let rem = &html_bytes[ahit..];
        if rem.len() > 11 && eq_ci(&rem[..11], b"$action_id_") {
            let after = &rem[11..];
            let hlen = after.iter().take_while(|b| b.is_ascii_hexdigit()).count();
            if (32..=64).contains(&hlen) {
                if let Ok(hs) = std::str::from_utf8(&after[..hlen]) {
                    actions_out.insert(hs.to_ascii_lowercase());
                }
            }
        }
        ipos = ahit + 8;
    }
}

pub fn audit_rsc_flight_stream(flight_text: &str, seen_paths: &mut BTreeSet<String>, rep: &mut SpaHydrationAuditReport) {
    if flight_text.trim().is_empty() {
        return;
    }
    rep.frameworks.insert("Next.js-RSC-Flight".to_string());
    for raw_line in flight_text.lines() {
        let ln = raw_line.trim();
        if ln.is_empty() {
            continue;
        }
        let Some((row_id, rest_raw)) = ln.split_once(':') else {
            continue;
        };
        if row_id.is_empty() || row_id.len() > 10 || !row_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let mut payload = rest_raw.trim();
        // Handle RSC text chunk prefix `T<hex_len>,<payload>` first
        if payload.starts_with('T') {
            if let Some((t_hex, after_comma)) = payload[1..].split_once(',') {
                if !t_hex.is_empty() && t_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    payload = after_comma.trim();
                }
            }
        }
        // Strip React Flight uppercase row tags (`I[...]`, `HL[...]`, `E{...}`, `D{...}`, `J{...}`, `W[...]`)
        let tag_len = payload.bytes().take_while(|b| b.is_ascii_uppercase()).count();
        if (1..=3).contains(&tag_len) {
            if let Some(after_tag) = payload.get(tag_len..) {
                if after_tag.starts_with('[') || after_tag.starts_with('{') {
                    payload = after_tag;
                }
            }
        }
        let has_server_ref_hint = payload.contains("\"bound\"")
            || payload.contains("'bound'")
            || payload.contains("\"$F")
            || payload.contains("\"chunks\"");
        let pb = payload.as_bytes();
        if pb.first().copied().map(|c| c == b'[' || c == b'{' || c == b'"').unwrap_or(false) {
            let mut anc = Vec::new();
            let mut wctx = HydrationWalkerCtx {
                framework: "Next.js-RSC-Flight",
                allow_flight_ref_id: has_server_ref_hint,
                seen_paths,
                rep,
                budget: 4096,
            };
            let _ = walk_js_or_json_value(pb, 0, 0, &mut anc, None, &mut wctx);
        }
    }
}

fn extract_script_by_id_content<'a>(html_bytes: &'a [u8], target_id_low: &[u8]) -> Option<&'a [u8]> {
    let mut pos = 0usize;
    while let Some(hit) = find_ci_from(html_bytes, target_id_low, pos) {
        // Walk back to `<script`
        let back_start = hit.saturating_sub(160);
        if let Some(sc_rel) = find_ci_from(&html_bytes[back_start..hit], b"<script", 0) {
            let tag_open = back_start + sc_rel;
            if let Some(gt_rel) = html_bytes[hit..].iter().position(|&b| b == b'>') {
                let body_start = hit + gt_rel + 1;
                if tag_open < hit {
                    if let Some(end_rel) = find_ci_from(html_bytes, b"</script", body_start) {
                        return Some(&html_bytes[body_start..end_rel]);
                    }
                }
            }
        }
        pos = hit + target_id_low.len();
    }
    None
}

fn audit_window_global_hydration(
    html_bytes: &[u8],
    marker: &[u8],
    framework: &'static str,
    seen_paths: &mut BTreeSet<String>,
    rep: &mut SpaHydrationAuditReport,
) {
    let mut pos = 0usize;
    while let Some(hit) = find_ci_from(html_bytes, marker, pos) {
        let mut p = hit + marker.len();
        p = skip_ws_and_js_comments(html_bytes, p);
        if p < html_bytes.len() && html_bytes[p] == b'=' {
            p = skip_ws_and_js_comments(html_bytes, p + 1);
            // Support JSON.parse("...") wrapper as well as direct `{...}` / `[...]`
            if html_bytes.get(p..p + 10).map(|s| eq_ci(s, b"json.parse")).unwrap_or(false) {
                let mut qp = skip_ws_and_js_comments(html_bytes, p + 10);
                if qp < html_bytes.len() && html_bytes[qp] == b'(' {
                    qp = skip_ws_and_js_comments(html_bytes, qp + 1);
                    if let Some((after_q, inner_json)) = decode_quoted_js_or_json_str(html_bytes, qp, 131_072) {
                        rep.frameworks.insert(framework.to_string());
                        let mut anc = Vec::new();
                        let mut wctx = HydrationWalkerCtx {
                            framework,
                            allow_flight_ref_id: false,
                            seen_paths,
                            rep,
                            budget: 4096,
                        };
                        let _ = walk_js_or_json_value(inner_json.as_bytes(), 0, 0, &mut anc, None, &mut wctx);
                        pos = after_q;
                        continue;
                    }
                }
            }
            if p < html_bytes.len() && (html_bytes[p] == b'{' || html_bytes[p] == b'[') {
                rep.frameworks.insert(framework.to_string());
                let mut anc = Vec::new();
                let mut wctx = HydrationWalkerCtx {
                    framework,
                    allow_flight_ref_id: false,
                    seen_paths,
                    rep,
                    budget: 4096,
                };
                let nxt = walk_js_or_json_value(html_bytes, p, 0, &mut anc, None, &mut wctx);
                pos = nxt.max(hit + marker.len());
                continue;
            }
        }
        pos = hit + marker.len();
    }
}

fn audit_sveltekit_hydration(html_bytes: &[u8], seen_paths: &mut BTreeSet<String>, rep: &mut SpaHydrationAuditReport) {
    let mut pos = 0usize;
    while let Some(hit) = find_ci_from(html_bytes, b"__sveltekit_", pos) {
        rep.frameworks.insert("SvelteKit".to_string());
        let win_end = (hit + 131_072).min(html_bytes.len());
        let win = &html_bytes[hit..win_end];
        if let Some(d_off) = find_ci_from(win, b"data:", 0) {
            let p = skip_ws_and_js_comments(win, d_off + 5);
            if p < win.len() && (win[p] == b'[' || win[p] == b'{') {
                let mut anc = Vec::new();
                let mut wctx = HydrationWalkerCtx {
                    framework: "SvelteKit",
                    allow_flight_ref_id: false,
                    seen_paths,
                    rep,
                    budget: 4096,
                };
                let _ = walk_js_or_json_value(win, p, 0, &mut anc, None, &mut wctx);
            }
        }
        pos = hit + 12;
    }
}

pub fn audit_spa_document_and_rsc(
    html_s: &str,
    rsc_flight_s: &str,
    js_chunks: &[String],
) -> SpaHydrationAuditReport {
    let mut rep = SpaHydrationAuditReport::default();
    let mut seen_paths: BTreeSet<String> = BTreeSet::new();

    let mut html_cap = html_s.len().min(262_144);
    while html_cap > 0 && !html_s.is_char_boundary(html_cap) {
        html_cap -= 1;
    }
    let hb = &html_s.as_bytes()[..html_cap];

    if !hb.is_empty() {
        // 1. Next.js App Router inline RSC Flight stream (`self.__next_f.push([...])`) & `$ACTION_ID_` inputs
        let mut inline_flight = String::new();
        extract_rsc_flight_chunks_from_html(hb, &mut inline_flight, &mut rep.next_actions);
        if !inline_flight.is_empty() {
            audit_rsc_flight_stream(&inline_flight, &mut seen_paths, &mut rep);
        }

        // 2. Next.js Pages Router `<script id="__NEXT_DATA__">`
        if let Some(nd_bytes) = extract_script_by_id_content(hb, b"__next_data__") {
            rep.frameworks.insert("Next.js-Pages-SSR".to_string());
            let mut anc = Vec::new();
            let mut wctx = HydrationWalkerCtx {
                framework: "Next.js-Pages-SSR",
                allow_flight_ref_id: false,
                seen_paths: &mut seen_paths,
                rep: &mut rep,
                budget: 6144,
            };
            let _ = walk_js_or_json_value(nd_bytes, 0, 0, &mut anc, None, &mut wctx);
        }

        // 3. Nuxt 3 `<script id="__NUXT_DATA__">` devalue array & Nuxt 2 `window.__NUXT__`
        if let Some(nx_bytes) = extract_script_by_id_content(hb, b"__nuxt_data__") {
            rep.frameworks.insert("Nuxt3-Devalue".to_string());
            audit_nuxt3_devalue_array(nx_bytes, &mut seen_paths, &mut rep);
        }
        audit_window_global_hydration(hb, b"__nuxt__", "Nuxt-SSR", &mut seen_paths, &mut rep);

        // 4. Remix v2 / React Router v7 (`window.__remixContext` / `window.__reactRouterContext`)
        audit_window_global_hydration(hb, b"__remixcontext", "Remix-SSR", &mut seen_paths, &mut rep);
        audit_window_global_hydration(hb, b"__reactroutercontext", "ReactRouter-SSR", &mut seen_paths, &mut rep);

        // 5. SvelteKit (`__sveltekit_*` -> `data: [...]`)
        audit_sveltekit_hydration(hb, &mut seen_paths, &mut rep);
    }

    // 6. Direct `text/x-component` (`RSC: 1`) Flight wire payload
    if !rsc_flight_s.trim().is_empty() {
        let mut f_cap = rsc_flight_s.len().min(262_144);
        while f_cap > 0 && !rsc_flight_s.is_char_boundary(f_cap) {
            f_cap -= 1;
        }
        audit_rsc_flight_stream(&rsc_flight_s[..f_cap], &mut seen_paths, &mut rep);
    }

    // 7. Client JS chunks (`createServerReference`, `registerServerReference`, `$ACTION_ID_`)
    for chunk in js_chunks.iter().take(16) {
        let mut js_acc = crate::rust_js_sourcemap_extractor::JsSurfaceAcc::default();
        let mut c_cap = chunk.len().min(262_144);
        while c_cap > 0 && !chunk.is_char_boundary(c_cap) {
            c_cap -= 1;
        }
        crate::rust_js_sourcemap_extractor::extract_js_surface_into(chunk[..c_cap].as_bytes(), false, &mut js_acc);
        for aid in js_acc.next_actions {
            rep.next_actions.insert(aid);
        }
        for rt in js_acc.routes {
            if rep.routes.len() < 64 {
                rep.routes.insert(rt);
            }
        }
    }

    rep
}

fn parse_top_level_json_input(in_str: &str) -> (String, String, Vec<String>) {
    let bytes = in_str.as_bytes();
    let n = bytes.len();
    let mut i = skip_ws_and_js_comments(bytes, 0);
    if i >= n || bytes[i] != b'{' {
        return (in_str.to_string(), String::new(), Vec::new());
    }
    let mut html_s = String::new();
    let mut rsc_s = String::new();
    let mut chunks: Vec<String> = Vec::new();
    let mut matched_envelope = false;
    i += 1;
    while i < n {
        i = skip_ws_and_js_comments(bytes, i);
        if i >= n || bytes[i] == b'}' {
            break;
        }
        if bytes[i] == b',' {
            i += 1;
            continue;
        }
        let Some((ak, key)) = decode_quoted_js_or_json_str(bytes, i, 64) else {
            break;
        };
        i = skip_ws_and_js_comments(bytes, ak);
        if i >= n || bytes[i] != b':' {
            break;
        }
        i = skip_ws_and_js_comments(bytes, i + 1);
        match key.as_str() {
            "html" => {
                matched_envelope = true;
                if let Some((av, v)) = decode_quoted_js_or_json_str(bytes, i, 262_144) {
                    html_s = v;
                    i = av;
                    continue;
                }
            }
            "rsc_flight" => {
                matched_envelope = true;
                if let Some((av, v)) = decode_quoted_js_or_json_str(bytes, i, 262_144) {
                    rsc_s = v;
                    i = av;
                    continue;
                }
            }
            "js_chunks" => {
                matched_envelope = true;
                if i < n && bytes[i] == b'[' {
                    i += 1;
                    while i < n {
                        i = skip_ws_and_js_comments(bytes, i);
                        if i >= n || bytes[i] == b']' {
                            i += 1;
                            break;
                        }
                        if bytes[i] == b',' {
                            i += 1;
                            continue;
                        }
                        if let Some((av, cs)) = decode_quoted_js_or_json_str(bytes, i, 262_144) {
                            if chunks.len() < 16 {
                                chunks.push(cs);
                            }
                            i = av;
                        } else {
                            i += 1;
                        }
                    }
                    continue;
                }
            }
            _ => {}
        }
        // Skip arbitrary JSON field value cleanly
        let mut anc = Vec::new();
        let mut dummy_seen = BTreeSet::new();
        let mut dummy_rep = SpaHydrationAuditReport::default();
        let mut wctx = HydrationWalkerCtx {
            framework: "skip",
            allow_flight_ref_id: false,
            seen_paths: &mut dummy_seen,
            rep: &mut dummy_rep,
            budget: 512,
        };
        let nxt = walk_js_or_json_value(bytes, i, 0, &mut anc, None, &mut wctx);
        i = nxt.max(i + 1);
    }
    if matched_envelope {
        (html_s, rsc_s, chunks)
    } else {
        (in_str.to_string(), String::new(), Vec::new())
    }
}

pub fn audit_spa_hydration_rsc_json(in_str: &str) -> String {
    let (html_s, rsc_s, js_chunks) = parse_top_level_json_input(in_str);
    let rep = audit_spa_document_and_rsc(&html_s, &rsc_s, &js_chunks);

    let mut out = String::with_capacity(256 + rep.findings.len() * 192);
    out.push_str("{\"abi\":1000,\"ok\":true,\"frameworks\":[");
    for (idx, fw) in rep.frameworks.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        escape_json_str(fw, &mut out);
    }
    out.push_str("],\"next_actions\":[");
    for (idx, act) in rep.next_actions.iter().take(32).enumerate() {
        if idx > 0 {
            out.push(',');
        }
        escape_json_str(act, &mut out);
    }
    out.push_str("],\"routes\":[");
    for (idx, rt) in rep.routes.iter().take(64).enumerate() {
        if idx > 0 {
            out.push(',');
        }
        escape_json_str(rt, &mut out);
    }
    out.push_str("],\"findings\":[");
    for (idx, f) in rep.findings.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"rule_id\":");
        escape_json_str(f.rule_id, &mut out);
        out.push_str(",\"framework\":");
        escape_json_str(f.framework, &mut out);
        out.push_str(",\"cwe\":");
        escape_json_str(f.cwe, &mut out);
        out.push_str(",\"severity\":");
        escape_json_str(f.severity, &mut out);
        out.push_str(",\"cvss\":");
        out.push_str(&format!("{:.1}", f.cvss));
        out.push_str(",\"qod\":");
        out.push_str(&f.qod.to_string());
        out.push_str(",\"key_path\":");
        escape_json_str(&f.key_path, &mut out);
        out.push_str(",\"redacted_preview\":");
        escape_json_str(&f.redacted_preview, &mut out);
        out.push_str(",\"reason\":");
        escape_json_str(&f.reason, &mut out);
        out.push('}');
    }
    out.push_str("]}");
    out
}
