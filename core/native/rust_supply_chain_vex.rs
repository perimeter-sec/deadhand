// DEADHAND Rust Import-Reachable VEX SCA, Mathematical Token Checksum/AWS-ID
// & Greedy Minimum Hitting-Set Attack-Graph Chokepoint Engine (ABI v1000)
// SPDX-License-Identifier: MIT

use crate::rust_sast_lexer_engine::{strip_comments_for_lang, SourceLang};

fn json_esc_vex(raw: &str) -> String {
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

fn b64url_decode_vex(input: &[u8]) -> Option<Vec<u8>> {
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
        let n = ((clean[i] as u32) << 18) | ((clean[i + 1] as u32) << 12) | ((clean[i + 2] as u32) << 6);
        out.push(((n >> 16) & 0xFF) as u8);
        out.push(((n >> 8) & 0xFF) as u8);
    }
    Some(out)
}

fn push_unique_tok(out: &mut Vec<String>, s: String) {
    if !s.is_empty() && !out.contains(&s) {
        out.push(s);
    }
}

fn map_pkg_import_tokens(eco: &str, pkg: &str) -> Vec<String> {
    let p_trim = pkg.trim();
    let p_low = p_trim.to_ascii_lowercase();
    let e_low = eco.trim().to_ascii_lowercase();
    let mut cands: Vec<String> = Vec::new();
    if e_low == "pypi" || e_low == "python" {
        let alias = match p_low.as_str() {
            "pyyaml" => "yaml",
            "pillow" => "PIL",
            "pyopenssl" => "OpenSSL",
            "psycopg2-binary" => "psycopg2",
            "djangorestframework" => "rest_framework",
            "attrs" => "attr",
            "beautifulsoup4" => "bs4",
            "scikit-learn" => "sklearn",
            "opencv-python" | "opencv-python-headless" => "cv2",
            "pyjwt" => "jwt",
            "pycryptodome" | "pycryptodomex" => "Crypto",
            "python-jose" => "jose",
            "python-multipart" => "multipart",
            _ => "",
        };
        if !alias.is_empty() {
            push_unique_tok(&mut cands, alias.to_string());
        }
        if p_low == "pycryptodomex" {
            push_unique_tok(&mut cands, "Cryptodome".to_string());
        }
        push_unique_tok(&mut cands, p_low.replace('-', "_"));
    } else if e_low == "maven" {
        if let Some((grp, art)) = p_trim.split_once(':') {
            if let Some(sub_a) = art.strip_prefix("commons-") {
                push_unique_tok(&mut cands, format!("{}.{}", grp, sub_a.replace('-', ".")));
            }
            push_unique_tok(&mut cands, format!("{}.{}", grp, art.replace('-', ".")));
            push_unique_tok(&mut cands, grp.to_string());
        } else {
            push_unique_tok(&mut cands, p_trim.to_string());
        }
    } else if e_low == "crates.io" || e_low == "cargo" || e_low == "rust" {
        push_unique_tok(&mut cands, p_low.replace('-', "_"));
    } else if e_low == "packagist" || e_low == "composer" || e_low == "php" {
        if let Some((vend, name)) = p_trim.split_once('/') {
            let v_c = vend.trim();
            let n_c = name.trim();
            push_unique_tok(&mut cands, format!("{}\\{}", v_c, n_c));
            let n_flat = n_c.replace(['-', '_'], "");
            let v_flat = v_c.replace(['-', '_'], "");
            push_unique_tok(&mut cands, format!("{}\\{}", v_c, n_flat));
            push_unique_tok(&mut cands, format!("{}\\{}", v_flat, n_flat));
            if v_c.eq_ignore_ascii_case(n_c) || v_flat.to_ascii_lowercase().starts_with(&n_flat.to_ascii_lowercase()) {
                push_unique_tok(&mut cands, format!("{}\\", v_c));
            }
        }
        push_unique_tok(&mut cands, p_trim.to_string());
    } else if e_low == "rubygems" || e_low == "gem" || e_low == "ruby" {
        push_unique_tok(&mut cands, p_trim.to_string());
        if p_low.contains('-') {
            push_unique_tok(&mut cands, p_low.replace('-', "/"));
            push_unique_tok(&mut cands, p_low.replace('-', "_"));
        }
        if let Some(rest) = p_low.strip_prefix("ruby-") {
            push_unique_tok(&mut cands, rest.to_string());
        }
    } else if e_low == "nuget" || e_low == "csharp" || e_low == "dotnet" {
        push_unique_tok(&mut cands, p_trim.to_string());
        if p_trim.contains('-') {
            push_unique_tok(&mut cands, p_trim.replace('-', "."));
        }
    } else {
        push_unique_tok(&mut cands, p_trim.to_string());
    }
    cands
}

fn has_ident_boundary_at(hay: &str, pos: usize, len: usize) -> bool {
    let bytes = hay.as_bytes();
    let before_ok = if pos == 0 {
        true
    } else {
        let b = bytes[pos - 1];
        !(b.is_ascii_alphanumeric() || b == b'_')
    };
    let end = pos + len;
    let after_ok = if end >= bytes.len() {
        true
    } else {
        let b = bytes[end];
        !(b.is_ascii_alphanumeric() || b == b'_')
    };
    before_ok && after_ok
}

fn contains_ident_token(hay: &str, tok: &str) -> bool {
    if tok.is_empty() || hay.len() < tok.len() {
        return false;
    }
    let mut start = 0usize;
    while let Some(rel) = hay[start..].find(tok) {
        let pos = start + rel;
        if has_ident_boundary_at(hay, pos, tok.len()) {
            return true;
        }
        start = pos + tok.len().max(1);
    }
    false
}

fn js_multiline_dynamic_imports_tok(cleaned_src: &str, tok: &str) -> bool {
    for kw in ["import(", "import (", "require(", "require ("] {
        let mut cur = cleaned_src;
        while let Some(idx) = cur.find(kw) {
            let after = &cur[idx + kw.len()..];
            let win_end = after
                .char_indices()
                .nth(160)
                .map(|(p, _)| p)
                .unwrap_or(after.len());
            let win = after[..win_end].trim_start();
            for q in ['\'', '"', '`'] {
                let p_exact = format!("{}{}{}", q, tok, q);
                let p_sub = format!("{}{}/", q, tok);
                if win.starts_with(&p_exact) || win.starts_with(&p_sub) {
                    return true;
                }
            }
            cur = after;
        }
    }
    false
}

fn source_imports_token(cleaned_src: &str, lang_ext: &str, tok: &str) -> bool {
    if tok.is_empty() {
        return false;
    }
    let raw_ext = lang_ext.trim();
    let ext_seg = raw_ext.rsplit('.').next().unwrap_or(raw_ext);
    let ext = ext_seg.trim_start_matches('.').to_ascii_lowercase();
    let tok_low = tok.to_ascii_lowercase();
    let mut in_go_import = false;

    for raw_ln in cleaned_src.lines() {
        let ln = raw_ln.trim();
        if ln.is_empty() {
            continue;
        }
        match ext.as_str() {
            "py" => {
                let tok_low = tok.to_ascii_lowercase();
                if let Some(rest) = ln.strip_prefix("from ") {
                    let mod_part = rest.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
                    if mod_part == tok_low
                        || mod_part.starts_with(&format!("{}.", tok_low))
                        || mod_part.ends_with(&format!(".{}", tok_low))
                    {
                        return true;
                    }
                } else if let Some(rest) = ln.strip_prefix("import ") {
                    for seg in rest.split(',') {
                        let m = seg.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
                        if m == tok_low
                            || m.starts_with(&format!("{}.", tok_low))
                            || m.ends_with(&format!(".{}", tok_low))
                        {
                            return true;
                        }
                    }
                }
            }
            "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" | "mts" | "cts" | "vue" => {
                for q in ['\'', '"', '`'] {
                    if ln.contains(&format!("{}{}{}", q, tok, q)) || ln.contains(&format!("{}{}/", q, tok)) {
                        if ln.contains("import") || ln.contains("require") || ln.contains("from ") || ln.contains("from\"") || ln.contains("from'") {
                            return true;
                        }
                    }
                }
            }
            "go" => {
                let is_imp_start = ln.starts_with("import ") || ln.starts_with("import(") || ln.starts_with("import\t");
                if is_imp_start && ln.contains('(') && !ln.contains(')') {
                    in_go_import = true;
                }
                if is_imp_start || in_go_import {
                    for q in ['"', '`'] {
                        if ln.contains(&format!("{}{}{}", q, tok, q)) || ln.contains(&format!("{}{}/", q, tok)) {
                            return true;
                        }
                    }
                }
                if in_go_import && ln.contains(')') {
                    in_go_import = false;
                }
            }
            "java" | "kt" => {
                if ln.starts_with("import ") && ln.contains(tok) {
                    return true;
                }
            }
            "rs" => {
                let is_use = ln.starts_with("use ") || ln.contains(" use ") || ln.starts_with("extern crate ");
                if is_use && contains_ident_token(ln, tok) {
                    return true;
                }
                if ln.contains(&format!("{}::", tok)) && contains_ident_token(ln, tok) {
                    return true;
                }
            }
            "php" => {
                let ln_low = ln.to_ascii_lowercase();
                if (ln_low.starts_with("use ") || ln_low.contains(" use ") || ln_low.contains("require") || ln_low.contains("include") || ln_low.contains("new \\"))
                    && ln_low.contains(&tok_low)
                {
                    return true;
                }
            }
            "cs" => {
                let ln_low = ln.to_ascii_lowercase();
                if let Some(rest) = ln_low.strip_prefix("using ").or_else(|| ln_low.strip_prefix("global using ")) {
                    let clean_u = rest.trim_start_matches("static ").trim();
                    let ns_part = clean_u.rsplit('=').next().unwrap_or(clean_u).trim().trim_end_matches(';').trim();
                    if ns_part == tok_low || ns_part.starts_with(&format!("{}.", tok_low)) {
                        return true;
                    }
                }
            }
            "rb" => {
                let ln_low = ln.to_ascii_lowercase();
                if ln_low.starts_with("require") || ln_low.contains(" require") || ln_low.starts_with("gem ") {
                    for q in ['\'', '"'] {
                        if ln_low.contains(&format!("{}{}{}", q, tok_low, q)) || ln_low.contains(&format!("{}{}/", q, tok_low)) {
                            return true;
                        }
                    }
                }
            }
            _ => {
                let ln_low = ln.to_ascii_lowercase();
                if (ln_low.contains("use ") || ln_low.contains("using ") || ln_low.contains("require") || ln_low.contains("import"))
                    && ln_low.contains(&tok_low)
                {
                    return true;
                }
            }
        }
    }
    if matches!(ext.as_str(), "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" | "mts" | "cts" | "vue") {
        return js_multiline_dynamic_imports_tok(cleaned_src, tok);
    }
    false
}

fn evaluate_curated_symbol_reachability<'a>(
    pkg: &str,
    importing_srcs: &[&'a str],
) -> Option<(bool, &'static str)> {
    let p_low = pkg.trim().to_ascii_lowercase();
    let short_pkg = p_low.rsplit(':').next().unwrap_or(&p_low);
    match short_pkg {
        "pyyaml" => {
            let mut has_safe = false;
            for src in importing_srcs {
                for bad in [
                    "yaml.load(",
                    "yaml.load_all(",
                    "unsafe_load(",
                    "full_load(",
                    "UnsafeLoader",
                    "FullLoader",
                    "CLoader",
                ] {
                    if src.contains(bad) {
                        return Some((true, bad));
                    }
                }
                for ln in src.lines() {
                    let lt = ln.trim();
                    if lt.starts_with("from yaml import") {
                        if contains_ident_token(lt, "load")
                            || contains_ident_token(lt, "load_all")
                            || contains_ident_token(lt, "unsafe_load")
                            || contains_ident_token(lt, "full_load")
                            || contains_ident_token(lt, "Loader")
                        {
                            return Some((true, "from yaml import load"));
                        }
                    }
                }
                if src.contains("safe_load") || src.contains("CSafeLoader") || src.contains("SafeLoader") {
                    has_safe = true;
                }
            }
            if has_safe {
                Some((false, ""))
            } else {
                None
            }
        }
        "lodash" | "lodash-es" => {
            const BAD_LODASH: &[&str] = &[
                ".template(",
                ".merge(",
                ".defaultsDeep(",
                ".setWith(",
                ".zipObjectDeep(",
                "lodash/template",
                "lodash/merge",
                "lodash/defaultsDeep",
                "lodash/setWith",
                "lodash/zipObjectDeep",
                "lodash-es/template",
                "lodash-es/merge",
                "lodash-es/defaultsDeep",
                "lodash-es/setWith",
                "lodash-es/zipObjectDeep",
            ];
            for src in importing_srcs {
                for &bad in BAD_LODASH {
                    if src.contains(bad) {
                        return Some((true, bad));
                    }
                }
                for d_sym in ["template", "merge", "defaultsDeep", "setWith", "zipObjectDeep"] {
                    if src.contains(&format!("{}(", d_sym)) && contains_ident_token(src, d_sym) {
                        return Some((true, d_sym));
                    }
                }
            }
            Some((false, ""))
        }
        "commons-text" => {
            for src in importing_srcs {
                for &bad in &["StringSubstitutor", "ScriptStringLookup", "DnsStringLookup", "UrlStringLookup"] {
                    if src.contains(bad) {
                        return Some((true, bad));
                    }
                }
            }
            Some((false, ""))
        }
        "lxml" => {
            for src in importing_srcs {
                for &bad in &["resolve_entities", "XMLParser("] {
                    if src.contains(bad) {
                        return Some((true, bad));
                    }
                }
            }
            Some((false, ""))
        }
        "snakeyaml" => {
            for src in importing_srcs {
                if src.contains("new Yaml()") || (src.contains("Yaml(") && !src.contains("SafeConstructor")) {
                    return Some((true, "Yaml()"));
                }
            }
            Some((false, ""))
        }
        "fastjson" => {
            for src in importing_srcs {
                for &bad in &["JSON.parseObject(", "JSON.parse(", "AutoType"] {
                    if src.contains(bad) {
                        return Some((true, bad));
                    }
                }
            }
            Some((false, ""))
        }
        "jackson-databind" => {
            for src in importing_srcs {
                for &bad in &["enableDefaultTyping", "activateDefaultTyping"] {
                    if src.contains(bad) {
                        return Some((true, bad));
                    }
                }
            }
            Some((false, ""))
        }
        "log4j-core" => {
            for src in importing_srcs {
                for &bad in &["logger.error(", "logger.info(", "logger.warn(", "LogManager.getLogger"] {
                    if src.contains(bad) {
                        return Some((true, bad));
                    }
                }
            }
            Some((false, ""))
        }
        _ => None,
    }
}

struct VexFnDef {
    file_lbl: String,
    fn_name: String,
    body: String,
}

fn extract_lightweight_fn_defs(file_lbl: &str, ext: &str, src: &str) -> (Vec<VexFnDef>, String) {
    let mut fns: Vec<VexFnDef> = Vec::new();
    let mut top_level = String::new();
    let lines: Vec<&str> = src.lines().collect();
    if ext == "py" || ext == "rb" {
        let mut cur_name = String::new();
        let mut cur_indent = 0usize;
        let mut cur_body = String::new();
        for &ln in &lines {
            let trimmed = ln.trim();
            if trimmed.is_empty() {
                continue;
            }
            let indent = ln.len() - ln.trim_start().len();
            if let Some(after_def) = trimmed.strip_prefix("def ") {
                if !cur_name.is_empty() {
                    fns.push(VexFnDef {
                        file_lbl: file_lbl.to_string(),
                        fn_name: std::mem::take(&mut cur_name),
                        body: std::mem::take(&mut cur_body),
                    });
                }
                let nm = after_def
                    .split(|c: char| c == '(' || c.is_ascii_whitespace() || c == ':')
                    .next()
                    .unwrap_or("")
                    .trim();
                cur_name = nm.to_string();
                cur_indent = indent;
                continue;
            }
            if !cur_name.is_empty() {
                if (ext == "py" && indent > cur_indent) || (ext == "rb" && trimmed != "end") {
                    cur_body.push_str(trimmed);
                    cur_body.push('\n');
                    continue;
                } else {
                    fns.push(VexFnDef {
                        file_lbl: file_lbl.to_string(),
                        fn_name: std::mem::take(&mut cur_name),
                        body: std::mem::take(&mut cur_body),
                    });
                }
            }
            top_level.push_str(trimmed);
            top_level.push('\n');
        }
        if !cur_name.is_empty() {
            fns.push(VexFnDef {
                file_lbl: file_lbl.to_string(),
                fn_name: cur_name,
                body: cur_body,
            });
        }
    } else {
        let mut cur_name = String::new();
        let mut pending_sig_name = String::new();
        let mut brace_depth = 0i32;
        let mut cur_body = String::new();
        let mut prev_decorator = false;
        for &ln in &lines {
            let trimmed = ln.trim();
            if trimmed.is_empty() {
                continue;
            }
            let opens = trimmed.bytes().filter(|&b| b == b'{').count() as i32;
            let closes = trimmed.bytes().filter(|&b| b == b'}').count() as i32;
            if cur_name.is_empty() && opens == 0 && (trimmed.starts_with('@') || trimmed.starts_with("[Http") || trimmed.starts_with("[Route")) {
                prev_decorator = true;
                continue;
            }
            if cur_name.is_empty() && !pending_sig_name.is_empty() && opens > 0 {
                cur_name = std::mem::take(&mut pending_sig_name);
                if prev_decorator {
                    cur_body.push_str("__DEADHAND_ROUTE_ENTRYPOINT__\n");
                    prev_decorator = false;
                }
            } else if cur_name.is_empty() && trimmed.contains('(') && !trimmed.ends_with(';') {
                let mut cand_name = String::new();
                for kw in ["function ", "func ", "fn ", "fun ", "def "] {
                    if let Some(pos) = trimmed.find(kw) {
                        let rest = &trimmed[pos + kw.len()..];
                        let nm = rest
                            .split(|c: char| c == '(' || c == '<' || c.is_ascii_whitespace())
                            .find(|s| !s.is_empty())
                            .unwrap_or("");
                        if !nm.is_empty() {
                            cand_name = nm.to_string();
                            break;
                        }
                    }
                }
                if cand_name.is_empty() {
                    if let Some(lp) = trimmed.find('(') {
                        let cand = trimmed[..lp].split_whitespace().last().unwrap_or("");
                        if !cand.is_empty() && !matches!(cand, "if" | "for" | "while" | "switch" | "catch") {
                            cand_name = cand.to_string();
                        }
                    }
                }
                if !cand_name.is_empty() {
                    if opens > 0 {
                        cur_name = cand_name;
                        if prev_decorator || trimmed.starts_with("export ") {
                            cur_body.push_str("__DEADHAND_ROUTE_ENTRYPOINT__\n");
                        }
                        prev_decorator = false;
                    } else {
                        pending_sig_name = cand_name;
                        if trimmed.starts_with("export ") {
                            prev_decorator = true;
                        }
                        continue;
                    }
                } else {
                    pending_sig_name.clear();
                    prev_decorator = false;
                }
            } else if cur_name.is_empty() {
                pending_sig_name.clear();
                prev_decorator = false;
            }
            if !cur_name.is_empty() {
                cur_body.push_str(trimmed);
                cur_body.push('\n');
                brace_depth += opens - closes;
                if brace_depth <= 0 {
                    fns.push(VexFnDef {
                        file_lbl: file_lbl.to_string(),
                        fn_name: std::mem::take(&mut cur_name),
                        body: std::mem::take(&mut cur_body),
                    });
                    brace_depth = 0;
                }
            } else {
                top_level.push_str(trimmed);
                top_level.push('\n');
            }
        }
    }
    (fns, top_level)
}

fn resolve_2hop_call_chain(
    sym_lbl: &str,
    importing_files: &[(&str, &str, &str)],
    all_sources: &[(String, String, String)],
) -> (usize, String, bool) {
    if sym_lbl.is_empty() || all_sources.len() < 2 {
        let f0 = importing_files.first().map(|(_, fl, _)| *fl).unwrap_or("");
        return (1, format!("{} -> {}", f0, sym_lbl), true);
    }
    // Check which helper functions or top-level in importing files invoke `sym_lbl`
    let sym_tok = sym_lbl.trim_end_matches('(');
    let mut vuln_helpers: Vec<(String, String)> = Vec::new();
    for &(ext, fl, src) in importing_files {
        let (fns, top) = extract_lightweight_fn_defs(fl, ext, src);
        if top.contains(sym_lbl) || top.contains(sym_tok) {
            return (1, format!("{}:<module> -> {}", fl, sym_lbl), true);
        }
        for fd in fns {
            if fd.body.contains(sym_lbl) || fd.body.contains(sym_tok) {
                if matches!(fd.fn_name.as_str(), "main" | "handler" | "index" | "doGet" | "doPost")
                    || fd.body.contains("__DEADHAND_ROUTE_ENTRYPOINT__")
                {
                    return (1, format!("{}:{} -> {}", fl, fd.fn_name, sym_lbl), true);
                }
                vuln_helpers.push((fd.file_lbl, fd.fn_name));
            }
        }
    }
    if vuln_helpers.is_empty() {
        let f0 = importing_files.first().map(|(_, fl, _)| *fl).unwrap_or("");
        return (1, format!("{} -> {}", f0, sym_lbl), true);
    }
    // Search across same-language files (especially caller modules importing the helper module!) for 2-hop calls to `helper_fn(`
    let mut has_explicit_caller_module = false;
    for (ext, fl, src) in all_sources {
        let is_imp = importing_files.iter().any(|(_, ifl, _)| *ifl == fl.as_str());
        if !is_imp {
            for &(imp_ext, imp_fl, _) in importing_files {
                if imp_ext == ext.as_str() {
                    let stem = imp_fl
                        .rsplit('/')
                        .next()
                        .unwrap_or(imp_fl)
                        .split('.')
                        .next()
                        .unwrap_or("");
                    if !stem.is_empty() && stem != "*" && source_imports_token(src, ext, stem) {
                        has_explicit_caller_module = true;
                    }
                }
            }
        }
        let (fns, top) = extract_lightweight_fn_defs(fl, ext, src);
        let has_bounded_call = |hay: &str, fn_nm: &str| -> bool {
            if fn_nm.is_empty() {
                return false;
            }
            let hb = hay.as_bytes();
            let pat = format!("{}(", fn_nm);
            let mut from = 0usize;
            while let Some(rel) = hay[from..].find(&pat) {
                let pos = from + rel;
                if pos == 0 || !(hb[pos - 1].is_ascii_alphanumeric() || hb[pos - 1] == b'_') {
                    return true;
                }
                from = pos + 1;
            }
            false
        };
        for (h_file, h_fn) in &vuln_helpers {
            if has_bounded_call(&top, h_fn) {
                return (2, format!("{}:<module> -> {}:{} -> {}", fl, h_file, h_fn, sym_lbl), true);
            }
            for caller in &fns {
                if &(caller.file_lbl.clone(), caller.fn_name.clone()) != &(h_file.clone(), h_fn.clone())
                    && has_bounded_call(&caller.body, h_fn)
                {
                    return (
                        2,
                        format!("{}:{} -> {}:{} -> {}", fl, caller.fn_name, h_file, h_fn, sym_lbl),
                        true,
                    );
                }
            }
        }
    }
    // If an explicit caller module imports the helper module without calling `vuln_helpers`, mark dead helper unreachable!
    if has_explicit_caller_module {
        return (0, String::new(), false);
    }
    let (hf, hn) = &vuln_helpers[0];
    (1, format!("{}:{} -> {}", hf, hn, sym_lbl), true)
}

pub fn verify_sca_reachability_tsv_json(tsv: &str) -> String {
    let mut pkgs: Vec<(String, String)> = Vec::new();
    let mut sources: Vec<(String, String, String)> = Vec::new();
    let mut custom_syms: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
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
        if kind.eq_ignore_ascii_case("PKG") {
            pkgs.push((cols[1].trim().to_string(), cols[2].trim().to_string()));
        } else if kind.eq_ignore_ascii_case("SYM") {
            let pk_low = cols[1].trim().to_ascii_lowercase();
            let syms: Vec<String> = cols[2]
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if !pk_low.is_empty() && !syms.is_empty() {
                custom_syms.insert(pk_low, syms);
            }
        } else if kind.eq_ignore_ascii_case("SRC") {
            let meta_col = cols[1].trim();
            let raw_col = cols[2].trim();
            let ext = meta_col.rsplit('.').next().unwrap_or(meta_col).trim_start_matches('.');
            let file_lbl = if meta_col.contains('.') || meta_col.contains('/') {
                meta_col.to_string()
            } else {
                format!("*.{}", ext)
            };
            let src_bytes = if !raw_col.as_bytes().iter().any(|b| b.is_ascii_whitespace()) {
                b64url_decode_vex(raw_col.as_bytes())
                    .filter(|dec| std::str::from_utf8(dec).is_ok())
                    .unwrap_or_else(|| raw_col.as_bytes().to_vec())
            } else {
                raw_col.as_bytes().to_vec()
            };
            let lang = SourceLang::from_tag_or_sniff(ext.as_bytes(), &src_bytes);
            let stripped = strip_comments_for_lang(&src_bytes, lang);
            if let Ok(clean_s) = std::str::from_utf8(&stripped) {
                sources.push((ext.to_string(), file_lbl, clean_s.to_string()));
            }
        }
    }
    let mut out: Vec<String> = Vec::new();
    for (eco, pkg) in pkgs {
        let cands = map_pkg_import_tokens(&eco, &pkg);
        let mut matched_tok = String::new();
        let mut first_file = String::new();
        let mut importing_srcs: Vec<&str> = Vec::new();
        let mut importing_files: Vec<(&str, &str, &str)> = Vec::new();
        for (ext, f_lbl, src_txt) in &sources {
            for cand in &cands {
                if source_imports_token(src_txt, ext, cand) {
                    if matched_tok.is_empty() {
                        matched_tok = cand.clone();
                        first_file = f_lbl.clone();
                    }
                    importing_srcs.push(src_txt.as_str());
                    importing_files.push((ext.as_str(), f_lbl.as_str(), src_txt.as_str()));
                    break;
                }
            }
        }
        if !matched_tok.is_empty() {
            let custom_eval: Option<(bool, String)> = custom_syms
                .get(&pkg.trim().to_ascii_lowercase())
                .map(|s_list| {
                    for src in &importing_srcs {
                        for sym in s_list {
                            let short_s = sym.rsplit('.').next().unwrap_or(sym.as_str());
                            if src.contains(sym.as_str()) || (short_s.len() >= 4 && contains_ident_token(src, short_s)) {
                                return (true, sym.clone());
                            }
                        }
                    }
                    (false, String::new())
                });
            let sym_decision: Option<(bool, String)> = custom_eval.or_else(|| {
                evaluate_curated_symbol_reachability(&pkg, &importing_srcs)
                    .map(|(r, s)| (r, s.to_string()))
            });
            if let Some((sym_reach, sym_lbl)) = sym_decision {
                if !sym_reach {
                    out.push(format!(
                        concat!(
                            "{{\"ecosystem\":\"{}\",\"package\":\"{}\",\"reachable\":false,",
                            "\"vex_status\":\"not_affected\",\"justification\":\"code_not_reachable\",",
                            "\"importing_file\":\"{}\",\"matched_import\":\"{}\",\"qod\":86}}"
                        ),
                        json_esc_vex(&eco),
                        json_esc_vex(&pkg),
                        json_esc_vex(&first_file),
                        json_esc_vex(&matched_tok)
                    ));
                    continue;
                }
                let (hops, chain_str, live_call) =
                    resolve_2hop_call_chain(&sym_lbl, &importing_files, &sources);
                if !live_call {
                    out.push(format!(
                        concat!(
                            "{{\"ecosystem\":\"{}\",\"package\":\"{}\",\"reachable\":false,",
                            "\"vex_status\":\"not_affected\",\"justification\":\"code_not_reachable\",",
                            "\"importing_file\":\"{}\",\"matched_import\":\"{}\",\"qod\":88}}"
                        ),
                        json_esc_vex(&eco),
                        json_esc_vex(&pkg),
                        json_esc_vex(&first_file),
                        json_esc_vex(&matched_tok)
                    ));
                    continue;
                }
                out.push(format!(
                    concat!(
                        "{{\"ecosystem\":\"{}\",\"package\":\"{}\",\"reachable\":true,",
                        "\"vex_status\":\"affected\",\"justification\":\"reachable\",",
                        "\"importing_file\":\"{}\",\"qod\":99,\"matched_import\":\"{}\",",
                        "\"matched_symbol\":\"{}\",\"hop_count\":{},\"call_chain\":\"{}\"}}"
                    ),
                    json_esc_vex(&eco),
                    json_esc_vex(&pkg),
                    json_esc_vex(&first_file),
                    json_esc_vex(&matched_tok),
                    json_esc_vex(&sym_lbl),
                    hops,
                    json_esc_vex(&chain_str)
                ));
                continue;
            }
            out.push(format!(
                concat!(
                    "{{\"ecosystem\":\"{}\",\"package\":\"{}\",\"reachable\":true,",
                    "\"vex_status\":\"affected\",\"justification\":\"reachable\",",
                    "\"importing_file\":\"{}\",\"qod\":99,\"matched_import\":\"{}\"}}"
                ),
                json_esc_vex(&eco),
                json_esc_vex(&pkg),
                json_esc_vex(&first_file),
                json_esc_vex(&matched_tok)
            ));
        } else {
            out.push(format!(
                concat!(
                    "{{\"ecosystem\":\"{}\",\"package\":\"{}\",\"reachable\":false,",
                    "\"vex_status\":\"not_affected\",\"justification\":\"code_not_in_execute_path\",",
                    "\"importing_file\":\"\",\"qod\":72}}"
                ),
                json_esc_vex(&eco),
                json_esc_vex(&pkg)
            ));
        }
    }
    format!("[{}]", out.join(","))
}

pub fn crc32_ieee_bytes(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn decode_base62_u64(s: &[u8]) -> Option<u64> {
    if s.is_empty() || s.len() > 11 {
        return None;
    }
    let mut val: u64 = 0;
    for &b in s {
        let digit = match b {
            b'0'..=b'9' => (b - b'0') as u64,
            b'A'..=b'Z' => (b - b'A' + 10) as u64,
            b'a'..=b'z' => (b - b'a' + 36) as u64,
            _ => return None,
        };
        val = val.checked_mul(62)?.checked_add(digit)?;
    }
    Some(val)
}

fn decode_aws_account_from_key_id(token: &str) -> Option<String> {
    let t = token.trim();
    if t.len() != 20 {
        return None;
    }
    let up = t.to_ascii_uppercase();
    if !(up.starts_with("AKIA") || up.starts_with("ASIA") || up.starts_with("ABIA") || up.starts_with("ACCA")) {
        return None;
    }
    if up.ends_with("EXAMPLE") || up == concat!("AKIA", "1234567890ABCDEF") {
        return None;
    }
    let body = &up.as_bytes()[4..20];
    let mut bits: u128 = 0;
    for &c in body {
        let v: u128 = match c {
            b'A'..=b'Z' => (c - b'A') as u128,
            b'2'..=b'7' => (c - b'2' + 26) as u128,
            _ => return None,
        };
        bits = (bits << 5) | v;
    }
    let top48 = (bits >> 32) as u64;
    let acct_id = (top48 & 0x7FFF_FFFF_FF80) >> 7;
    if acct_id == 0 || acct_id > 999_999_999_999 {
        return None;
    }
    Some(format!("{:012}", acct_id))
}

pub fn encode_base62_u32_6(mut val: u32) -> String {
    const ALPHA: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut buf = [b'0'; 6];
    for i in (0..6).rev() {
        buf[i] = ALPHA[(val % 62) as usize];
        val /= 62;
    }
    String::from_utf8_lossy(&buf).into_owned()
}

pub fn verify_token_checksum_tsv_json(tsv: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    for raw_ln in tsv.lines() {
        let tok = raw_ln.trim();
        if tok.is_empty() {
            continue;
        }
        if tok.len() == 40
            && (tok.starts_with("ghp_")
                || tok.starts_with("gho_")
                || tok.starts_with("ghu_")
                || tok.starts_with("ghs_")
                || tok.starts_with("ghr_"))
        {
            let tail = &tok.as_bytes()[34..40];
            let valid = if let Some(chk) = decode_base62_u64(tail) {
                if chk <= u32::MAX as u64 {
                    let c_body = crc32_ieee_bytes(&tok.as_bytes()[4..34]) as u64;
                    let c_full = crc32_ieee_bytes(&tok.as_bytes()[0..34]) as u64;
                    chk == c_body || chk == c_full
                } else {
                    false
                }
            } else {
                false
            };
            let masked = format!(
                "{}...{}",
                tok.get(0..7).unwrap_or(""),
                tok.get(36..40).unwrap_or("")
            );
            out.push(format!(
                "{{\"kind\":\"github_token\",\"masked\":\"{}\",\"valid_checksum\":{},\"qod\":{}}}",
                json_esc_vex(&masked),
                if valid { "true" } else { "false" },
                if valid { 99 } else { 0 }
            ));
        } else if tok.len() == 20 && tok.is_ascii() {
            let masked = format!(
                "{}...{}",
                tok.get(0..6).unwrap_or(""),
                tok.get(16..20).unwrap_or("")
            );
            if let Some(acct) = decode_aws_account_from_key_id(tok) {
                out.push(format!(
                    "{{\"kind\":\"aws_access_key_id\",\"masked\":\"{}\",\"valid_checksum\":true,\"aws_account_id\":\"{}\",\"qod\":96}}",
                    json_esc_vex(&masked),
                    json_esc_vex(&acct)
                ));
            } else {
                out.push(format!(
                    "{{\"kind\":\"aws_access_key_id\",\"masked\":\"{}\",\"valid_checksum\":false,\"qod\":0}}",
                    json_esc_vex(&masked)
                ));
            }
        }
    }
    format!("[{}]", out.join(","))
}

pub fn compute_chokepoint_remediations_tsv_json(tsv: &str) -> String {
    let mut chains: Vec<(String, f64, Vec<String>)> = Vec::new();
    for line in tsv.lines() {
        let lt = line.trim();
        if lt.is_empty() {
            continue;
        }
        let cols: Vec<&str> = lt.splitn(3, '\t').collect();
        if cols.len() < 3 {
            continue;
        }
        let cid = cols[0].trim().to_string();
        let weight = cols[1]
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite())
            .unwrap_or(5.0);
        let nodes: Vec<String> = cols[2]
            .split('|')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if !cid.is_empty() && !nodes.is_empty() {
            chains.push((cid, weight, nodes));
        }
    }
    let mut uncovered: Vec<bool> = vec![true; chains.len()];
    let mut out: Vec<String> = Vec::new();
    for rank in 1..=3 {
        let mut best_node = String::new();
        let mut best_cnt = 0usize;
        let mut best_weight = 0.0f64;
        let mut cands: Vec<String> = Vec::new();
        for (idx, (_, _, nodes)) in chains.iter().enumerate() {
            if !uncovered[idx] {
                continue;
            }
            for n in nodes {
                if !cands.contains(n) {
                    cands.push(n.clone());
                }
            }
        }
        for cand in cands {
            let mut cnt = 0usize;
            let mut w_sum = 0.0f64;
            for (idx, (_, w, nodes)) in chains.iter().enumerate() {
                if uncovered[idx] && nodes.iter().any(|x| x == &cand) {
                    cnt += 1;
                    w_sum += *w;
                }
            }
            if cnt > best_cnt || (cnt == best_cnt && w_sum > best_weight) {
                best_cnt = cnt;
                best_weight = w_sum;
                best_node = cand;
            }
        }
        if best_cnt == 0 {
            break;
        }
        let mut broken_ids: Vec<String> = Vec::new();
        for (idx, (cid, _, nodes)) in chains.iter().enumerate() {
            if uncovered[idx] && nodes.iter().any(|x| x == &best_node) {
                uncovered[idx] = false;
                broken_ids.push(format!("\"{}\"", json_esc_vex(cid)));
            }
        }
        out.push(format!(
            "{{\"rank\":{},\"chokepoint\":\"{}\",\"chains_broken\":{},\"risk_weight_reduced\":{:.1},\"chain_ids\":[{}]}}",
            rank,
            json_esc_vex(&best_node),
            best_cnt,
            best_weight,
            broken_ids.join(",")
        ));
    }
    format!("[{}]", out.join(","))
}


