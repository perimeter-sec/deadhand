// DEADHAND Polyglot Rust 20-Format SCA Manifest, Lockfile & Supply-Chain Hygiene Parser (ABI v1000)
// SPDX-License-Identifier: MIT
// Clean-room zero-crate lexical & JSON-AST parser covering 10 ecosystems & 20+ manifest formats:
//   npm (package.json, package-lock.json, yarn.lock, pnpm-lock.yaml, .npmrc),
//   Packagist (composer.json, composer.lock),
//   PyPI (requirements.txt, Pipfile.lock, poetry.lock, uv.lock, pyproject.toml, pip.conf),
//   Go (go.mod), crates.io (Cargo.lock), RubyGems (Gemfile.lock),
//   Maven (pom.xml with ${prop} resolution, build.gradle, build.gradle.kts),
//   NuGet (*.csproj attribute/element order-independent, packages.lock.json),
//   Pub (pubspec.lock), and Hex (mix.lock).

use std::collections::{HashMap, HashSet};

use crate::rust_k8s_posture_auditor::{parse_j_val, JsonVal};

struct DepEntry {
    name: String,
    version: String,
    ecosystem: &'static str,
    purl: String,
    source_file: String,
    is_direct: bool,
}

struct LifecycleScript {
    source_file: String,
    hook: String,
    command: String,
    suspicious: bool,
}

struct RegistryUrl {
    source_file: String,
    kind: String,
    url: String,
    insecure_http: bool,
    dependency_confusion_risk: bool,
}

struct SupplyRisk {
    source_file: String,
    title: String,
    severity: &'static str,
    cvss: f64,
    cwe: &'static str,
    remediation: String,
}

#[derive(Default)]
struct ParseState {
    deps: Vec<DepEntry>,
    dep_index: HashMap<(String, &'static str, String, String), usize>,
    scripts: Vec<LifecycleScript>,
    registries: Vec<RegistryUrl>,
    seen_reg: HashSet<(String, String, String)>,
    risks: Vec<SupplyRisk>,
    seen_risk: HashSet<(String, &'static str, String)>,
}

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

pub fn build_purl_rs(eco: &str, pkg: &str, ver: &str) -> String {
    let p_type = match eco {
        "npm" => "npm",
        "PyPI" => "pypi",
        "Packagist" => "composer",
        "Go" => "golang",
        "Maven" => "maven",
        "RubyGems" => "gem",
        "crates.io" => "cargo",
        "NuGet" => "nuget",
        "Pub" => "pub",
        "Hex" => "hex",
        "SwiftPM" => "swift",
        "Conda" => "conda",
        other => {
            return format!(
                "pkg:{}/{}@{}",
                other.trim().to_ascii_lowercase(),
                pkg.trim(),
                ver.trim()
            );
        }
    };
    let clean_p = pkg.trim();
    let norm_p = if p_type == "maven" {
        if let Some((g, a)) = clean_p.split_once(':') {
            format!("{}/{}", g, a)
        } else {
            clean_p.to_string()
        }
    } else if p_type == "npm" {
        if let Some(rest) = clean_p.strip_prefix('@') {
            format!("%40{}", rest)
        } else {
            clean_p.to_string()
        }
    } else {
        clean_p.to_string()
    };
    format!("pkg:{}/{}@{}", p_type, norm_p, ver.trim())
}

impl ParseState {
    fn add_dep(&mut self, src_file: &str, eco: &'static str, pkg: &str, ver: &str, is_direct: bool) {
        let pk_trim = pkg.trim();
        let v_clean = ver.trim();
        if pk_trim.is_empty() || v_clean.is_empty() {
            return;
        }
        let emitted_name = if eco == "PyPI" {
            pk_trim.to_ascii_lowercase()
        } else {
            pk_trim.to_string()
        };
        let dedup_pkg = match eco {
            "PyPI" | "npm" | "RubyGems" | "crates.io" | "NuGet" | "Pub" | "Hex" | "SwiftPM" | "Conda" => {
                pk_trim.to_ascii_lowercase()
            }
            _ => pk_trim.to_string(),
        };
        let key = (
            src_file.to_string(),
            eco,
            dedup_pkg,
            v_clean.to_string(),
        );
        if let Some(&idx) = self.dep_index.get(&key) {
            if is_direct {
                if let Some(entry) = self.deps.get_mut(idx) {
                    entry.is_direct = true;
                }
            }
            return;
        }
        let purl = build_purl_rs(eco, &emitted_name, v_clean);
        let idx = self.deps.len();
        self.deps.push(DepEntry {
            name: emitted_name,
            version: v_clean.to_string(),
            ecosystem: eco,
            purl,
            source_file: src_file.to_string(),
            is_direct,
        });
        self.dep_index.insert(key, idx);
    }

    fn add_registry(
        &mut self,
        src_file: &str,
        kind: &str,
        url: &str,
        insecure_http: bool,
        dep_confusion: bool,
    ) {
        let u_trim = url.trim().trim_matches(|c| c == '"' || c == '\'');
        if u_trim.is_empty() {
            return;
        }
        let k = (src_file.to_string(), kind.to_string(), u_trim.to_string());
        if self.seen_reg.insert(k) {
            self.registries.push(RegistryUrl {
                source_file: src_file.to_string(),
                kind: kind.to_string(),
                url: u_trim.to_string(),
                insecure_http,
                dependency_confusion_risk: dep_confusion,
            });
        }
    }

    fn add_risk(
        &mut self,
        src_file: &str,
        title: String,
        severity: &'static str,
        cvss: f64,
        cwe: &'static str,
        remediation: String,
    ) {
        let key = (src_file.to_string(), cwe, title.clone());
        if self.seen_risk.insert(key) {
            self.risks.push(SupplyRisk {
                source_file: src_file.to_string(),
                title,
                severity,
                cvss,
                cwe,
                remediation,
            });
        }
    }

    fn to_json(&self) -> String {
        let mut out = String::with_capacity(256 + self.deps.len() * 140);
        out.push_str("{\"dependencies\":[");
        for (i, d) in self.deps.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"name\":\"");
            out.push_str(&json_esc(&d.name));
            out.push_str("\",\"version\":\"");
            out.push_str(&json_esc(&d.version));
            out.push_str("\",\"ecosystem\":\"");
            out.push_str(d.ecosystem);
            out.push_str("\",\"purl\":\"");
            out.push_str(&json_esc(&d.purl));
            out.push_str("\",\"source_file\":\"");
            out.push_str(&json_esc(&d.source_file));
            out.push_str("\",\"is_direct\":");
            out.push_str(if d.is_direct { "true" } else { "false" });
            out.push('}');
        }
        out.push_str("],\"lifecycle_scripts\":[");
        for (i, sc) in self.scripts.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"source_file\":\"");
            out.push_str(&json_esc(&sc.source_file));
            out.push_str("\",\"hook\":\"");
            out.push_str(&json_esc(&sc.hook));
            out.push_str("\",\"command\":\"");
            out.push_str(&json_esc(&sc.command));
            out.push_str("\",\"suspicious\":");
            out.push_str(if sc.suspicious { "true" } else { "false" });
            out.push('}');
        }
        out.push_str("],\"registry_urls\":[");
        for (i, rg) in self.registries.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"source_file\":\"");
            out.push_str(&json_esc(&rg.source_file));
            out.push_str("\",\"kind\":\"");
            out.push_str(&json_esc(&rg.kind));
            out.push_str("\",\"url\":\"");
            out.push_str(&json_esc(&rg.url));
            out.push_str("\",\"insecure_http\":");
            out.push_str(if rg.insecure_http { "true" } else { "false" });
            out.push_str(",\"dependency_confusion_risk\":");
            out.push_str(if rg.dependency_confusion_risk { "true" } else { "false" });
            out.push('}');
        }
        out.push_str("],\"risks\":[");
        for (i, rk) in self.risks.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"source_file\":\"");
            out.push_str(&json_esc(&rk.source_file));
            out.push_str("\",\"title\":\"");
            out.push_str(&json_esc(&rk.title));
            out.push_str("\",\"severity\":\"");
            out.push_str(rk.severity);
            out.push_str("\",\"cvss\":");
            out.push_str(&format!("{:.1}", rk.cvss));
            out.push_str(",\"cwe\":\"");
            out.push_str(rk.cwe);
            out.push_str("\",\"remediation\":\"");
            out.push_str(&json_esc(&rk.remediation));
            out.push_str("\"}");
        }
        out.push_str("]}");
        out
    }
}

fn is_url_or_path_spec(raw: &str) -> bool {
    let low = raw.trim().to_ascii_lowercase();
    low.starts_with("http://")
        || low.starts_with("https://")
        || low.starts_with("git+")
        || low.starts_with("git://")
        || low.starts_with("github:")
        || low.starts_with("file:")
        || low.starts_with("link:")
        || low.starts_with("portal:")
}

fn parse_semver_at(bytes: &[u8], start: usize) -> Option<(String, usize)> {
    let mut i = start;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == start || i >= bytes.len() || bytes[i] != b'.' {
        return None;
    }
    i += 1;
    let m_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == m_start {
        return None;
    }
    let mut extra_segs = 0usize;
    while extra_segs < 2 && i < bytes.len() && bytes[i] == b'.' {
        let p_start = i + 1;
        let mut p_end = p_start;
        while p_end < bytes.len() && bytes[p_end].is_ascii_digit() {
            p_end += 1;
        }
        if p_end > p_start {
            i = p_end;
            extra_segs += 1;
        } else {
            break;
        }
    }
    if i + 1 < bytes.len() && bytes[i] == b'-' && bytes[i + 1].is_ascii_alphanumeric() {
        let pr_start = i + 1;
        let mut pr_end = pr_start;
        while pr_end < bytes.len()
            && (bytes[pr_end].is_ascii_alphanumeric() || bytes[pr_end] == b'.' || bytes[pr_end] == b'-')
        {
            pr_end += 1;
        }
        while pr_end > pr_start && (bytes[pr_end - 1] == b'.' || bytes[pr_end - 1] == b'-') {
            pr_end -= 1;
        }
        if let Some(pr_slice) = bytes.get(pr_start..pr_end) {
            if let Ok(pr_str) = std::str::from_utf8(pr_slice) {
                let pr_low = pr_str.to_ascii_lowercase();
                if pr_low.starts_with("rc")
                    || pr_low.starts_with("alpha")
                    || pr_low.starts_with("beta")
                    || pr_low.starts_with("pre")
                    || pr_low.starts_with("dev")
                    || pr_low.starts_with("canary")
                    || pr_low.starts_with("nightly")
                    || pr_low.starts_with("snapshot")
                    || pr_low.starts_with("next")
                {
                    i = pr_end;
                }
            }
        }
    } else if i < bytes.len() && bytes[i].is_ascii_alphabetic() {
        let pr_start = i;
        let mut pr_end = pr_start;
        while pr_end < bytes.len() && (bytes[pr_end].is_ascii_alphanumeric() || bytes[pr_end] == b'.') {
            pr_end += 1;
        }
        while pr_end > pr_start && bytes[pr_end - 1] == b'.' {
            pr_end -= 1;
        }
        if let Some(pr_slice) = bytes.get(pr_start..pr_end) {
            if let Ok(pr_str) = std::str::from_utf8(pr_slice) {
                let pr_low = pr_str.to_ascii_lowercase();
                let pb = pr_low.as_bytes();
                let is_pep440_ab = pb.len() >= 2 && matches!(pb[0], b'a' | b'b') && pb[1].is_ascii_digit();
                if is_pep440_ab
                    || pr_low.starts_with("rc")
                    || pr_low.starts_with("alpha")
                    || pr_low.starts_with("beta")
                    || pr_low.starts_with("pre")
                    || pr_low.starts_with("dev")
                {
                    i = pr_end;
                }
            }
        }
    }
    let slice = bytes.get(start..i)?;
    let s = std::str::from_utf8(slice).ok()?;
    Some((s.to_string(), i))
}

fn is_unpinned_range_expr(s: &str) -> bool {
    let t = s.trim();
    t.contains('>')
        || t.contains('<')
        || t.contains('!')
        || t.contains("||")
        || t.contains(" - ")
        || t.contains('*')
        || t.contains(',')
        || t.ends_with(".x")
        || t.ends_with(".X")
}

fn extract_clean_ver(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || is_url_or_path_spec(trimmed) {
        return None;
    }
    let clean_ws = trimmed.strip_prefix("workspace:").unwrap_or(trimmed).trim();
    if clean_ws == "*" || clean_ws == "^" || clean_ws == "~" || is_unpinned_range_expr(clean_ws) {
        return None;
    }
    let b = clean_ws.as_bytes();
    let mut idx = 0usize;
    while idx < b.len() {
        if b[idx].is_ascii_digit() {
            if let Some((ver, end_i)) = parse_semver_at(b, idx) {
                let tail = &b[end_i..];
                if tail.starts_with(b".*") || tail.starts_with(b".x") || tail.starts_with(b".X") {
                    return None;
                }
                return Some(ver);
            }
            while idx < b.len() && b[idx].is_ascii_digit() {
                idx += 1;
            }
        } else {
            idx += 1;
        }
    }
    None
}

fn extract_leading_ver(raw: &str) -> Option<String> {
    let mut t = raw.trim().trim_matches(|c| c == '"' || c == '\'').trim();
    if let Some(rest) = t.strip_prefix('v').or_else(|| t.strip_prefix('V')) {
        if rest.as_bytes().first().map(|c| c.is_ascii_digit()).unwrap_or(false) {
            t = rest;
        }
    }
    let b = t.as_bytes();
    let (ver, end_i) = parse_semver_at(b, 0)?;
    if end_i < b.len()
        && (b[end_i] == b'*'
            || b[end_i..].starts_with(b".*")
            || b[end_i..].starts_with(b".x")
            || b[end_i..].starts_with(b".X"))
    {
        return None;
    }
    Some(ver)
}

fn is_word_byte_sc(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn contains_word_ci_sc(hay: &str, word_low: &str) -> bool {
    let low = hay.to_ascii_lowercase();
    let hb = low.as_bytes();
    let wb = word_low.as_bytes();
    if wb.is_empty() || hb.len() < wb.len() {
        return false;
    }
    let mut i = 0usize;
    while i + wb.len() <= hb.len() {
        if hb.get(i..i + wb.len()) == Some(wb) {
            let l_ok = i == 0 || !is_word_byte_sc(hb[i - 1]);
            let r_ok = i + wb.len() == hb.len() || !is_word_byte_sc(hb[i + wb.len()]);
            if l_ok && r_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn has_suspicious_manifest_hook_sc(cmd: &str) -> bool {
    for kw in ["curl", "wget", "powershell", "pwsh", "nc", "ncat", "iwr"] {
        if contains_word_ci_sc(cmd, kw) {
            return true;
        }
    }
    let low = cmd.to_ascii_lowercase();
    if low.contains("invoke-webrequest") || low.contains("eval(") || low.contains("eval (") {
        return true;
    }
    let lb = low.as_bytes();
    for (bin_nm, flag_nm) in [
        ("sh", "-c"),
        ("bash", "-c"),
        ("zsh", "-c"),
        ("node", "-e"),
        ("python", "-c"),
        ("python3", "-c"),
        ("base64", "-d"),
    ] {
        let bb = bin_nm.as_bytes();
        let fb = flag_nm.as_bytes();
        if lb.len() >= bb.len() {
            let mut i = 0usize;
            while i + bb.len() <= lb.len() {
                if lb.get(i..i + bb.len()) == Some(bb)
                    && (i == 0 || !is_word_byte_sc(lb[i - 1]))
                    && (i + bb.len() == lb.len() || !is_word_byte_sc(lb[i + bb.len()]))
                {
                    let mut k = i + bb.len();
                    while k < lb.len() && lb[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if lb.get(k..k + fb.len()) == Some(fb) {
                        let fe = k + fb.len();
                        if fe == lb.len() || !is_word_byte_sc(lb[fe]) {
                            return true;
                        }
                    }
                }
                i += 1;
            }
        }
    }
    false
}

fn json_val_to_script_cmd(v: &JsonVal) -> Option<String> {
    match v {
        JsonVal::Str(s) => Some(s.clone()),
        JsonVal::Arr(arr) => {
            let parts: Vec<&str> = arr.iter().filter_map(|it| it.as_str()).collect();
            if parts.is_empty() {
                None
            } else {
                Some(parts.join(" && "))
            }
        }
        _ => None,
    }
}

fn parse_package_or_composer_json(
    src_file: &str,
    fname_low: &str,
    content: &str,
    is_npm: bool,
    st: &mut ParseState,
) {
    let Some((ast, _)) = parse_j_val(content.as_bytes(), 0, 0) else {
        return;
    };
    let eco = if is_npm { "npm" } else { "Packagist" };

    if let Some(scripts) = ast.get("scripts").and_then(|v| v.as_obj()) {
        const LIFECYCLE_HOOKS: &[&str] = &[
            "preinstall",
            "install",
            "postinstall",
            "preuninstall",
            "pre-install-cmd",
            "post-install-cmd",
            "pre-update-cmd",
            "post-update-cmd",
        ];
        let mut emitted_hook_risk = false;
        for &hk in LIFECYCLE_HOOKS {
            if let Some((_, val)) = scripts.iter().find(|(k, _)| k == hk) {
                if let Some(cmd_s) = json_val_to_script_cmd(val) {
                    let trimmed = cmd_s.trim();
                    if !trimmed.is_empty() {
                        let susp = has_suspicious_manifest_hook_sc(trimmed);
                        st.scripts.push(LifecycleScript {
                            source_file: src_file.to_string(),
                            hook: hk.to_string(),
                            command: trimmed.to_string(),
                            suspicious: susp,
                        });
                        if susp && !emitted_hook_risk {
                            emitted_hook_risk = true;
                            st.add_risk(
                                src_file,
                                format!(
                                    "Suspicious Package Lifecycle Hook '{}' Executes Shell/Network Payload ({})",
                                    hk, fname_low
                                ),
                                "Critical",
                                9.3,
                                "CWE-506",
                                format!(
                                    "`{}` ichidagi `{}` lifecycle skriptini tekshiring va CI da `npm ci --ignore-scripts` rejimini yoqing.",
                                    fname_low, hk
                                ),
                            );
                        }
                    }
                }
            }
        }
    }

    if is_npm {
        if let Some(pub_reg) = ast
            .get("publishConfig")
            .and_then(|v| v.get("registry"))
            .and_then(|v| v.as_str())
        {
            let low_r = pub_reg.trim().to_ascii_lowercase();
            st.add_registry(src_file, "publishConfig.registry", pub_reg, low_r.starts_with("http://"), false);
        }
    } else if let Some(repos) = ast.get("repositories").and_then(|v| v.as_arr()) {
        for r_it in repos {
            if let Some(u) = r_it.get("url").and_then(|v| v.as_str()) {
                let low_u = u.trim().to_ascii_lowercase();
                st.add_registry(src_file, "composer-repository", u, low_u.starts_with("http://"), false);
            }
        }
    }

    let primary_sec = if is_npm { "dependencies" } else { "require" };
    let mut unpinned: Vec<String> = Vec::new();
    if let Some(sec) = ast.get(primary_sec).and_then(|v| v.as_obj()) {
        for (dk, dv_val) in sec {
            if !is_npm && (dk == "php" || dk.starts_with("ext-")) {
                continue;
            }
            if let Some(dv) = dv_val.as_str() {
                let vt = dv.trim();
                if vt == "*"
                    || vt.eq_ignore_ascii_case("latest")
                    || vt.starts_with("http://")
                    || vt.starts_with("git+http://")
                {
                    unpinned.push(format!("{}:{}", dk, vt));
                    if vt.starts_with("http://") || vt.starts_with("git+http://") {
                        st.add_registry(src_file, "dependency-url", vt, true, false);
                    }
                }
            }
        }
    }
    if !unpinned.is_empty() {
        let top3: Vec<&str> = unpinned.iter().take(3).map(String::as_str).collect();
        st.add_risk(
            src_file,
            format!("Unpinned Wildcard or Insecure HTTP Dependency in {} ({})", fname_low, top3.join(", ")),
            "Medium",
            6.5,
            "CWE-1104",
            "Production bog'liqliklarda `*`/`latest`/`http://` o'rniga aniq versiya va lockfile (`package-lock.json`) ishlating.".to_string(),
        );
    }

    let dep_sections: &[(&str, bool)] = if is_npm {
        &[("dependencies", true), ("devDependencies", true)]
    } else {
        &[("require", true), ("require-dev", false)]
    };
    for &(sec_name, is_dir) in dep_sections {
        if let Some(sec) = ast.get(sec_name).and_then(|v| v.as_obj()) {
            for (pkg, raw_v) in sec {
                if !is_npm && (pkg == "php" || pkg.starts_with("ext-")) {
                    continue;
                }
                let v_str = raw_v
                    .as_str()
                    .or_else(|| raw_v.get("version").and_then(|x| x.as_str()))
                    .unwrap_or("");
                let (eff_pkg, eff_ver_spec) = if is_npm {
                    if let Some(npm_rest) = v_str.trim().strip_prefix("npm:") {
                        let search_from = if npm_rest.starts_with('@') { 1 } else { 0 };
                        if let Some(rel_at) = npm_rest.get(search_from..).and_then(|t| t.find('@')) {
                            let split_at = search_from + rel_at;
                            let real_p = npm_rest.get(..split_at).unwrap_or("").trim();
                            let real_v = npm_rest.get(split_at + 1..).unwrap_or("").trim();
                            if is_valid_npm_name(real_p) && !real_v.is_empty() {
                                (real_p, real_v)
                            } else {
                                (pkg.as_str(), npm_rest)
                            }
                        } else {
                            (pkg.as_str(), v_str)
                        }
                    } else {
                        (pkg.as_str(), v_str)
                    }
                } else {
                    (pkg.as_str(), v_str)
                };
                if let Some(ver) = extract_clean_ver(eff_ver_spec) {
                    st.add_dep(src_file, eco, eff_pkg, &ver, is_dir);
                }
            }
        }
    }
}

fn collect_npm_lock_deps_tree(
    src_file: &str,
    deps_obj: &[(String, JsonVal)],
    depth: usize,
    st: &mut ParseState,
) {
    if depth > 8 {
        return;
    }
    for (pkg_nm, meta) in deps_obj {
        if let Some(ver_s) = meta.get("version").and_then(|v| v.as_str()) {
            if let Some(ver) = extract_clean_ver(ver_s) {
                st.add_dep(src_file, "npm", pkg_nm, &ver, depth == 0);
            }
        }
        if let Some(sub_deps) = meta.get("dependencies").and_then(|v| v.as_obj()) {
            collect_npm_lock_deps_tree(src_file, sub_deps, depth + 1, st);
        }
    }
}

fn skip_json_ws_bytes(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn record_npm_pkg_lock_entry(
    src_file: &str,
    p_key: &str,
    meta: &JsonVal,
    direct_names: &mut HashSet<String>,
    st: &mut ParseState,
) {
    if p_key.is_empty() {
        for k_sec in ["dependencies", "devDependencies"] {
            if let Some(d_obj) = meta.get(k_sec).and_then(|v| v.as_obj()) {
                for (dn, _) in d_obj {
                    direct_names.insert(dn.to_ascii_lowercase());
                }
            }
        }
        return;
    }
    let pkg_nm = p_key
        .rsplit_once("node_modules/")
        .map(|(_, n)| n)
        .unwrap_or(p_key)
        .trim();
    if pkg_nm.is_empty() {
        return;
    }
    let is_top_nm = p_key
        .strip_prefix("node_modules/")
        .map(|rest| !rest.contains("node_modules/"))
        .unwrap_or(false);
    let is_dir = if !direct_names.is_empty() {
        direct_names.contains(&pkg_nm.to_ascii_lowercase())
    } else {
        is_top_nm
    };
    if let Some(ver_s) = meta.get("version").and_then(|v| v.as_str()) {
        if let Some(ver) = extract_clean_ver(ver_s) {
            st.add_dep(src_file, "npm", pkg_nm, &ver, is_dir);
        }
    }
    if let Some(res_u) = meta.get("resolved").and_then(|v| v.as_str()) {
        if res_u.trim().to_ascii_lowercase().starts_with("http://") {
            st.add_registry(src_file, "resolved-tarball", res_u, true, false);
        }
    }
}

fn stream_npm_packages_prefix(src_file: &str, b: &[u8], open_brace: usize, st: &mut ParseState) {
    if b.get(open_brace) != Some(&b'{') {
        return;
    }
    let mut direct_names: HashSet<String> = HashSet::new();
    let mut i = skip_json_ws_bytes(b, open_brace + 1);
    while i < b.len() && b[i] == b'"' {
        let Some((JsonVal::Str(p_key), ni)) = parse_j_val(b, i, 1) else {
            break;
        };
        let colon_i = skip_json_ws_bytes(b, ni);
        if b.get(colon_i) != Some(&b':') {
            break;
        }
        let val_i = skip_json_ws_bytes(b, colon_i + 1);
        if let Some((meta, after_v)) = parse_j_val(b, val_i, 2) {
            record_npm_pkg_lock_entry(src_file, &p_key, &meta, &mut direct_names, st);
            let next_i = skip_json_ws_bytes(b, after_v);
            if b.get(next_i) == Some(&b',') {
                i = skip_json_ws_bytes(b, next_i + 1);
                continue;
            }
            break;
        } else if b.get(val_i) == Some(&b'{') && !p_key.is_empty() {
            let mut inner_obj = Vec::new();
            let mut fk_i = skip_json_ws_bytes(b, val_i + 1);
            while fk_i < b.len() && b[fk_i] == b'"' {
                let Some((JsonVal::Str(fk), fni)) = parse_j_val(b, fk_i, 2) else {
                    break;
                };
                let fcol = skip_json_ws_bytes(b, fni);
                if b.get(fcol) != Some(&b':') {
                    break;
                }
                let fval_i = skip_json_ws_bytes(b, fcol + 1);
                let Some((fv, fafter)) = parse_j_val(b, fval_i, 3) else {
                    break;
                };
                inner_obj.push((fk, fv));
                let fnxt = skip_json_ws_bytes(b, fafter);
                if b.get(fnxt) == Some(&b',') {
                    fk_i = skip_json_ws_bytes(b, fnxt + 1);
                } else {
                    break;
                }
            }
            if !inner_obj.is_empty() {
                let partial_meta = JsonVal::Obj(inner_obj);
                record_npm_pkg_lock_entry(src_file, &p_key, &partial_meta, &mut direct_names, st);
            }
            break;
        } else {
            break;
        }
    }
}

fn stream_npm_v1_deps_prefix(
    src_file: &str,
    b: &[u8],
    open_brace: usize,
    depth: usize,
    st: &mut ParseState,
) {
    if depth > 16 || b.get(open_brace) != Some(&b'{') {
        return;
    }
    let mut i = skip_json_ws_bytes(b, open_brace + 1);
    while i < b.len() && b[i] == b'"' {
        let Some((JsonVal::Str(pkg_nm), ni)) = parse_j_val(b, i, 1) else {
            break;
        };
        let colon_i = skip_json_ws_bytes(b, ni);
        if b.get(colon_i) != Some(&b':') {
            break;
        }
        let val_i = skip_json_ws_bytes(b, colon_i + 1);
        if let Some((meta, after_v)) = parse_j_val(b, val_i, 2) {
            if !pkg_nm.is_empty() {
                if let Some(ver_s) = meta.get("version").and_then(|v| v.as_str()) {
                    if let Some(ver) = extract_clean_ver(ver_s) {
                        st.add_dep(src_file, "npm", &pkg_nm, &ver, depth == 0);
                    }
                }
                if let Some(sub_deps) = meta.get("dependencies").and_then(|v| v.as_obj()) {
                    collect_npm_lock_deps_tree(src_file, sub_deps, depth + 1, st);
                }
            }
            let next_i = skip_json_ws_bytes(b, after_v);
            if b.get(next_i) == Some(&b',') {
                i = skip_json_ws_bytes(b, next_i + 1);
                continue;
            }
            break;
        } else if b.get(val_i) == Some(&b'{') && !pkg_nm.is_empty() {
            let mut fk_i = skip_json_ws_bytes(b, val_i + 1);
            while fk_i < b.len() && b[fk_i] == b'"' {
                let Some((JsonVal::Str(fk), fni)) = parse_j_val(b, fk_i, 2) else {
                    break;
                };
                let fcol = skip_json_ws_bytes(b, fni);
                if b.get(fcol) != Some(&b':') {
                    break;
                }
                let fval_i = skip_json_ws_bytes(b, fcol + 1);
                if fk == "dependencies" && b.get(fval_i) == Some(&b'{') {
                    stream_npm_v1_deps_prefix(src_file, b, fval_i, depth + 1, st);
                    break;
                }
                let Some((fv, fafter)) = parse_j_val(b, fval_i, 3) else {
                    break;
                };
                if fk == "version" {
                    if let Some(ver_s) = fv.as_str() {
                        if let Some(ver) = extract_clean_ver(ver_s) {
                            st.add_dep(src_file, "npm", &pkg_nm, &ver, depth == 0);
                        }
                    }
                }
                let fnxt = skip_json_ws_bytes(b, fafter);
                if b.get(fnxt) == Some(&b',') {
                    fk_i = skip_json_ws_bytes(b, fnxt + 1);
                } else {
                    break;
                }
            }
            break;
        } else {
            break;
        }
    }
}

fn parse_package_lock_truncated(src_file: &str, b: &[u8], st: &mut ParseState) {
    let i0 = skip_json_ws_bytes(b, 0);
    if b.get(i0) != Some(&b'{') {
        return;
    }
    let mut i = skip_json_ws_bytes(b, i0 + 1);
    while i < b.len() && b[i] == b'"' {
        let Some((JsonVal::Str(top_k), ni)) = parse_j_val(b, i, 1) else {
            break;
        };
        let colon_i = skip_json_ws_bytes(b, ni);
        if b.get(colon_i) != Some(&b':') {
            break;
        }
        let val_i = skip_json_ws_bytes(b, colon_i + 1);
        if top_k == "packages" && b.get(val_i) == Some(&b'{') {
            if let Some((JsonVal::Obj(pkgs), after_v)) = parse_j_val(b, val_i, 1) {
                let mut direct_names: HashSet<String> = HashSet::new();
                for (p_key, meta) in &pkgs {
                    record_npm_pkg_lock_entry(src_file, p_key, meta, &mut direct_names, st);
                }
                let next_i = skip_json_ws_bytes(b, after_v);
                if b.get(next_i) == Some(&b',') {
                    i = skip_json_ws_bytes(b, next_i + 1);
                    continue;
                }
                break;
            }
            stream_npm_packages_prefix(src_file, b, val_i, st);
            return;
        }
        if top_k == "dependencies" && b.get(val_i) == Some(&b'{') {
            stream_npm_v1_deps_prefix(src_file, b, val_i, 0, st);
            return;
        }
        let Some((_, after_v)) = parse_j_val(b, val_i, 1) else {
            break;
        };
        let next_i = skip_json_ws_bytes(b, after_v);
        if b.get(next_i) == Some(&b',') {
            i = skip_json_ws_bytes(b, next_i + 1);
        } else {
            break;
        }
    }
}

fn parse_package_lock_json(src_file: &str, content: &str, st: &mut ParseState) {
    let Some((ast, _)) = parse_j_val(content.as_bytes(), 0, 0) else {
        parse_package_lock_truncated(src_file, content.as_bytes(), st);
        return;
    };
    let mut direct_names: HashSet<String> = HashSet::new();
    if let Some(pkgs) = ast.get("packages").and_then(|v| v.as_obj()) {
        if let Some((_, root_meta)) = pkgs.iter().find(|(k, _)| k.is_empty()) {
            record_npm_pkg_lock_entry(src_file, "", root_meta, &mut direct_names, st);
        }
        for (p_key, meta) in pkgs {
            if !p_key.is_empty() {
                record_npm_pkg_lock_entry(src_file, p_key, meta, &mut direct_names, st);
            }
        }
    }
    if let Some(deps_obj) = ast.get("dependencies").and_then(|v| v.as_obj()) {
        collect_npm_lock_deps_tree(src_file, deps_obj, 0, st);
    }
}

fn is_valid_npm_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 214 {
        return false;
    }
    let body = name.strip_prefix('@').unwrap_or(name);
    !body.is_empty()
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
}

fn extract_yarn_header_pkg(header_line: &str) -> Option<String> {
    let no_colon = header_line.trim().strip_suffix(':')?.trim();
    let first_desc = no_colon.split(',').next()?.trim();
    let unq = first_desc.trim_matches(|c| c == '"' || c == '\'').trim();
    if unq.is_empty() || unq == "__metadata" {
        return None;
    }
    let (pkg, spec_tail) = if let Some(after_at) = unq.strip_prefix('@') {
        let pos = after_at.find('@')?;
        let sub = after_at.get(..pos)?;
        let tail = after_at.get(pos + 1..).unwrap_or("");
        (format!("@{}", sub), tail)
    } else {
        let pos = unq.find('@')?;
        let tail = unq.get(pos + 1..).unwrap_or("");
        (unq.get(..pos)?.to_string(), tail)
    };
    if let Some(npm_alias) = spec_tail.strip_prefix("npm:") {
        let s_from = if npm_alias.starts_with('@') { 1 } else { 0 };
        if let Some(rel_at) = npm_alias.get(s_from..).and_then(|t| t.find('@')) {
            let split_at = s_from + rel_at;
            if let Some(real_pkg) = npm_alias.get(..split_at) {
                if is_valid_npm_name(real_pkg) {
                    return Some(real_pkg.to_string());
                }
            }
        }
    }
    if is_valid_npm_name(&pkg) {
        Some(pkg)
    } else {
        None
    }
}

fn parse_yarn_lock(src_file: &str, content: &str, st: &mut ParseState) {
    let mut current_pkg: Option<String> = None;
    for raw_ln in content.lines() {
        let trimmed = raw_ln.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw_ln.len() - raw_ln.trim_start().len();
        if indent == 0 {
            current_pkg = extract_yarn_header_pkg(trimmed);
            continue;
        }
        if let Some(ref pkg) = current_pkg {
            let ver_rest = trimmed
                .strip_prefix("version:")
                .or_else(|| trimmed.strip_prefix("version "));
            if let Some(vr) = ver_rest {
                if let Some(ver) = extract_leading_ver(vr) {
                    st.add_dep(src_file, "npm", pkg, &ver, false);
                    current_pkg = None;
                }
            }
        }
    }
}

fn parse_pnpm_pkg_key(raw_key: &str) -> Option<(String, String)> {
    let mut k = raw_key.trim().strip_suffix(':')?.trim();
    k = k.trim_matches(|c| c == '"' || c == '\'').trim();
    if let Some((before_paren, _)) = k.split_once('(') {
        k = before_paren.trim();
    }
    k = k.strip_prefix('/').unwrap_or(k);
    if k.is_empty() {
        return None;
    }
    // Format A (pnpm v6 / v9): `@scope/pkg@1.2.3` or `pkg@1.2.3`
    let search_from = if k.starts_with('@') { 1 } else { 0 };
    if let Some(tail) = k.get(search_from..) {
        if let Some(rel_at) = tail.rfind('@') {
            let split_at = search_from + rel_at;
            if let (Some(pkg_p), Some(ver_p)) = (k.get(..split_at), k.get(split_at + 1..)) {
                let ver_base = ver_p.split('_').next().unwrap_or(ver_p);
                if is_valid_npm_name(pkg_p) {
                    if let Some(ver) = extract_leading_ver(ver_base) {
                        return Some((pkg_p.to_string(), ver));
                    }
                }
            }
        }
    }
    // Format B (pnpm v5): `@scope/pkg/1.2.3` or `pkg/1.2.3`
    if let Some((pkg_p, ver_p)) = k.rsplit_once('/') {
        let ver_base = ver_p.split('_').next().unwrap_or(ver_p);
        if is_valid_npm_name(pkg_p) {
            if let Some(ver) = extract_leading_ver(ver_base) {
                return Some((pkg_p.to_string(), ver));
            }
        }
    }
    None
}

fn parse_pnpm_lock_yaml(src_file: &str, content: &str, st: &mut ParseState) {
    let mut section = "";
    let mut direct_pkgs: HashSet<String> = HashSet::new();
    let mut in_direct_sub = false;
    let mut cur_direct_pkg: Option<String> = None;

    for raw_ln in content.lines() {
        let trimmed = raw_ln.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw_ln.len() - raw_ln.trim_start().len();
        if indent == 0 {
            cur_direct_pkg = None;
            in_direct_sub = false;
            if let Some(sec_nm) = trimmed.strip_suffix(':') {
                section = sec_nm.trim();
                if matches!(section, "dependencies" | "devDependencies") {
                    in_direct_sub = true;
                }
            }
            continue;
        }
        if section == "importers" && indent <= 4 {
            cur_direct_pkg = None;
            if let Some(k_nm) = trimmed.strip_suffix(':') {
                in_direct_sub = matches!(
                    k_nm.trim(),
                    "dependencies" | "devDependencies" | "optionalDependencies"
                );
                if in_direct_sub {
                    continue;
                }
            }
        }
        if in_direct_sub && (section == "importers" || matches!(section, "dependencies" | "devDependencies")) {
            if let Some(k_only) = trimmed.strip_suffix(':') {
                let pk = k_only.trim().trim_matches(|c| c == '"' || c == '\'');
                if is_valid_npm_name(pk) {
                    direct_pkgs.insert(pk.to_ascii_lowercase());
                    cur_direct_pkg = Some(pk.to_string());
                }
                continue;
            }
            if let Some((k_p, v_p)) = trimmed.split_once(':') {
                let kt = k_p.trim().trim_matches(|c| c == '"' || c == '\'');
                let vt = v_p.trim().trim_matches(|c| c == '"' || c == '\'');
                let v_head = vt.split('(').next().unwrap_or(vt);
                if kt == "version" {
                    if let Some(ref d_pkg) = cur_direct_pkg {
                        if let Some(ver) = extract_leading_ver(v_head) {
                            st.add_dep(src_file, "npm", d_pkg, &ver, true);
                        }
                    }
                } else if is_valid_npm_name(kt) {
                    direct_pkgs.insert(kt.to_ascii_lowercase());
                    if let Some(ver) = extract_leading_ver(v_head) {
                        st.add_dep(src_file, "npm", kt, &ver, true);
                    }
                }
                continue;
            }
        }
        if trimmed.ends_with(':') {
            if let Some((pkg, ver)) = parse_pnpm_pkg_key(trimmed) {
                let is_dir = direct_pkgs.contains(&pkg.to_ascii_lowercase());
                st.add_dep(src_file, "npm", &pkg, &ver, is_dir);
            }
        }
    }
}

fn record_composer_lock_item(src_file: &str, item: &JsonVal, is_dir: bool, st: &mut ParseState) {
    let Some(name) = item.get("name").and_then(|v| v.as_str()) else {
        return;
    };
    if name == "php" || name.starts_with("ext-") {
        return;
    }
    if let Some(ver_s) = item.get("version").and_then(|v| v.as_str()) {
        if let Some(ver) = extract_clean_ver(ver_s) {
            st.add_dep(src_file, "Packagist", name, &ver, is_dir);
        }
    }
}

fn parse_composer_lock_truncated(src_file: &str, b: &[u8], st: &mut ParseState) {
    let i0 = skip_json_ws_bytes(b, 0);
    if b.get(i0) != Some(&b'{') {
        return;
    }
    let mut i = skip_json_ws_bytes(b, i0 + 1);
    while i < b.len() && b[i] == b'"' {
        let Some((JsonVal::Str(top_k), ni)) = parse_j_val(b, i, 1) else {
            break;
        };
        let colon_i = skip_json_ws_bytes(b, ni);
        if b.get(colon_i) != Some(&b':') {
            break;
        }
        let val_i = skip_json_ws_bytes(b, colon_i + 1);
        if (top_k == "packages" || top_k == "packages-dev") && b.get(val_i) == Some(&b'[') {
            let is_dir = top_k == "packages";
            let mut el_i = skip_json_ws_bytes(b, val_i + 1);
            let mut arr_closed_after: Option<usize> = None;
            if b.get(el_i) == Some(&b']') {
                arr_closed_after = Some(el_i + 1);
            } else {
                while el_i < b.len() {
                    let Some((item, after_el)) = parse_j_val(b, el_i, 2) else {
                        return;
                    };
                    record_composer_lock_item(src_file, &item, is_dir, st);
                    let nxt = skip_json_ws_bytes(b, after_el);
                    if b.get(nxt) == Some(&b',') {
                        el_i = skip_json_ws_bytes(b, nxt + 1);
                    } else if b.get(nxt) == Some(&b']') {
                        arr_closed_after = Some(nxt + 1);
                        break;
                    } else {
                        return;
                    }
                }
            }
            if let Some(after_arr) = arr_closed_after {
                let next_top = skip_json_ws_bytes(b, after_arr);
                if b.get(next_top) == Some(&b',') {
                    i = skip_json_ws_bytes(b, next_top + 1);
                    continue;
                }
            }
            return;
        }
        let Some((_, after_v)) = parse_j_val(b, val_i, 1) else {
            break;
        };
        let next_i = skip_json_ws_bytes(b, after_v);
        if b.get(next_i) == Some(&b',') {
            i = skip_json_ws_bytes(b, next_i + 1);
        } else {
            break;
        }
    }
}

fn parse_composer_lock(src_file: &str, content: &str, st: &mut ParseState) {
    let Some((ast, _)) = parse_j_val(content.as_bytes(), 0, 0) else {
        parse_composer_lock_truncated(src_file, content.as_bytes(), st);
        return;
    };
    for (sec_key, is_dir) in [("packages", true), ("packages-dev", false)] {
        if let Some(arr) = ast.get(sec_key).and_then(|v| v.as_arr()) {
            for item in arr {
                record_composer_lock_item(src_file, item, is_dir, st);
            }
        }
    }
}

fn parse_pep508_pinned_req(raw_spec: &str) -> Option<(String, String)> {
    let mut s = raw_spec
        .trim()
        .trim_matches(|c| c == '"' || c == '\'' || c == ',');
    if let Some((before_semi, _)) = s.split_once(';') {
        s = before_semi.trim();
    }
    if let Some((before_hash, _)) = s.split_once("--hash") {
        s = before_hash.trim();
    }
    if s.is_empty() || s.starts_with('-') {
        return None;
    }
    let low = s.to_ascii_lowercase();
    if low.starts_with("python ") || low.starts_with("python=") {
        return None;
    }
    let b = s.as_bytes();
    let mut i = 0usize;
    while i < b.len() && (b[i].is_ascii_alphanumeric() || matches!(b[i], b'.' | b'_' | b'-')) {
        i += 1;
    }
    if i == 0 {
        return None;
    }
    let pkg = s.get(..i)?.to_ascii_lowercase();
    while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
    }
    if i < b.len() && b[i] == b'[' {
        i += 1;
        while i < b.len() && b[i] != b']' {
            let ch = b[i];
            if !(ch.is_ascii_alphanumeric() || matches!(ch, b',' | b'.' | b'_' | b'-' | b' ' | b'\t')) {
                return None;
            }
            i += 1;
        }
        if i >= b.len() || b[i] != b']' {
            return None;
        }
        i += 1;
    }
    while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
    }
    let op_rest = s.get(i..)?;
    // CRITICAL Trap 15: match ONLY `==` and `~=`, rejecting `>=`, `<=`, `!=`, `>`, `<`
    let after_op = if let Some(r) = op_rest.strip_prefix("===") {
        r
    } else if let Some(r) = op_rest.strip_prefix("==") {
        r
    } else if let Some(r) = op_rest.strip_prefix("~=") {
        r
    } else {
        return None;
    };
    let ver = extract_leading_ver(after_op)?;
    Some((pkg, ver))
}

fn check_index_line_hygiene(
    src_file: &str,
    clean_ln: &str,
    st: &mut ParseState,
) -> bool {
    let low = clean_ln.to_ascii_lowercase();
    let mut flagged = false;
    for flag in ["--extra-index-url", "--trusted-host", "--index-url", "--find-links"] {
        if let Some(pos) = low.find(flag) {
            let after = clean_ln.get(pos + flag.len()..).unwrap_or("");
            let val = after
                .trim_start_matches(|c: char| c.is_ascii_whitespace() || c == '=')
                .split_whitespace()
                .next()
                .unwrap_or("");
            let is_http = val.to_ascii_lowercase().starts_with("http://");
            let is_conf = flag == "--extra-index-url" || flag == "--trusted-host";
            let kind = flag.trim_start_matches('-');
            if !val.is_empty() {
                st.add_registry(src_file, kind, val, is_http, is_conf);
            }
            if is_conf || is_http {
                flagged = true;
            }
        }
    }
    for k in ["extra-index-url", "index-url", "registry", "trusted-host"] {
        if let Some(pos) = low.find(k) {
            let before_dash = pos > 0 && low.as_bytes().get(pos - 1) == Some(&b'-');
            if before_dash {
                continue;
            }
            let after = clean_ln.get(pos + k.len()..).unwrap_or("");
            let trimmed_eq = after.trim_start();
            if !(trimmed_eq.starts_with('=') || trimmed_eq.starts_with(':')) {
                continue;
            }
            let val = trimmed_eq
                .trim_start_matches(|c: char| c == '=' || c == ':' || c.is_ascii_whitespace())
                .trim_matches(|c| c == '"' || c == '\'')
                .split_whitespace()
                .next()
                .unwrap_or("");
            if val.is_empty() {
                continue;
            }
            let is_http = val.to_ascii_lowercase().starts_with("http://");
            let is_conf = k == "extra-index-url" || k == "trusted-host";
            st.add_registry(src_file, k, val, is_http, is_conf);
            if is_conf || is_http {
                flagged = true;
            }
        }
    }
    flagged
}

fn emit_index_risk(src_file: &str, fname_low: &str, st: &mut ParseState) {
    st.add_risk(
        src_file,
        format!("Dependency Confusion / Unencrypted Package Index Configuration ({})", fname_low),
        "High",
        8.2,
        "CWE-427",
        "`--extra-index-url` va `http://` reestr o'rniga yagona HTTPS ichki proxy (`--index-url https://...`) va namespace scoping qo'llang.".to_string(),
    );
}

fn strip_req_line_comment(raw_ln: &str) -> &str {
    let b = raw_ln.as_bytes();
    for (idx, &ch) in b.iter().enumerate() {
        if ch == b'#' {
            if idx == 0 || b[idx - 1].is_ascii_whitespace() {
                return raw_ln.get(..idx).unwrap_or("").trim();
            }
            let tok_start = raw_ln[..idx]
                .rfind(|c: char| c.is_ascii_whitespace())
                .map(|p| p + 1)
                .unwrap_or(0);
            if !raw_ln[tok_start..idx].contains("://") {
                return raw_ln.get(..idx).unwrap_or("").trim();
            }
        }
    }
    raw_ln.trim()
}

fn parse_requirements_txt(src_file: &str, fname_low: &str, content: &str, st: &mut ParseState) {
    let mut has_idx_issue = false;
    let mut joined = String::new();
    for raw_ln in content.lines() {
        // Trap 60 / Trap 68: strip `#` comments while preserving URL `#egg=` / `#sha256=` fragments
        let no_comment = strip_req_line_comment(raw_ln);
        if no_comment.is_empty() {
            continue;
        }
        if let Some(cont) = no_comment.strip_suffix('\\') {
            joined.push_str(cont.trim_end());
            joined.push(' ');
            continue;
        }
        joined.push_str(no_comment);
        let full_ln = std::mem::take(&mut joined);
        if check_index_line_hygiene(src_file, &full_ln, st) {
            has_idx_issue = true;
        }
        let fl_low = full_ln.to_ascii_lowercase();
        if fl_low.starts_with("http://") || fl_low.starts_with("git+http://") || fl_low.contains("@ http://") || fl_low.contains("@http://") {
            let u_tok = full_ln.split('@').nth(1).unwrap_or(&full_ln).trim();
            st.add_registry(src_file, "dependency-url", u_tok, true, false);
            has_idx_issue = true;
        }
        if let Some((pkg, ver)) = parse_pep508_pinned_req(&full_ln) {
            st.add_dep(src_file, "PyPI", &pkg, &ver, true);
        }
    }
    if !joined.trim().is_empty() {
        if check_index_line_hygiene(src_file, &joined, st) {
            has_idx_issue = true;
        }
        if let Some((pkg, ver)) = parse_pep508_pinned_req(&joined) {
            st.add_dep(src_file, "PyPI", &pkg, &ver, true);
        }
    }
    if has_idx_issue {
        emit_index_risk(src_file, fname_low, st);
    }
}

fn parse_pipfile_lock(src_file: &str, content: &str, st: &mut ParseState) {
    let Some((ast, _)) = parse_j_val(content.as_bytes(), 0, 0) else {
        return;
    };
    if let Some(sources) = ast
        .get("_meta")
        .and_then(|m| m.get("sources"))
        .and_then(|s| s.as_arr())
    {
        for (idx, s_it) in sources.iter().enumerate() {
            if let Some(u) = s_it.get("url").and_then(|v| v.as_str()) {
                let is_http = u.trim().to_ascii_lowercase().starts_with("http://");
                st.add_registry(src_file, if idx == 0 { "pipfile-source" } else { "pipfile-extra-source" }, u, is_http, idx > 0);
            }
        }
    }
    for (sec_k, is_dir) in [("default", true), ("develop", false)] {
        if let Some(sec_obj) = ast.get(sec_k).and_then(|v| v.as_obj()) {
            for (pkg_nm, meta) in sec_obj {
                if let Some(ver_s) = meta.get("version").and_then(|v| v.as_str()) {
                    if let Some(ver) = extract_clean_ver(ver_s) {
                        st.add_dep(src_file, "PyPI", &pkg_nm.to_ascii_lowercase(), &ver, is_dir);
                    }
                }
            }
        }
    }
}

fn extract_toml_str_val(rhs: &str) -> Option<String> {
    let t = rhs.trim();
    let quote = t.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let rest = t.get(1..)?;
    if quote == '\'' {
        let end = rest.find('\'')?;
        return Some(rest.get(..end)?.to_string());
    }
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(ch) = chars.next() {
        if ch == '"' {
            return Some(out);
        }
        if ch == '\\' {
            match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => out.push(other),
            }
        } else {
            out.push(ch);
        }
    }
    None
}

fn parse_toml_package_lock(
    src_file: &str,
    content: &str,
    eco: &'static str,
    st: &mut ParseState,
) {
    let mut direct_pkgs: HashSet<String> = HashSet::new();
    let raw_blocks: Vec<&str> = content.split("[[package]]").collect();

    for blk in raw_blocks.iter().skip(1) {
        let mut has_remote_source = false;
        let mut is_root_virtual = false;
        let mut in_deps = false;
        let mut local_deps: Vec<String> = Vec::new();
        for raw_ln in blk.lines() {
            let ln = strip_hash_outside_quotes(raw_ln).trim();
            if ln.starts_with('[') {
                break;
            }
            if ln.starts_with("source ") || ln.starts_with("source=") {
                if eco == "PyPI" && (ln.contains("virtual") || ln.contains("editable")) {
                    is_root_virtual = true;
                } else {
                    has_remote_source = true;
                }
            }
            if ln.starts_with("dependencies") && ln.contains('[') {
                in_deps = true;
            }
            if in_deps {
                for item in extract_quoted_literals(ln) {
                    let dep_nm = item.split_whitespace().next().unwrap_or("").trim();
                    if !dep_nm.is_empty() && dep_nm != "." {
                        local_deps.push(dep_nm.to_ascii_lowercase());
                    }
                }
                if ln.contains(']') {
                    in_deps = false;
                }
            }
        }
        if (eco == "crates.io" && !has_remote_source) || (eco == "PyPI" && is_root_virtual) {
            for d in local_deps {
                direct_pkgs.insert(d);
            }
        }
    }

    for blk in raw_blocks.iter().skip(1) {
        let mut pkg_name: Option<String> = None;
        let mut pkg_ver: Option<String> = None;
        let mut is_virtual_self = false;
        let mut category = "";

        for raw_ln in blk.lines() {
            let ln = strip_hash_outside_quotes(raw_ln).trim();
            if ln.is_empty() {
                continue;
            }
            if ln.starts_with('[') {
                break;
            }
            if let Some((k_raw, v_raw)) = ln.split_once('=') {
                let k = k_raw.trim();
                let v = v_raw.trim();
                if k == "name" && pkg_name.is_none() {
                    pkg_name = extract_toml_str_val(v);
                } else if k == "version" && pkg_ver.is_none() {
                    if let Some(vs) = extract_toml_str_val(v) {
                        pkg_ver = extract_leading_ver(&vs);
                    }
                } else if k == "category" || k == "groups" {
                    if v.contains("main") {
                        category = "main";
                    }
                } else if k == "source" && eco == "PyPI" {
                    if v.contains("virtual") || v.contains("editable") {
                        is_virtual_self = true;
                    }
                    if let Some(r_pos) = v.find("registry") {
                        if let Some(after_r) = v.get(r_pos..) {
                            if let Some((_, u_rhs)) = after_r.split_once('=') {
                                if let Some(u_str) = extract_toml_str_val(u_rhs) {
                                    let is_h = u_str.to_ascii_lowercase().starts_with("http://");
                                    st.add_registry(src_file, "lockfile-registry", &u_str, is_h, false);
                                }
                            }
                        }
                    }
                }
            }
        }
        if is_virtual_self {
            continue;
        }
        if let (Some(nm), Some(ver)) = (pkg_name, pkg_ver) {
            let is_dir = if eco == "crates.io" {
                direct_pkgs.contains(&nm.to_ascii_lowercase())
            } else {
                category == "main" || direct_pkgs.contains(&nm.to_ascii_lowercase())
            };
            st.add_dep(src_file, eco, &nm, &ver, is_dir);
        }
    }
}

fn strip_hash_outside_quotes(line: &str) -> &str {
    let mut in_dq = false;
    let mut in_sq = false;
    let mut prev_esc = false;
    for (idx, ch) in line.char_indices() {
        if prev_esc {
            prev_esc = false;
            continue;
        }
        if ch == '\\' && (in_dq || in_sq) {
            prev_esc = true;
            continue;
        }
        if ch == '"' && !in_sq {
            in_dq = !in_dq;
        } else if ch == '\'' && !in_dq {
            in_sq = !in_sq;
        } else if ch == '#' && !in_dq && !in_sq {
            return line.get(..idx).unwrap_or("");
        }
    }
    line
}

fn extract_quoted_literals(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = s.char_indices().peekable();
    while let Some((i, ch)) = chars.next() {
        if ch == '"' || ch == '\'' {
            let q = ch;
            let start = i + q.len_utf8();
            let mut end_idx = None;
            while let Some((j, c2)) = chars.next() {
                if c2 == '\\' {
                    let _ = chars.next();
                    continue;
                }
                if c2 == q {
                    end_idx = Some(j);
                    break;
                }
            }
            if let Some(e) = end_idx {
                if let Some(seg) = s.get(start..e) {
                    out.push(seg.to_string());
                }
            }
        }
    }
    out
}

fn parse_poetry_dep_line(line: &str) -> Option<(String, String)> {
    let (lhs, rhs) = line.split_once('=')?;
    let pkg = lhs.trim().trim_matches(|c| c == '"' || c == '\'');
    if pkg.is_empty()
        || !pkg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return None;
    }
    let pkg_low = pkg.to_ascii_lowercase();
    if matches!(
        pkg_low.as_str(),
        "python"
            | "version"
            | "target-version"
            | "requires-python"
            | "name"
            | "description"
            | "license"
            | "readme"
            | "minversion"
    ) {
        return None;
    }
    let r_trim = rhs.trim();
    if r_trim.starts_with('"') || r_trim.starts_with('\'') {
        let raw_v = extract_toml_str_val(r_trim)?;
        if is_unpinned_range_expr(&raw_v) {
            return None;
        }
        let stripped = raw_v.trim_start_matches(|c: char| matches!(c, '^' | '~' | '=' | ' '));
        let ver = extract_leading_ver(stripped)?;
        return Some((pkg_low, ver));
    }
    if r_trim.starts_with('{') {
        let inner = r_trim.trim_start_matches('{').trim_end_matches('}');
        for part in inner.split(',') {
            if let Some((k, v)) = part.split_once('=') {
                if k.trim() == "version" {
                    let raw_v = extract_toml_str_val(v.trim())?;
                    if is_unpinned_range_expr(&raw_v) {
                        return None;
                    }
                    let stripped = raw_v
                        .trim_start_matches(|c: char| matches!(c, '^' | '~' | '=' | ' '));
                    let ver = extract_leading_ver(stripped)?;
                    return Some((pkg_low, ver));
                }
            }
        }
    }
    None
}

fn parse_pyproject_toml(src_file: &str, fname_low: &str, content: &str, st: &mut ParseState) {
    let mut section = String::new();
    let mut has_idx_issue = false;
    let mut in_dep_array = false;

    for raw_ln in content.lines() {
        let clean_ln = strip_hash_outside_quotes(raw_ln).trim();
        if clean_ln.is_empty() {
            continue;
        }
        if check_index_line_hygiene(src_file, clean_ln, st) {
            has_idx_issue = true;
        }
        if clean_ln.starts_with('[') && clean_ln.ends_with(']') {
            in_dep_array = false;
            section = clean_ln
                .trim_matches(|c| c == '[' || c == ']')
                .trim()
                .to_ascii_lowercase();
            continue;
        }
        if (section.contains("poetry.source") || section.contains("uv.index")) && clean_ln.starts_with("url") {
            if let Some((_, rhs)) = clean_ln.split_once('=') {
                if let Some(u) = extract_toml_str_val(rhs) {
                    let is_h = u.trim().to_ascii_lowercase().starts_with("http://");
                    st.add_registry(src_file, "pyproject-source", &u, is_h, false);
                    if is_h {
                        has_idx_issue = true;
                    }
                }
            }
        }

        let in_pep621_sec = section.is_empty()
            || section == "project"
            || section == "project.optional-dependencies"
            || section == "dependency-groups";

        if in_pep621_sec && !in_dep_array {
            if let Some((lhs, rhs)) = clean_ln.split_once('=') {
                let k_low = lhs.trim().to_ascii_lowercase();
                let allow_arr = section != "project" || k_low == "dependencies";
                if allow_arr && rhs.trim_start().starts_with('[') {
                    for lit in extract_quoted_literals(rhs) {
                        if let Some((pkg, ver)) = parse_pep508_pinned_req(&lit) {
                            st.add_dep(src_file, "PyPI", &pkg, &ver, true);
                        }
                    }
                    if !rhs.contains(']') {
                        in_dep_array = true;
                    }
                    continue;
                }
            }
        } else if in_dep_array {
            for lit in extract_quoted_literals(clean_ln) {
                if let Some((pkg, ver)) = parse_pep508_pinned_req(&lit) {
                    st.add_dep(src_file, "PyPI", &pkg, &ver, true);
                }
            }
            if clean_ln.contains(']') {
                in_dep_array = false;
            }
            continue;
        }

        // Single-line PEP 508 string fallback (snippet compatibility)
        if let Some((pkg, ver)) = parse_pep508_pinned_req(clean_ln) {
            st.add_dep(src_file, "PyPI", &pkg, &ver, true);
            continue;
        }

        let is_poetry_dep_sec = section.is_empty() || section.contains("dependencies");
        if is_poetry_dep_sec {
            if let Some((pkg, ver)) = parse_poetry_dep_line(clean_ln) {
                let is_dir = !section.contains("dev");
                st.add_dep(src_file, "PyPI", &pkg, &ver, is_dir);
            }
        }
    }
    if has_idx_issue {
        emit_index_risk(src_file, fname_low, st);
    }
}

fn parse_go_mod_ver_tok(ver_tok: &str) -> Option<String> {
    let after_v = ver_tok.strip_prefix('v')?;
    let (ver, _) = parse_semver_at(after_v.as_bytes(), 0)?;
    if ver.matches('.').count() >= 2 {
        Some(ver)
    } else {
        None
    }
}

fn is_valid_go_mod_path(mod_path: &str) -> bool {
    mod_path.contains('.')
        && !mod_path.starts_with('.')
        && !mod_path.starts_with('/')
        && mod_path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'/' | b'_' | b'-'))
}

fn parse_go_mod(src_file: &str, content: &str, st: &mut ParseState) {
    let mut in_skip_block = false;
    let mut in_replace_block = false;
    let mut reqs: Vec<(String, String, bool)> = Vec::new();
    let mut replaces: Vec<(String, Option<String>, Option<(String, String)>)> = Vec::new();

    for raw_ln in content.lines() {
        let (code_part, comment_part) = match raw_ln.split_once("//") {
            Some((c, cm)) => (c.trim(), cm.trim()),
            None => (raw_ln.trim(), ""),
        };
        if code_part.is_empty() {
            continue;
        }
        if in_skip_block {
            if code_part.starts_with(')') {
                in_skip_block = false;
            }
            continue;
        }
        if in_replace_block && code_part.starts_with(')') {
            in_replace_block = false;
            continue;
        }
        if (code_part.starts_with("exclude") || code_part.starts_with("retract")) && code_part.ends_with('(') {
            in_skip_block = true;
            continue;
        }
        if code_part.starts_with("replace") && code_part.ends_with('(') {
            in_replace_block = true;
            continue;
        }
        if code_part.starts_with("module ")
            || code_part.starts_with("go ")
            || code_part.starts_with("toolchain ")
            || code_part.starts_with("exclude ")
            || code_part.starts_with("retract ")
            || code_part == ")"
        {
            continue;
        }
        if in_replace_block || code_part.starts_with("replace ") || code_part.contains("=>") {
            let rep_line = code_part
                .strip_prefix("replace(")
                .or_else(|| code_part.strip_prefix("replace ("))
                .or_else(|| code_part.strip_prefix("replace "))
                .unwrap_or(code_part)
                .trim_end_matches(')')
                .trim();
            if let Some((lhs, rhs)) = rep_line.split_once("=>") {
                let mut l_toks = lhs.split_whitespace();
                let old_mod = l_toks.next().unwrap_or("");
                let old_ver = l_toks.next().and_then(parse_go_mod_ver_tok);
                let mut r_toks = rhs.split_whitespace();
                let new_mod = r_toks.next().unwrap_or("");
                let new_target = r_toks
                    .next()
                    .and_then(parse_go_mod_ver_tok)
                    .filter(|_| is_valid_go_mod_path(new_mod))
                    .map(|nv| (new_mod.to_string(), nv));
                if is_valid_go_mod_path(old_mod) {
                    replaces.push((old_mod.to_string(), old_ver, new_target));
                }
                continue;
            }
        }
        let trimmed_req = code_part
            .strip_prefix("require(")
            .or_else(|| code_part.strip_prefix("require ("))
            .map(|s| s.trim_end_matches(')').trim());
        if let Some(inner_r) = trimmed_req {
            if inner_r.is_empty() {
                continue;
            }
        }
        let dep_part = if let Some(inner_r) = trimmed_req {
            inner_r
        } else if let Some(rest) = code_part.strip_prefix("require ") {
            rest.trim()
        } else {
            code_part
        };
        let mut toks = dep_part.split_whitespace();
        let Some(mod_path) = toks.next() else {
            continue;
        };
        let Some(ver_tok) = toks.next() else {
            continue;
        };
        if !is_valid_go_mod_path(mod_path) {
            continue;
        }
        if let Some(ver) = parse_go_mod_ver_tok(ver_tok) {
            let is_direct = !comment_part.to_ascii_lowercase().contains("indirect");
            reqs.push((mod_path.to_string(), ver, is_direct));
        }
    }

    let mut matched_rep = vec![false; replaces.len()];
    for (mod_path, ver, is_direct) in reqs {
        let mut overridden = false;
        for (ri, (old_mod, old_ver_opt, new_target)) in replaces.iter().enumerate() {
            if old_mod == &mod_path && old_ver_opt.as_ref().map(|ov| ov == &ver).unwrap_or(true) {
                matched_rep[ri] = true;
                overridden = true;
                if let Some((new_m, new_v)) = new_target {
                    st.add_dep(src_file, "Go", new_m, new_v, is_direct);
                }
                break;
            }
        }
        if !overridden {
            st.add_dep(src_file, "Go", &mod_path, &ver, is_direct);
        }
    }
    for (ri, (_, _, new_target)) in replaces.into_iter().enumerate() {
        if !matched_rep[ri] {
            if let Some((new_m, new_v)) = new_target {
                st.add_dep(src_file, "Go", &new_m, &new_v, true);
            }
        }
    }
}

fn parse_gemfile_lock(src_file: &str, content: &str, st: &mut ParseState) {
    let mut direct_gems: HashSet<String> = HashSet::new();
    let mut in_dep_sec = false;
    for raw_ln in content.lines() {
        let trimmed = raw_ln.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = raw_ln.len() - raw_ln.trim_start().len();
        if indent == 0 {
            in_dep_sec = trimmed == "DEPENDENCIES";
            continue;
        }
        if in_dep_sec && indent == 2 {
            let gem_nm = trimmed
                .split(|c: char| c.is_ascii_whitespace() || c == '(' || c == '!')
                .next()
                .unwrap_or("")
                .trim();
            if !gem_nm.is_empty() {
                direct_gems.insert(gem_nm.to_ascii_lowercase());
            }
        }
    }

    for raw_ln in content.lines() {
        if let Some(rem) = raw_ln.trim().strip_prefix("remote:") {
            let u = rem.trim();
            if u.to_ascii_lowercase().starts_with("http://") {
                st.add_registry(src_file, "rubygems-remote", u, true, false);
            }
            continue;
        }
        if !raw_ln.starts_with("    ") || raw_ln.starts_with("     ") {
            continue;
        }
        let s = raw_ln.trim();
        let Some((gem_nm, rest)) = s.split_once(" (") else {
            continue;
        };
        let Some(ver_inside) = rest.strip_suffix(')') else {
            continue;
        };
        if gem_nm.is_empty()
            || !gem_nm
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            continue;
        }
        if let Some(ver) = extract_leading_ver(ver_inside) {
            let is_dir = direct_gems.contains(&gem_nm.to_ascii_lowercase());
            st.add_dep(src_file, "RubyGems", gem_nm, &ver, is_dir);
        }
    }
}

fn strip_xml_comments(xml: &str) -> String {
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    while let Some(pos) = rest.find("<!--") {
        if let Some(before) = rest.get(..pos) {
            out.push_str(before);
        }
        let Some(after_open) = rest.get(pos + 4..) else {
            return out;
        };
        if let Some(end_pos) = after_open.find("-->") {
            rest = after_open.get(end_pos + 3..).unwrap_or("");
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn find_ci_ascii(hay_low: &[u8], needle_low: &[u8], from: usize) -> Option<usize> {
    if needle_low.is_empty() || from + needle_low.len() > hay_low.len() {
        return None;
    }
    let sub = hay_low.get(from..)?;
    sub.windows(needle_low.len())
        .position(|w| w == needle_low)
        .map(|p| from + p)
}

fn extract_xml_tag_blocks_ci<'a>(xml: &'a str, tag_low: &str) -> Vec<&'a str> {
    let mut blocks = Vec::new();
    let low_bytes: Vec<u8> = xml.bytes().map(|b| b.to_ascii_lowercase()).collect();
    let open_pat = format!("<{}", tag_low);
    let close_pat = format!("</{}>", tag_low);
    let ob = open_pat.as_bytes();
    let cb = close_pat.as_bytes();
    let mut cur = 0usize;

    while let Some(op) = find_ci_ascii(&low_bytes, ob, cur) {
        let after_tag = op + ob.len();
        let valid_delim = low_bytes
            .get(after_tag)
            .map(|&b| b == b'>' || b.is_ascii_whitespace())
            .unwrap_or(false);
        if !valid_delim {
            cur = after_tag;
            continue;
        }
        let Some(gt_rel) = low_bytes.get(after_tag..).and_then(|s| s.iter().position(|&b| b == b'>')) else {
            break;
        };
        let body_start = after_tag + gt_rel + 1;
        if body_start > 0 && low_bytes.get(body_start - 2) == Some(&b'/') {
            cur = body_start;
            continue;
        }
        let Some(cp) = find_ci_ascii(&low_bytes, cb, body_start) else {
            break;
        };
        if let Some(inner) = xml.get(body_start..cp) {
            blocks.push(inner);
        }
        cur = cp + cb.len();
    }
    blocks
}

fn strip_xml_section_ci(xml: &str, tag_low: &str) -> String {
    let low_bytes: Vec<u8> = xml.bytes().map(|b| b.to_ascii_lowercase()).collect();
    let open_pat = format!("<{}>", tag_low);
    let close_pat = format!("</{}>", tag_low);
    let ob = open_pat.as_bytes();
    let cb = close_pat.as_bytes();
    let mut out = String::with_capacity(xml.len());
    let mut cur = 0usize;
    while let Some(op) = find_ci_ascii(&low_bytes, ob, cur) {
        if let Some(seg) = xml.get(cur..op) {
            out.push_str(seg);
        }
        if let Some(cp) = find_ci_ascii(&low_bytes, cb, op + ob.len()) {
            cur = cp + cb.len();
        } else {
            return out;
        }
    }
    if let Some(tail) = xml.get(cur..) {
        out.push_str(tail);
    }
    out
}

fn extract_first_xml_val_ci(xml: &str, tag_low: &str) -> Option<String> {
    extract_xml_tag_blocks_ci(xml, tag_low)
        .into_iter()
        .next()
        .map(|s| s.trim().to_string())
}

fn parse_pom_properties(clean_xml: &str) -> HashMap<String, String> {
    let mut props: HashMap<String, String> = HashMap::new();
    for prop_blk in extract_xml_tag_blocks_ci(clean_xml, "properties") {
        let mut rest = prop_blk;
        while let Some(lt) = rest.find('<') {
            let Some(after_lt) = rest.get(lt + 1..) else {
                break;
            };
            if after_lt.starts_with('/') || after_lt.starts_with('?') || after_lt.starts_with('!') {
                rest = after_lt;
                continue;
            }
            let Some(gt) = after_lt.find('>') else {
                break;
            };
            let raw_tag = after_lt.get(..gt).unwrap_or("").trim();
            let tag_nm = raw_tag.split_whitespace().next().unwrap_or("");
            let Some(after_gt) = after_lt.get(gt + 1..) else {
                break;
            };
            if tag_nm.is_empty() || raw_tag.ends_with('/') {
                rest = after_gt;
                continue;
            }
            let close_tag = format!("</{}>", tag_nm);
            if let Some(c_pos) = after_gt.find(&close_tag) {
                if let Some(val) = after_gt.get(..c_pos) {
                    let v_trim = val.trim();
                    if !v_trim.contains('<') {
                        props.insert(tag_nm.to_string(), v_trim.to_string());
                    }
                }
                rest = after_gt.get(c_pos + close_tag.len()..).unwrap_or("");
            } else {
                rest = after_gt;
            }
        }
    }
    let mut parent_group = String::new();
    let mut parent_ver = String::new();
    for par_blk in extract_xml_tag_blocks_ci(clean_xml, "parent") {
        if parent_group.is_empty() {
            if let Some(pg) = extract_first_xml_val_ci(par_blk, "groupid") {
                if !pg.is_empty() && !pg.contains('<') {
                    parent_group = pg;
                }
            }
        }
        if parent_ver.is_empty() {
            if let Some(pv) = extract_first_xml_val_ci(par_blk, "version") {
                if !pv.is_empty() && !pv.contains('<') {
                    parent_ver = pv;
                }
            }
        }
    }
    if !parent_group.is_empty() {
        props.entry("project.parent.groupId".to_string()).or_insert_with(|| parent_group.clone());
        props.entry("pom.parent.groupId".to_string()).or_insert_with(|| parent_group.clone());
        props.entry("parent.groupId".to_string()).or_insert_with(|| parent_group.clone());
    }
    if !parent_ver.is_empty() {
        props.entry("project.parent.version".to_string()).or_insert_with(|| parent_ver.clone());
        props.entry("pom.parent.version".to_string()).or_insert_with(|| parent_ver.clone());
        props.entry("parent.version".to_string()).or_insert_with(|| parent_ver.clone());
    }

    let mut header_clean = clean_xml.to_string();
    for sec in [
        "parent",
        "dependencies",
        "dependencymanagement",
        "build",
        "profiles",
        "reporting",
        "repositories",
        "pluginrepositories",
    ] {
        header_clean = strip_xml_section_ci(&header_clean, sec);
    }
    let eff_group = extract_first_xml_val_ci(&header_clean, "groupid")
        .filter(|s| !s.is_empty() && !s.contains('<'))
        .unwrap_or(parent_group);
    if !eff_group.is_empty() {
        props.entry("project.groupId".to_string()).or_insert_with(|| eff_group.clone());
        props.entry("pom.groupId".to_string()).or_insert(eff_group);
    }
    if let Some(proj_art) = extract_first_xml_val_ci(&header_clean, "artifactid") {
        if !proj_art.is_empty() && !proj_art.contains('<') {
            props.entry("project.artifactId".to_string()).or_insert_with(|| proj_art.clone());
            props.entry("pom.artifactId".to_string()).or_insert(proj_art);
        }
    }
    let eff_ver = extract_first_xml_val_ci(&header_clean, "version")
        .filter(|s| !s.is_empty() && !s.contains('<'))
        .unwrap_or(parent_ver);
    if !eff_ver.is_empty() {
        props.entry("project.version".to_string()).or_insert_with(|| eff_ver.clone());
        props.entry("pom.version".to_string()).or_insert(eff_ver);
    }
    props
}

const MAX_EXPANDED_PROP_BYTES: usize = 4096;

fn resolve_dollar_props(raw: &str, props: &HashMap<String, String>) -> String {
    let mut cur = raw.trim().to_string();
    if cur.len() > MAX_EXPANDED_PROP_BYTES {
        return cur;
    }
    for _ in 0..8 {
        let mut changed = false;
        let mut search_from = 0usize;
        while let Some(rel_s) = cur.get(search_from..).and_then(|s| s.find("${")) {
            let s_pos = search_from + rel_s;
            let Some(after_s) = cur.get(s_pos + 2..) else {
                break;
            };
            let Some(e_rel) = after_s.find('}') else {
                break;
            };
            let token_end = s_pos + 2 + e_rel + 1;
            let key = after_s.get(..e_rel).unwrap_or("").trim();
            if let Some(rep_val) = props.get(key) {
                if !rep_val.contains(&format!("${{{}}}", key)) {
                    let prefix = cur.get(..s_pos).unwrap_or("");
                    let suffix = cur.get(token_end..).unwrap_or("");
                    if prefix.len() + rep_val.len() + suffix.len() > MAX_EXPANDED_PROP_BYTES {
                        return cur;
                    }
                    let next_from = prefix.len() + rep_val.len();
                    cur = format!("{}{}{}", prefix, rep_val, suffix);
                    search_from = next_from;
                    changed = true;
                    continue;
                }
            }
            search_from = token_end;
        }
        if !changed || !cur.contains("${") {
            break;
        }
    }
    cur
}

fn parse_pom_xml(src_file: &str, content: &str, st: &mut ParseState) {
    let clean = strip_xml_comments(content);
    let props = parse_pom_properties(&clean);

    for repo_blk in extract_xml_tag_blocks_ci(&clean, "repository") {
        if let Some(u_raw) = extract_first_xml_val_ci(repo_blk, "url") {
            let u_res = resolve_dollar_props(&u_raw, &props);
            let is_h = u_res.to_ascii_lowercase().starts_with("http://");
            st.add_registry(src_file, "maven-repository", &u_res, is_h, false);
        }
    }

    let mut managed_vers: HashMap<(String, String), String> = HashMap::new();
    for dm_blk in extract_xml_tag_blocks_ci(&clean, "dependencymanagement") {
        for dep_blk in extract_xml_tag_blocks_ci(dm_blk, "dependency") {
            let Some(g_raw) = extract_first_xml_val_ci(dep_blk, "groupid") else {
                continue;
            };
            let Some(a_raw) = extract_first_xml_val_ci(dep_blk, "artifactid") else {
                continue;
            };
            let Some(v_raw) = extract_first_xml_val_ci(dep_blk, "version") else {
                continue;
            };
            let g = resolve_dollar_props(&g_raw, &props);
            let a = resolve_dollar_props(&a_raw, &props);
            let v_res = resolve_dollar_props(&v_raw, &props);
            if let Some(ver) = extract_leading_ver(&v_res) {
                managed_vers.insert((g, a), ver);
            }
        }
    }

    let direct_xml = strip_xml_section_ci(&clean, "dependencymanagement");
    for dep_blk in extract_xml_tag_blocks_ci(&direct_xml, "dependency") {
        let Some(g_raw) = extract_first_xml_val_ci(dep_blk, "groupid") else {
            continue;
        };
        let Some(a_raw) = extract_first_xml_val_ci(dep_blk, "artifactid") else {
            continue;
        };
        let g = resolve_dollar_props(&g_raw, &props);
        let a = resolve_dollar_props(&a_raw, &props);
        if g.is_empty() || a.is_empty() || g.contains('$') || a.contains('$') {
            continue;
        }
        let ver_opt = if let Some(v_raw) = extract_first_xml_val_ci(dep_blk, "version") {
            let v_res = resolve_dollar_props(&v_raw, &props);
            extract_leading_ver(&v_res)
        } else {
            managed_vers.get(&(g.clone(), a.clone())).cloned()
        };
        if let Some(ver) = ver_opt {
            st.add_dep(src_file, "Maven", &format!("{}:{}", g, a), &ver, true);
        }
    }
}

fn strip_slash_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut chars = src.chars().peekable();
    let mut in_sq = false;
    let mut in_dq = false;

    while let Some(ch) = chars.next() {
        if (in_sq || in_dq) && ch == '\\' {
            out.push(ch);
            if let Some(nxt) = chars.next() {
                out.push(nxt);
            }
            continue;
        }
        if ch == '\'' && !in_dq {
            in_sq = !in_sq;
            out.push(ch);
            continue;
        }
        if ch == '"' && !in_sq {
            in_dq = !in_dq;
            out.push(ch);
            continue;
        }
        if !in_sq && !in_dq && ch == '/' {
            if chars.peek() == Some(&'/') {
                let _ = chars.next();
                for c2 in chars.by_ref() {
                    if c2 == '\n' {
                        out.push('\n');
                        break;
                    }
                }
                continue;
            } else if chars.peek() == Some(&'*') {
                let _ = chars.next();
                let mut prev = '\0';
                for c2 in chars.by_ref() {
                    if c2 == '\n' {
                        out.push('\n');
                    }
                    if prev == '*' && c2 == '/' {
                        break;
                    }
                    prev = c2;
                }
                continue;
            }
        }
        out.push(ch);
    }
    out
}

fn resolve_gradle_vars(raw: &str, vars: &HashMap<String, String>) -> String {
    let mut cur = resolve_dollar_props(raw, vars);
    for _ in 0..8 {
        let mut changed = false;
        let mut search_from = 0usize;
        while let Some(rel_d) = cur.get(search_from..).and_then(|s| s.find('$')) {
            let d_pos = search_from + rel_d;
            let Some(after_d) = cur.get(d_pos + 1..) else {
                break;
            };
            if after_d.starts_with('{') {
                search_from = d_pos + 2;
                continue;
            }
            let id_len = after_d
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count();
            if id_len == 0 {
                search_from = d_pos + 1;
                continue;
            }
            let token_end = d_pos + 1 + id_len;
            if let Some(var_nm) = after_d.get(..id_len) {
                if let Some(val) = vars.get(var_nm) {
                    if !val.contains(&format!("${}", var_nm)) {
                        let pfx = cur.get(..d_pos).unwrap_or("");
                        let sfx = cur.get(token_end..).unwrap_or("");
                        if pfx.len() + val.len() + sfx.len() > MAX_EXPANDED_PROP_BYTES {
                            return cur;
                        }
                        let next_from = pfx.len() + val.len();
                        cur = format!("{}{}{}", pfx, val, sfx);
                        search_from = next_from;
                        changed = true;
                        continue;
                    }
                }
            }
            search_from = token_end;
        }
        if !changed || !cur.contains('$') {
            break;
        }
        if cur.contains("${") {
            cur = resolve_dollar_props(&cur, vars);
        }
    }
    cur
}

fn parse_build_gradle(src_file: &str, content: &str, st: &mut ParseState) {
    let clean = strip_slash_comments(content);
    let mut vars: HashMap<String, String> = HashMap::new();

    for raw_ln in clean.lines() {
        let ln = raw_ln.trim();
        if let Some((lhs, rhs)) = ln.split_once('=') {
            let key_cand = lhs
                .trim()
                .trim_start_matches("val ")
                .trim_start_matches("var ")
                .trim_start_matches("def ")
                .trim_start_matches("ext.")
                .trim();
            if !key_cand.is_empty()
                && key_cand
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                if let Some(vs) = extract_toml_str_val(rhs) {
                    vars.insert(key_cand.to_string(), vs);
                }
            }
        }
        for lit in extract_quoted_literals(ln) {
            if lit.to_ascii_lowercase().starts_with("http://") && ln.to_ascii_lowercase().contains("url") {
                st.add_registry(src_file, "gradle-repository", &lit, true, false);
            }
        }
    }

    const CONFIGS: &[(&str, bool)] = &[
        ("testImplementation", false),
        ("annotationProcessor", true),
        ("implementation", true),
        ("compileOnly", true),
        ("runtimeOnly", true),
        ("compile", true),
        ("kapt", true),
        ("ksp", true),
        ("api", true),
    ];

    let cb = clean.as_bytes();
    let mut pos = 0usize;
    while pos < cb.len() {
        let mut matched: Option<(usize, bool)> = None;
        let left_ok = pos == 0 || !(cb[pos - 1].is_ascii_alphanumeric() || matches!(cb[pos - 1], b'_' | b'.'));
        if left_ok {
            for &(cfg, is_dir) in CONFIGS {
                let c_bytes = cfg.as_bytes();
                if cb.get(pos..pos + c_bytes.len()) == Some(c_bytes) {
                    let after_idx = pos + c_bytes.len();
                    let right_ok = cb
                        .get(after_idx)
                        .map(|&b| b.is_ascii_whitespace() || b == b'(')
                        .unwrap_or(false);
                    if right_ok {
                        matched = Some((after_idx, is_dir));
                        break;
                    }
                }
            }
        }
        let Some((arg_start, is_dir)) = matched else {
            pos += 1;
            continue;
        };

        let mut end_idx = arg_start;
        let mut paren_d = 0i32;
        let mut in_sq = false;
        let mut in_dq = false;
        while end_idx < cb.len() {
            let b = cb[end_idx];
            if (in_sq || in_dq) && b == b'\\' {
                end_idx = (end_idx + 2).min(cb.len());
                continue;
            }
            if b == b'\'' && !in_dq {
                in_sq = !in_sq;
            } else if b == b'"' && !in_sq {
                in_dq = !in_dq;
            } else if !in_sq && !in_dq {
                if b == b'(' {
                    paren_d += 1;
                } else if b == b')' {
                    paren_d -= 1;
                    if paren_d <= 0 {
                        end_idx += 1;
                        break;
                    }
                } else if paren_d == 0 && matches!(b, b'\n' | b';' | b'}') {
                    break;
                }
            }
            end_idx += 1;
        }

        let rest = clean.get(arg_start..end_idx).unwrap_or("");
        pos = end_idx.max(arg_start + 1);

        let lits = extract_quoted_literals(rest);
        let mut added = false;
        if let Some(first_lit) = lits.first() {
            let resolved = resolve_gradle_vars(first_lit, &vars);
            let parts: Vec<&str> = resolved.split(':').collect();
            if parts.len() >= 3 {
                let grp = parts[0].trim();
                let art = parts[1].trim();
                let ver_part = parts[2].split('@').next().unwrap_or(parts[2]).trim();
                let valid_ga = !grp.is_empty()
                    && !art.is_empty()
                    && grp
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
                    && art
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
                if valid_ga
                    && !ver_part.ends_with('+')
                    && !ver_part.contains(".+")
                    && !ver_part.starts_with(['[', '('])
                    && !ver_part.to_ascii_lowercase().starts_with("latest.")
                    && !ver_part.contains('$')
                {
                    if let Some(ver) = extract_leading_ver(ver_part) {
                        st.add_dep(src_file, "Maven", &format!("{}:{}", grp, art), &ver, is_dir);
                        added = true;
                    }
                }
            }
        }
        if added {
            continue;
        }

        // Named-argument notation: group: 'g', name: 'a', version: '1.2.3'
        let mut grp_opt: Option<String> = None;
        let mut name_opt: Option<String> = None;
        let mut ver_opt: Option<String> = None;
        let inner = rest.trim().trim_start_matches('(').trim_end_matches(')');
        for seg in inner.split(',') {
            let st_seg = seg.trim();
            if let Some((k, v)) = st_seg.split_once(':').or_else(|| st_seg.split_once('=')) {
                let kt = k.trim();
                if let Some(val_s) = extract_toml_str_val(v.trim()) {
                    let res_v = resolve_gradle_vars(&val_s, &vars);
                    match kt {
                        "group" => grp_opt = Some(res_v),
                        "name" => name_opt = Some(res_v),
                        "version" => {
                            if !res_v.ends_with('+')
                                && !res_v.contains(".+")
                                && !res_v.starts_with(['[', '('])
                                && !res_v.to_ascii_lowercase().starts_with("latest.")
                                && !res_v.contains('$')
                            {
                                ver_opt = extract_leading_ver(&res_v);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        if let (Some(g), Some(a), Some(v)) = (grp_opt, name_opt, ver_opt) {
            if !g.is_empty() && !a.is_empty() {
                st.add_dep(src_file, "Maven", &format!("{}:{}", g, a), &v, is_dir);
            }
        }
    }
}

fn parse_xml_attrs(attr_blob: &str) -> Vec<(String, String)> {
    let mut attrs = Vec::new();
    let b = attr_blob.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'/') {
            i += 1;
        }
        let k_start = i;
        while i < b.len() && (b[i].is_ascii_alphanumeric() || matches!(b[i], b'_' | b'-' | b':' | b'.')) {
            i += 1;
        }
        if i == k_start {
            i += 1;
            continue;
        }
        let Some(key_s) = attr_blob.get(k_start..i) else {
            break;
        };
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= b.len() || b[i] != b'=' {
            continue;
        }
        i += 1;
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= b.len() || (b[i] != b'"' && b[i] != b'\'') {
            continue;
        }
        let quote = b[i];
        i += 1;
        let v_start = i;
        while i < b.len() && b[i] != quote {
            i += 1;
        }
        if let Some(val_s) = attr_blob.get(v_start..i) {
            attrs.push((key_s.to_ascii_lowercase(), val_s.trim().to_string()));
        }
        if i < b.len() {
            i += 1;
        }
    }
    attrs
}

fn parse_csproj_xml(src_file: &str, content: &str, st: &mut ParseState) {
    let clean = strip_xml_comments(content);
    let low_bytes: Vec<u8> = clean.bytes().map(|b| b.to_ascii_lowercase()).collect();
    for tag_low in ["packagereference", "packageversion"] {
        let open_pat = format!("<{}", tag_low);
        let close_pat = format!("</{}>", tag_low);
        let ob = open_pat.as_bytes();
        let cb = close_pat.as_bytes();
        let mut cur = 0usize;

        while let Some(op) = find_ci_ascii(&low_bytes, ob, cur) {
            let after_nm = op + ob.len();
            let valid_delim = low_bytes
                .get(after_nm)
                .map(|&b| b.is_ascii_whitespace() || b == b'>' || b == b'/')
                .unwrap_or(false);
            if !valid_delim {
                cur = after_nm;
                continue;
            }
            let Some(gt_rel) = low_bytes.get(after_nm..).and_then(|s| s.iter().position(|&b| b == b'>')) else {
                break;
            };
            let gt_idx = after_nm + gt_rel;
            let self_closing = gt_idx > 0 && low_bytes.get(gt_idx - 1) == Some(&b'/');
            let attr_slice = clean.get(after_nm..gt_idx).unwrap_or("");
            let attrs = parse_xml_attrs(attr_slice);

            let mut inner_slice = "";
            if self_closing {
                cur = gt_idx + 1;
            } else if let Some(cp) = find_ci_ascii(&low_bytes, cb, gt_idx + 1) {
                inner_slice = clean.get(gt_idx + 1..cp).unwrap_or("");
                cur = cp + cb.len();
            } else {
                cur = gt_idx + 1;
            }

            // Trap 39: support Include/Update and Version in ANY attribute order + child <Version>
            let pkg_opt = attrs
                .iter()
                .find(|(k, _)| k == "include" || k == "update")
                .map(|(_, v)| v.clone());
            let ver_raw_opt = attrs
                .iter()
                .find(|(k, _)| k == "version")
                .map(|(_, v)| v.clone())
                .or_else(|| extract_first_xml_val_ci(inner_slice, "version"));

            if let (Some(pkg_nm), Some(ver_raw)) = (pkg_opt, ver_raw_opt) {
                if let Some(ver) = extract_leading_ver(&ver_raw) {
                    st.add_dep(src_file, "NuGet", &pkg_nm, &ver, true);
                }
            }
        }
    }
}

fn parse_nuget_packages_lock_json(src_file: &str, content: &str, st: &mut ParseState) {
    let Some((ast, _)) = parse_j_val(content.as_bytes(), 0, 0) else {
        return;
    };
    let Some(deps_by_tfm) = ast.get("dependencies").and_then(|v| v.as_obj()) else {
        return;
    };
    for (_tfm, pkgs_val) in deps_by_tfm {
        let Some(pkgs) = pkgs_val.as_obj() else {
            continue;
        };
        for (pkg_nm, meta) in pkgs {
            let is_dir = meta
                .get("type")
                .and_then(|v| v.as_str())
                .map(|t| t.eq_ignore_ascii_case("Direct"))
                .unwrap_or(false);
            if let Some(res_v) = meta.get("resolved").and_then(|v| v.as_str()) {
                if let Some(ver) = extract_clean_ver(res_v) {
                    st.add_dep(src_file, "NuGet", pkg_nm, &ver, is_dir);
                }
            }
        }
    }
}

fn parse_pubspec_lock(src_file: &str, content: &str, st: &mut ParseState) {
    let mut in_packages = false;
    let mut cur_pkg: Option<String> = None;
    let mut cur_direct = false;
    let mut cur_ver: Option<String> = None;

    for raw_ln in content.lines() {
        let no_comment = raw_ln.split('#').next().unwrap_or("");
        let trimmed = no_comment.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = no_comment.len() - no_comment.trim_start().len();
        if indent == 0 {
            if let (Some(pkg), Some(ver)) = (cur_pkg.take(), cur_ver.take()) {
                st.add_dep(src_file, "Pub", &pkg, &ver, cur_direct);
            }
            cur_direct = false;
            in_packages = trimmed == "packages:";
            continue;
        }
        if !in_packages {
            continue;
        }
        if indent == 2 {
            if let (Some(pkg), Some(ver)) = (cur_pkg.take(), cur_ver.take()) {
                st.add_dep(src_file, "Pub", &pkg, &ver, cur_direct);
            }
            cur_direct = false;
            cur_ver = None;
            if let Some(p_nm) = trimmed.strip_suffix(':') {
                let pk = p_nm.trim().trim_matches(|c| c == '"' || c == '\'');
                if !pk.is_empty() && pk.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                    cur_pkg = Some(pk.to_string());
                }
            }
        } else if indent == 4 && cur_pkg.is_some() {
            if let Some(dep_v) = trimmed.strip_prefix("dependency:") {
                if dep_v.to_ascii_lowercase().contains("direct") {
                    cur_direct = true;
                }
            } else if let Some(ver_v) = trimmed.strip_prefix("version:") {
                cur_ver = extract_leading_ver(ver_v);
            }
        }
    }
    if let (Some(pkg), Some(ver)) = (cur_pkg, cur_ver) {
        st.add_dep(src_file, "Pub", &pkg, &ver, cur_direct);
    }
}

fn parse_mix_lock(src_file: &str, content: &str, st: &mut ParseState) {
    let mut cur = content;
    while let Some(q1) = cur.find('"') {
        let Some(after_q1) = cur.get(q1 + 1..) else {
            break;
        };
        let Some(q2) = after_q1.find('"') else {
            break;
        };
        let key_nm = after_q1.get(..q2).unwrap_or("");
        let rest = after_q1.get(q2 + 1..).unwrap_or("");
        cur = rest;
        if key_nm.is_empty()
            || !key_nm
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            continue;
        }
        let r_trim = rest.trim_start();
        let Some(after_colon) = r_trim.strip_prefix(':') else {
            continue;
        };
        let after_brace = after_colon.trim_start();
        let Some(hex_body) = after_brace.strip_prefix('{') else {
            continue;
        };
        let hb_trim = hex_body.trim_start();
        let Some(after_hex) = hb_trim.strip_prefix(":hex") else {
            continue;
        };
        let Some(after_c1) = after_hex.trim_start().strip_prefix(',') else {
            continue;
        };
        let atom_trim = after_c1.trim_start();
        let Some(after_atom_colon) = atom_trim.strip_prefix(':') else {
            continue;
        };
        let Some((_, after_c2)) = after_atom_colon.split_once(',') else {
            continue;
        };
        let ver_trim = after_c2.trim_start();
        if let Some(ver_str) = extract_toml_str_val(ver_trim) {
            if let Some(ver) = extract_leading_ver(&ver_str) {
                st.add_dep(src_file, "Hex", key_nm, &ver, false);
            }
        }
    }
}

fn parse_dotnet_deps_json(src_file: &str, content: &str, st: &mut ParseState) {
    let Some((root, _)) = parse_j_val(content.trim().as_bytes(), 0, 0) else {
        return;
    };
    let Some(libs) = root.get("libraries").and_then(|v| v.as_obj()) else {
        return;
    };
    for (lib_key, lib_val) in libs {
        let ltype = lib_val.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if !ltype.eq_ignore_ascii_case("package") {
            continue;
        }
        if let Some((pkg, raw_ver)) = lib_key.split_once('/') {
            if let Some(ver) = extract_leading_ver(raw_ver) {
                st.add_dep(src_file, "NuGet", pkg.trim(), &ver, false);
            }
        }
    }
}

fn parse_swift_package_resolved(src_file: &str, content: &str, st: &mut ParseState) {
    let Some((root, _)) = parse_j_val(content.trim().as_bytes(), 0, 0) else {
        return;
    };
    let pins_opt = root
        .get("pins")
        .and_then(|v| v.as_arr())
        .or_else(|| root.get("object").and_then(|o| o.get("pins")).and_then(|v| v.as_arr()));
    let Some(pins) = pins_opt else {
        return;
    };
    for pin in pins {
        let ver_raw = pin
            .get("state")
            .and_then(|s| s.get("version"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let Some(ver) = extract_leading_ver(ver_raw) else {
            continue;
        };
        let loc = pin
            .get("location")
            .or_else(|| pin.get("repositoryURL"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let ident = pin
            .get("identity")
            .or_else(|| pin.get("package"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let mut pkg_name = ident.trim().to_string();
        if let Some(after_gh) = loc
            .strip_prefix("https://github.com/")
            .or_else(|| loc.strip_prefix("git@github.com:"))
        {
            let clean_gh = after_gh.trim_end_matches('/').trim_end_matches(".git");
            if clean_gh.contains('/') {
                pkg_name = format!("github.com/{}", clean_gh);
            }
        }
        if !pkg_name.is_empty() {
            st.add_dep(src_file, "SwiftPM", &pkg_name, &ver, true);
        }
    }
}

fn parse_conda_environment_yml(src_file: &str, content: &str, st: &mut ParseState) {
    let mut in_deps = false;
    let mut in_pip = false;
    let mut pip_indent = 0usize;
    for raw_ln in content.lines() {
        let no_comment = strip_hash_outside_quotes(raw_ln);
        let trimmed = no_comment.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = no_comment.len() - no_comment.trim_start().len();
        if indent == 0 {
            in_deps = trimmed == "dependencies:";
            in_pip = false;
            continue;
        }
        if !in_deps {
            continue;
        }
        if in_pip && indent <= pip_indent {
            in_pip = false;
        }
        if let Some(item) = trimmed.strip_prefix('-') {
            let entry = item.trim().trim_matches(|c| c == '"' || c == '\'').trim();
            if entry == "pip:" {
                in_pip = true;
                pip_indent = indent;
                continue;
            }
            if in_pip {
                if let Some((pkg, ver)) = parse_pep508_pinned_req(entry) {
                    st.add_dep(src_file, "PyPI", &pkg, &ver, true);
                }
            } else {
                let clean_e = entry.rsplit("::").next().unwrap_or(entry).trim();
                if clean_e.contains(">=")
                    || clean_e.contains("<=")
                    || clean_e.contains("!=")
                    || clean_e.contains("~=")
                    || clean_e.contains('>')
                    || clean_e.contains('<')
                    || clean_e.contains('*')
                    || clean_e.contains('|')
                {
                    continue;
                }
                let split_pair = clean_e
                    .split_once("==")
                    .or_else(|| clean_e.split_once('='));
                if let Some((p, v_rest)) = split_pair {
                    let pkg = p.trim();
                    let vt = v_rest.trim();
                    if !pkg.is_empty()
                        && pkg != "python"
                        && pkg != "pip"
                        && !vt.is_empty()
                        && !vt.starts_with('=')
                    {
                        if let Some(ver) = extract_leading_ver(vt) {
                            st.add_dep(src_file, "Conda", pkg, &ver, true);
                        }
                    }
                }
            }
        }
    }
}

fn parse_scala_build_sbt(src_file: &str, content: &str, st: &mut ParseState) {
    let mut vars: HashMap<String, String> = HashMap::new();
    for raw_ln in content.lines() {
        let ln = raw_ln.split("//").next().unwrap_or("").trim();
        if let Some(rest) = ln.strip_prefix("val ").or_else(|| ln.strip_prefix("lazy val ")) {
            if let Some((k, v)) = rest.split_once('=') {
                let key = k.split(':').next().unwrap_or(k).trim();
                let val_trim = v.trim().trim_matches('"');
                if !key.is_empty() && extract_leading_ver(val_trim).is_some() {
                    vars.insert(key.to_string(), val_trim.to_string());
                }
            }
        }
    }
    for raw_ln in content.lines() {
        let ln = raw_ln.split("//").next().unwrap_or("").trim();
        if !ln.contains('%') || !ln.contains('"') {
            continue;
        }
        let segs: Vec<&str> = ln.split('%').map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
        if segs.len() >= 3 {
            let grp = segs[0]
                .rsplit('"')
                .nth(1)
                .unwrap_or("")
                .trim();
            let art = segs[1].trim_matches('"').trim();
            let raw_v_tok = segs[2]
                .split(|c: char| c == ',' || c == ')' || c.is_ascii_whitespace())
                .find(|t| !t.is_empty())
                .unwrap_or("")
                .trim_matches('"');
            let resolved_v = vars.get(raw_v_tok).map(|s| s.as_str()).unwrap_or(raw_v_tok);
            if !grp.is_empty() && !art.is_empty() {
                if let Some(ver) = extract_leading_ver(resolved_v) {
                    let coord = format!("{}:{}", grp, art);
                    st.add_dep(src_file, "Maven", &coord, &ver, true);
                }
            }
        }
    }
}

fn parse_registry_config(src_file: &str, fname_low: &str, content: &str, st: &mut ParseState) {
    let mut has_idx_issue = false;
    for raw_ln in content.lines() {
        let no_hash = raw_ln.split('#').next().unwrap_or("").trim();
        if no_hash.is_empty() || no_hash.starts_with(';') {
            continue;
        }
        if check_index_line_hygiene(src_file, no_hash, st) {
            has_idx_issue = true;
        }
    }
    if has_idx_issue {
        emit_index_risk(src_file, fname_low, st);
    }
}

fn dispatch_manifest_file(raw_filename: &str, content: &str, st: &mut ParseState) {
    let norm = raw_filename.trim().replace('\\', "/");
    let base = norm.rsplit('/').next().unwrap_or(&norm).trim();
    if base.is_empty() {
        return;
    }
    let src_file = if norm.is_empty() { base } else { norm.as_str() };
    let fname_low = base.to_ascii_lowercase();

    match fname_low.as_str() {
        "package.json" => parse_package_or_composer_json(src_file, &fname_low, content, true, st),
        "composer.json" => parse_package_or_composer_json(src_file, &fname_low, content, false, st),
        "package-lock.json" | "npm-shrinkwrap.json" => parse_package_lock_json(src_file, content, st),
        "yarn.lock" => parse_yarn_lock(src_file, content, st),
        "pnpm-lock.yaml" => parse_pnpm_lock_yaml(src_file, content, st),
        "composer.lock" => parse_composer_lock(src_file, content, st),
        "requirements.txt" => parse_requirements_txt(src_file, &fname_low, content, st),
        "pipfile.lock" => parse_pipfile_lock(src_file, content, st),
        "poetry.lock" | "uv.lock" => parse_toml_package_lock(src_file, content, "PyPI", st),
        "pyproject.toml" => parse_pyproject_toml(src_file, &fname_low, content, st),
        "go.mod" => parse_go_mod(src_file, content, st),
        "cargo.lock" => parse_toml_package_lock(src_file, content, "crates.io", st),
        "gemfile.lock" => parse_gemfile_lock(src_file, content, st),
        "pom.xml" => parse_pom_xml(src_file, content, st),
        "build.gradle" | "build.gradle.kts" => parse_build_gradle(src_file, content, st),
        "packages.lock.json" => parse_nuget_packages_lock_json(src_file, content, st),
        "pubspec.lock" => parse_pubspec_lock(src_file, content, st),
        "mix.lock" => parse_mix_lock(src_file, content, st),
        "package.resolved" => parse_swift_package_resolved(src_file, content, st),
        "environment.yml" | "environment.yaml" => parse_conda_environment_yml(src_file, content, st),
        "build.sbt" => parse_scala_build_sbt(src_file, content, st),
        ".npmrc" | "pip.conf" => parse_registry_config(src_file, &fname_low, content, st),
        other => {
            if other.ends_with(".csproj")
                || other == "packages.props"
                || other == "directory.packages.props"
            {
                parse_csproj_xml(src_file, content, st);
            } else if other.ends_with(".deps.json") {
                parse_dotnet_deps_json(src_file, content, st);
            } else if other.starts_with("requirements") && other.ends_with(".txt") {
                parse_requirements_txt(src_file, &fname_low, content, st);
            }
        }
    }
}

fn dispatch_json_item(item: &JsonVal, st: &mut ParseState) {
    let fname = item
        .get("filename")
        .or_else(|| item.get("path"))
        .or_else(|| item.get("file"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let content = item.get("content").and_then(|v| v.as_str()).unwrap_or("");
    if !fname.is_empty() {
        dispatch_manifest_file(fname, content, st);
    }
}

pub fn parse_lockfiles_payload_json(payload: &str) -> String {
    let mut st = ParseState::default();
    if let Some(rest) = payload.strip_prefix("LOCKFILE\t") {
        let (fname, body) = rest.split_once('\n').unwrap_or((rest, ""));
        dispatch_manifest_file(fname, body, &mut st);
        return st.to_json();
    }
    let trimmed = payload.trim_start();
    if trimmed.starts_with('[') || trimmed.starts_with('{') {
        if let Some((root, _)) = parse_j_val(trimmed.as_bytes(), 0, 0) {
            match root {
                JsonVal::Arr(items) => {
                    for it in &items {
                        dispatch_json_item(it, &mut st);
                    }
                }
                JsonVal::Obj(_) => {
                    if let Some(files) = root.get("files").and_then(|v| v.as_arr()) {
                        for it in files {
                            dispatch_json_item(it, &mut st);
                        }
                    } else {
                        dispatch_json_item(&root, &mut st);
                    }
                }
                _ => {}
            }
        }
    }
    st.to_json()
}
