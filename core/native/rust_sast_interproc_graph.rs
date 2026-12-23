// DEADHAND 6-Language 2-Pass Cross-File Inter-Procedural SAST & Taint Graph (ABI v1000)
// SPDX-License-Identifier: MIT
// Memory-safe, zero-dependency 2-pass call-graph taint analyzer across Python, JS/TS,
// Go, Java, PHP, and C# supporting 3-hop Controller -> Service -> Repository taint
// propagation, DI/import resolution, sanitizer helpers, and parameterized SQL suppression.

use std::collections::{HashMap, HashSet};

use crate::rust_k8s_posture_auditor::{parse_j_val, JsonVal};
use crate::rust_sast_ast_cfg_ssa::{
    analyze_file_ast_cfg_ssa_with_path, compute_tarjan_sccs, is_var_killed_by_dominator_guard,
    CfgDominatorGuardKill,
};
use crate::rust_sast_lexer_engine::{strip_comments_for_lang, SourceLang};
use crate::rust_sast_sharp_engine::json_escape_into;

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
enum InterprocLang {
    Python,
    JsTs,
    Go,
    Java,
    Php,
    CSharp,
}

impl InterprocLang {
    fn from_path(path: &str) -> Option<Self> {
        let ext = path.rsplit('.').next()?.to_ascii_lowercase();
        match ext.as_str() {
            "py" => Some(Self::Python),
            "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts" | "vue" => Some(Self::JsTs),
            "go" => Some(Self::Go),
            "java" => Some(Self::Java),
            "php" => Some(Self::Php),
            "cs" => Some(Self::CSharp),
            _ => None,
        }
    }

    fn lexer_lang(self) -> SourceLang {
        match self {
            Self::Python => SourceLang::Python,
            Self::JsTs => SourceLang::JsTs,
            Self::Go => SourceLang::Go,
            Self::Java => SourceLang::Java,
            Self::CSharp => SourceLang::CSharp,
            Self::Php => SourceLang::Php,
        }
    }
}

#[inline]
fn sub_str(s: &str, start: usize, end: usize) -> &str {
    s.get(start..end).unwrap_or("")
}

#[inline]
fn sub_from(s: &str, start: usize) -> &str {
    s.get(start..).unwrap_or("")
}

#[inline]
fn sub_to(s: &str, end: usize) -> &str {
    s.get(..end).unwrap_or("")
}

#[inline]
fn is_ident_b(b: u8, php_dollar: bool) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || (php_dollar && b == b'$')
}

fn normalize_rel_path(raw: &str) -> String {
    let mut s = raw.replace('\\', "/");
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.to_string();
    }
    while let Some(rest) = s.strip_prefix('/') {
        s = rest.to_string();
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in s.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            let _ = parts.pop();
        } else {
            parts.push(seg);
        }
    }
    parts.join("/")
}

fn is_skipped_vendor_or_test(norm_path: &str) -> bool {
    if norm_path.is_empty() {
        return true;
    }
    let low = norm_path.to_ascii_lowercase();
    let wrapped = format!("/{low}");
    for seg in [
        "/node_modules/",
        "/pnpm/",
        "/.pnpm/",
        "/vendor/",
        "/tests/",
        "/__tests__/",
        "/fixtures/",
        "/testdata/",
    ] {
        if wrapped.contains(seg) {
            return true;
        }
    }
    let fname = low.rsplit('/').next().unwrap_or(low.as_str());
    fname.ends_with("_test.go")
        || fname.starts_with("test_")
        || fname.ends_with("_test.py")
        || fname.contains(".spec.")
        || fname.contains(".test.")
        || fname.ends_with(".min.js")
        || fname.ends_with(".d.ts")
        || fname.ends_with(".d.mts")
        || fname.ends_with(".d.cts")
}

#[derive(Clone, Debug)]
struct ImportBinding {
    mod_hint: String,
    orig_sym: Option<String>,
}

#[derive(Clone, Debug)]
enum IrStmt {
    Assign {
        line: usize,
        lhs_vars: Vec<String>,
        is_destruct: bool,
        rhs: String,
    },
    Return {
        line: usize,
        expr: String,
    },
    Expr {
        line: usize,
        expr: String,
    },
}

const SAN_CWE_79: u16 = 1 << 0;
const SAN_CWE_78: u16 = 1 << 1;
const SAN_CWE_22: u16 = 1 << 2;
const SAN_CWE_601: u16 = 1 << 3;
const SAN_CWE_611: u16 = 1 << 4;
const SAN_CWE_917: u16 = 1 << 5;
const SAN_ALL_CWES: u16 = 0xFFFF;

fn cwe_sanitizer_bit(cwe: &str) -> u16 {
    match cwe {
        "CWE-79" => SAN_CWE_79,
        "CWE-78" => SAN_CWE_78,
        "CWE-22" => SAN_CWE_22,
        "CWE-601" => SAN_CWE_601,
        "CWE-611" => SAN_CWE_611,
        "CWE-917" | "CWE-94" | "CWE-1336" => SAN_CWE_917,
        _ => 0,
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
struct TaintVal {
    param_bits: u32,
    has_http_source: bool,
    origin_file: usize,
    origin_line: usize,
    local_assign_line: usize,
    sanitized_cwes: u16,
}

impl TaintVal {
    fn merge(&mut self, other: TaintVal) {
        if !other.is_tainted() {
            return;
        }
        if !self.is_tainted() {
            *self = other;
            return;
        }
        self.sanitized_cwes &= other.sanitized_cwes;
        self.param_bits |= other.param_bits;
        if other.local_assign_line > self.local_assign_line {
            self.local_assign_line = other.local_assign_line;
        }
        if other.has_http_source && !self.has_http_source {
            self.has_http_source = true;
            self.origin_file = other.origin_file;
            self.origin_line = other.origin_line;
        }
    }

    fn is_tainted(self) -> bool {
        self.param_bits != 0 || self.has_http_source
    }

    fn is_sanitized_for(self, cwe: &str) -> bool {
        let bit = cwe_sanitizer_bit(cwe);
        bit != 0 && (self.sanitized_cwes & bit) != 0
    }
}

#[derive(Clone, Debug)]
struct ParamSink {
    param_idx: usize,
    sub_field: Option<String>,
    cwe: &'static str,
    sink_file_idx: usize,
    sink_line: usize,
    hops: usize,
    chain_steps: Vec<(usize, usize)>,
    visited_fns: Vec<usize>,
}

const MAX_INTERPROC_HOPS: usize = 8;
const MAX_TAINT_SCC_HOPS: usize = 12;

#[derive(Clone, Debug)]
struct FnSummary {
    fn_id: usize,
    file_idx: usize,
    class_name: Option<String>,
    fn_name: String,
    decl_line: usize,
    param_names: Vec<String>,
    param_field_bindings: Vec<Option<(usize, String)>>,
    self_field_reads: Vec<String>,
    is_route_entrypoint: bool,
    tainted_params: u32,
    local_var_types: HashMap<String, String>,
    stmts: Vec<IrStmt>,
    is_sanitizer: bool,
    return_sanitized_cwes: u16,
    param_to_return_bits: u32,
    returns_http_source: bool,
    return_origin: (usize, usize),
    return_field_bits: HashMap<String, u32>,
    return_field_http: HashMap<String, (usize, usize)>,
    self_field_param_writes: Vec<(String, u32)>,
    self_field_http_writes: Vec<(String, usize, usize)>,
    param_sinks: Vec<ParamSink>,
}

#[derive(Clone, Debug)]
struct FileUnit {
    file_idx: usize,
    rel_path: String,
    dir_path: String,
    lang: InterprocLang,
    pkg_or_ns: String,
    module_keys: HashSet<String>,
    symbol_imports: HashMap<String, Vec<ImportBinding>>,
    wildcard_imports: Vec<String>,
    field_types: HashMap<String, String>,
    imports_child_process: bool,
    dominator_kills: Vec<CfgDominatorGuardKill>,
}

struct SinkMeta {
    cwe: &'static str,
    title: &'static str,
    severity: &'static str,
    cvss: f64,
    vector: &'static str,
    owasp: &'static str,
    rule_id: &'static str,
    remediation: &'static str,
}

fn sink_meta_for_cwe(cwe: &str) -> SinkMeta {
    match cwe {
        "CWE-89" => SinkMeta {
            cwe: "CWE-89",
            title: "Cross-File Inter-Procedural SQL Injection (Taint Graph)",
            severity: "Critical",
            cvss: 9.8,
            vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            owasp: "A03:2021 - Injection",
            rule_id: "CWE-89_CROSS_FILE_SQL_INJECTION",
            remediation: "Parametrlangan so'rovlar (`%s`, `?`, `$1`, `PreparedStatement`, `PDO::prepare`) ishlating; SQL matnini birlashtirmang.",
        },
        "CWE-78" => SinkMeta {
            cwe: "CWE-78",
            title: "Cross-File Inter-Procedural OS Command Injection (Taint Graph)",
            severity: "Critical",
            cvss: 9.8,
            vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            owasp: "A03:2021 - Injection",
            rule_id: "CWE-78_CROSS_FILE_COMMAND_INJECTION",
            remediation: "Shell interpretatori (`shell=True`, `child_process.exec`, `sh -c`) o'rniga `execFile` yoki `subprocess.run([...], shell=False)` ishlating.",
        },
        "CWE-918" => SinkMeta {
            cwe: "CWE-918",
            title: "Cross-File Inter-Procedural Server-Side Request Forgery (Taint Graph)",
            severity: "High",
            cvss: 8.6,
            vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
            owasp: "A10:2021 - Server-Side Request Forgery",
            rule_id: "CWE-918_CROSS_FILE_SSRF",
            remediation: "Chiquvchi URL xostlarini qat'iy oq ro'yxat (allowlist) bilan tekshiring hamda RFC1918/loopback/IMDS IP manzillarini bloklang.",
        },
        "CWE-22" => SinkMeta {
            cwe: "CWE-22",
            title: "Cross-File Inter-Procedural Path Traversal File Access (Taint Graph)",
            severity: "High",
            cvss: 7.5,
            vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            owasp: "A01:2021 - Broken Access Control",
            rule_id: "CWE-22_CROSS_FILE_PATH_TRAVERSAL",
            remediation: "Fayl nomini `basename` bilan tozalang va `realpath`/`resolve` orqali ruxsat etilgan bazaviy katalog ichida ekanligini tasdiqlang.",
        },
        "CWE-502" => SinkMeta {
            cwe: "CWE-502",
            title: "Cross-File Inter-Procedural Insecure Deserialization (Taint Graph)",
            severity: "Critical",
            cvss: 9.8,
            vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            owasp: "A08:2021 - Software and Data Integrity Failures",
            rule_id: "CWE-502_CROSS_FILE_DESERIALIZATION",
            remediation: "Ishonchsiz ma'lumotlarda `pickle.loads`, `yaml.load` va `unserialize` o'rniga `yaml.safe_load` yoki sxema-tasdiqlangan JSON ishlating.",
        },
        "CWE-1336" => SinkMeta {
            cwe: "CWE-1336",
            title: "Cross-File Inter-Procedural Server-Side Template Injection (Taint Graph)",
            severity: "Critical",
            cvss: 9.8,
            vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            owasp: "A03:2021 - Injection",
            rule_id: "CWE-1336_CROSS_FILE_SSTI",
            remediation: "Foydalanuvchi kiritmasini shablon manbasi (`render_template_string`) sifatida emas, statik shablon kontekst o'zgaruvchisi sifatida uzating.",
        },
        "CWE-601" => SinkMeta {
            cwe: "CWE-601",
            title: "Cross-File Inter-Procedural Unvalidated Redirect (Taint Graph)",
            severity: "Medium",
            cvss: 6.1,
            vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            owasp: "A01:2021 - Broken Access Control",
            rule_id: "CWE-601_CROSS_FILE_OPEN_REDIRECT",
            remediation: "Yo'naltirish manzillarini qat'iy nisbiy yo'l (`/path`) yoki tasdiqlangan oq ro'yxat (`url_has_allowed_host_and_scheme`) bilan tekshiring.",
        },
        "CWE-611" => SinkMeta {
            cwe: "CWE-611",
            title: "Cross-File Inter-Procedural XML External Entity (XXE) Processing (Taint Graph)",
            severity: "High",
            cvss: 8.6,
            vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
            owasp: "A05:2021 - Security Misconfiguration",
            rule_id: "CWE-611_CROSS_FILE_XXE",
            remediation: "XML parser fabrikalarida `disallow-doctype-decl=true` va `external-general-entities=false` sozlamalarini majburiy yoqing.",
        },
        "CWE-917" => SinkMeta {
            cwe: "CWE-917",
            title: "Cross-File Inter-Procedural Expression Language (SpEL/OGNL/EL) Injection (Taint Graph)",
            severity: "Critical",
            cvss: 9.8,
            vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            owasp: "A03:2021 - Injection",
            rule_id: "CWE-917_CROSS_FILE_EL_INJECTION",
            remediation: "Foydalanuvchi kiritmasini SpEL/OGNL/EL ifodasi sifatida baholamang; zarur bo'lganda faqat `SimpleEvaluationContext` qo'llang.",
        },
        "CWE-94" => SinkMeta {
            cwe: "CWE-94",
            title: "Cross-File Inter-Procedural Dynamic Code / Script Evaluation (Taint Graph)",
            severity: "Critical",
            cvss: 9.8,
            vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            owasp: "A03:2021 - Injection",
            rule_id: "CWE-94_CROSS_FILE_CODE_INJECTION",
            remediation: "Ishonchsiz kiritmalarni `ScriptEngine`, `GroovyShell`, `MVEL` yoki dinamik refleksiya orqali ishga tushirmang.",
        },
        _ => SinkMeta {
            cwe: "CWE-79",
            title: "Cross-File Inter-Procedural DOM / Reflected XSS Sink (Taint Graph)",
            severity: "Medium",
            cvss: 6.1,
            vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            owasp: "A03:2021 - Injection",
            rule_id: "CWE-79_CROSS_FILE_XSS",
            remediation: "`innerHTML`/`dangerouslySetInnerHTML` o'rniga `textContent` yoki `DOMPurify.sanitize` kontekstli kodlashni qo'llang.",
        },
    }
}

fn normalize_type_aliases(raw_type: &str) -> Vec<String> {
    let clean = raw_type
        .trim()
        .trim_start_matches('*')
        .trim_start_matches('&')
        .trim_matches('?')
        .split('<')
        .next()
        .unwrap_or("")
        .trim();
    if clean.is_empty() {
        return Vec::new();
    }
    let short = clean
        .rsplit(|c| matches!(c, '.' | '\\' | ':'))
        .next()
        .unwrap_or(clean);
    let mut out = vec![clean.replace('\\', "."), short.to_string()];
    let sb = short.as_bytes();
    if sb.len() >= 3 && sb[0] == b'I' && sb[1].is_ascii_uppercase() && sb[2].is_ascii_lowercase() {
        out.push(sub_from(short, 1).to_string());
    } else if !short.starts_with('I') {
        out.push(format!("I{short}"));
    }
    if let Some(stem) = short.strip_suffix("Impl") {
        if !stem.is_empty() {
            out.push(stem.to_string());
            out.push(format!("I{stem}"));
        }
    }
    out
}

fn resolve_relative_mod_path(base_dir: &str, raw_spec: &str) -> String {
    let mut spec = raw_spec.trim().trim_matches(|c| matches!(c, '\'' | '"' | '`'));
    for _ in 0..2 {
        let mut stripped_any = false;
        for ext in [".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".py", ".php"] {
            if let Some(stripped) = spec.strip_suffix(ext) {
                spec = stripped;
                stripped_any = true;
                break;
            }
        }
        if !stripped_any {
            break;
        }
    }
    if spec.starts_with("./") || spec.starts_with("../") {
        let joined = if base_dir.is_empty() {
            spec.to_string()
        } else {
            format!("{base_dir}/{spec}")
        };
        return normalize_rel_path(&joined);
    }
    for alias_pfx in ["@/", "~/", "#/"] {
        if let Some(rest) = spec.strip_prefix(alias_pfx) {
            return normalize_rel_path(rest);
        }
    }
    if let Some(rest) = spec.strip_prefix("$lib/") {
        return normalize_rel_path(&format!("lib/{rest}"));
    }
    for scoped_alias in ["@src/", "@app/", "@server/", "@lib/"] {
        if spec.starts_with(scoped_alias) {
            return normalize_rel_path(spec.trim_start_matches('@'));
        }
    }
    spec.trim_start_matches('/').to_string()
}

fn resolve_py_from_module(base_dir: &str, raw_mod: &str) -> String {
    let trimmed = raw_mod.trim();
    let dots = trimmed.bytes().take_while(|&b| b == b'.').count();
    if dots == 0 {
        return trimmed.to_string();
    }
    let rest = sub_from(trimmed, dots);
    let mut parts: Vec<&str> = if base_dir.is_empty() {
        Vec::new()
    } else {
        base_dir.split('/').collect()
    };
    for _ in 1..dots {
        let _ = parts.pop();
    }
    if !rest.is_empty() {
        for seg in rest.split('.') {
            if !seg.is_empty() {
                parts.push(seg);
            }
        }
    }
    parts.join(".")
}

fn build_file_module_keys(
    rel_path: &str,
    lang: InterprocLang,
    pkg_or_ns: &str,
    classes: &[String],
) -> HashSet<String> {
    let mut keys = HashSet::new();
    let mut stem = rel_path;
    if let Some(dot) = rel_path.rfind('.') {
        stem = sub_to(rel_path, dot);
    }
    if lang == InterprocLang::Python {
        stem = stem.strip_suffix("/__init__").unwrap_or(stem);
    } else if lang == InterprocLang::JsTs {
        if let Some(no_idx) = stem.strip_suffix("/index") {
            keys.insert(no_idx.to_string());
            keys.insert(no_idx.replace('/', "."));
            if let Some(last) = no_idx.rsplit('/').next() {
                keys.insert(last.to_string());
            }
        }
    }
    keys.insert(stem.to_string());
    keys.insert(stem.replace('/', "."));
    let segs: Vec<&str> = stem.split('/').filter(|s| !s.is_empty()).collect();
    for start in 0..segs.len() {
        if let Some(slice) = segs.get(start..) {
            keys.insert(slice.join("."));
            keys.insert(slice.join("/"));
        }
    }
    if !pkg_or_ns.is_empty() {
        let norm_ns = pkg_or_ns.replace('\\', ".");
        keys.insert(norm_ns.clone());
        if let Some(last_ns) = norm_ns.rsplit('.').next() {
            keys.insert(last_ns.to_string());
        }
    }
    if lang == InterprocLang::Go {
        if let Some((dir_part, _)) = rel_path.rsplit_once('/') {
            keys.insert(dir_part.to_string());
            if let Some(last_d) = dir_part.rsplit('/').next() {
                keys.insert(last_d.to_string());
            }
        }
    }
    for cls in classes {
        for alias in normalize_type_aliases(cls) {
            if !pkg_or_ns.is_empty() && !alias.contains('.') {
                keys.insert(format!("{}.{}", pkg_or_ns.replace('\\', "."), alias));
            }
            keys.insert(alias);
        }
    }
    keys
}

fn add_sym_import(
    map: &mut HashMap<String, Vec<ImportBinding>>,
    local: &str,
    mod_hint: &str,
    orig_sym: Option<&str>,
) {
    let loc = local.trim().trim_start_matches('$');
    let mh = mod_hint.trim().replace('\\', ".");
    if loc.is_empty() || mh.is_empty() {
        return;
    }
    let entry = map.entry(loc.to_string()).or_default();
    entry.push(ImportBinding {
        mod_hint: mh.clone(),
        orig_sym: orig_sym.map(|s| s.trim().to_string()),
    });
    if mh.contains('/') {
        entry.push(ImportBinding {
            mod_hint: mod_hint.trim().to_string(),
            orig_sym: orig_sym.map(|s| s.trim().to_string()),
        });
    }
}

fn extract_quoted_literal(s: &str) -> Option<&str> {
    for q in ['"', '\'', '`'] {
        if let Some(a) = s.find(q) {
            let tail = sub_from(s, a + 1);
            if let Some(b) = tail.find(q) {
                return Some(sub_to(tail, b));
            }
        }
    }
    None
}

fn coalesce_header_lines(clean_src: &str, lang: InterprocLang) -> Vec<String> {
    let raw_lines: Vec<&str> = clean_src.lines().collect();
    let mut out: Vec<String> = Vec::with_capacity(raw_lines.len());
    let mut i = 0usize;
    while i < raw_lines.len() {
        let ln = raw_lines[i].trim();
        if ln.is_empty() {
            i += 1;
            continue;
        }
        match lang {
            InterprocLang::Python if ln.starts_with("from ") || ln.starts_with("import ") => {
                let mut acc = ln.to_string();
                let mut look = i + 1;
                while (count_paren_delta(&acc) > 0 || acc.ends_with('\\'))
                    && look < raw_lines.len()
                    && look <= i + 32
                {
                    if acc.ends_with('\\') {
                        acc.pop();
                    }
                    let nxt = raw_lines[look].trim();
                    if !nxt.is_empty() {
                        acc.push(' ');
                        acc.push_str(nxt);
                    }
                    look += 1;
                }
                out.push(acc);
                i = look;
            }
            InterprocLang::JsTs => {
                let is_imp = (ln.starts_with("import ") || ln.starts_with("import{"))
                    && !ln.starts_with("import(");
                let is_reexp = ln.starts_with("export {")
                    || ln.starts_with("export{")
                    || ln.starts_with("export *")
                    || ln.starts_with("export type {");
                let is_c_req = (ln.starts_with("const ") || ln.starts_with("let ") || ln.starts_with("var "))
                    && ln.contains('{')
                    && !ln.contains(';')
                    && !ln.contains("=>");
                if is_imp || is_reexp {
                    let mut acc = ln.to_string();
                    let mut look = i + 1;
                    while look < raw_lines.len() && look <= i + 32 {
                        let open_d = count_stmt_open_delta(&acc, true);
                        let done = if acc.contains('{') || is_reexp {
                            open_d <= 0
                                && acc.contains(" from ")
                                && extract_quoted_literal(
                                    acc.rsplit_once(" from ").map(|(_, r)| r).unwrap_or(""),
                                )
                                .is_some()
                        } else {
                            open_d <= 0
                                && (acc.ends_with(';')
                                    || extract_quoted_literal(&acc).is_some())
                                && !acc.ends_with(',')
                                && !acc.ends_with("from")
                        };
                        if done {
                            break;
                        }
                        let nxt = raw_lines[look].trim();
                        if !nxt.is_empty() {
                            acc.push(' ');
                            acc.push_str(nxt);
                        }
                        look += 1;
                    }
                    out.push(acc);
                    i = look;
                } else if is_c_req {
                    let mut acc = ln.to_string();
                    let mut look = i + 1;
                    while (count_stmt_open_delta(&acc, true) > 0 || acc.trim_end().ends_with('='))
                        && look < raw_lines.len()
                        && look <= i + 32
                    {
                        let nxt = raw_lines[look].trim();
                        if !nxt.is_empty() {
                            acc.push(' ');
                            acc.push_str(nxt);
                        }
                        look += 1;
                    }
                    out.push(acc);
                    i = look;
                } else {
                    out.push(ln.to_string());
                    i += 1;
                }
            }
            InterprocLang::Php if ln.starts_with("use ") && !ln.contains(';') => {
                let mut acc = ln.to_string();
                let mut look = i + 1;
                while !acc.contains(';') && look < raw_lines.len() && look <= i + 32 {
                    let nxt = raw_lines[look].trim();
                    if !nxt.is_empty() {
                        acc.push(' ');
                        acc.push_str(nxt);
                    }
                    look += 1;
                }
                out.push(acc);
                i = look;
            }
            _ => {
                out.push(ln.to_string());
                i += 1;
            }
        }
    }
    out
}

fn parse_imports_and_headers(
    clean_src: &str,
    rel_path: &str,
    lang: InterprocLang,
) -> (
    String,
    Vec<String>,
    HashMap<String, Vec<ImportBinding>>,
    Vec<String>,
    HashMap<String, String>,
    bool,
) {
    let dir_path = rel_path
        .rsplit_once('/')
        .map(|(d, _)| d.to_string())
        .unwrap_or_default();
    let mut pkg_or_ns = String::new();
    let mut classes: Vec<String> = Vec::new();
    let mut sym_imports: HashMap<String, Vec<ImportBinding>> = HashMap::new();
    let mut wildcards: Vec<String> = Vec::new();
    let mut field_types: HashMap<String, String> = HashMap::new();
    let mut imports_cp = false;
    let mut in_go_import_block = false;

    let logical_headers = coalesce_header_lines(clean_src, lang);
    for raw_ln in &logical_headers {
        let ln = raw_ln.trim();
        if ln.is_empty() {
            continue;
        }
        match lang {
            InterprocLang::Python => {
                if let Some(rest) = ln.strip_prefix("class ") {
                    let cname = rest
                        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                        .next()
                        .unwrap_or("");
                    if !cname.is_empty() {
                        classes.push(cname.to_string());
                    }
                } else if let Some(rest) = ln.strip_prefix("from ") {
                    if let Some((m_part, imp_part)) = rest.split_once(" import ") {
                        let resolved_m = resolve_py_from_module(&dir_path, m_part);
                        let clean_imp = imp_part.trim().trim_matches(|c| c == '(' || c == ')');
                        if clean_imp == "*" {
                            wildcards.push(resolved_m);
                        } else {
                            for item in clean_imp.split(',') {
                                let it = item.trim();
                                if it.is_empty() {
                                    continue;
                                }
                                if let Some((orig, alias)) = it.split_once(" as ") {
                                    add_sym_import(&mut sym_imports, alias, &resolved_m, Some(orig));
                                } else {
                                    add_sym_import(&mut sym_imports, it, &resolved_m, Some(it));
                                }
                            }
                        }
                    }
                } else if let Some(rest) = ln.strip_prefix("import ") {
                    for item in rest.split(',') {
                        let it = item.trim();
                        if let Some((orig, alias)) = it.split_once(" as ") {
                            add_sym_import(&mut sym_imports, alias, orig, None);
                        } else if !it.is_empty() {
                            add_sym_import(&mut sym_imports, it, it, None);
                            if let Some(short) = it.rsplit('.').next() {
                                add_sym_import(&mut sym_imports, short, it, None);
                            }
                        }
                    }
                }
            }
            InterprocLang::JsTs => {
                if ln.contains("child_process") {
                    imports_cp = true;
                }
                for kw in ["export default class ", "export class ", "class "] {
                    if let Some(rest) = ln.strip_prefix(kw) {
                        let cname = rest
                            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                            .next()
                            .unwrap_or("");
                        if !cname.is_empty() {
                            classes.push(cname.to_string());
                        }
                        break;
                    }
                }
                if let Some(rest) = ln.strip_prefix("import ") {
                    if rest.trim_start().starts_with("type ") {
                        continue;
                    }
                    if let Some((lhs, rhs)) = rest.split_once(" from ") {
                        if let Some(spec) = extract_quoted_literal(rhs) {
                            let mod_h = resolve_relative_mod_path(&dir_path, spec);
                            let lhs_t = lhs.trim();
                            if let Some(b_open) = lhs_t.find('{') {
                                let b_close = lhs_t.find('}').unwrap_or(lhs_t.len());
                                let inside = sub_str(lhs_t, b_open + 1, b_close);
                                for item in inside.split(',') {
                                    let it = item.trim().strip_prefix("type ").unwrap_or(item.trim());
                                    if it.is_empty() {
                                        continue;
                                    }
                                    if let Some((orig, alias)) = it.split_once(" as ") {
                                        add_sym_import(&mut sym_imports, alias, &mod_h, Some(orig));
                                    } else {
                                        add_sym_import(&mut sym_imports, it, &mod_h, Some(it));
                                    }
                                }
                            }
                            let before_brace = lhs_t.split('{').next().unwrap_or("").trim().trim_end_matches(',');
                            if let Some(ns_alias) = before_brace.strip_prefix("* as ") {
                                add_sym_import(&mut sym_imports, ns_alias.trim(), &mod_h, None);
                            } else if !before_brace.is_empty() {
                                add_sym_import(&mut sym_imports, before_brace, &mod_h, None);
                            }
                        }
                    }
                } else if let Some(rest) = ln.strip_prefix("export ") {
                    if !rest.trim_start().starts_with("type ") {
                        if let Some((lhs, rhs)) = rest.split_once(" from ") {
                            if let Some(spec) = extract_quoted_literal(rhs) {
                                let mod_h = resolve_relative_mod_path(&dir_path, spec);
                                let lhs_t = lhs.trim();
                                if lhs_t == "*" {
                                    wildcards.push(mod_h.clone());
                                } else if let Some(ns_alias) = lhs_t.strip_prefix("* as ") {
                                    let clean_ns = ns_alias.trim();
                                    add_sym_import(&mut sym_imports, clean_ns, &mod_h, None);
                                } else if let Some(b_open) = lhs_t.find('{') {
                                    let b_close = lhs_t.find('}').unwrap_or(lhs_t.len());
                                    let inside = sub_str(lhs_t, b_open + 1, b_close);
                                    for item in inside.split(',') {
                                        let it = item.trim().strip_prefix("type ").unwrap_or(item.trim());
                                        if it.is_empty() {
                                            continue;
                                        }
                                        if let Some((orig, alias)) = it.split_once(" as ") {
                                            add_sym_import(&mut sym_imports, alias, &mod_h, Some(orig));
                                        } else {
                                            add_sym_import(&mut sym_imports, it, &mod_h, Some(it));
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else if ln.contains("require(") {
                    if let Some((lhs_raw, rhs_raw)) = ln.split_once('=') {
                        if let Some(req_pos) = rhs_raw.find("require(") {
                            let after_req = sub_from(rhs_raw, req_pos + 8);
                            if let Some(spec) = extract_quoted_literal(after_req) {
                                let mod_h = resolve_relative_mod_path(&dir_path, spec);
                                let mut lhs = lhs_raw.trim();
                                for kw in ["const ", "let ", "var "] {
                                    lhs = lhs.strip_prefix(kw).unwrap_or(lhs).trim();
                                }
                                if let Some(bo) = lhs.find('{') {
                                    let bc = lhs.find('}').unwrap_or(lhs.len());
                                    for item in sub_str(lhs, bo + 1, bc).split(',') {
                                        let it = item.trim();
                                        if let Some((orig, alias)) = it.split_once(':') {
                                            add_sym_import(&mut sym_imports, alias, &mod_h, Some(orig));
                                        } else if !it.is_empty() {
                                            add_sym_import(&mut sym_imports, it, &mod_h, Some(it));
                                        }
                                    }
                                } else if !lhs.is_empty() {
                                    let var_nm = lhs.split(':').next().unwrap_or(lhs).trim();
                                    add_sym_import(&mut sym_imports, var_nm, &mod_h, None);
                                }
                            }
                        }
                    }
                }
            }
            InterprocLang::Go => {
                if let Some(rest) = ln.strip_prefix("package ") {
                    let pk = rest.split_whitespace().next().unwrap_or("");
                    if !pk.is_empty() {
                        pkg_or_ns = pk.to_string();
                    }
                } else if ln.starts_with("import (") || ln == "import(" {
                    in_go_import_block = true;
                } else if in_go_import_block {
                    if ln.starts_with(')') {
                        in_go_import_block = false;
                    } else if let Some(spec) = extract_quoted_literal(ln) {
                        let before_q = ln.split('"').next().unwrap_or("").trim();
                        let alias = if !before_q.is_empty() && before_q != "_" && before_q != "." {
                            before_q
                        } else {
                            spec.rsplit('/').next().unwrap_or(spec)
                        };
                        if before_q == "." {
                            wildcards.push(spec.to_string());
                        } else {
                            add_sym_import(&mut sym_imports, alias, spec, None);
                        }
                    }
                } else if let Some(rest) = ln.strip_prefix("import ") {
                    if let Some(spec) = extract_quoted_literal(rest) {
                        let before_q = rest.split('"').next().unwrap_or("").trim();
                        let alias = if !before_q.is_empty() && before_q != "_" {
                            before_q
                        } else {
                            spec.rsplit('/').next().unwrap_or(spec)
                        };
                        add_sym_import(&mut sym_imports, alias, spec, None);
                    }
                }
            }
            InterprocLang::Java => {
                if let Some(rest) = ln.strip_prefix("package ") {
                    pkg_or_ns = rest.trim_end_matches(';').trim().to_string();
                } else if let Some(rest) = ln.strip_prefix("import ") {
                    let imp = rest.strip_prefix("static ").unwrap_or(rest).trim_end_matches(';').trim();
                    if let Some(wc) = imp.strip_suffix(".*") {
                        wildcards.push(wc.to_string());
                    } else if let Some(short) = imp.rsplit('.').next() {
                        add_sym_import(&mut sym_imports, short, imp, None);
                    }
                }
                extract_oo_class_and_field(ln, &mut classes, &mut field_types);
            }
            InterprocLang::Php => {
                if let Some(rest) = ln.strip_prefix("namespace ") {
                    pkg_or_ns = rest
                        .trim_end_matches(|c| c == ';' || c == '{')
                        .trim()
                        .replace('\\', ".");
                } else if let Some(rest) = ln.strip_prefix("use ") {
                    let u = rest.trim_end_matches(';').trim();
                    if let (Some(bo), Some(bc)) = (u.find('{'), u.rfind('}')) {
                        let ns_pfx = sub_to(u, bo).trim();
                        for item in sub_str(u, bo + 1, bc).split(',') {
                            let it = item.trim();
                            if it.is_empty() {
                                continue;
                            }
                            if let Some((orig, alias)) = it.split_once(" as ") {
                                let full_u = format!("{ns_pfx}{}", orig.trim());
                                add_sym_import(&mut sym_imports, alias, &full_u, None);
                            } else {
                                let full_u = format!("{ns_pfx}{it}");
                                let short = it.rsplit('\\').next().unwrap_or(it);
                                add_sym_import(&mut sym_imports, short, &full_u, None);
                            }
                        }
                    } else if let Some((orig, alias)) = u.split_once(" as ") {
                        add_sym_import(&mut sym_imports, alias, orig, None);
                    } else if let Some(short) = u.rsplit('\\').next() {
                        add_sym_import(&mut sym_imports, short, u, None);
                    }
                } else {
                    for inc_kw in ["require_once", "require", "include_once", "include"] {
                        if let Some(rest) = ln.strip_prefix(inc_kw) {
                            if let Some(spec) = extract_quoted_literal(rest) {
                                let clean_s = spec.trim_start_matches('/');
                                let stem = clean_s.strip_suffix(".php").unwrap_or(clean_s);
                                wildcards.push(stem.to_string());
                                if let Some(last) = stem.rsplit('/').next() {
                                    wildcards.push(last.to_string());
                                }
                            }
                        }
                    }
                }
                extract_oo_class_and_field(ln, &mut classes, &mut field_types);
            }
            InterprocLang::CSharp => {
                if let Some(rest) = ln.strip_prefix("namespace ") {
                    pkg_or_ns = rest.trim_end_matches(|c| c == ';' || c == '{').trim().to_string();
                } else if let Some(rest) = ln.strip_prefix("using ") {
                    let u = rest.trim_end_matches(';').trim();
                    if let Some((alias, orig)) = u.split_once('=') {
                        add_sym_import(&mut sym_imports, alias, orig, None);
                    } else if !u.starts_with('(') {
                        wildcards.push(u.to_string());
                    }
                }
                extract_oo_class_and_field(ln, &mut classes, &mut field_types);
            }
        }
    }
    (pkg_or_ns, classes, sym_imports, wildcards, field_types, imports_cp)
}

fn extract_oo_class_and_field(
    ln: &str,
    classes: &mut Vec<String>,
    field_types: &mut HashMap<String, String>,
) {
    for kw in ["class ", "interface ", "record "] {
        if let Some(pos) = ln.find(kw) {
            let left_ok = pos == 0
                || ln
                    .as_bytes()
                    .get(pos - 1)
                    .map(|b| b.is_ascii_whitespace())
                    .unwrap_or(false);
            if left_ok {
                let after = sub_from(ln, pos + kw.len()).trim_start();
                let cname = after
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .next()
                    .unwrap_or("");
                if !cname.is_empty() {
                    classes.push(cname.to_string());
                }
                for sep in ["extends ", "implements ", ": "] {
                    if let Some(ip) = after.find(sep) {
                        let tail = sub_from(after, ip + sep.len())
                            .split('{')
                            .next()
                            .unwrap_or("")
                            .split(" implements ")
                            .next()
                            .unwrap_or("");
                        for base_t in tail.split(',') {
                            let bt = base_t.trim().split('<').next().unwrap_or("").trim();
                            if !bt.is_empty() && bt.as_bytes()[0].is_ascii_uppercase() {
                                classes.push(bt.to_string());
                            }
                        }
                    }
                }
                return;
            }
        }
    }
    if ln.contains('(') || !ln.ends_with(';') {
        return;
    }
    let lhs = ln.split('=').next().unwrap_or(ln).trim_end_matches(';').trim();
    let toks: Vec<&str> = lhs
        .split_whitespace()
        .filter(|t| {
            !t.starts_with('@')
                && !t.starts_with('[')
                && !matches!(
                    *t,
                    "private" | "protected" | "public" | "internal" | "final" | "readonly" | "static"
                )
        })
        .collect();
    if toks.len() >= 2 {
        let ty = toks[toks.len() - 2].trim_matches('?');
        let var_nm = toks[toks.len() - 1].trim_start_matches('$');
        if !ty.is_empty()
            && !var_nm.is_empty()
            && ty.as_bytes()[0].is_ascii_uppercase()
            && !matches!(ty, "String" | "Integer" | "Long" | "Boolean" | "Object")
        {
            field_types.insert(var_nm.to_string(), ty.to_string());
        }
    }
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let b = s.as_bytes();
    let mut depth = 0i32;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b'\'' | b'"' | b'`' => {
                let q = b[i];
                i += 1;
                while i < b.len() {
                    if b[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if b[i] == q {
                        break;
                    }
                    i += 1;
                }
            }
            b'(' | b'[' | b'{' | b'<' => depth += 1,
            b')' | b']' | b'}' | b'>' => {
                if depth > 0 {
                    depth -= 1;
                }
            }
            b',' if depth == 0 => {
                out.push(sub_str(s, start, i).trim());
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    let tail = sub_from(s, start).trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

fn has_bounded_jaxrs_verb_attr(low: &str) -> bool {
    let b = low.as_bytes();
    for verb in ["@get", "@post", "@put", "@delete", "@patch"] {
        let vb = verb.as_bytes();
        let mut from = 0usize;
        while let Some(rel) = low.get(from..).and_then(|s| s.find(verb)) {
            let pos = from + rel;
            let end = pos + vb.len();
            let left_ok = pos == 0 || !is_ident_b(b[pos - 1], false);
            let right_ch = b.get(end).copied().unwrap_or(b' ');
            if left_ok && (right_ch.is_ascii_whitespace() || right_ch == b'(') {
                let tail = low.get(end..).unwrap_or("").trim_start();
                let is_sql_mapper = tail.starts_with("(\"select ")
                    || tail.starts_with("(\"insert ")
                    || tail.starts_with("(\"update ")
                    || tail.starts_with("(\"delete ")
                    || tail.starts_with("('select ")
                    || tail.starts_with("('insert ")
                    || tail.starts_with("('update ")
                    || tail.starts_with("('delete ");
                if !is_sql_mapper {
                    return true;
                }
            }
            from = end;
        }
    }
    false
}

fn is_route_decorator_or_attr(attr_blob: &str) -> bool {
    let low = attr_blob.to_ascii_lowercase();
    if has_bounded_jaxrs_verb_attr(&low) {
        return true;
    }
    for pat in [
        "@app.get",
        "@app.post",
        "@app.put",
        "@app.delete",
        "@app.patch",
        "@app.route",
        "@router.get",
        "@router.post",
        "@router.put",
        "@router.delete",
        "@router.patch",
        "@bp.route",
        "@bp.get",
        "@bp.post",
        "@bp.put",
        "@bp.delete",
        "@bp.patch",
        "@blueprint.route",
        "@blueprint.get",
        "@blueprint.post",
        "@blueprint.put",
        "@blueprint.delete",
        "@blueprint.patch",
        "@api_view",
        "@getmapping",
        "@postmapping",
        "@putmapping",
        "@deletemapping",
        "@patchmapping",
        "@requestmapping",
        "@path(",
        "@webservlet",
        "[httpget",
        "[httppost",
        "[httpput",
        "[httpdelete",
        "[httppatch",
        "[route(",
    ] {
        if low.contains(pat) {
            return true;
        }
    }
    false
}

fn strip_top_level_default_eq(s: &str) -> &str {
    let b = s.as_bytes();
    let mut depth = 0i32;
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b'\'' | b'"' | b'`' => {
                let q = b[i];
                i += 1;
                while i < b.len() {
                    if b[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if b[i] == q {
                        break;
                    }
                    i += 1;
                }
            }
            b'(' | b'[' | b'{' | b'<' => depth += 1,
            b')' | b']' | b'}' | b'>' => {
                if depth > 0 {
                    depth -= 1;
                }
            }
            b'=' if depth == 0 => {
                let next = if i + 1 < b.len() { b[i + 1] } else { 0 };
                if next != b'>' && next != b'=' {
                    return sub_to(s, i).trim();
                }
            }
            _ => {}
        }
        i += 1;
    }
    s.trim()
}

fn parse_jsts_destruct_param_pairs(pattern: &str) -> Vec<(String, String)> {
    let t = pattern.trim();
    let Some(bo) = t.find('{') else {
        return Vec::new();
    };
    let bc = t.rfind('}').unwrap_or(t.len());
    if bc <= bo {
        return Vec::new();
    }
    let mut pairs = Vec::new();
    for item in split_top_level_commas(sub_str(t, bo + 1, bc)) {
        let no_def = strip_top_level_default_eq(item);
        let clean_it = no_def.trim().trim_start_matches("...");
        if clean_it.is_empty() {
            continue;
        }
        let (prop_k, local_v) = if let Some((k, v)) = split_top_level_colon(clean_it) {
            (k.trim(), v.trim())
        } else {
            (clean_it, clean_it)
        };
        if !prop_k.is_empty()
            && !local_v.is_empty()
            && prop_k.bytes().all(|c| is_ident_b(c, false))
            && local_v.bytes().all(|c| is_ident_b(c, false))
        {
            pairs.push((prop_k.to_string(), local_v.to_string()));
        }
    }
    pairs
}

fn parse_fn_params(
    raw_params: &str,
    lang: InterprocLang,
    has_route_attr: bool,
    field_types: &mut HashMap<String, String>,
    param_local_types: &mut HashMap<String, String>,
    is_ctor: bool,
) -> (Vec<String>, Vec<Option<(usize, String)>>, bool, u32) {
    let mut names: Vec<String> = Vec::new();
    let mut bindings: Vec<Option<(usize, String)>> = Vec::new();
    let mut is_entry = has_route_attr;
    let mut tainted_mask = 0u32;
    let parts = split_top_level_commas(raw_params);

    if lang == InterprocLang::Go {
        for (arg_pos, p) in parts.into_iter().enumerate() {
            let p_trim = p.trim();
            if p_trim.is_empty() {
                continue;
            }
            if p_trim.contains("http.Request")
                || p_trim.contains("http.ResponseWriter")
                || p_trim.contains("gin.Context")
                || p_trim.contains("echo.Context")
                || p_trim.contains("fiber.Ctx")
            {
                is_entry = true;
            }
            let nm = p_trim.split_whitespace().next().unwrap_or("").trim();
            if !nm.is_empty() && nm != "_" {
                names.push(nm.to_string());
                bindings.push(Some((arg_pos, String::new())));
            }
        }
        return (names, bindings, is_entry, tainted_mask);
    }

    let mut eff_arg_pos = 0usize;
    for p in parts {
        let mut s = p.trim();
        if s.is_empty() {
            continue;
        }
        let s_low = s.to_ascii_lowercase();
        let param_annotated_taint = [
            "@requestparam",
            "@pathvariable",
            "@requestbody",
            "@requestheader",
            "@requestpart",
            "@modelattribute",
            "@queryparam",
            "@pathparam",
            "@formparam",
            "@headerparam",
            "@cookieparam",
            "@matrixparam",
            "@beanparam",
            "@query(",
            "@body(",
            "@param(",
            "[fromquery",
            "[frombody",
            "[fromroute",
            "[fromform",
            "[fromheader",
        ]
        .iter()
        .any(|a| s_low.contains(a));
        if param_annotated_taint {
            is_entry = true;
        }
        match lang {
            InterprocLang::Python => {
                let no_def = strip_top_level_default_eq(s);
                let (nm_raw, ty_raw) = split_top_level_colon(no_def).unwrap_or((no_def, ""));
                let nm = nm_raw.trim().trim_start_matches('*').trim();
                if matches!(nm, "" | "self" | "cls") {
                    continue;
                }
                let cur_pos = eff_arg_pos;
                eff_arg_pos += 1;
                let p_idx = names.len();
                if nm == "request" || nm == "req" {
                    is_entry = true;
                } else if has_route_attr
                    && p_idx < 30
                    && !s.contains("Depends(")
                    && !matches!(nm, "db" | "session" | "conn" | "cursor")
                    && !ty_raw.contains("Session")
                    && !ty_raw.contains("Response")
                {
                    tainted_mask |= 1u32 << p_idx;
                }
                names.push(nm.to_string());
                bindings.push(Some((cur_pos, String::new())));
            }
            InterprocLang::JsTs => {
                let cur_pos = eff_arg_pos;
                eff_arg_pos += 1;
                let no_def = strip_top_level_default_eq(s);
                let mut lhs = no_def;
                let mut ty_part = "";
                if let Some((l, r)) = split_top_level_colon(no_def) {
                    lhs = l.trim();
                    ty_part = r.trim();
                }
                let mut clean_lhs = lhs;
                for kw in ["public ", "private ", "protected ", "readonly ", "..."] {
                    clean_lhs = clean_lhs.strip_prefix(kw).unwrap_or(clean_lhs).trim();
                }
                while clean_lhs.starts_with('@') {
                    if let Some(cp) = clean_lhs.find(')') {
                        clean_lhs = sub_from(clean_lhs, cp + 1).trim();
                    } else {
                        clean_lhs = clean_lhs
                            .split_once(char::is_whitespace)
                            .map(|(_, r)| r.trim())
                            .unwrap_or("");
                        break;
                    }
                }
                let nm = clean_lhs.trim_end_matches('?').trim();
                if nm.starts_with('{') {
                    let is_req_ty = has_route_attr
                        || ty_part.contains("Request")
                        || ty_part.contains("Context");
                    if is_req_ty {
                        is_entry = true;
                    }
                    for (prop_k, local_v) in parse_jsts_destruct_param_pairs(nm) {
                        let p_idx = names.len();
                        if p_idx < 30
                            && (param_annotated_taint
                                || (is_req_ty
                                    && matches!(
                                        prop_k.as_str(),
                                        "query" | "body" | "params" | "headers" | "cookies"
                                    )))
                        {
                            tainted_mask |= 1u32 << p_idx;
                        }
                        names.push(local_v);
                        bindings.push(Some((cur_pos, prop_k)));
                    }
                    continue;
                }
                if nm.is_empty() || nm.starts_with('[') {
                    continue;
                }
                if (is_ctor || lhs.contains("private ") || lhs.contains("readonly "))
                    && !ty_part.is_empty()
                    && ty_part.as_bytes()[0].is_ascii_uppercase()
                {
                    field_types.entry(nm.to_string()).or_insert_with(|| ty_part.to_string());
                } else if !ty_part.is_empty() && ty_part.as_bytes()[0].is_ascii_uppercase() {
                    param_local_types.insert(nm.to_string(), ty_part.to_string());
                }
                if matches!(nm, "req" | "request" | "ctx")
                    || ty_part.contains("Request")
                    || ty_part.contains("Context")
                {
                    is_entry = true;
                }
                let p_idx = names.len();
                if param_annotated_taint && p_idx < 30 {
                    tainted_mask |= 1u32 << p_idx;
                }
                names.push(nm.to_string());
                bindings.push(Some((cur_pos, String::new())));
            }
            InterprocLang::Java | InterprocLang::Php | InterprocLang::CSharp => {
                let cur_pos = eff_arg_pos;
                eff_arg_pos += 1;
                while s.starts_with('@') || s.starts_with('[') {
                    let close_ch = if s.starts_with('[') { ']' } else { ')' };
                    if s.starts_with('@') && !s.split_whitespace().next().unwrap_or("").contains('(') {
                        s = s
                            .split_once(char::is_whitespace)
                            .map(|(_, r)| r.trim())
                            .unwrap_or("");
                        continue;
                    }
                    if let Some(cp) = s.find(close_ch) {
                        s = sub_from(s, cp + 1).trim();
                    } else {
                        break;
                    }
                }
                let no_def = strip_top_level_default_eq(s);
                let toks: Vec<&str> = no_def
                    .split_whitespace()
                    .filter(|t| !matches!(*t, "final" | "private" | "public" | "protected" | "readonly"))
                    .collect();
                if toks.is_empty() {
                    continue;
                }
                let raw_nm = toks[toks.len() - 1].trim_start_matches('&');
                let nm = if lang == InterprocLang::Php {
                    raw_nm.to_string()
                } else {
                    raw_nm.trim_start_matches('$').to_string()
                };
                let ty = if toks.len() >= 2 {
                    toks[toks.len() - 2].trim_matches('?')
                } else {
                    ""
                };
                let ty_base = ty.split('<').next().unwrap_or(ty).trim();
                let is_non_di_scalar = matches!(
                    ty_base,
                    "String"
                        | "Integer"
                        | "Long"
                        | "Boolean"
                        | "Double"
                        | "Float"
                        | "Object"
                        | "Model"
                        | "Map"
                        | "List"
                        | "Set"
                        | "Collection"
                        | "Optional"
                );
                if !ty_base.is_empty() && ty_base.as_bytes()[0].is_ascii_uppercase() {
                    if ty_base.contains("HttpServletRequest")
                        || ty_base.contains("ServletRequest")
                        || ty_base == "Request"
                        || ty_base.ends_with("\\Request")
                        || ty_base == "MultipartFile"
                    {
                        is_entry = true;
                    } else if (is_ctor
                        || (lang == InterprocLang::Php
                            && (no_def.contains("private ")
                                || no_def.contains("protected ")
                                || no_def.contains("public ")
                                || no_def.contains("readonly "))))
                        && !is_non_di_scalar
                    {
                        field_types
                            .entry(nm.trim_start_matches('$').to_string())
                            .or_insert_with(|| ty_base.to_string());
                    } else if !param_annotated_taint && !has_route_attr && !is_non_di_scalar {
                        param_local_types
                            .insert(nm.trim_start_matches('$').to_string(), ty_base.to_string());
                    }
                }
                let p_idx = names.len();
                if p_idx < 30
                    && (param_annotated_taint
                        || (has_route_attr
                            && matches!(
                                ty.to_ascii_lowercase().as_str(),
                                "string" | "int" | "long" | "object" | ""
                            )
                            && nm != "$request"
                            && nm != "request"))
                {
                    tainted_mask |= 1u32 << p_idx;
                }
                if !nm.is_empty() {
                    names.push(nm);
                    bindings.push(Some((cur_pos, String::new())));
                }
            }
            _ => {}
        }
    }
    (names, bindings, is_entry, tainted_mask)
}

fn find_body_brace_span_ex(
    lines: &[&str],
    open_line_idx: usize,
    wait_for_arrow: bool,
) -> (usize, usize, usize, usize) {
    let mut depth = 0i32;
    let mut paren_depth = 0i32;
    let mut angle_depth = 0i32;
    let mut seen_arrow = !wait_for_arrow;
    let mut started = false;
    let mut open_pos = (open_line_idx, 0usize);
    for (idx, ln) in lines.iter().enumerate().skip(open_line_idx) {
        let b = ln.as_bytes();
        let mut i = 0usize;
        while i < b.len() {
            match b[i] {
                b'\'' | b'"' | b'`' => {
                    let q = b[i];
                    i += 1;
                    while i < b.len() {
                        if b[i] == b'\\' {
                            i += 2;
                            continue;
                        }
                        if b[i] == q {
                            break;
                        }
                        i += 1;
                    }
                }
                b'(' if !started => paren_depth += 1,
                b')' if !started => {
                    if paren_depth > 0 {
                        paren_depth -= 1;
                    }
                }
                b'=' if !started && i + 1 < b.len() && b[i + 1] == b'>' => {
                    if paren_depth <= 1 {
                        seen_arrow = true;
                    }
                    i += 1;
                }
                b'<' if !started && paren_depth == 0 => angle_depth += 1,
                b'>' if !started && paren_depth == 0 && angle_depth > 0 => angle_depth -= 1,
                b'{' => {
                    if !started {
                        if wait_for_arrow {
                            if !seen_arrow {
                                i += 1;
                                continue;
                            }
                        } else if paren_depth > 0 || angle_depth > 0 {
                            i += 1;
                            continue;
                        }
                        open_pos = (idx, i);
                        started = true;
                        depth = 1;
                    } else {
                        depth += 1;
                    }
                }
                b'}' => {
                    if started {
                        depth -= 1;
                        if depth <= 0 {
                            return (open_pos.0, open_pos.1, idx, i);
                        }
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }
    let last_idx = lines.len().saturating_sub(1);
    let last_col = lines.get(last_idx).map(|s| s.len()).unwrap_or(0);
    (open_pos.0, open_pos.1, last_idx, last_col)
}

fn find_matching_close_brace_line(lines: &[&str], open_line_idx: usize) -> usize {
    find_body_brace_span_ex(lines, open_line_idx, false).2
}

fn build_c_body_ir_stmts(
    lines: &[&str],
    brace_line: usize,
    wait_for_arrow: bool,
    lang: InterprocLang,
    local_var_types: &mut HashMap<String, String>,
    file_field_types: &mut HashMap<String, String>,
) -> (usize, Vec<IrStmt>) {
    let (o_ln, o_col, c_ln, c_col) = find_body_brace_span_ex(lines, brace_line, wait_for_arrow);
    let mut sliced: Vec<&str> = vec![""; lines.len()];
    if o_ln == c_ln && o_ln < lines.len() {
        sliced[o_ln] = sub_str(lines[o_ln], o_col + 1, c_col);
    } else {
        if o_ln < lines.len() {
            sliced[o_ln] = sub_from(lines[o_ln], o_col + 1);
        }
        for mid in (o_ln + 1)..c_ln {
            if mid < lines.len() {
                sliced[mid] = lines[mid];
            }
        }
        if c_ln < lines.len() {
            sliced[c_ln] = sub_to(lines[c_ln], c_col);
        }
    }
    let stmts = build_ir_stmts_from_lines(
        &sliced,
        o_ln,
        c_ln,
        lang,
        local_var_types,
        file_field_types,
    );
    (c_ln, stmts)
}

fn build_ir_stmts_from_lines(
    lines: &[&str],
    start_idx: usize,
    end_idx: usize,
    lang: InterprocLang,
    local_var_types: &mut HashMap<String, String>,
    file_field_types: &mut HashMap<String, String>,
) -> Vec<IrStmt> {
    let mut logical: Vec<(usize, String)> = Vec::new();
    let mut idx = start_idx;
    while idx <= end_idx && idx < lines.len() {
        let raw = lines[idx].trim();
        if raw.is_empty() {
            idx += 1;
            continue;
        }
        let start_lineno = idx + 1;
        let include_braces = lang == InterprocLang::Python
            || (lang == InterprocLang::JsTs
                && (raw.starts_with("return {")
                    || raw.starts_with("return ({")
                    || split_assignment(raw, lang)
                        .map(|(_, r, _)| r.starts_with('{'))
                        .unwrap_or(false)));
        let mut acc = raw.to_string();
        let mut open_diff = count_stmt_open_delta(raw, include_braces);
        let mut unclosed_py_triple = lang == InterprocLang::Python
            && ((acc.matches("\"\"\"").count() % 2 == 1) || (acc.matches("'''").count() % 2 == 1));
        let mut look = idx + 1;
        while (open_diff > 0 || unclosed_py_triple || (lang == InterprocLang::Python && acc.ends_with('\\')))
            && look <= end_idx
            && look < lines.len()
            && look <= idx + 32
        {
            if lang == InterprocLang::Python && acc.ends_with('\\') && !unclosed_py_triple {
                acc.pop();
            }
            let nxt = lines[look].trim();
            if !nxt.is_empty() {
                acc.push(' ');
                acc.push_str(nxt);
                open_diff += count_stmt_open_delta(nxt, include_braces);
                if lang == InterprocLang::Python {
                    unclosed_py_triple = (acc.matches("\"\"\"").count() % 2 == 1)
                        || (acc.matches("'''").count() % 2 == 1);
                }
            }
            look += 1;
        }
        idx = if look > idx + 1 { look } else { idx + 1 };
        for piece in split_semicolon_statements(&acc, lang) {
            let st = piece.trim();
            if !st.is_empty() && st != "{" && st != "}" {
                logical.push((start_lineno, st.to_string()));
            }
        }
    }

    let mut stmts = Vec::new();
    for (lineno, st) in logical {
        let trimmed = st.trim_start_matches('{').trim_end_matches('}').trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(ret_rest) = strip_return_kw(trimmed) {
            stmts.push(IrStmt::Return {
                line: lineno,
                expr: ret_rest.trim().to_string(),
            });
            continue;
        }
        if let Some((lhs, rhs, is_aug)) = split_assignment(trimmed, lang) {
            record_di_or_local_new(lhs, rhs, lang, local_var_types, file_field_types);
            let is_destr = lhs.contains('{') && lhs.contains('}');
            let vars = parse_lhs_vars(lhs, lang);
            if !vars.is_empty() {
                let eff_rhs = if is_aug && !is_destr && vars.len() == 1 {
                    let op = if lang == InterprocLang::Php { "." } else { "+" };
                    format!("{} {} ({})", vars[0], op, rhs)
                } else {
                    rhs.to_string()
                };
                stmts.push(IrStmt::Assign {
                    line: lineno,
                    lhs_vars: vars,
                    is_destruct: is_destr,
                    rhs: eff_rhs,
                });
                continue;
            }
        }
        stmts.push(IrStmt::Expr {
            line: lineno,
            expr: trimmed.to_string(),
        });
    }
    stmts
}

fn count_paren_delta(s: &str) -> i32 {
    let b = s.as_bytes();
    let mut d = 0i32;
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b'\'' | b'"' | b'`' => {
                let q = b[i];
                i += 1;
                while i < b.len() {
                    if b[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if b[i] == q {
                        break;
                    }
                    i += 1;
                }
            }
            b'(' => d += 1,
            b')' => d -= 1,
            _ => {}
        }
        i += 1;
    }
    d
}

fn count_stmt_open_delta(s: &str, include_braces: bool) -> i32 {
    let b = s.as_bytes();
    let mut d = 0i32;
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b'\'' | b'"' | b'`' => {
                let q = b[i];
                i += 1;
                while i < b.len() {
                    if b[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if b[i] == q {
                        break;
                    }
                    i += 1;
                }
            }
            b'(' | b'[' => d += 1,
            b')' | b']' => d -= 1,
            b'{' if include_braces => d += 1,
            b'}' if include_braces => d -= 1,
            _ => {}
        }
        i += 1;
    }
    d
}

fn split_semicolon_statements(s: &str, lang: InterprocLang) -> Vec<&str> {
    if lang == InterprocLang::Python && !s.contains(';') {
        return vec![s];
    }
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut depth = 0i32;
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b'\'' | b'"' | b'`' => {
                let q = b[i];
                i += 1;
                while i < b.len() {
                    if b[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if b[i] == q {
                        break;
                    }
                    i += 1;
                }
            }
            b'(' | b'[' => depth += 1,
            b')' | b']' => {
                if depth > 0 {
                    depth -= 1;
                }
            }
            b';' if depth == 0 => {
                out.push(sub_str(s, start, i));
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    let tail = sub_from(s, start);
    if !tail.trim().is_empty() {
        out.push(tail);
    }
    out
}

fn strip_return_kw(s: &str) -> Option<&str> {
    let rest = s.strip_prefix("return")?;
    if rest.is_empty() {
        return Some("");
    }
    let fb = rest.as_bytes()[0];
    if fb.is_ascii_whitespace() || fb == b'(' || fb == b'"' || fb == b'\'' || fb == b'`' {
        Some(rest)
    } else {
        None
    }
}

fn split_assignment<'a>(s: &'a str, lang: InterprocLang) -> Option<(&'a str, &'a str, bool)> {
    let b = s.as_bytes();
    let mut depth = 0i32;
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b'\'' | b'"' | b'`' => {
                let q = b[i];
                i += 1;
                while i < b.len() {
                    if b[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if b[i] == q {
                        break;
                    }
                    i += 1;
                }
            }
            b'(' | b'[' | b'{' => {
                let before = sub_to(s, i).trim();
                let is_destruct_lhs = i == 0
                    || matches!(before, "const" | "let" | "var");
                if !is_destruct_lhs {
                    depth += 1;
                }
            }
            b')' | b']' | b'}' => {
                if depth > 0 {
                    depth -= 1;
                }
            }
            b'=' if depth == 0 => {
                let prev = if i > 0 { b[i - 1] } else { 0 };
                let next = if i + 1 < b.len() { b[i + 1] } else { 0 };
                if next == b'=' || next == b'>' || matches!(prev, b'!' | b'<' | b'>' | b'=') {
                    i += 1;
                    continue;
                }
                let is_aug = matches!(prev, b'+' | b'.') && i >= 1;
                let lhs_end = if matches!(prev, b':' | b'+' | b'.') && i >= 1 {
                    i - 1
                } else {
                    i
                };
                let lhs = sub_to(s, lhs_end).trim();
                let rhs = sub_from(s, i + 1).trim();
                if lhs.starts_with("if ")
                    || lhs.starts_with("while ")
                    || lhs.starts_with("for ")
                    || (lang == InterprocLang::JsTs && lhs.contains("innerHTML"))
                    || lhs.contains("outerHTML")
                {
                    return None;
                }
                return Some((lhs, rhs, is_aug));
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn record_di_or_local_new(
    lhs: &str,
    rhs: &str,
    lang: InterprocLang,
    local_var_types: &mut HashMap<String, String>,
    file_field_types: &mut HashMap<String, String>,
) {
    let field_target = lhs
        .strip_prefix("this.")
        .or_else(|| lhs.strip_prefix("self."))
        .or_else(|| lhs.strip_prefix("$this->"))
        .map(str::trim);
    let rhs_trim = rhs.trim().trim_end_matches(';');
    if let Some(after_new) = rhs_trim.strip_prefix("new ") {
        let ty = after_new
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '\\' && c != '.')
            .next()
            .unwrap_or("");
        if !ty.is_empty() {
            if let Some(fk) = field_target {
                file_field_types.insert(fk.to_string(), ty.to_string());
            } else {
                for v in parse_lhs_vars(lhs, lang) {
                    local_var_types.insert(v.trim_start_matches('$').to_string(), ty.to_string());
                }
            }
        }
    } else if lang == InterprocLang::Python {
        if let Some(op) = rhs_trim.find('(') {
            let callee = sub_to(rhs_trim, op).trim();
            let last_seg = callee.rsplit('.').next().unwrap_or(callee);
            if !last_seg.is_empty() && last_seg.as_bytes()[0].is_ascii_uppercase() {
                if let Some(fk) = field_target {
                    file_field_types.insert(fk.to_string(), callee.to_string());
                } else {
                    for v in parse_lhs_vars(lhs, lang) {
                        local_var_types.insert(v, callee.to_string());
                    }
                }
            }
        }
    }
}

fn normalize_field_access_key(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if let Some(rest) = s.strip_prefix("await ") {
        s = rest.trim();
    }
    if s.is_empty() || s.len() > 96 {
        return None;
    }
    if s.bytes().any(|b| matches!(b, b'(' | b')' | b'[' | b']' | b'{' | b'}' | b'=' | b'+' | b'"' | b'\'' | b'`' | b' ')) {
        return None;
    }
    let unified = s.replace("->", ".");
    let mut segs: Vec<String> = Vec::new();
    for part in unified.split('.') {
        let clean = part.trim().trim_start_matches('$');
        if clean.is_empty() || clean.as_bytes()[0].is_ascii_digit() {
            return None;
        }
        if !clean.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return None;
        }
        segs.push(clean.to_string());
    }
    if !(2..=4).contains(&segs.len()) {
        return None;
    }
    Some(segs.join("."))
}

fn canonicalize_self_subpath(fkey: &str, recv_var: Option<&str>) -> Option<String> {
    if let Some(sub) = fkey.strip_prefix("this.").or_else(|| fkey.strip_prefix("self.")) {
        if !sub.is_empty() {
            return Some(sub.to_string());
        }
    }
    if let Some(rv) = recv_var {
        let pfx = format!("{rv}.");
        if let Some(sub) = fkey.strip_prefix(&pfx) {
            if !sub.is_empty() {
                return Some(sub.to_string());
            }
        }
    }
    None
}

fn parse_object_literal_fields(raw_expr: &str) -> Vec<(String, String)> {
    let mut s = raw_expr.trim();
    if let Some(rest) = s.strip_prefix("await ") {
        s = rest.trim();
    }
    while s.starts_with('(') && s.ends_with(')') && s.len() >= 2 {
        let inner = sub_str(s, 1, s.len() - 1);
        if count_paren_delta(inner) == 0 {
            s = inner.trim();
        } else {
            break;
        }
    }
    if !s.ends_with('}') {
        return Vec::new();
    }
    let Some(bo) = s.find('{') else {
        return Vec::new();
    };
    let head = sub_to(s, bo).trim().trim_start_matches('&');
    if !head.is_empty() && !head.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'\\')) {
        return Vec::new();
    }
    let inside = sub_str(s, bo + 1, s.len() - 1).trim();
    if inside.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for item in split_top_level_commas(inside) {
        let it = item.trim();
        if it.is_empty() || it.starts_with("...") || it.starts_with("**") {
            continue;
        }
        let (k_raw, v_raw) = if let Some((k, v)) = it.split_once("=>") {
            (k.trim(), v.trim())
        } else if let Some((k, v)) = split_top_level_colon(it) {
            (k.trim(), v.trim())
        } else {
            (it, it)
        };
        let clean_k = k_raw.trim_matches(|c| matches!(c, '"' | '\'' | '`')).trim();
        if !clean_k.is_empty()
            && !clean_k.as_bytes()[0].is_ascii_digit()
            && clean_k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && !v_raw.is_empty()
        {
            out.push((clean_k.to_string(), v_raw.to_string()));
        }
    }
    out
}

fn split_top_level_colon(s: &str) -> Option<(&str, &str)> {
    let b = s.as_bytes();
    let mut depth = 0i32;
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b'\'' | b'"' | b'`' => {
                let q = b[i];
                i += 1;
                while i < b.len() {
                    if b[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if b[i] == q {
                        break;
                    }
                    i += 1;
                }
            }
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                if depth > 0 {
                    depth -= 1;
                }
            }
            b':' if depth == 0 => {
                let next = if i + 1 < b.len() { b[i + 1] } else { 0 };
                let prev = if i > 0 { b[i - 1] } else { 0 };
                if next != b':' && prev != b':' {
                    return Some((sub_to(s, i), sub_from(s, i + 1)));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn parse_lhs_vars(lhs: &str, lang: InterprocLang) -> Vec<String> {
    let mut s = lhs.trim();
    for kw in ["const ", "let ", "var ", "final ", "auto "] {
        if let Some(r) = s.strip_prefix(kw) {
            s = r.trim();
        }
    }
    if let Some(bo) = s.find('{') {
        let bc = s.rfind('}').unwrap_or(s.len());
        let mut vars = Vec::new();
        for item in sub_str(s, bo + 1, bc).split(',') {
            let no_def = item.split('=').next().unwrap_or(item).trim();
            let bound = if let Some((_, alias)) = no_def.split_once(':') {
                alias.trim()
            } else {
                no_def
            };
            let clean = bound.trim_start_matches("...");
            if !clean.is_empty() && clean.bytes().all(|b| is_ident_b(b, false)) {
                vars.push(clean.to_string());
            }
        }
        return vars;
    }
    if s.contains(',') && (lang == InterprocLang::Python || lang == InterprocLang::Go) {
        let mut vars = Vec::new();
        for part in s.split(',') {
            let p = part.trim().trim_matches(|c| c == '(' || c == ')').trim();
            if !p.is_empty() && p != "_" && p.bytes().all(|b| is_ident_b(b, false)) {
                vars.push(p.to_string());
            }
        }
        return vars;
    }
    if lang == InterprocLang::JsTs {
        if let Some((before_col, _)) = s.split_once(':') {
            s = before_col.trim();
        }
    }
    let php_mode = lang == InterprocLang::Php;
    let tok = s.split_whitespace().last().unwrap_or("").trim();
    if let Some(fkey) = normalize_field_access_key(tok) {
        return vec![fkey];
    }
    if !tok.is_empty() && tok.bytes().all(|b| is_ident_b(b, php_mode)) {
        vec![tok.to_string()]
    } else {
        Vec::new()
    }
}

fn collect_self_field_reads_in_expr(expr: &str, recv_var: Option<&str>, out: &mut Vec<String>) {
    let unified = expr.replace("->", ".");
    let b = unified.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        if matches!(b[i], b'\'' | b'"') {
            let q = b[i];
            i += 1;
            while i < b.len() {
                if b[i] == b'\\' {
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
        if is_ident_b(b[i], true) && !b[i].is_ascii_digit() {
            let st = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || matches!(b[i], b'_' | b'$' | b'.')) {
                i += 1;
            }
            let mut ws = i;
            while ws < b.len() && b[ws].is_ascii_whitespace() {
                ws += 1;
            }
            let is_call_head = ws < b.len() && b[ws] == b'(';
            let raw_tok = sub_str(&unified, st, i).trim_end_matches('.');
            let candidate = if is_call_head {
                raw_tok.rsplit_once('.').map(|(l, _)| l).unwrap_or("")
            } else {
                raw_tok
            };
            if let Some(fkey) = normalize_field_access_key(candidate) {
                if let Some(sub) = canonicalize_self_subpath(&fkey, recv_var) {
                    if !out.contains(&sub) && out.len() < 8 {
                        out.push(sub);
                    }
                }
            }
            continue;
        }
        i += 1;
    }
}

fn collect_self_field_reads_in_stmts(stmts: &[IrStmt], recv_var: Option<&str>) -> Vec<String> {
    let mut out = Vec::new();
    for stmt in stmts {
        let expr = match stmt {
            IrStmt::Assign { rhs, .. } => rhs.as_str(),
            IrStmt::Return { expr, .. } => expr.as_str(),
            IrStmt::Expr { expr, .. } => expr.as_str(),
        };
        collect_self_field_reads_in_expr(expr, recv_var, &mut out);
    }
    out
}

fn is_scalar_value_preserving_zero_arg_method(nm: &str) -> bool {
    matches!(
        nm,
        "toString"
            | "hashCode"
            | "length"
            | "size"
            | "trim"
            | "strip"
            | "getClass"
            | "getBytes"
            | "getCanonicalPath"
            | "getAbsolutePath"
            | "getPath"
            | "getCanonicalFile"
            | "getAbsoluteFile"
            | "toLowerCase"
            | "toUpperCase"
            | "toCharArray"
            | "intern"
            | "toPath"
            | "toFile"
            | "toURI"
            | "toURL"
            | "normalize"
            | "toAbsolutePath"
            | "toRealPath"
            | "isEmpty"
            | "isBlank"
    )
}

fn collect_param_subfields_in_stmts(
    stmts: &[IrStmt],
    param_names: &mut Vec<String>,
    param_field_bindings: &mut Vec<Option<(usize, String)>>,
) {
    let orig_len = param_names.len();
    if orig_len == 0 || orig_len >= 24 {
        return;
    }
    while param_field_bindings.len() < orig_len {
        param_field_bindings.push(None);
    }
    let base_params: Vec<(usize, String)> = param_names
        .iter()
        .enumerate()
        .filter_map(|(idx, pn)| {
            if pn.starts_with("__pf__") {
                return None;
            }
            if param_field_bindings
                .get(idx)
                .and_then(|x| x.as_ref())
                .is_some_and(|(_, pk)| !pk.is_empty())
            {
                return None;
            }
            let orig_pos = param_field_bindings
                .get(idx)
                .and_then(|x| x.as_ref())
                .map(|(pos, _)| *pos)
                .unwrap_or(idx);
            let clean = pn.trim_start_matches('$').trim();
            if clean.is_empty() || matches!(clean, "self" | "this") {
                None
            } else {
                Some((orig_pos, clean.to_string()))
            }
        })
        .collect();
    if base_params.is_empty() {
        return;
    }
    for stmt in stmts {
        let expr = match stmt {
            IrStmt::Assign { rhs, .. } => rhs.as_str(),
            IrStmt::Return { expr, .. } | IrStmt::Expr { expr, .. } => expr.as_str(),
        };
        for call in extract_calls_outer_and_inner(expr) {
            if !call.args.is_empty() {
                continue;
            }
            let Some(ref rv) = call.recv else {
                continue;
            };
            let base_r = rv.trim().trim_start_matches('$');
            let Some((orig_idx, p_clean)) = base_params.iter().find(|(_, p)| p == base_r) else {
                continue;
            };
            if is_scalar_value_preserving_zero_arg_method(&call.name) {
                continue;
            }
            let prop_opt = call
                .name
                .strip_prefix("get")
                .or_else(|| call.name.strip_prefix("is"))
                .filter(|r| {
                    !r.is_empty() && r.as_bytes()[0].is_ascii_uppercase() && *r != "Class"
                })
                .map(|r| {
                    format!(
                        "{}{}",
                        (r.as_bytes()[0].to_ascii_lowercase() as char),
                        sub_from(r, 1)
                    )
                })
                .or_else(|| Some(call.name.clone()));
            if let Some(prop) = prop_opt {
                let synth_nm = format!("__pf__{p_clean}.{prop}");
                if param_names.len() < 26 && !param_names.contains(&synth_nm) {
                    param_names.push(synth_nm);
                    param_field_bindings.push(Some((*orig_idx, prop)));
                }
            }
        }
        let norm_e = expr.replace("->", ".");
        let eb = norm_e.as_bytes();
        let mut k = 0usize;
        while k < eb.len() {
            if is_ident_b(eb[k], true) && !eb[k].is_ascii_digit() {
                let st = k;
                k += 1;
                while k < eb.len() && (is_ident_b(eb[k], true) || eb[k] == b'.') {
                    k += 1;
                }
                let chain = sub_str(&norm_e, st, k).trim_end_matches('.');
                let next_is_paren = k < eb.len() && eb[k] == b'(';
                if !next_is_paren {
                    if let Some((head, rest)) = chain.split_once('.') {
                        let h_clean = head.trim_start_matches('$');
                        let first_seg = rest.split('.').next().unwrap_or("");
                        if !first_seg.is_empty() {
                            if let Some((orig_idx, p_clean)) =
                                base_params.iter().find(|(_, p)| p == h_clean)
                            {
                                let synth_nm = format!("__pf__{p_clean}.{first_seg}");
                                if param_names.len() < 26 && !param_names.contains(&synth_nm) {
                                    param_names.push(synth_nm);
                                    param_field_bindings
                                        .push(Some((*orig_idx, first_seg.to_string())));
                                }
                            }
                        }
                    }
                }
                continue;
            }
            k += 1;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn make_empty_fn_summary(
    fn_id: usize,
    file_idx: usize,
    class_name: Option<String>,
    recv_var: Option<&str>,
    fn_name: String,
    decl_line: usize,
    mut param_names: Vec<String>,
    mut param_field_bindings: Vec<Option<(usize, String)>>,
    is_route_entrypoint: bool,
    tainted_params: u32,
    local_var_types: HashMap<String, String>,
    stmts: Vec<IrStmt>,
) -> FnSummary {
    collect_param_subfields_in_stmts(&stmts, &mut param_names, &mut param_field_bindings);
    let self_reads = collect_self_field_reads_in_stmts(&stmts, recv_var);
    FnSummary {
        fn_id,
        file_idx,
        class_name,
        fn_name,
        decl_line,
        param_names,
        param_field_bindings,
        self_field_reads: self_reads,
        is_route_entrypoint,
        tainted_params,
        local_var_types,
        stmts,
        is_sanitizer: false,
        return_sanitized_cwes: 0,
        param_to_return_bits: 0,
        returns_http_source: false,
        return_origin: (file_idx, decl_line),
        return_field_bits: HashMap::new(),
        return_field_http: HashMap::new(),
        self_field_param_writes: Vec::new(),
        self_field_http_writes: Vec::new(),
        param_sinks: Vec::new(),
    }
}

fn extract_functions_for_file(
    file_idx: usize,
    clean_src: &str,
    lang: InterprocLang,
    file_field_types: &mut HashMap<String, String>,
    next_fn_id: &mut usize,
) -> Vec<FnSummary> {
    let lines: Vec<&str> = clean_src.lines().collect();
    let mut summaries = Vec::new();
    let mut covered = vec![false; lines.len()];

    if lang == InterprocLang::Python {
        let mut class_stack: Vec<(String, usize)> = Vec::new();
        let mut pending_decor = String::new();
        let mut i = 0usize;
        while i < lines.len() {
            let raw = lines[i];
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                i += 1;
                continue;
            }
            let indent = raw.len() - raw.trim_start().len();
            while let Some((_, ci)) = class_stack.last() {
                if indent <= *ci && !trimmed.starts_with('@') {
                    let _ = class_stack.pop();
                } else {
                    break;
                }
            }
            if trimmed.starts_with('@') {
                pending_decor.push(' ');
                pending_decor.push_str(trimmed);
                covered[i] = true;
                i += 1;
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("class ") {
                let cname = rest
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .next()
                    .unwrap_or("");
                if !cname.is_empty() {
                    class_stack.push((cname.to_string(), indent));
                }
                pending_decor.clear();
                covered[i] = true;
                i += 1;
                continue;
            }
            let def_rest = trimmed
                .strip_prefix("def ")
                .or_else(|| trimmed.strip_prefix("async def "));
            if let Some(dr) = def_rest {
                let decl_line = i + 1;
                let mut sig = dr.to_string();
                let mut sig_end = i;
                while (!sig.contains('(') || count_paren_delta(&sig) > 0)
                    && sig_end + 1 < lines.len()
                    && sig_end < i + 32
                {
                    sig_end += 1;
                    sig.push(' ');
                    sig.push_str(lines[sig_end].trim());
                }
                let fn_name = sig
                    .split('(')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let p_open = sig.find('(').map(|p| p + 1).unwrap_or(0);
                let after_p = sub_from(&sig, p_open);
                let raw_params = if let Some(pc_rel) = find_matching_paren(after_p) {
                    sub_to(after_p, pc_rel)
                } else {
                    let p_close = sig.rfind(')').unwrap_or(sig.len());
                    sub_str(&sig, p_open, p_close)
                };
                let has_route = is_route_decorator_or_attr(&pending_decor);
                pending_decor.clear();

                let mut body_end = sig_end;
                let mut b_paren = 0i32;
                let mut k = sig_end + 1;
                while k < lines.len() {
                    let kl = lines[k];
                    let kt = kl.trim();
                    if kt.is_empty() {
                        k += 1;
                        continue;
                    }
                    let ki = kl.len() - kl.trim_start().len();
                    if b_paren <= 0 && ki <= indent {
                        break;
                    }
                    b_paren += count_stmt_open_delta(kt, true);
                    body_end = k;
                    k += 1;
                }
                for item in covered.iter_mut().take(body_end + 1).skip(i) {
                    *item = true;
                }
                let is_ctor = fn_name == "__init__";
                let mut local_types = HashMap::new();
                let (param_names, param_bindings, is_entry, tainted_params) = parse_fn_params(
                    raw_params,
                    lang,
                    has_route,
                    file_field_types,
                    &mut local_types,
                    is_ctor,
                );
                let stmts = build_ir_stmts_from_lines(
                    &lines,
                    sig_end + 1,
                    body_end,
                    lang,
                    &mut local_types,
                    file_field_types,
                );
                let fn_id = *next_fn_id;
                *next_fn_id += 1;
                summaries.push(make_empty_fn_summary(
                    fn_id,
                    file_idx,
                    class_stack.last().map(|(c, _)| c.clone()),
                    None,
                    fn_name,
                    decl_line,
                    param_names,
                    param_bindings,
                    is_entry,
                    tainted_params,
                    local_types,
                    stmts,
                ));
                i = body_end + 1;
                continue;
            }
            pending_decor.clear();
            i += 1;
        }
    } else {
        let mut cur_class: Option<(String, usize)> = None;
        let mut pending_attrs = String::new();
        let mut i = 0usize;
        'line_loop: while i < lines.len() {
            let trimmed = lines[i].trim();
            if trimmed.is_empty() {
                i += 1;
                continue;
            }
            if let Some((_, c_end)) = cur_class {
                if i > c_end {
                    cur_class = None;
                }
            }
            if trimmed.starts_with('@') || (lang == InterprocLang::CSharp && trimmed.starts_with('[')) {
                pending_attrs.push(' ');
                pending_attrs.push_str(trimmed);
                if !trimmed.contains('{') {
                    covered[i] = true;
                    i += 1;
                    continue;
                }
            }
            if cur_class.is_none() {
                for kw in ["class ", "interface ", "record "] {
                    if let Some(pos) = trimmed.find(kw) {
                        let ok = pos == 0
                            || trimmed
                                .as_bytes()
                                .get(pos - 1)
                                .map(|b| b.is_ascii_whitespace())
                                .unwrap_or(false);
                        if ok {
                            let after_kw = sub_from(trimmed, pos + kw.len()).trim_start();
                            let cname = after_kw
                                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                                .next()
                                .unwrap_or("");
                            if !cname.is_empty() {
                                let c_end = find_matching_close_brace_line(&lines, i);
                                cur_class = Some((cname.to_string(), c_end));
                                covered[i] = true;
                                if kw == "record " && lang == InterprocLang::Java {
                                    if let Some(po) = after_kw.find('(') {
                                        let after_po = sub_from(after_kw, po + 1);
                                        if let Some(pc) = find_matching_paren(after_po) {
                                            let rec_params_raw = sub_to(after_po, pc);
                                            let mut rec_local_types = HashMap::new();
                                            let (r_names, r_binds, _, _) = parse_fn_params(
                                                rec_params_raw,
                                                lang,
                                                false,
                                                file_field_types,
                                                &mut rec_local_types,
                                                true,
                                            );
                                            if !r_names.is_empty() {
                                                let mut ctor_stmts = Vec::new();
                                                for rn in &r_names {
                                                    ctor_stmts.push(IrStmt::Assign {
                                                        line: i + 1,
                                                        lhs_vars: vec![format!("this.{rn}")],
                                                        is_destruct: false,
                                                        rhs: rn.clone(),
                                                    });
                                                }
                                                let ctor_id = *next_fn_id;
                                                *next_fn_id += 1;
                                                summaries.push(make_empty_fn_summary(
                                                    ctor_id,
                                                    file_idx,
                                                    Some(cname.to_string()),
                                                    None,
                                                    cname.to_string(),
                                                    i + 1,
                                                    r_names.clone(),
                                                    r_binds,
                                                    false,
                                                    0,
                                                    HashMap::new(),
                                                    ctor_stmts,
                                                ));
                                                for rn in &r_names {
                                                    let acc_id = *next_fn_id;
                                                    *next_fn_id += 1;
                                                    summaries.push(make_empty_fn_summary(
                                                        acc_id,
                                                        file_idx,
                                                        Some(cname.to_string()),
                                                        None,
                                                        rn.clone(),
                                                        i + 1,
                                                        Vec::new(),
                                                        Vec::new(),
                                                        false,
                                                        0,
                                                        HashMap::new(),
                                                        vec![IrStmt::Return {
                                                            line: i + 1,
                                                            expr: format!("this.{rn}"),
                                                        }],
                                                    ));
                                                }
                                            }
                                        }
                                    }
                                    i += 1;
                                    continue 'line_loop;
                                }
                            }
                            break;
                        }
                    }
                }
            }

            if let Some(parsed_hdr) = match_c_like_fn_header(
                &lines,
                i,
                lang,
                cur_class.as_ref().map(|(c, _)| c.as_str()),
            ) {
                let has_route = is_route_decorator_or_attr(&pending_attrs) || parsed_hdr.is_route_cb;
                pending_attrs.clear();
                let is_ctor = parsed_hdr.fn_name == "constructor"
                    || cur_class
                        .as_ref()
                        .map(|(c, _)| c == &parsed_hdr.fn_name)
                        .unwrap_or(false);
                let mut local_types = HashMap::new();
                let (param_names, param_bindings, is_entry, tainted_params) = parse_fn_params(
                    &parsed_hdr.raw_params,
                    lang,
                    has_route,
                    file_field_types,
                    &mut local_types,
                    is_ctor,
                );
                if let Some(single_expr) = parsed_hdr.expr_body {
                    let end_cov = parsed_hdr.brace_line.max(i);
                    for item in covered.iter_mut().take(end_cov + 1).skip(i) {
                        *item = true;
                    }
                    i = end_cov + 1;
                    let fn_id = *next_fn_id;
                    *next_fn_id += 1;
                    summaries.push(make_empty_fn_summary(
                        fn_id,
                        file_idx,
                        parsed_hdr.recv_class.or_else(|| cur_class.as_ref().map(|(c, _)| c.clone())),
                        parsed_hdr.recv_var.as_deref(),
                        parsed_hdr.fn_name,
                        parsed_hdr.decl_line,
                        param_names,
                        param_bindings,
                        is_entry,
                        tainted_params,
                        local_types,
                        vec![IrStmt::Return {
                            line: parsed_hdr.decl_line,
                            expr: single_expr,
                        }],
                    ));
                    continue;
                } else {
                    let (body_end, s) = build_c_body_ir_stmts(
                        &lines,
                        i,
                        parsed_hdr.is_arrow,
                        lang,
                        &mut local_types,
                        file_field_types,
                    );
                    for item in covered.iter_mut().take(body_end + 1).skip(i) {
                        *item = true;
                    }
                    i = body_end + 1;
                    let fn_id = *next_fn_id;
                    *next_fn_id += 1;
                    summaries.push(make_empty_fn_summary(
                        fn_id,
                        file_idx,
                        parsed_hdr.recv_class.or_else(|| cur_class.as_ref().map(|(c, _)| c.clone())),
                        parsed_hdr.recv_var.as_deref(),
                        parsed_hdr.fn_name,
                        parsed_hdr.decl_line,
                        param_names,
                        param_bindings,
                        is_entry,
                        tainted_params,
                        local_types,
                        s,
                    ));
                    continue;
                }
            }
            if !trimmed.starts_with('@') && !trimmed.starts_with('[') {
                pending_attrs.clear();
            }
            i += 1;
        }
    }

    let mut top_lines: Vec<&str> = Vec::with_capacity(lines.len());
    let mut any_top = false;
    let mut skip_import_until = 0usize;
    for (idx, &ln) in lines.iter().enumerate() {
        let t = ln.trim();
        let is_import_start = t.starts_with("import ")
            || t.starts_with("import{")
            || t.starts_with("from ")
            || t.starts_with("export {")
            || t.starts_with("export{")
            || t.starts_with("export *")
            || t.starts_with("export type {")
            || t.starts_with("package ")
            || t.starts_with("namespace ")
            || t.starts_with("using ")
            || t.starts_with("use ")
            || t.starts_with("<?php");
        if is_import_start && !covered[idx] {
            if lang == InterprocLang::Python && (t.starts_with("from ") || t.starts_with("import ")) {
                let mut d = count_paren_delta(t);
                let mut k = idx;
                while (d > 0 || lines[k].trim().ends_with('\\')) && k + 1 < lines.len() && k < idx + 32 {
                    k += 1;
                    d += count_paren_delta(lines[k].trim());
                }
                skip_import_until = skip_import_until.max(k + 1);
            } else if lang == InterprocLang::JsTs
                && (t.starts_with("import ") || t.starts_with("import{") || t.starts_with("export {") || t.starts_with("export{") || t.starts_with("export type {"))
            {
                let mut d = count_stmt_open_delta(t, true);
                let mut k = idx;
                while d > 0 && k + 1 < lines.len() && k < idx + 32 {
                    k += 1;
                    d += count_stmt_open_delta(lines[k].trim(), true);
                }
                skip_import_until = skip_import_until.max(k + 1);
            }
        }
        if covered[idx] || is_import_start || idx < skip_import_until {
            top_lines.push("");
        } else {
            if !t.is_empty() && t != "}" && t != "{" {
                any_top = true;
            }
            top_lines.push(ln);
        }
    }
    if any_top {
        let mut local_types = HashMap::new();
        let stmts = build_ir_stmts_from_lines(
            &top_lines,
            0,
            top_lines.len().saturating_sub(1),
            lang,
            &mut local_types,
            file_field_types,
        );
        if !stmts.is_empty() {
            let fn_id = *next_fn_id;
            *next_fn_id += 1;
            summaries.push(make_empty_fn_summary(
                fn_id,
                file_idx,
                None,
                None,
                "<module>".to_string(),
                1,
                Vec::new(),
                Vec::new(),
                true,
                0,
                local_types,
                stmts,
            ));
        }
    }
    summaries
}

struct ParsedHeader {
    fn_name: String,
    recv_class: Option<String>,
    recv_var: Option<String>,
    raw_params: String,
    decl_line: usize,
    brace_line: usize,
    is_route_cb: bool,
    is_arrow: bool,
    expr_body: Option<String>,
}

fn find_arrow_at_max_paren(s: &str, max_paren_depth: i32) -> Option<usize> {
    let b = s.as_bytes();
    let mut p_depth = 0i32;
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b'\'' | b'"' | b'`' => {
                let q = b[i];
                i += 1;
                while i < b.len() {
                    if b[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if b[i] == q {
                        break;
                    }
                    i += 1;
                }
            }
            b'(' => p_depth += 1,
            b')' => {
                if p_depth > 0 {
                    p_depth -= 1;
                }
            }
            b'=' if i + 1 < b.len() && b[i + 1] == b'>' => {
                if p_depth <= max_paren_depth {
                    return Some(i);
                }
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn has_top_level_body_brace(s: &str) -> bool {
    let b = s.as_bytes();
    let mut p_depth = 0i32;
    let mut a_depth = 0i32;
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b'\'' | b'"' | b'`' => {
                let q = b[i];
                i += 1;
                while i < b.len() {
                    if b[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if b[i] == q {
                        break;
                    }
                    i += 1;
                }
            }
            b'(' => p_depth += 1,
            b')' => {
                if p_depth > 0 {
                    p_depth -= 1;
                }
            }
            b'=' if i + 1 < b.len() && b[i + 1] == b'>' => {
                i += 1;
            }
            b'<' if p_depth == 0 => a_depth += 1,
            b'>' if p_depth == 0 && a_depth > 0 => a_depth -= 1,
            b'{' if p_depth == 0 && a_depth == 0 => return true,
            _ => {}
        }
        i += 1;
    }
    false
}

fn match_c_like_fn_header(
    lines: &[&str],
    idx: usize,
    lang: InterprocLang,
    cur_class: Option<&str>,
) -> Option<ParsedHeader> {
    let ln = lines.get(idx)?.trim();
    if ln.is_empty()
        || ln.starts_with("if ")
        || ln.starts_with("if(")
        || ln.starts_with("for ")
        || ln.starts_with("for(")
        || ln.starts_with("while ")
        || ln.starts_with("while(")
        || ln.starts_with("switch ")
        || ln.starts_with("switch(")
        || ln.starts_with("return ")
        || ln == "return;"
        || ln.starts_with("throw ")
    {
        return None;
    }
    let decl_line = idx + 1;
    let mut sig = ln.to_string();
    let mut hdr_end = idx;
    let could_be_hdr = ln.contains('(')
        || (lang == InterprocLang::JsTs && ln.contains('=') && !ln.ends_with(';'));
    if could_be_hdr {
        while count_paren_delta(&sig) > 0 && hdr_end + 1 < lines.len() && hdr_end < idx + 32 {
            hdr_end += 1;
            let nxt = lines[hdr_end].trim();
            if !nxt.is_empty() {
                sig.push(' ');
                sig.push_str(nxt);
            }
        }
        if !has_top_level_body_brace(&sig)
            && !sig.trim_end().ends_with(';')
            && hdr_end + 1 < lines.len()
            && hdr_end < idx + 32
        {
            let nxt = lines[hdr_end + 1].trim();
            if nxt.starts_with('{')
                || nxt.contains(") {")
                || nxt.contains("=>")
                || find_arrow_at_max_paren(&sig, 1).is_some()
            {
                hdr_end += 1;
                sig.push(' ');
                sig.push_str(nxt);
            }
        }
        if matches!(lang, InterprocLang::JsTs | InterprocLang::CSharp) {
            if let Some(ap) = find_arrow_at_max_paren(&sig, 1) {
                let after_first = sub_from(&sig, ap + 2).trim();
                if !after_first.starts_with('{') {
                    while (sub_from(&sig, ap + 2).trim().is_empty()
                        || count_stmt_open_delta(sub_from(&sig, ap + 2), false) > 0)
                        && hdr_end + 1 < lines.len()
                        && hdr_end < idx + 32
                    {
                        hdr_end += 1;
                        let nxt = lines[hdr_end].trim();
                        if !nxt.is_empty() {
                            sig.push(' ');
                            sig.push_str(nxt);
                        }
                    }
                }
            }
        }
    }
    let brace_line = hdr_end;

    if lang == InterprocLang::Go {
        let rest = sig.strip_prefix("func ")?;
        if !has_top_level_body_brace(&sig) {
            return None;
        }
        let mut recv_class = None;
        let mut recv_var = None;
        let mut after_recv = rest.trim_start();
        if after_recv.starts_with('(') {
            let rc = after_recv.find(')')?;
            let recv_inside = sub_str(after_recv, 1, rc);
            let mut r_toks = recv_inside.split_whitespace();
            let first_t = r_toks.next().unwrap_or("");
            let last_t = r_toks.last().unwrap_or(first_t);
            let r_ty = last_t.trim_start_matches('*');
            if !r_ty.is_empty() {
                recv_class = Some(r_ty.to_string());
            }
            if !first_t.is_empty() && first_t != last_t && first_t != "_" {
                recv_var = Some(first_t.to_string());
            }
            after_recv = sub_from(after_recv, rc + 1).trim_start();
        }
        let po = after_recv.find('(')?;
        let fn_name = sub_to(after_recv, po).split('[').next().unwrap_or("").trim();
        if fn_name.is_empty() {
            return None;
        }
        let after_po = sub_from(after_recv, po + 1);
        let pc = find_matching_paren(after_po)?;
        return Some(ParsedHeader {
            fn_name: fn_name.to_string(),
            recv_class,
            recv_var,
            raw_params: sub_to(after_po, pc).to_string(),
            decl_line,
            brace_line,
            is_route_cb: false,
            is_arrow: false,
            expr_body: None,
        });
    }

    if lang == InterprocLang::Php {
        let f_pos = sig.find("function ")?;
        if !has_top_level_body_brace(&sig) {
            return None;
        }
        let after_fn = sub_from(sig.as_str(), f_pos + 9).trim_start();
        let po = after_fn.find('(')?;
        let fn_name = sub_to(after_fn, po).trim().trim_start_matches('&').trim();
        if fn_name.is_empty() {
            return None;
        }
        let after_po = sub_from(after_fn, po + 1);
        let pc = find_matching_paren(after_po)?;
        return Some(ParsedHeader {
            fn_name: fn_name.to_string(),
            recv_class: None,
            recv_var: None,
            raw_params: sub_to(after_po, pc).to_string(),
            decl_line,
            brace_line,
            is_route_cb: false,
            is_arrow: false,
            expr_body: None,
        });
    }

    if lang == InterprocLang::JsTs {
        for r_verb in [".get(", ".post(", ".put(", ".delete(", ".patch(", ".all(", ".use("] {
            if let Some(vp) = sig.find(r_verb) {
                let recv_r = sub_to(&sig, vp).trim();
                let recv_tail = recv_r.rsplit('.').next().unwrap_or(recv_r).to_ascii_lowercase();
                if matches!(recv_tail.as_str(), "app" | "router" | "server" | "fastify" | "api" | "hono")
                    || recv_tail.ends_with("router")
                {
                    if let Some(arrow_pos) = find_arrow_at_max_paren(&sig, 1) {
                        let before_arrow = sub_to(&sig, arrow_pos).trim_end();
                        let raw_p = extract_trailing_arrow_params(before_arrow);
                        let after_arrow = sub_from(&sig, arrow_pos + 2).trim();
                        let expr_b = if !after_arrow.starts_with('{') {
                            let mut eb = after_arrow.trim_end_matches(';').trim();
                            if eb.ends_with(')') && count_paren_delta(eb) < 0 {
                                eb = eb.trim_end_matches(')').trim();
                            }
                            Some(eb.to_string())
                        } else {
                            None
                        };
                        return Some(ParsedHeader {
                            fn_name: format!("route_L{decl_line}"),
                            recv_class: None,
                            recv_var: None,
                            raw_params: raw_p,
                            decl_line,
                            brace_line,
                            is_route_cb: true,
                            is_arrow: true,
                            expr_body: expr_b,
                        });
                    }
                }
            }
        }
        if let Some(fp) = sig.find("function ") {
            if has_top_level_body_brace(&sig) {
                let after_f = sub_from(&sig, fp + 9).trim_start();
                let po = after_f.find('(')?;
                let fn_name = sub_to(after_f, po).split('<').next().unwrap_or("").trim();
                if !fn_name.is_empty() {
                    let after_po = sub_from(after_f, po + 1);
                    let pc = find_matching_paren(after_po)?;
                    return Some(ParsedHeader {
                        fn_name: fn_name.to_string(),
                        recv_class: None,
                        recv_var: None,
                        raw_params: sub_to(after_po, pc).to_string(),
                        decl_line,
                        brace_line,
                        is_route_cb: false,
                        is_arrow: false,
                        expr_body: None,
                    });
                }
            }
        }
        if let Some(arrow_pos) = find_arrow_at_max_paren(&sig, 0) {
            let before_arrow = sub_to(&sig, arrow_pos);
            if let Some((lhs_decl, rhs_params)) = before_arrow.split_once('=') {
                let mut lhs_c = lhs_decl.trim();
                loop {
                    let mut stripped_any = false;
                    for kw in [
                        "export ",
                        "default ",
                        "public ",
                        "private ",
                        "protected ",
                        "readonly ",
                        "static ",
                        "async ",
                        "const ",
                        "let ",
                        "var ",
                    ] {
                        if let Some(rest) = lhs_c.strip_prefix(kw) {
                            lhs_c = rest.trim();
                            stripped_any = true;
                        }
                    }
                    if !stripped_any {
                        break;
                    }
                }
                let fn_name = lhs_c.split(':').next().unwrap_or(lhs_c).trim();
                if !fn_name.is_empty() && fn_name.bytes().all(|b| is_ident_b(b, false)) {
                    let raw_p = extract_trailing_arrow_params(rhs_params.trim());
                    let after_arrow = sub_from(&sig, arrow_pos + 2).trim();
                    let expr_b = if !after_arrow.starts_with('{') {
                        Some(after_arrow.trim_end_matches(';').to_string())
                    } else {
                        None
                    };
                    return Some(ParsedHeader {
                        fn_name: fn_name.to_string(),
                        recv_class: None,
                        recv_var: None,
                        raw_params: raw_p,
                        decl_line,
                        brace_line,
                        is_route_cb: false,
                        is_arrow: true,
                        expr_body: expr_b,
                    });
                }
            }
        }
    }

    if cur_class.is_some() || lang == InterprocLang::Java || lang == InterprocLang::CSharp {
        let has_brace = has_top_level_body_brace(&sig);
        let cs_arrow = if lang == InterprocLang::CSharp {
            find_arrow_at_max_paren(&sig, 0)
        } else {
            None
        };
        let cs_expr = cs_arrow.is_some();
        if !has_brace && !cs_expr {
            return None;
        }
        if sig.contains('=') && !cs_expr && sig.find('=').unwrap_or(999) < sig.find('(').unwrap_or(0) {
            return None;
        }
        let po = sig.find('(')?;
        let prefix = sub_to(&sig, po).trim();
        let fn_raw = prefix.split_whitespace().last().unwrap_or("");
        let fn_name = fn_raw.split('<').next().unwrap_or(fn_raw).trim();
        if fn_name.is_empty()
            || matches!(
                fn_name,
                "if" | "for" | "while" | "switch" | "catch" | "synchronized" | "using" | "lock" | "return" | "new"
            )
            || !fn_name.bytes().all(|b| is_ident_b(b, false))
        {
            return None;
        }
        if lang == InterprocLang::Java || lang == InterprocLang::CSharp {
            let word_cnt = prefix.split_whitespace().count();
            let is_ctor = cur_class.map(|c| c == fn_name).unwrap_or(false);
            if word_cnt < 2 && !is_ctor {
                return None;
            }
        }
        let after_po = sub_from(&sig, po + 1);
        let pc = find_matching_paren(after_po)?;
        let expr_b = if !has_brace {
            cs_arrow.map(|ap| sub_from(&sig, ap + 2).trim().trim_end_matches(';').to_string())
        } else {
            None
        };
        return Some(ParsedHeader {
            fn_name: fn_name.to_string(),
            recv_class: None,
            recv_var: None,
            raw_params: sub_to(after_po, pc).to_string(),
            decl_line,
            brace_line,
            is_route_cb: false,
            is_arrow: !has_brace && cs_expr,
            expr_body: expr_b,
        });
    }
    None
}

fn extract_trailing_arrow_params(before_arrow: &str) -> String {
    let mut s = before_arrow.trim();
    if let Some(rest) = s.strip_prefix("async ") {
        s = rest.trim_start();
    }
    if s.starts_with('(') {
        let after_o = sub_from(s, 1);
        if let Some(pc) = find_matching_paren(after_o) {
            return sub_to(after_o, pc).to_string();
        }
    }
    if let Some(pc) = s.rfind(')') {
        let b = s.as_bytes();
        let mut depth = 0i32;
        let mut k = pc + 1;
        while k > 0 {
            k -= 1;
            if b[k] == b')' {
                depth += 1;
            } else if b[k] == b'(' {
                depth -= 1;
                if depth == 0 {
                    return sub_str(s, k + 1, pc).to_string();
                }
            }
        }
    }
    if let Some((before_col, _)) = s.split_once(':') {
        if let Some(po) = before_col.rfind('(') {
            if let Some(pc) = before_col.rfind(')') {
                if po < pc {
                    return sub_str(before_col, po + 1, pc).to_string();
                }
            }
        }
    }
    s = s.strip_prefix("async ").unwrap_or(s).trim();
    let tok = s
        .rsplit(|c: char| !(c.is_ascii() && is_ident_b(c as u8, false)))
        .next()
        .unwrap_or("");
    tok.to_string()
}

fn find_matching_paren(after_open: &str) -> Option<usize> {
    let b = after_open.as_bytes();
    let mut depth = 1i32;
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b'\'' | b'"' | b'`' => {
                let q = b[i];
                i += 1;
                while i < b.len() {
                    if b[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if b[i] == q {
                        break;
                    }
                    i += 1;
                }
            }
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

#[derive(Clone, Debug)]
struct ParsedCall {
    recv: Option<String>,
    name: String,
    args: Vec<String>,
}

fn extract_calls_outer_and_inner(expr: &str) -> Vec<ParsedCall> {
    let mut calls = Vec::new();
    if expr.len() > 4096 {
        return calls;
    }
    let b = expr.as_bytes();
    let mut i = 0usize;
    while i < b.len() && calls.len() < 64 {
        match b[i] {
            b'\'' | b'"' | b'`' => {
                let q = b[i];
                i += 1;
                while i < b.len() {
                    if b[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if b[i] == q {
                        break;
                    }
                    i += 1;
                }
                i += 1;
                continue;
            }
            b'(' if i > 0 => {
                let mut end_nm = i;
                while end_nm > 0 && b[end_nm - 1].is_ascii_whitespace() {
                    end_nm -= 1;
                }
                let mut start_chain = end_nm;
                while start_chain > 0 {
                    let ch = b[start_chain - 1];
                    if ch.is_ascii_alphanumeric()
                        || matches!(ch, b'_' | b'$' | b'.' | b':')
                        || (ch == b'>' && start_chain >= 2 && b[start_chain - 2] == b'-')
                    {
                        if ch == b'>' {
                            start_chain -= 2;
                        } else {
                            start_chain -= 1;
                        }
                    } else if ch == b')'
                        && start_chain < end_nm
                        && matches!(b[start_chain], b'.' | b'-')
                    {
                        let mut pd = 1i32;
                        let mut k = start_chain - 1;
                        while k > 0 && pd > 0 {
                            k -= 1;
                            if b[k] == b')' {
                                pd += 1;
                            } else if b[k] == b'(' {
                                pd -= 1;
                            }
                        }
                        if pd == 0 {
                            start_chain = k;
                        } else {
                            break;
                        }
                    } else {
                        break;
                    }
                }
                let chain = sub_str(expr, start_chain, end_nm).trim();
                let after_open = sub_from(expr, i + 1);
                if !chain.is_empty() {
                    if let Some(pc) = find_matching_paren(after_open) {
                        let inside = sub_to(after_open, pc);
                        if !matches!(
                            chain,
                            "if" | "for" | "while" | "switch" | "catch" | "return" | "int" | "float" | "bool"
                        ) {
                            let (recv, nm) = split_callee_chain(chain);
                            if !nm.is_empty() {
                                let args = split_top_level_commas(inside)
                                    .into_iter()
                                    .map(|a| a.to_string())
                                    .collect();
                                calls.push(ParsedCall {
                                    recv,
                                    name: nm,
                                    args,
                                });
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    calls
}

fn split_callee_chain(chain: &str) -> (Option<String>, String) {
    if let Some((l, r)) = chain.rsplit_once("->") {
        return (Some(l.to_string()), r.to_string());
    }
    if let Some((l, r)) = chain.rsplit_once("::") {
        return (Some(l.to_string()), r.to_string());
    }
    if let Some((l, r)) = chain.rsplit_once('.') {
        return (Some(l.to_string()), r.to_string());
    }
    (None, chain.to_string())
}

fn classify_builtin_sanitizer_mask(recv: Option<&str>, name: &str) -> u16 {
    let full = match recv {
        Some(r) => format!("{r}.{name}"),
        None => name.to_string(),
    };
    let fl = full.to_ascii_lowercase();
    let nl = name.to_ascii_lowercase();
    if matches!(
        nl.as_str(),
        "parseint"
            | "parsefloat"
            | "number"
            | "boolean"
            | "intval"
            | "floatval"
            | "int"
            | "float"
            | "bool"
            | "len"
            | "strlen"
            | "count"
            | "sizeof"
    ) || fl.ends_with("strconv.atoi")
        || fl.ends_with("strconv.parseint")
        || fl.ends_with("strconv.parseuint")
        || fl.ends_with("strconv.parsefloat")
        || fl.ends_with("integer.parseint")
        || fl.ends_with("long.parselong")
        || fl.ends_with("double.parsedouble")
        || fl.ends_with("uuid.fromstring")
        || fl.ends_with("guid.parse")
    {
        return SAN_ALL_CWES;
    }
    if matches!(
        nl.as_str(),
        "sanitizehtml" | "escapehtml" | "escapehtml4" | "forhtml" | "encodeforhtml" | "htmlspecialchars" | "htmlentities"
    ) || fl.ends_with("dompurify.sanitize")
        || fl.ends_with("html.escape")
        || fl.ends_with("markupsafe.escape")
        || fl.ends_with("htmlutils.htmlescape")
        || fl.ends_with("encode.forhtml")
        || fl.ends_with("stringescapeutils.escapehtml4")
        || fl.ends_with("stringescapeutils.escapehtml")
        || fl.ends_with("httputility.htmlencode")
        || fl.ends_with("webutility.htmlencode")
    {
        return SAN_CWE_79;
    }
    if matches!(nl.as_str(), "forreadonlydatabinding" | "forreadwritedatabinding")
        || fl.contains("simpleevaluationcontext")
    {
        return SAN_CWE_917;
    }
    if matches!(nl.as_str(), "escapeshellarg" | "escapeshellcmd")
        || fl.ends_with("shlex.quote")
        || fl.ends_with("pipes.quote")
    {
        return SAN_CWE_78;
    }
    if matches!(nl.as_str(), "basename" | "secure_filename")
        || fl.ends_with("path.basename")
        || fl.ends_with("filepath.base")
        || fl.ends_with("path.getfilename")
        || fl.ends_with("filenameutils.getname")
    {
        return SAN_CWE_22;
    }
    if matches!(
        nl.as_str(),
        "url_has_allowed_host_and_scheme" | "is_safe_url" | "islocalurl"
    ) || fl.ends_with("url.islocalurl")
    {
        return SAN_CWE_601;
    }
    0
}

fn is_builtin_sanitizer_call(recv: Option<&str>, name: &str) -> bool {
    classify_builtin_sanitizer_mask(recv, name) == SAN_ALL_CWES
}

fn expr_applies_c_scalar_cast(expr: &str) -> bool {
    let t = expr.trim();
    for pfx in ["(int)", "(int64)", "(float)", "(double)", "(long)", "(bool)", "(boolean)"] {
        if t.to_ascii_lowercase().starts_with(pfx) {
            return true;
        }
    }
    false
}

fn expr_contains_http_source(expr: &str) -> bool {
    const SOURCES: &[&str] = &[
        "request.args",
        "request.form",
        "request.json",
        "request.values",
        "request.query_params",
        "request.get_json",
        "request.GET",
        "request.POST",
        "req.query",
        "req.body",
        "req.params",
        "ctx.query",
        "ctx.request.body",
        "r.URL.Query",
        "r.FormValue",
        "r.PostFormValue",
        "r.PathValue",
        "req.URL.Query",
        "req.FormValue",
        "req.PostFormValue",
        "req.PathValue",
        "mux.Vars",
        "c.Query",
        "c.DefaultQuery",
        "c.Param",
        "c.PostForm",
        "c.QueryParam",
        "c.FormValue",
        "ctx.Query",
        "ctx.DefaultQuery",
        "ctx.Param",
        "ctx.PostForm",
        "ctx.QueryParam",
        "ctx.FormValue",
        "request.getParameter",
        "req.getParameter",
        "request.getParameterValues",
        "request.getParameterMap",
        "request.getHeader",
        "request.getHeaders",
        "request.getQueryString",
        "request.getPathInfo",
        "request.getRequestURI",
        "request.getInputStream",
        "request.getReader",
        "req.getPathInfo",
        "req.getInputStream",
        "req.getReader",
        ".getOriginalFilename",
        ".getSubmittedFileName",
        "zipEntry.getName",
        "entry.getName",
        "tarEntry.getName",
        "jarEntry.getName",
        "$_GET",
        "$_POST",
        "$_REQUEST",
        "$_COOKIE",
        "$request->input",
        "$request->query",
        "$request->post",
        "$request->get",
        "$request->route",
        "Request.Query",
        "Request.Form",
        "Request.RouteValues",
    ];
    SOURCES.iter().any(|p| expr.contains(p))
}

fn extract_code_and_interpolations(expr: &str, lang: InterprocLang) -> String {
    let b = expr.as_bytes();
    let n = b.len();
    let mut out = String::with_capacity(n + 8);
    let mut i = 0usize;
    while i < n {
        let ch = b[i];
        if lang == InterprocLang::Python
            && matches!(ch, b'f' | b'F' | b'r' | b'R')
            && i + 1 < n
            && (matches!(b[i + 1], b'\'' | b'"')
                || (i + 2 < n && matches!(b[i + 1], b'f' | b'F' | b'r' | b'R') && matches!(b[i + 2], b'\'' | b'"')))
        {
            let has_f = ch == b'f' || ch == b'F' || b[i + 1] == b'f' || b[i + 1] == b'F';
            let q_idx = if matches!(b[i + 1], b'\'' | b'"') { i + 1 } else { i + 2 };
            let q = b[q_idx];
            let is_triple = q_idx + 2 < n && b[q_idx + 1] == q && b[q_idx + 2] == q;
            i = if is_triple { q_idx + 3 } else { q_idx + 1 };
            out.push_str("\"\"");
            while i < n {
                if b[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if is_triple {
                    if b[i] == q && i + 2 < n && b[i + 1] == q && b[i + 2] == q {
                        i += 3;
                        break;
                    }
                } else if b[i] == q {
                    i += 1;
                    break;
                }
                if has_f && b[i] == b'{' {
                    if i + 1 < n && b[i + 1] == b'{' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    let start_in = i;
                    let mut depth = 1i32;
                    while i < n && depth > 0 {
                        if b[i] == b'{' {
                            depth += 1;
                        } else if b[i] == b'}' {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        i += 1;
                    }
                    let inner = sub_str(expr, start_in, i).split('!').next().unwrap_or("");
                    let inner_clean = split_top_level_colon(inner)
                        .map(|(l, _)| l)
                        .unwrap_or(inner);
                    out.push_str(" + (");
                    out.push_str(inner_clean);
                    out.push(')');
                    if i < n && b[i] == b'}' {
                        i += 1;
                    }
                    continue;
                }
                i += 1;
            }
            continue;
        }
        if lang == InterprocLang::CSharp
            && ((ch == b'$'
                && i + 1 < n
                && (b[i + 1] == b'"' || (b[i + 1] == b'@' && i + 2 < n && b[i + 2] == b'"')))
                || (ch == b'@' && i + 2 < n && b[i + 1] == b'$' && b[i + 2] == b'"'))
        {
            let is_verbatim = (ch == b'$' && b[i + 1] == b'@') || ch == b'@';
            i += if is_verbatim { 3 } else { 2 };
            out.push_str("\"\"");
            while i < n {
                if is_verbatim {
                    if b[i] == b'"' && i + 1 < n && b[i + 1] == b'"' {
                        i += 2;
                        continue;
                    }
                } else if b[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if b[i] == b'"' {
                    i += 1;
                    break;
                }
                if b[i] == b'{' {
                    if i + 1 < n && b[i + 1] == b'{' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    let start_in = i;
                    let mut depth = 1i32;
                    while i < n && depth > 0 {
                        if b[i] == b'{' {
                            depth += 1;
                        } else if b[i] == b'}' {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        i += 1;
                    }
                    let raw_inner_cs = sub_str(expr, start_in, i);
                    let inner_cs = split_top_level_colon(raw_inner_cs)
                        .map(|(l, _)| l)
                        .unwrap_or(raw_inner_cs);
                    out.push_str(" + (");
                    out.push_str(inner_cs);
                    out.push(')');
                    if i < n && b[i] == b'}' {
                        i += 1;
                    }
                    continue;
                }
                i += 1;
            }
            continue;
        }
        if lang == InterprocLang::JsTs && ch == b'`' {
            i += 1;
            out.push_str("\"\"");
            while i < n {
                if b[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if b[i] == b'`' {
                    i += 1;
                    break;
                }
                if b[i] == b'$' && i + 1 < n && b[i + 1] == b'{' {
                    i += 2;
                    let start_in = i;
                    let mut depth = 1i32;
                    while i < n && depth > 0 {
                        if b[i] == b'{' {
                            depth += 1;
                        } else if b[i] == b'}' {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        i += 1;
                    }
                    out.push_str(" + (");
                    out.push_str(sub_str(expr, start_in, i));
                    out.push(')');
                    if i < n && b[i] == b'}' {
                        i += 1;
                    }
                    continue;
                }
                i += 1;
            }
            continue;
        }
        if lang == InterprocLang::Php && (ch == b'"' || ch == b'`') {
            let q = ch;
            i += 1;
            out.push_str("\"\"");
            while i < n {
                if b[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if b[i] == q {
                    i += 1;
                    break;
                }
                if b[i] == b'{' && i + 1 < n && b[i + 1] == b'$' {
                    i += 1;
                    let start_in = i;
                    while i < n && b[i] != b'}' && b[i] != q {
                        i += 1;
                    }
                    if i > start_in + 1 {
                        out.push_str(" . (");
                        out.push_str(sub_str(expr, start_in, i));
                        out.push(')');
                    }
                    if i < n && b[i] == b'}' {
                        i += 1;
                    }
                    continue;
                }
                if b[i] == b'$' {
                    if i + 1 < n && b[i + 1] == b'{' {
                        i += 2;
                        let start_in = i;
                        while i < n && b[i] != b'}' && b[i] != q {
                            i += 1;
                        }
                        if i > start_in {
                            out.push_str(" . $");
                            out.push_str(sub_str(expr, start_in, i));
                        }
                        if i < n && b[i] == b'}' {
                            i += 1;
                        }
                        continue;
                    }
                    let start_v = i;
                    i += 1;
                    while i < n && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                        i += 1;
                    }
                    if i > start_v + 1 {
                        out.push_str(" . ");
                        out.push_str(sub_str(expr, start_v, i));
                    }
                    continue;
                }
                i += 1;
            }
            continue;
        }
        if matches!(ch, b'\'' | b'"' | b'`') {
            let q = ch;
            let is_triple = lang == InterprocLang::Python
                && matches!(q, b'\'' | b'"')
                && i + 2 < n
                && b[i + 1] == q
                && b[i + 2] == q;
            i += if is_triple { 3 } else { 1 };
            out.push_str("\"\"");
            while i < n {
                if b[i] == b'\\' {
                    i += 1;
                    if let Some(ec) = expr.get(i..).and_then(|s| s.chars().next()) {
                        i += ec.len_utf8();
                    }
                    continue;
                }
                if is_triple {
                    if b[i] == q && i + 2 < n && b[i + 1] == q && b[i + 2] == q {
                        i += 3;
                        break;
                    }
                } else if b[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if ch < 0x80 {
            out.push(ch as char);
            i += 1;
        } else if let Some(c) = expr.get(i..).and_then(|s| s.chars().next()) {
            out.push(c);
            i += c.len_utf8();
        } else {
            i += 1;
        }
    }
    out
}

fn resolve_callees(
    caller_file: &FileUnit,
    caller_fn: &FnSummary,
    recv: Option<&str>,
    fn_name: &str,
    files: &[FileUnit],
    fns: &[FnSummary],
    fns_by_name: &HashMap<String, Vec<usize>>,
) -> Vec<usize> {
    let mut matched = Vec::new();
    if recv.is_none() {
        if let Some(imps) = caller_file.symbol_imports.get(fn_name) {
            for imp in imps {
                let want_name = imp.orig_sym.as_deref().unwrap_or(fn_name);
                if let Some(orig_cands) = fns_by_name.get(want_name) {
                    for &fid in orig_cands {
                        if files[fns[fid].file_idx].module_keys.contains(&imp.mod_hint) {
                            matched.push(fid);
                        }
                    }
                }
            }
            if !matched.is_empty() {
                return matched;
            }
        }
    }
    let Some(cand_ids) = fns_by_name.get(fn_name) else {
        return Vec::new();
    };

    if let Some(raw_r) = recv {
        let r = raw_r.trim();
        if matches!(r, "self" | "this" | "$this") {
            for &fid in cand_ids {
                if fns[fid].file_idx == caller_file.file_idx
                    && (caller_fn.class_name.is_none() || fns[fid].class_name == caller_fn.class_name)
                {
                    matched.push(fid);
                }
            }
            return matched;
        }
        let field_k = r
            .strip_prefix("this.")
            .or_else(|| r.strip_prefix("self."))
            .or_else(|| r.strip_prefix("$this->"))
            .unwrap_or(r)
            .trim_start_matches('$')
            .trim();

        let mut target_hints: Vec<String> = Vec::new();
        if let Some(ty) = caller_fn
            .local_var_types
            .get(field_k)
            .or_else(|| caller_file.field_types.get(field_k))
        {
            target_hints.extend(normalize_type_aliases(ty));
        }
        if let Some(imps) = caller_file.symbol_imports.get(field_k) {
            for imp in imps {
                target_hints.push(imp.mod_hint.clone());
                if let Some(ref os) = imp.orig_sym {
                    target_hints.push(os.clone());
                    target_hints.push(format!("{}.{}", imp.mod_hint, os));
                }
            }
        }
        if target_hints.is_empty() {
            target_hints.extend(normalize_type_aliases(field_k));
        }
        for &fid in cand_ids {
            let cf = &files[fns[fid].file_idx];
            if target_hints.iter().any(|h| cf.module_keys.contains(h)) {
                matched.push(fid);
            }
        }
        return matched;
    }

    if let Some(imps) = caller_file.symbol_imports.get(fn_name) {
        for imp in imps {
            let want_name = imp.orig_sym.as_deref().unwrap_or(fn_name);
            if let Some(orig_cands) = fns_by_name.get(want_name) {
                for &fid in orig_cands {
                    if files[fns[fid].file_idx].module_keys.contains(&imp.mod_hint) {
                        matched.push(fid);
                    }
                }
            }
        }
        if !matched.is_empty() {
            return matched;
        }
    }

    for &fid in cand_ids {
        if fns[fid].file_idx == caller_file.file_idx && fid != caller_fn.fn_id {
            matched.push(fid);
        }
    }
    if !matched.is_empty() {
        return matched;
    }

    for &fid in cand_ids {
        let cf = &files[fns[fid].file_idx];
        let same_pkg = !caller_file.pkg_or_ns.is_empty() && caller_file.pkg_or_ns == cf.pkg_or_ns;
        let in_wc = caller_file
            .wildcard_imports
            .iter()
            .any(|w| cf.module_keys.contains(w));
        if (caller_file.lang == InterprocLang::Go && same_pkg) || same_pkg || in_wc {
            matched.push(fid);
        }
    }
    matched
}

struct EvalCtx<'a> {
    caller_file: &'a FileUnit,
    caller_fn: &'a FnSummary,
    files: &'a [FileUnit],
    fns: &'a [FnSummary],
    fns_by_name: &'a HashMap<String, Vec<usize>>,
    cur_line: usize,
}

fn normalize_recv_base_key(raw_recv: &str) -> String {
    let r = raw_recv.trim().replace("->", ".");
    let clean = r.trim_start_matches('$').trim();
    if let Some(sub) = clean.strip_prefix("this.") {
        format!("self.{sub}")
    } else if clean == "this" {
        "self".to_string()
    } else {
        clean.to_string()
    }
}

fn eval_projected_field_arg_taint(
    clean_a: &str,
    prop_k: &str,
    vars: &HashMap<String, TaintVal>,
    ctx: &EvalCtx<'_>,
    depth: usize,
) -> TaintVal {
    let obj_fields = parse_object_literal_fields(clean_a);
    if !obj_fields.is_empty() {
        for (fk, fv) in obj_fields {
            if fk == prop_k {
                let (at, _) = eval_expr_taint(&fv, vars, ctx, depth + 1);
                return at;
            }
        }
        return TaintVal::default();
    }
    if let Some(fmap) = eval_call_return_field_map(clean_a, vars, ctx) {
        let bean_k = format!("bean_{}", prop_k.to_ascii_lowercase());
        return fmap
            .get(prop_k)
            .or_else(|| fmap.get(&bean_k))
            .copied()
            .unwrap_or_default();
    }
    let base_a = clean_a.trim().trim_start_matches('$').replace("->", ".");
    let base_pfx = format!("{base_a}.");
    if vars.keys().any(|k| k.starts_with(&base_pfx)) {
        let bean_k = format!("{base_a}.bean_{}", prop_k.to_ascii_lowercase());
        return vars
            .get(&format!("{base_a}.{prop_k}"))
            .or_else(|| vars.get(&bean_k))
            .copied()
            .unwrap_or_default();
    }
    if let Some(&pf_tv) = vars.get(&format!("__pf__{base_a}.{prop_k}")) {
        return pf_tv;
    }
    let expr_proj = if !base_a.is_empty() && base_a.bytes().all(|b| is_ident_b(b, true) || b == b'.') {
        format!("{base_a}.{prop_k}")
    } else {
        format!("({clean_a}).{prop_k}")
    };
    let (at, _) = eval_expr_taint(&expr_proj, vars, ctx, depth + 1);
    at
}

fn eval_callee_arg_and_self_taint(
    cal: &FnSummary,
    recv_opt: Option<&str>,
    call_args: &[&str],
    p_idx: usize,
    vars: &HashMap<String, TaintVal>,
    ctx: &EvalCtx<'_>,
    depth: usize,
) -> TaintVal {
    if p_idx < cal.param_names.len() {
        if let Some(Some((target_pos, prop_k))) = cal.param_field_bindings.get(p_idx) {
            if !prop_k.is_empty() {
                if let Some(&raw_a) = call_args.get(*target_pos) {
                    let (_, clean_a) = strip_kw_arg(raw_a);
                    return eval_projected_field_arg_taint(clean_a, prop_k, vars, ctx, depth);
                }
                return TaintVal::default();
            }
            for (a_idx, &raw_a) in call_args.iter().enumerate() {
                let (kw_opt, clean_a) = strip_kw_arg(raw_a);
                let matched = if let Some(kw) = kw_opt {
                    cal.param_names
                        .get(p_idx)
                        .map(|pn| pn.trim_start_matches('$') == kw)
                        .unwrap_or(false)
                } else {
                    a_idx == *target_pos
                };
                if matched {
                    let (at, _) = eval_expr_taint(clean_a, vars, ctx, depth + 1);
                    return at;
                }
            }
            return TaintVal::default();
        }
        for (a_idx, &raw_a) in call_args.iter().enumerate() {
            let (bound_idx, clean_a) = bind_arg_index(a_idx, raw_a, &cal.param_names);
            if bound_idx == p_idx {
                let (at, _) = eval_expr_taint(clean_a, vars, ctx, depth + 1);
                return at;
            }
        }
        return TaintVal::default();
    }
    let sf_offset = p_idx.saturating_sub(cal.param_names.len());
    if let (Some(rv), Some(sf)) = (recv_opt, cal.self_field_reads.get(sf_offset)) {
        let base_k = normalize_recv_base_key(rv);
        let lookup_k = format!("{base_k}.{sf}");
        if let Some(&tv) = vars
            .get(&lookup_k)
            .or_else(|| vars.get(&format!("__pf__{lookup_k}")))
        {
            return tv;
        }
        let base_pfx = format!("{base_k}.");
        if !vars.keys().any(|k| k.starts_with(&base_pfx)) {
            if let Some(&tv) = vars.get(&base_k) {
                return tv;
            }
        }
    }
    TaintVal::default()
}

fn split_inline_arrow_callback(arg_raw: &str) -> Option<(String, String)> {
    let arg = arg_raw.trim();
    let arrow_pos = find_arrow_at_max_paren(arg, 0)?;
    let before = sub_to(arg, arrow_pos).trim();
    let raw_p = extract_trailing_arrow_params(before);
    let first_p = split_top_level_commas(&raw_p)
        .into_iter()
        .next()
        .unwrap_or("")
        .trim();
    let no_def = strip_top_level_default_eq(first_p);
    let p_nm = split_top_level_colon(no_def)
        .map(|(l, _)| l.trim())
        .unwrap_or(no_def)
        .trim();
    if p_nm.is_empty() || !p_nm.bytes().all(|c| is_ident_b(c, false)) {
        return None;
    }
    let mut body = sub_from(arg, arrow_pos + 2).trim();
    if body.starts_with('{') && body.ends_with('}') && body.len() >= 2 {
        body = sub_str(body, 1, body.len() - 1).trim().trim_end_matches(';').trim();
        if let Some(ret_e) = strip_return_kw(body) {
            body = ret_e.trim();
        }
    }
    Some((p_nm.to_string(), body.to_string()))
}

fn split_trailing_arrow_hof_chain(expr: &str) -> Option<(&str, String, String)> {
    let t = expr.trim();
    if !t.ends_with(')') {
        return None;
    }
    let b = t.as_bytes();
    let mut paren_stack: Vec<usize> = Vec::new();
    let mut open_idx = None;
    let mut in_quote = 0u8;
    let mut i = 0usize;
    while i < b.len() {
        let ch = b[i];
        if in_quote != 0 {
            if ch == b'\\' {
                i += 2;
                continue;
            }
            if ch == in_quote {
                in_quote = 0;
            }
            i += 1;
            continue;
        }
        match ch {
            b'\'' | b'"' | b'`' => in_quote = ch,
            b'(' => paren_stack.push(i),
            b')' => {
                let Some(popped) = paren_stack.pop() else {
                    return None;
                };
                if i + 1 == b.len() && paren_stack.is_empty() {
                    open_idx = Some(popped);
                }
            }
            _ => {}
        }
        i += 1;
    }
    if in_quote != 0 {
        return None;
    }
    let lp = open_idx?;
    if lp == 0 {
        return None;
    }
    let head = sub_to(t, lp).trim_end();
    let dot_pos = head.rfind('.')?;
    let m_name = sub_from(head, dot_pos + 1).trim();
    if !matches!(m_name, "then" | "map" | "flatMap" | "forEach" | "filter") {
        return None;
    }
    let recv_expr = sub_to(head, dot_pos).trim();
    if recv_expr.is_empty() {
        return None;
    }
    let inside = sub_str(t, lp + 1, t.len() - 1);
    let first_arg = split_top_level_commas(inside).into_iter().next()?;
    let (cb_param, cb_body) = split_inline_arrow_callback(first_arg)?;
    Some((recv_expr, cb_param, cb_body))
}

fn augment_stmt_callback_vars(
    expr: &str,
    base_vars: &HashMap<String, TaintVal>,
    ctx: &EvalCtx<'_>,
) -> Option<HashMap<String, TaintVal>> {
    if ctx.caller_file.lang != InterprocLang::JsTs || !expr.contains("=>") {
        return None;
    }
    let mut cur = expr.trim();
    if let Some(r) = cur.strip_prefix("await ") {
        cur = r.trim();
    }
    let mut chain: Vec<(&str, String)> = Vec::new();
    let mutprobe = cur;
    let mut cur_p = mutprobe;
    for _ in 0..4 {
        if let Some((recv_e, p_nm, _)) = split_trailing_arrow_hof_chain(cur_p) {
            chain.push((recv_e, p_nm));
            cur_p = recv_e.strip_prefix("await ").unwrap_or(recv_e).trim();
        } else {
            break;
        }
    }
    if chain.is_empty() {
        return None;
    }
    let mut aug = base_vars.clone();
    for (recv_e, p_nm) in chain.into_iter().rev() {
        let (rtv, _) = eval_expr_taint(recv_e, &aug, ctx, 1);
        aug.insert(p_nm, rtv);
    }
    Some(aug)
}

fn eval_expr_taint(
    expr: &str,
    vars: &HashMap<String, TaintVal>,
    ctx: &EvalCtx<'_>,
    depth: usize,
) -> (TaintVal, bool) {
    let mut trimmed = expr.trim();
    if let Some(rest) = trimmed.strip_prefix("await ") {
        trimmed = rest.trim();
    }
    if trimmed.is_empty() || depth > 6 {
        return (TaintVal::default(), false);
    }
    if ctx.caller_file.lang == InterprocLang::JsTs && trimmed.contains("=>") {
        if let Some((recv_expr, cb_param, cb_body)) = split_trailing_arrow_hof_chain(trimmed) {
            let (recv_tv, _) = eval_expr_taint(recv_expr, vars, ctx, depth + 1);
            let mut cb_vars = vars.clone();
            cb_vars.insert(cb_param, recv_tv);
            return eval_expr_taint(&cb_body, &cb_vars, ctx, depth + 1);
        }
    }
    if let Some(after_lp) = trimmed.strip_prefix('(') {
        if let Some(pc) = find_matching_paren(after_lp) {
            let tail = sub_from(after_lp, pc + 1).trim();
            if tail.starts_with('.') {
                let inner = sub_to(after_lp, pc).trim();
                let inner_no_await = inner.strip_prefix("await ").unwrap_or(inner).trim();
                let rewritten = format!("{inner_no_await}{tail}");
                return eval_expr_taint(&rewritten, vars, ctx, depth + 1);
            }
        }
    }
    if expr_applies_c_scalar_cast(trimmed) {
        return (TaintVal::default(), true);
    }

    let has_py_fstring = ctx.caller_file.lang == InterprocLang::Python && {
        let tb = trimmed.as_bytes();
        let mut found = false;
        let mut k = 0usize;
        while k + 1 < tb.len() {
            let prev_ident = k > 0 && (tb[k - 1].is_ascii_alphanumeric() || tb[k - 1] == b'_');
            if !prev_ident {
                if matches!(tb[k], b'f' | b'F') && matches!(tb[k + 1], b'\'' | b'"') {
                    found = true;
                    break;
                }
                if k + 2 < tb.len()
                    && ((matches!(tb[k], b'f' | b'F') && matches!(tb[k + 1], b'r' | b'R'))
                        || (matches!(tb[k], b'r' | b'R') && matches!(tb[k + 1], b'f' | b'F')))
                    && matches!(tb[k + 2], b'\'' | b'"')
                {
                    found = true;
                    break;
                }
            }
            k += 1;
        }
        found
    };
    let unpacked_holder: Option<String> = if has_py_fstring
        || (ctx.caller_file.lang == InterprocLang::JsTs && trimmed.contains('`') && trimmed.contains("${"))
        || (ctx.caller_file.lang == InterprocLang::CSharp
            && (trimmed.contains("$\"") || trimmed.contains("$@\"") || trimmed.contains("@$\""))
            && trimmed.contains('{'))
        || (ctx.caller_file.lang == InterprocLang::Php
            && (trimmed.contains('"') || trimmed.contains('`'))
            && trimmed.contains('$'))
    {
        Some(extract_code_and_interpolations(trimmed, ctx.caller_file.lang))
    } else {
        None
    };
    let active_trimmed = unpacked_holder.as_deref().unwrap_or(trimmed);

    let mut stripped_expr = String::with_capacity(active_trimmed.len());
    let mut agg = TaintVal::default();
    let mut saw_sanitizer = false;
    let mut saw_non_sanitized_part = false;
    let b = active_trimmed.as_bytes();
    let mut i = 0usize;

    while i < b.len() {
        if matches!(b[i], b'\'' | b'"' | b'`') {
            let start_q = i;
            let q = b[i];
            let is_triple = ctx.caller_file.lang == InterprocLang::Python
                && matches!(q, b'\'' | b'"')
                && i + 2 < b.len()
                && b[i + 1] == q
                && b[i + 2] == q;
            i += if is_triple { 3 } else { 1 };
            while i < b.len() {
                if b[i] == b'\\' {
                    i += 1;
                    if let Some(ec) = active_trimmed.get(i..).and_then(|s| s.chars().next()) {
                        i += ec.len_utf8();
                    }
                    continue;
                }
                if is_triple {
                    if b[i] == q && i + 2 < b.len() && b[i + 1] == q && b[i + 2] == q {
                        i += 3;
                        break;
                    }
                } else if b[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            stripped_expr.push_str(sub_str(active_trimmed, start_q, i));
            continue;
        }
        if is_ident_b(b[i], true) {
            let start_chain = i;
            while i < b.len() {
                let ch = b[i];
                if ch.is_ascii_alphanumeric()
                    || matches!(ch, b'_' | b'$' | b'.' | b':')
                    || (ch == b'-' && i + 1 < b.len() && b[i + 1] == b'>')
                {
                    i += if ch == b'-' { 2 } else { 1 };
                } else {
                    break;
                }
            }
            let chain = sub_str(active_trimmed, start_chain, i);
            let mut ws = i;
            while ws < b.len() && b[ws].is_ascii_whitespace() {
                ws += 1;
            }
            if ws < b.len() && b[ws] == b'(' {
                let after_open = sub_from(active_trimmed, ws + 1);
                if let Some(pc) = find_matching_paren(after_open) {
                    let full_call = sub_str(active_trimmed, start_chain, ws + 1 + pc + 1);
                    let inside_args = sub_to(after_open, pc);
                    let (recv_opt, fn_nm) = split_callee_chain(chain);
                    let san_mask = classify_builtin_sanitizer_mask(recv_opt.as_deref(), &fn_nm);
                    if san_mask == SAN_ALL_CWES {
                        saw_sanitizer = true;
                        i = ws + 1 + pc + 1;
                        continue;
                    } else if san_mask != 0 {
                        let mut arg_tv = TaintVal::default();
                        for raw_a in split_top_level_commas(inside_args) {
                            let (_, clean_a) = strip_kw_arg(raw_a);
                            let (at, _) = eval_expr_taint(clean_a, vars, ctx, depth + 1);
                            arg_tv.merge(at);
                        }
                        if arg_tv.is_tainted() {
                            arg_tv.sanitized_cwes |= san_mask;
                            agg.merge(arg_tv);
                        }
                        saw_non_sanitized_part = true;
                        i = ws + 1 + pc + 1;
                        continue;
                    }
                    let callees = resolve_callees(
                        ctx.caller_file,
                        ctx.caller_fn,
                        recv_opt.as_deref(),
                        &fn_nm,
                        ctx.files,
                        ctx.fns,
                        ctx.fns_by_name,
                    );
                    if !callees.is_empty() {
                        let all_san = callees.iter().all(|&cid| ctx.fns[cid].is_sanitizer);
                        if all_san {
                            saw_sanitizer = true;
                            i = ws + 1 + pc + 1;
                            continue;
                        }
                        let call_args = split_top_level_commas(inside_args);
                        let mut end_pos = ws + 1 + pc + 1;
                        let mut projected_field_owned: Option<String> = None;
                        if end_pos < b.len() && b[end_pos] == b'.' {
                            let f_st = end_pos + 1;
                            let mut f_end = f_st;
                            while f_end < b.len() && (b[f_end].is_ascii_alphanumeric() || b[f_end] == b'_') {
                                f_end += 1;
                            }
                            let mut after_f = f_end;
                            while after_f < b.len() && b[after_f].is_ascii_whitespace() {
                                after_f += 1;
                            }
                            if f_end > f_st {
                                let raw_f = sub_str(active_trimmed, f_st, f_end);
                                if after_f >= b.len() || b[after_f] != b'(' {
                                    projected_field_owned = Some(raw_f.to_string());
                                    end_pos = f_end;
                                } else if b.get(after_f + 1) == Some(&b')') {
                                    let getter_cand = raw_f
                                        .strip_prefix("get")
                                        .or_else(|| raw_f.strip_prefix("is"))
                                        .filter(|r| !r.is_empty() && r.as_bytes()[0].is_ascii_uppercase())
                                        .map(|r| {
                                            format!(
                                                "{}{}",
                                                (r.as_bytes()[0].to_ascii_lowercase() as char),
                                                sub_from(r, 1)
                                            )
                                        });
                                    let matched_key = callees.iter().find_map(|&cid| {
                                        let cal = &ctx.fns[cid];
                                        if cal.return_field_bits.contains_key(raw_f)
                                            || cal.return_field_http.contains_key(raw_f)
                                        {
                                            return Some(raw_f.to_string());
                                        }
                                        if let Some(ref gk) = getter_cand {
                                            if cal.return_field_bits.contains_key(gk.as_str())
                                                || cal.return_field_http.contains_key(gk.as_str())
                                            {
                                                return Some(gk.clone());
                                            }
                                        }
                                        None
                                    });
                                    if let Some(mk) = matched_key {
                                        projected_field_owned = Some(mk);
                                        end_pos = after_f + 2;
                                    }
                                }
                            }
                        }
                        let projected_field = projected_field_owned.as_deref();
                        for &cid in &callees {
                            let cal = &ctx.fns[cid];
                            let has_obj_ret = !cal.return_field_bits.is_empty() || !cal.return_field_http.is_empty();
                            if let Some(pf) = projected_field {
                                if has_obj_ret {
                                    if let Some(&(of_idx, ol_idx)) = cal.return_field_http.get(pf) {
                                        agg.merge(TaintVal {
                                            param_bits: 0,
                                            has_http_source: true,
                                            origin_file: of_idx,
                                            origin_line: ol_idx,
                                            local_assign_line: ctx.cur_line,
                                            sanitized_cwes: 0,
                                        });
                                    }
                                    if let Some(&fbits) = cal.return_field_bits.get(pf) {
                                        let total_slots = (cal.param_names.len() + cal.self_field_reads.len()).min(30);
                                        for slot in 0..total_slots {
                                            if (fbits & (1u32 << slot)) != 0 {
                                                let at = eval_callee_arg_and_self_taint(
                                                    cal, recv_opt.as_deref(), &call_args, slot, vars, ctx, depth,
                                                );
                                                agg.merge(at);
                                            }
                                        }
                                    }
                                    continue;
                                }
                            }
                            if cal.returns_http_source {
                                agg.merge(TaintVal {
                                    param_bits: 0,
                                    has_http_source: true,
                                    origin_file: cal.return_origin.0,
                                    origin_line: cal.return_origin.1,
                                    local_assign_line: ctx.cur_line,
                                    sanitized_cwes: cal.return_sanitized_cwes,
                                });
                            }
                            let total_slots = (cal.param_names.len() + cal.self_field_reads.len()).min(30);
                            for slot in 0..total_slots {
                                if (cal.param_to_return_bits & (1u32 << slot)) != 0 {
                                    let mut at = eval_callee_arg_and_self_taint(
                                        cal, recv_opt.as_deref(), &call_args, slot, vars, ctx, depth,
                                    );
                                    if at.is_tainted() {
                                        at.sanitized_cwes |= cal.return_sanitized_cwes;
                                    }
                                    agg.merge(at);
                                }
                            }
                        }
                        saw_non_sanitized_part = true;
                        i = end_pos;
                        continue;
                    }
                    if expr_contains_http_source(full_call) {
                        agg.merge(TaintVal {
                            param_bits: 0,
                            has_http_source: true,
                            origin_file: ctx.caller_file.file_idx,
                            origin_line: ctx.cur_line,
                            local_assign_line: ctx.cur_line,
                            sanitized_cwes: 0,
                        });
                    } else if inside_args.trim().is_empty()
                        && !is_scalar_value_preserving_zero_arg_method(&fn_nm)
                    {
                        if let Some(ref rv) = recv_opt {
                            let prop_opt = fn_nm
                                .strip_prefix("get")
                                .or_else(|| fn_nm.strip_prefix("is"))
                                .filter(|r| {
                                    !r.is_empty()
                                        && r.as_bytes()[0].is_ascii_uppercase()
                                        && *r != "Class"
                                });
                            if let Some(prop_raw) = prop_opt {
                                let base_k = normalize_recv_base_key(rv);
                                let prop_low = prop_raw.to_ascii_lowercase();
                                let bean_k = format!("{base_k}.bean_{prop_low}");
                                let field_k = format!(
                                    "{base_k}.{}{}",
                                    (prop_raw.as_bytes()[0].to_ascii_lowercase() as char),
                                    sub_from(prop_raw, 1)
                                );
                                if let Some(&btv) = vars
                                    .get(&bean_k)
                                    .or_else(|| vars.get(&field_k))
                                    .or_else(|| vars.get(&format!("__pf__{field_k}")))
                                {
                                    agg.merge(btv);
                                    saw_non_sanitized_part = true;
                                    i = ws + 1 + pc + 1;
                                    continue;
                                }
                                let bean_pfx = format!("{base_k}.bean_");
                                if vars.keys().any(|k| k.starts_with(&bean_pfx)) {
                                    i = ws + 1 + pc + 1;
                                    continue;
                                }
                            } else {
                                let base_k = normalize_recv_base_key(rv);
                                let direct_k = format!("{base_k}.{fn_nm}");
                                if let Some(&rtv) = vars
                                    .get(&direct_k)
                                    .or_else(|| vars.get(&format!("__pf__{direct_k}")))
                                {
                                    agg.merge(rtv);
                                    saw_non_sanitized_part = true;
                                    i = ws + 1 + pc + 1;
                                    continue;
                                }
                            }
                        }
                    }
                    if let Some(ref rv) = recv_opt {
                        if let Some(fk) = normalize_field_access_key(rv) {
                            if let Some(&tv) = vars.get(&fk) {
                                agg.merge(tv);
                            } else if let Some(sub) = fk.strip_prefix("this.") {
                                if let Some(&tv) = vars.get(&format!("self.{sub}")) {
                                    agg.merge(tv);
                                }
                            }
                        } else {
                            let base_v = rv.split(['.', '-', ':']).next().unwrap_or(rv).trim_start_matches('$');
                            let base_pfx = format!("{base_v}.");
                            if !vars.keys().any(|k| k.starts_with(&base_pfx)) {
                                if let Some(&tv) = vars.get(base_v) {
                                    agg.merge(tv);
                                }
                            }
                        }
                    }
                    if !fn_nm.eq_ignore_ascii_case("bindparams") {
                        for raw_a in split_top_level_commas(inside_args) {
                            let (_, clean_a) = strip_kw_arg(raw_a);
                            let (at, _) = eval_expr_taint(clean_a, vars, ctx, depth + 1);
                            agg.merge(at);
                        }
                    }
                    saw_non_sanitized_part = true;
                    i = ws + 1 + pc + 1;
                    continue;
                }
            }
            stripped_expr.push_str(chain);
            continue;
        }
        if b[i] < 0x80 {
            stripped_expr.push(b[i] as char);
            i += 1;
        } else if let Some(c) = active_trimmed.get(i..).and_then(|s| s.chars().next()) {
            stripped_expr.push(c);
            i += c.len_utf8();
        } else {
            i += 1;
        }
    }

    if expr_contains_http_source(&stripped_expr) {
        agg.merge(TaintVal {
            param_bits: 0,
            has_http_source: true,
            origin_file: ctx.caller_file.file_idx,
            origin_line: ctx.cur_line,
            local_assign_line: ctx.cur_line,
            sanitized_cwes: 0,
        });
        saw_non_sanitized_part = true;
    }

    let code_only = extract_code_and_interpolations(&stripped_expr, ctx.caller_file.lang).replace("->", ".");
    let php_mode = ctx.caller_file.lang == InterprocLang::Php;
    let cb = code_only.as_bytes();
    let mut k = 0usize;
    while k < cb.len() {
        if is_ident_b(cb[k], php_mode) && !cb[k].is_ascii_digit() {
            let st = k;
            k += 1;
            while k < cb.len() && (is_ident_b(cb[k], php_mode) || cb[k] == b'.') {
                k += 1;
            }
            let raw_chain = sub_str(&code_only, st, k).trim_end_matches('.');
            let prev_dot = st > 0 && matches!(cb[st - 1], b'.' | b'>');
            if !prev_dot {
                if raw_chain.contains('.') {
                    if let Some(fk) = normalize_field_access_key(raw_chain) {
                        if let Some(&tv) = vars
                            .get(&fk)
                            .or_else(|| vars.get(&format!("__pf__{fk}")))
                        {
                            agg.merge(tv);
                            saw_non_sanitized_part = true;
                        } else if let Some(sub) = fk.strip_prefix("this.") {
                            if let Some(&tv) = vars.get(&format!("self.{sub}")) {
                                agg.merge(tv);
                                saw_non_sanitized_part = true;
                            }
                        } else {
                            let base_tok = fk.split('.').next().unwrap_or("");
                            let base_pfx = format!("{base_tok}.");
                            if !vars.keys().any(|key| key.starts_with(&base_pfx)) {
                                if let Some(&tv) = vars.get(base_tok) {
                                    agg.merge(tv);
                                    saw_non_sanitized_part = true;
                                } else if php_mode {
                                    if let Some(&tv) = vars.get(&format!("${base_tok}")) {
                                        agg.merge(tv);
                                        saw_non_sanitized_part = true;
                                    }
                                }
                            }
                        }
                    }
                } else {
                    if let Some(&tv) = vars.get(raw_chain) {
                        agg.merge(tv);
                        saw_non_sanitized_part = true;
                    }
                    let sub_pfx = format!("{}.", raw_chain.trim_start_matches('$'));
                    for (vk, vtv) in vars {
                        if vk.starts_with(&sub_pfx) && vtv.is_tainted() {
                            agg.merge(*vtv);
                            saw_non_sanitized_part = true;
                        }
                    }
                }
            }
            continue;
        }
        k += 1;
    }

    let pure_sanitized = saw_sanitizer && !saw_non_sanitized_part && !agg.is_tainted();
    (agg, pure_sanitized)
}

fn strip_kw_arg(raw_arg: &str) -> (Option<&str>, &str) {
    let b = raw_arg.as_bytes();
    let mut depth = 0i32;
    let mut in_quote = 0u8;
    let mut i = 0usize;
    while i < b.len() {
        let ch = b[i];
        if in_quote != 0 {
            if ch == b'\\' {
                i += 2;
                continue;
            }
            if ch == in_quote {
                in_quote = 0;
            }
            i += 1;
            continue;
        }
        match ch {
            b'\'' | b'"' | b'`' => in_quote = ch,
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                if depth == 0 {
                    return (None, raw_arg.trim());
                }
                depth -= 1;
            }
            b'=' if depth == 0 => {
                let prev = if i > 0 { b[i - 1] } else { 0 };
                let next = if i + 1 < b.len() { b[i + 1] } else { 0 };
                if !matches!(prev, b'=' | b'!' | b'<' | b'>' | b':') && !matches!(next, b'=' | b'>') {
                    let k = sub_to(raw_arg, i).trim();
                    if !k.is_empty() && k.bytes().all(|c| is_ident_b(c, false)) {
                        return (Some(k), sub_from(raw_arg, i + 1).trim());
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    (None, raw_arg.trim())
}

fn bind_arg_index<'a>(pos_idx: usize, raw_arg: &'a str, param_names: &[String]) -> (usize, &'a str) {
    let (kw_opt, val) = strip_kw_arg(raw_arg);
    if let Some(kw) = kw_opt {
        for (idx, pn) in param_names.iter().enumerate() {
            if pn.trim_start_matches('$') == kw {
                return (idx, val);
            }
        }
    }
    (pos_idx, val)
}

fn classify_sink_call(
    call: &ParsedCall,
    lang: InterprocLang,
    imports_cp: bool,
    prepared_vars: &HashSet<String>,
    vars: &HashMap<String, TaintVal>,
    ctx: &EvalCtx<'_>,
) -> Option<(&'static str, TaintVal)> {
    let nm = call.name.as_str();
    let nm_low = nm.to_ascii_lowercase();
    let recv_s = call.recv.as_deref().unwrap_or("").trim();
    let recv_low = recv_s.to_ascii_lowercase();

    if matches!(
        nm_low.as_str(),
        "fromsqlinterpolated" | "executesqlinterpolated" | "sqlparameter"
    ) {
        return None;
    }

    let is_sql_prepare = nm_low == "preparestatement" || (lang == InterprocLang::Php && nm_low == "prepare");
    if is_sql_prepare {
        let arg0 = call.args.first()?;
        let (tv, _) = eval_expr_taint(arg0, vars, ctx, 0);
        return if tv.is_tainted() { Some(("CWE-89", tv)) } else { None };
    }

    let is_orm_raw_sql = matches!(
        nm,
        "whereRaw"
            | "andWhereRaw"
            | "orWhereRaw"
            | "havingRaw"
            | "orderByRaw"
            | "selectRaw"
            | "joinRaw"
            | "$queryRawUnsafe"
            | "$executeRawUnsafe"
            | "exec_driver_sql"
            | "RawSQL"
    ) || (lang == InterprocLang::Python
        && nm == "text"
        && (recv_s.is_empty() || matches!(recv_low.as_str(), "sa" | "sqlalchemy")))
        || (lang == InterprocLang::Go && !recv_s.is_empty() && matches!(nm, "Raw" | "Where"))
        || (lang == InterprocLang::Php && !recv_s.is_empty() && matches!(nm, "unprepared" | "statement"))
        || (lang == InterprocLang::Java && nm == "createQuery")
        || (lang == InterprocLang::CSharp
            && !recv_s.is_empty()
            && matches!(nm, "QueryAsync" | "ExecuteAsync" | "QueryFirstOrDefaultAsync" | "QuerySingleOrDefaultAsync"));

    let is_sql_call = is_orm_raw_sql
        || matches!(
            nm,
            "execute"
                | "executemany"
                | "executeQuery"
                | "executeUpdate"
                | "Query"
                | "QueryRow"
                | "Exec"
                | "QueryContext"
                | "QueryRowContext"
                | "ExecContext"
                | "queryForObject"
                | "createNativeQuery"
                | "mysqli_query"
                | "pg_query"
                | "ExecuteSqlRaw"
                | "ExecuteSqlRawAsync"
                | "FromSqlRaw"
                | "SqlCommand"
        )
        || (nm == "query" && !recv_low.contains("req") && !recv_low.contains("url") && !recv_low.contains("document"))
        || (lang == InterprocLang::Php && nm == "exec" && !recv_s.is_empty())
        || (lang == InterprocLang::Php && recv_s == "DB" && nm == "select");

    if is_sql_call {
        if !recv_s.is_empty() && prepared_vars.contains(recv_s) {
            return None;
        }
        let sql_idx = if matches!(
            nm,
            "mysqli_query" | "pg_query" | "QueryContext" | "QueryRowContext" | "ExecContext"
        ) {
            1
        } else {
            0
        };
        let sql_arg = call.args.get(sql_idx)?.trim();
        if sql_arg.starts_with('[') {
            return None;
        }
        if lang == InterprocLang::Python
            && !sql_arg.contains("text(")
            && [
                "select(",
                "delete(",
                "update(",
                "insert(",
                "sa.select(",
                "sa.delete(",
                "sa.update(",
                "sa.insert(",
                "sqlalchemy.select(",
                "sqlalchemy.delete(",
                "sqlalchemy.update(",
                "sqlalchemy.insert(",
            ]
            .iter()
            .any(|pfx| sql_arg.starts_with(pfx))
        {
            return None;
        }
        if lang == InterprocLang::Go
            && nm == "Where"
            && (sql_arg.starts_with('&')
                || sql_arg.starts_with("map[")
                || (!sql_arg.starts_with('"') && !sql_arg.starts_with('`') && sql_arg.contains('{')))
        {
            return None;
        }
        let (sql_tv, _) = eval_expr_taint(sql_arg, vars, ctx, 0);
        if !sql_tv.is_tainted() {
            return None;
        }
        return Some(("CWE-89", sql_tv));
    }

    // CWE-78 OS Command Injection
    let is_cmd_sink = match lang {
        InterprocLang::Python => {
            (recv_s == "os" && matches!(nm, "system" | "popen"))
                || (recv_s == "subprocess"
                    && matches!(nm, "run" | "call" | "Popen" | "check_output" | "check_call")
                    && call.args.iter().any(|a| {
                        let nospace = a.replace(' ', "");
                        nospace.eq_ignore_ascii_case("shell=true")
                    }))
        }
        InterprocLang::JsTs => {
            !matches!(nm, "execFile" | "execFileSync")
                && ((recv_low.contains("child_process") && matches!(nm, "exec" | "execSync"))
                    || (imports_cp && matches!(nm, "exec" | "execSync")))
        }
        InterprocLang::Go => recv_s == "exec" && matches!(nm, "Command" | "CommandContext"),
        InterprocLang::Java => {
            (recv_s.contains("Runtime") && nm == "exec")
                || nm == "ProcessBuilder"
                || (!recv_s.is_empty() && nm == "command")
        }
        InterprocLang::Php => {
            recv_s.is_empty() && matches!(nm, "shell_exec" | "system" | "passthru" | "popen" | "proc_open" | "exec")
        }
        InterprocLang::CSharp => recv_s.ends_with("Process") && nm == "Start",
    };
    if is_cmd_sink {
        if lang == InterprocLang::Go && recv_s == "exec" && matches!(nm, "Command" | "CommandContext") {
            let arg_off = if nm == "CommandContext" { 1usize } else { 0usize };
            let a0 = call.args.get(arg_off).map(|s| s.as_str()).unwrap_or("");
            let (tv0, _) = eval_expr_taint(a0, vars, ctx, 0);
            if tv0.is_tainted() {
                return Some(("CWE-78", tv0));
            }
            let a0_lit = extract_quoted_literal(a0).unwrap_or("");
            if matches!(a0_lit, "sh" | "bash" | "zsh" | "/bin/sh" | "/bin/bash" | "cmd" | "cmd.exe" | "powershell" | "pwsh") {
                let a1_lit = call.args.get(arg_off + 1).and_then(|s| extract_quoted_literal(s)).unwrap_or("");
                let is_exec_flag = a1_lit.is_empty()
                    || a1_lit.eq_ignore_ascii_case("/c")
                    || a1_lit.eq_ignore_ascii_case("-command")
                    || (a1_lit.starts_with('-') && !a1_lit.starts_with("--") && a1_lit.contains('c'));
                if is_exec_flag {
                    if let Some(a2) = call.args.get(arg_off + 2) {
                        let (tv2, _) = eval_expr_taint(a2, vars, ctx, 0);
                        if tv2.is_tainted() {
                            return Some(("CWE-78", tv2));
                        }
                    }
                }
            }
            return None;
        }
        for arg in call.args.iter().take(2) {
            let (_, clean_a) = strip_kw_arg(arg);
            let (tv, _) = eval_expr_taint(clean_a, vars, ctx, 0);
            if tv.is_tainted() {
                return Some(("CWE-78", tv));
            }
        }
        return None;
    }

    // CWE-918 SSRF
    let ssrf_arg_idx = if (recv_s == "http" && nm == "NewRequest") || nm == "curl_setopt" {
        if nm == "curl_setopt" { 2 } else { 1 }
    } else if recv_s == "http" && nm == "NewRequestWithContext" {
        2
    } else {
        0
    };
    let is_ssrf_call = (matches!(recv_low.as_str(), "requests" | "httpx" | "axios")
        && matches!(nm_low.as_str(), "get" | "post" | "put" | "delete" | "head" | "request"))
        || (recv_s.is_empty() && matches!(nm, "urlopen" | "fetch" | "axios" | "curl_init"))
        || (recv_low.ends_with("urllib.request") && nm == "urlopen")
        || (lang == InterprocLang::Go && recv_s == "http" && matches!(nm, "Get" | "Post" | "Head" | "NewRequest" | "NewRequestWithContext"))
        || (lang == InterprocLang::CSharp && matches!(nm, "GetAsync" | "PostAsync" | "GetStringAsync"))
        || (lang == InterprocLang::Java && matches!(nm, "getForObject" | "postForObject"));
    if is_ssrf_call {
        if let Some(u_arg) = call.args.get(ssrf_arg_idx) {
            let (_, clean_u) = strip_kw_arg(u_arg);
            if !has_fixed_https_origin_prefix(clean_u) {
                let (tv, _) = eval_expr_taint(clean_u, vars, ctx, 0);
                if tv.is_tainted() {
                    return Some(("CWE-918", tv));
                }
            }
        }
    }

    // CWE-22 Path Traversal (arg 0 vs arg 1 destination path separation)
    let is_path_arg0_sink = (lang == InterprocLang::Python && recv_s.is_empty() && matches!(nm, "open" | "send_file"))
        || (lang == InterprocLang::JsTs && matches!(nm, "readFileSync" | "readFile" | "sendFile"))
        || (lang == InterprocLang::Go && ((recv_s == "os" && matches!(nm, "ReadFile" | "Open")) || (recv_s == "ioutil" && nm == "ReadFile")))
        || (lang == InterprocLang::Java
            && ((recv_s == "Files"
                && matches!(
                    nm,
                    "readString"
                        | "readAllBytes"
                        | "readAllLines"
                        | "write"
                        | "writeString"
                        | "newInputStream"
                        | "newOutputStream"
                        | "newBufferedReader"
                        | "newBufferedWriter"
                        | "move"
                ))
                || (recv_s == "FileUtils"
                    && matches!(
                        nm,
                        "readFileToString"
                            | "readFileToByteArray"
                            | "writeStringToFile"
                            | "openInputStream"
                            | "openOutputStream"
                            | "copyFile"
                            | "moveFile"
                    ))
                || matches!(
                    nm,
                    "FileInputStream" | "FileOutputStream" | "FileReader" | "FileWriter" | "RandomAccessFile"
                )))
        || (lang == InterprocLang::Php && recv_s.is_empty() && matches!(nm, "file_get_contents" | "readfile" | "fopen"))
        || (lang == InterprocLang::CSharp && recv_s == "File" && matches!(nm, "ReadAllText" | "ReadAllBytes" | "OpenRead"));
    if is_path_arg0_sink {
        if let Some(p_arg) = call.args.first() {
            let (_, clean_p) = strip_kw_arg(p_arg);
            let (tv, _) = eval_expr_taint(clean_p, vars, ctx, 0);
            if tv.is_tainted() {
                return Some(("CWE-22", tv));
            }
        }
    }
    if lang == InterprocLang::Java
        && ((recv_s == "Files" && matches!(nm, "copy" | "move"))
            || (recv_s == "FileUtils"
                && matches!(
                    nm,
                    "copyInputStreamToFile" | "resolveFile" | "copyFile" | "moveFile"
                )))
    {
        if let Some(dest_arg) = call.args.get(1) {
            let (_, clean_dest) = strip_kw_arg(dest_arg);
            let (tv, _) = eval_expr_taint(clean_dest, vars, ctx, 0);
            if tv.is_tainted() {
                return Some(("CWE-22", tv));
            }
        }
        if recv_s == "Files" && nm == "copy" {
            if let Some(src_arg) = call.args.first() {
                let (_, clean_src) = strip_kw_arg(src_arg);
                let src_base = clean_src.trim().trim_start_matches('$');
                let src_ty = ctx
                    .caller_fn
                    .local_var_types
                    .get(src_base)
                    .or_else(|| ctx.caller_file.field_types.get(src_base))
                    .map(|s| s.as_str())
                    .unwrap_or("");
                let is_stream = clean_src.contains("getInputStream")
                    || clean_src.contains("InputStream")
                    || src_ty.contains("InputStream")
                    || src_ty.contains("MultipartFile");
                if !is_stream {
                    let (tv, _) = eval_expr_taint(clean_src, vars, ctx, 0);
                    if tv.is_tainted() {
                        return Some(("CWE-22", tv));
                    }
                }
            }
        }
    }

    // CWE-502 Insecure Deserialization
    let java_safe_deser = lang == InterprocLang::Java
        && (recv_s.contains("SafeConstructor")
            || prepared_vars.contains(&format!("__safe_deser__:{recv_s}")));
    let is_deser = !java_safe_deser
        && ((recv_s == "pickle" && matches!(nm, "loads" | "load"))
            || (recv_s == "yaml"
                && nm == "load"
                && !call.args.iter().any(|a| a.contains("SafeLoader")))
            || (lang == InterprocLang::Php && recv_s.is_empty() && nm == "unserialize")
            || (lang == InterprocLang::CSharp && nm == "Deserialize")
            || (lang == InterprocLang::Java
                && (matches!(nm, "readObject" | "readUnshared" | "fromXML")
                    || ((recv_low == "yaml"
                        || recv_low.starts_with("new yaml(")
                        || recv_low.starts_with("new org.yaml.snakeyaml.yaml(")
                        || ctx
                            .caller_fn
                            .local_var_types
                            .get(recv_s)
                            .or_else(|| ctx.caller_file.field_types.get(recv_s))
                            .is_some_and(|ty| ty.ends_with("Yaml")))
                        && matches!(nm, "load" | "loadAll")))));
    if is_deser {
        let d_arg_opt = call.args.first().map(|s| s.as_str()).or_else(|| {
            if lang == InterprocLang::Java && matches!(nm, "readObject" | "readUnshared") && !recv_s.is_empty() {
                Some(recv_s)
            } else {
                None
            }
        });
        if let Some(d_arg) = d_arg_opt {
            let (tv, _) = eval_expr_taint(d_arg, vars, ctx, 0);
            if tv.is_tainted() {
                return Some(("CWE-502", tv));
            }
        }
    }

    // CWE-611 Java XML External Entity (XXE) — strict XML parser receiver & hardening suppression
    let recv_ty_opt = ctx
        .caller_fn
        .local_var_types
        .get(recv_s)
        .or_else(|| ctx.caller_file.field_types.get(recv_s))
        .map(|s| s.as_str());
    let is_xml_recv = matches!(
        recv_ty_opt,
        Some(
            "DocumentBuilder"
                | "SAXParser"
                | "XMLReader"
                | "XMLInputFactory"
                | "SAXReader"
                | "SAXBuilder"
                | "DocumentBuilderFactory"
                | "SAXParserFactory"
        )
    ) || (!recv_low.contains("json")
        && !recv_low.contains("jwt")
        && !recv_low.contains("csv")
        && !recv_low.contains("date")
        && !recv_low.contains("query")
        && !recv_low.contains("uri")
        && !recv_low.contains("url")
        && !recv_low.contains("html")
        && !recv_low.contains("cli")
        && !recv_low.contains("sql")
        && (recv_low.contains("xml")
            || matches!(
                recv_low.as_str(),
                "db"
                    | "docbuilder"
                    | "documentbuilder"
                    | "sp"
                    | "saxparser"
                    | "xif"
                    | "saxreader"
                    | "saxbuilder"
            )));
    if lang == InterprocLang::Java
        && is_xml_recv
        && !prepared_vars.contains(&format!("__hardened_xml__:{recv_s}"))
        && (matches!(nm, "parse" | "createXMLStreamReader" | "createXMLEventReader")
            || (nm == "read" && (recv_low.contains("saxreader") || recv_ty_opt == Some("SAXReader")))
            || (nm == "build" && (recv_low.contains("saxbuilder") || recv_ty_opt == Some("SAXBuilder"))))
    {
        if let Some(x_arg) = call.args.first() {
            let (_, clean_x) = strip_kw_arg(x_arg);
            let (tv, _) = eval_expr_taint(clean_x, vars, ctx, 0);
            if tv.is_tainted() {
                return Some(("CWE-611", tv));
            }
        }
    }

    // CWE-917 Java Expression Language (SpEL / OGNL / Jakarta EL / Bean Validation)
    if lang == InterprocLang::Java
        && !((nm == "parseExpression") && prepared_vars.contains("__fn_simple_eval_ctx__"))
        && (((recv_low.contains("spel") || recv_low.contains("expressionparser"))
            && nm == "parseExpression")
            || ((recv_s == "Ognl" || recv_low.contains("ognl"))
                && matches!(nm, "getValue" | "setValue" | "parseExpression"))
            || (recv_low.contains("valuestack") && matches!(nm, "findValue" | "findString"))
            || nm == "buildConstraintViolationWithTemplate"
            || (recv_low.contains("elprocessor") && matches!(nm, "eval" | "getValue"))
            || (matches!(nm, "createValueExpression" | "createMethodExpression")
                && call.args.len() >= 3))
    {
        let el_idx = if matches!(nm, "createValueExpression" | "createMethodExpression")
            && call.args.len() >= 3
        {
            1
        } else {
            0
        };
        if let Some(e_arg) = call.args.get(el_idx) {
            let (_, clean_e) = strip_kw_arg(e_arg);
            let (tv, _) = eval_expr_taint(clean_e, vars, ctx, 0);
            if tv.is_tainted() && !tv.is_sanitized_for("CWE-917") {
                return Some(("CWE-917", tv));
            }
        }
    }

    // CWE-94 Java Dynamic Script / Code Evaluation (JSR-223 / Groovy / MVEL)
    if lang == InterprocLang::Java
        && (((recv_low.contains("script") || recv_low.contains("engine") || recv_low.contains("groovy"))
            && matches!(nm, "eval" | "evaluate"))
            || (recv_s == "MVEL" && matches!(nm, "eval" | "executeExpression" | "compileExpression")))
    {
        if let Some(c_arg) = call.args.first() {
            let (_, clean_c) = strip_kw_arg(c_arg);
            let (tv, _) = eval_expr_taint(clean_c, vars, ctx, 0);
            if tv.is_tainted() {
                return Some(("CWE-94", tv));
            }
        }
    }

    // CWE-79 Java Reflected XSS via Servlet / PrintWriter
    if lang == InterprocLang::Java
        && matches!(nm, "write" | "print" | "println" | "printf")
        && (recv_low.contains("getwriter") || matches!(recv_low.as_str(), "out" | "writer" | "pw"))
    {
        for w_arg in call.args.iter().take(2) {
            let (_, clean_w) = strip_kw_arg(w_arg);
            let (tv, _) = eval_expr_taint(clean_w, vars, ctx, 0);
            if tv.is_tainted() && !tv.is_sanitized_for("CWE-79") {
                return Some(("CWE-79", tv));
            }
        }
    }

    // CWE-1336 Multi-Language Server-Side Template Rendering
    let is_ssti_sink = match lang {
        InterprocLang::Python => {
            (recv_s.is_empty() && nm == "render_template_string")
                || (recv_s == "jinja2" && nm == "Template")
                || (!recv_s.is_empty() && nm == "from_string")
        }
        InterprocLang::JsTs => {
            (matches!(recv_low.as_str(), "ejs" | "pug") && matches!(nm, "render" | "compile"))
                || (recv_low == "nunjucks" && nm == "renderString")
                || (recv_low == "handlebars" && nm == "compile")
        }
        InterprocLang::Java => {
            (recv_s.ends_with("SpelExpressionParser") && nm == "parseExpression")
                || (recv_low == "velocity" && nm == "evaluate")
        }
        InterprocLang::Go => {
            nm == "Parse" && (recv_low.contains("template") || recv_low.starts_with("tmpl"))
        }
        InterprocLang::CSharp => {
            (recv_low == "razor" && nm == "Parse")
                || (recv_low.contains("razor") && nm == "RunCompile")
        }
        InterprocLang::Php => false,
    };
    if is_ssti_sink {
        let ssti_idx = if lang == InterprocLang::Java && nm == "evaluate" { 3 } else { 0 };
        if let Some(t_arg) = call.args.get(ssti_idx) {
            let (_, clean_t) = strip_kw_arg(t_arg);
            let (tv, _) = eval_expr_taint(clean_t, vars, ctx, 0);
            if tv.is_tainted() {
                return Some(("CWE-1336", tv));
            }
        }
    }

    // CWE-601 Unvalidated Redirect
    let redirect_arg_idx: Option<usize> = match lang {
        InterprocLang::Python if recv_s.is_empty() && matches!(nm, "redirect" | "HttpResponseRedirect") => Some(0),
        InterprocLang::JsTs if matches!(recv_low.as_str(), "res" | "reply" | "ctx") && nm == "redirect" => {
            if call.args.len() >= 2 && call.args[0].trim().bytes().all(|b| b.is_ascii_digit()) {
                Some(1)
            } else {
                Some(0)
            }
        }
        InterprocLang::Go if recv_s == "http" && nm == "Redirect" => Some(2),
        InterprocLang::Go if matches!(recv_low.as_str(), "c" | "ctx") && nm == "Redirect" && call.args.len() >= 2 => Some(1),
        InterprocLang::Java if matches!(recv_low.as_str(), "response" | "res" | "resp") && nm == "sendRedirect" => Some(0),
        InterprocLang::Php if recv_low.contains("redirect") && nm == "away" => Some(0),
        InterprocLang::CSharp if recv_s.is_empty() && nm == "Redirect" => Some(0),
        _ => None,
    };
    if let Some(r_idx) = redirect_arg_idx {
        if let Some(r_arg) = call.args.get(r_idx) {
            let (_, clean_r) = strip_kw_arg(r_arg);
            if !has_fixed_https_origin_prefix(clean_r) && !has_fixed_relative_path_prefix(clean_r) {
                let (tv, _) = eval_expr_taint(clean_r, vars, ctx, 0);
                if tv.is_tainted() {
                    return Some(("CWE-601", tv));
                }
            }
        }
    }
    None
}

fn has_fixed_relative_path_prefix(u_expr: &str) -> bool {
    let mut t = u_expr.trim();
    for pfx in ["f\"", "F\"", "f'", "F'", "$@\"", "@$\"", "$\""] {
        if let Some(rest) = t.strip_prefix(pfx) {
            if let Some(after_slash) = rest.strip_prefix('/') {
                return !after_slash.starts_with('/') && !after_slash.starts_with('\\');
            }
            return false;
        }
    }
    for pfx in ["\"/", "'/", "`/"] {
        if let Some(after_slash) = t.strip_prefix(pfx) {
            return !after_slash.starts_with('/') && !after_slash.starts_with('\\');
        }
    }
    let _ = &mut t;
    false
}

fn has_fixed_https_origin_prefix(u_expr: &str) -> bool {
    let t = u_expr.trim();
    for pfx in ["\"https://", "'https://", "\"http://", "'http://"] {
        if let Some(rest) = t.strip_prefix(pfx) {
            if let Some(slash_idx) = rest.find('/') {
                let host_seg = sub_to(rest, slash_idx);
                if !host_seg.is_empty()
                    && !host_seg.contains('{')
                    && !host_seg.contains('$')
                    && !host_seg.contains('"')
                    && !host_seg.contains('\'')
                {
                    return true;
                }
            }
        }
    }
    false
}

fn check_dom_xss_stmt(expr: &str, vars: &HashMap<String, TaintVal>, ctx: &EvalCtx<'_>) -> Option<TaintVal> {
    for prop in [".innerHTML", ".outerHTML"] {
        if let Some(pos) = expr.find(prop) {
            let tail = sub_from(expr, pos + prop.len()).trim_start();
            if let Some(rhs) = tail.strip_prefix('=').or_else(|| tail.strip_prefix("+=")) {
                if !rhs.starts_with('=') {
                    let (tv, _) = eval_expr_taint(rhs, vars, ctx, 0);
                    if tv.is_tainted() {
                        return Some(tv);
                    }
                }
            }
        }
    }
    if let Some(pos) = expr.find("dangerouslySetInnerHTML") {
        let tail = sub_from(expr, pos + 23);
        let (tv, _) = eval_expr_taint(tail, vars, ctx, 0);
        if tv.is_tainted() {
            return Some(tv);
        }
    }
    None
}

fn init_fn_vars(summary: &FnSummary) -> HashMap<String, TaintVal> {
    let mut vars = HashMap::new();
    for (idx, pname) in summary.param_names.iter().enumerate() {
        if idx >= 30 {
            break;
        }
        let has_http = summary.is_route_entrypoint && (summary.tainted_params & (1u32 << idx)) != 0;
        let tv = TaintVal {
            param_bits: 1u32 << idx,
            has_http_source: has_http,
            origin_file: summary.file_idx,
            origin_line: summary.decl_line,
            local_assign_line: summary.decl_line,
            sanitized_cwes: 0,
        };
        vars.insert(pname.clone(), tv);
    }
    let base_idx = summary.param_names.len();
    for (sf_i, sf) in summary.self_field_reads.iter().enumerate() {
        let slot = base_idx + sf_i;
        if slot >= 30 {
            break;
        }
        let tv = TaintVal {
            param_bits: 1u32 << slot,
            has_http_source: false,
            origin_file: summary.file_idx,
            origin_line: summary.decl_line,
            local_assign_line: summary.decl_line,
            sanitized_cwes: 0,
        };
        vars.insert(format!("self.{sf}"), tv);
        vars.insert(format!("this.{sf}"), tv);
    }
    vars
}

fn eval_call_return_field_map(
    rhs: &str,
    vars: &HashMap<String, TaintVal>,
    ctx: &EvalCtx<'_>,
) -> Option<HashMap<String, TaintVal>> {
    let mut s = rhs.trim().trim_end_matches(';').trim();
    if let Some(rest) = s.strip_prefix("await ") {
        s = rest.trim();
    }
    let po = s.find('(')?;
    let chain = sub_to(s, po).trim();
    let after_o = sub_from(s, po + 1);
    let pc = find_matching_paren(after_o)?;
    if !sub_from(after_o, pc + 1).trim().is_empty() {
        return None;
    }
    let (recv_opt, fn_nm) = split_callee_chain(chain);
    if is_builtin_sanitizer_call(recv_opt.as_deref(), &fn_nm) {
        return None;
    }
    let callees = resolve_callees(
        ctx.caller_file,
        ctx.caller_fn,
        recv_opt.as_deref(),
        &fn_nm,
        ctx.files,
        ctx.fns,
        ctx.fns_by_name,
    );
    let call_args = split_top_level_commas(sub_to(after_o, pc));
    let mut merged: HashMap<String, TaintVal> = HashMap::new();
    let mut found_any = false;
    for &cid in &callees {
        let cal = &ctx.fns[cid];
        if cal.return_field_bits.is_empty() && cal.return_field_http.is_empty() {
            continue;
        }
        found_any = true;
        for (fk, &(of_i, ol_i)) in &cal.return_field_http {
            merged.entry(fk.clone()).or_default().merge(TaintVal {
                param_bits: 0,
                has_http_source: true,
                origin_file: of_i,
                origin_line: ol_i,
                local_assign_line: ctx.cur_line,
                sanitized_cwes: 0,
            });
        }
        let total_slots = (cal.param_names.len() + cal.self_field_reads.len()).min(30);
        for (fk, &fbits) in &cal.return_field_bits {
            let entry = merged.entry(fk.clone()).or_default();
            for slot in 0..total_slots {
                if (fbits & (1u32 << slot)) != 0 {
                    let at = eval_callee_arg_and_self_taint(cal, recv_opt.as_deref(), &call_args, slot, vars, ctx, 0);
                    entry.merge(at);
                }
            }
        }
    }
    if found_any { Some(merged) } else { None }
}

fn apply_stmt_call_side_effects(
    expr_ref: &str,
    vars: &mut HashMap<String, TaintVal>,
    ctx: &EvalCtx<'_>,
) {
    let snap_vars = vars.clone();
    for call in extract_calls_outer_and_inner(expr_ref) {
        let Some(ref raw_rv) = call.recv else {
            continue;
        };
        let callees = resolve_callees(
            ctx.caller_file,
            ctx.caller_fn,
            Some(raw_rv.as_str()),
            &call.name,
            ctx.files,
            ctx.fns,
            ctx.fns_by_name,
        );
        if callees.is_empty() {
            if call.args.len() == 1 {
                let setter_prop = call
                    .name
                    .strip_prefix("set")
                    .or_else(|| call.name.strip_prefix("with"))
                    .filter(|r| {
                        !r.is_empty()
                            && r.as_bytes()[0].is_ascii_uppercase()
                            && *r != "Property"
                    });
                if let Some(prop_raw) = setter_prop {
                    let recv_base = normalize_recv_base_key(raw_rv);
                    let prop_low = prop_raw.to_ascii_lowercase();
                    let (_, clean_a) = strip_kw_arg(&call.args[0]);
                    let (mut atv, _) = eval_expr_taint(clean_a, &snap_vars, ctx, 0);
                    atv.local_assign_line = ctx.cur_line;
                    vars.insert(format!("{recv_base}.bean_{prop_low}"), atv);
                }
            }
            continue;
        }
        let recv_base = normalize_recv_base_key(raw_rv);
        let arg_refs: Vec<&str> = call.args.iter().map(|s| s.as_str()).collect();
        for cid in callees {
            let cal = &ctx.fns[cid];
            let total_slots = (cal.param_names.len() + cal.self_field_reads.len()).min(30);
            for (sf, wbits) in &cal.self_field_param_writes {
                let mut acc = TaintVal::default();
                for slot in 0..total_slots {
                    if (*wbits & (1u32 << slot)) != 0 {
                        let at = eval_callee_arg_and_self_taint(cal, Some(raw_rv.as_str()), &arg_refs, slot, &snap_vars, ctx, 0);
                        acc.merge(at);
                    }
                }
                    acc.local_assign_line = ctx.cur_line;
                vars.insert(format!("{recv_base}.{sf}"), acc);
            }
            for (sf, of_i, ol_i) in &cal.self_field_http_writes {
                vars.entry(format!("{recv_base}.{sf}")).or_default().merge(TaintVal {
                    param_bits: 0,
                    has_http_source: true,
                    origin_file: *of_i,
                    origin_line: *ol_i,
                    local_assign_line: ctx.cur_line,
                    sanitized_cwes: 0,
                });
            }
        }
    }
}

fn apply_stmt_assignment(
    lhs_vars: &[String],
    is_destruct: bool,
    rhs: &str,
    vars: &mut HashMap<String, TaintVal>,
    ctx: &EvalCtx<'_>,
) {
    let obj_fields = parse_object_literal_fields(rhs);
    if !obj_fields.is_empty() {
        let snap = vars.clone();
        let mut evaluated: HashMap<String, TaintVal> = HashMap::new();
        for (fk, fv) in obj_fields {
            let (ftv, _) = eval_expr_taint(&fv, &snap, ctx, 0);
            evaluated.insert(fk, ftv);
        }
        if is_destruct {
            for lv in lhs_vars {
                let mut tv = evaluated.get(lv.trim_start_matches('$')).copied().unwrap_or_default();
                tv.local_assign_line = ctx.cur_line;
                vars.insert(lv.clone(), tv);
            }
            return;
        }
        if lhs_vars.len() == 1 {
            let base = lhs_vars[0].trim_start_matches('$').to_string();
            let pfx = format!("{base}.");
            vars.retain(|k, _| k != &base && !k.starts_with(&pfx));
            for (fk, mut ftv) in evaluated {
                ftv.local_assign_line = ctx.cur_line;
                vars.insert(format!("{base}.{fk}"), ftv);
            }
            return;
        }
    }
    if let Some(fmap) = eval_call_return_field_map(rhs, vars, ctx) {
        if is_destruct {
            for lv in lhs_vars {
                let mut tv = fmap.get(lv.trim_start_matches('$')).copied().unwrap_or_default();
                tv.local_assign_line = ctx.cur_line;
                vars.insert(lv.clone(), tv);
            }
            return;
        }
        if lhs_vars.len() == 1 {
            let base = lhs_vars[0].trim_start_matches('$').to_string();
            let pfx = format!("{base}.");
            vars.retain(|k, _| k != &base && !k.starts_with(&pfx));
            for (fk, mut ftv) in fmap {
                ftv.local_assign_line = ctx.cur_line;
                vars.insert(format!("{base}.{fk}"), ftv);
            }
            return;
        }
    }
    let rhs_trim = rhs.trim().trim_end_matches(';').trim();
    if let Some(after_new) = rhs_trim.strip_prefix("new ") {
        if let Some(po) = after_new.find('(') {
            let ctor_raw = sub_to(after_new, po).split('<').next().unwrap_or("").trim();
            let ctor_short = ctor_raw.rsplit(['.', '\\', ':']).next().unwrap_or(ctor_raw).trim();
            let after_o = sub_from(after_new, po + 1);
            if !ctor_short.is_empty() && lhs_vars.len() == 1 {
                if let Some(pc) = find_matching_paren(after_o) {
                    if !sub_from(after_o, pc + 1).trim().is_empty() {
                        let (mut tv, _) = eval_expr_taint(rhs, vars, ctx, 0);
                        tv.local_assign_line = ctx.cur_line;
                        for lv in lhs_vars {
                            vars.insert(lv.clone(), tv);
                            if let Some(sub) =
                                lv.strip_prefix("this.").or_else(|| lv.strip_prefix("self."))
                            {
                                vars.insert(format!("self.{sub}"), tv);
                                vars.insert(format!("this.{sub}"), tv);
                            } else if !lv.contains('.') {
                                let pfx = format!("{}.", lv.trim_start_matches('$'));
                                vars.retain(|k, _| !k.starts_with(&pfx));
                            }
                        }
                        return;
                    }
                    let callees = resolve_callees(
                        ctx.caller_file,
                        ctx.caller_fn,
                        None,
                        ctor_short,
                        ctx.files,
                        ctx.fns,
                        ctx.fns_by_name,
                    );
                    if !callees.is_empty() {
                        let base = normalize_recv_base_key(&lhs_vars[0]);
                        let call_args = split_top_level_commas(sub_to(after_o, pc));
                        let arity_matched: Vec<usize> = callees
                            .iter()
                            .copied()
                            .filter(|&cid| {
                                ctx.fns[cid]
                                    .param_names
                                    .iter()
                                    .filter(|n| !n.starts_with("__pf__"))
                                    .count()
                                    == call_args.len()
                            })
                            .collect();
                        let eff_callees = if !arity_matched.is_empty() {
                            arity_matched
                        } else {
                            callees
                        };
                        let any_field_ctor = eff_callees.iter().any(|&cid| {
                            let c = &ctx.fns[cid];
                            !c.self_field_param_writes.is_empty()
                                || !c.self_field_http_writes.is_empty()
                        });
                        if any_field_ctor {
                            let snap = vars.clone();
                            let pfx = format!("{base}.");
                            vars.retain(|k, _| k != &base && !k.starts_with(&pfx));
                            for cid in eff_callees {
                                let cal = &ctx.fns[cid];
                                if cal.self_field_param_writes.is_empty()
                                    && cal.self_field_http_writes.is_empty()
                                {
                                    continue;
                                }
                                let total_slots =
                                    (cal.param_names.len() + cal.self_field_reads.len()).min(30);
                                for (sf, wbits) in &cal.self_field_param_writes {
                                    let mut acc = TaintVal::default();
                                    for slot in 0..total_slots {
                                        if (*wbits & (1u32 << slot)) != 0 {
                                            let at = eval_callee_arg_and_self_taint(
                                                cal,
                                                None,
                                                &call_args,
                                                slot,
                                                &snap,
                                                ctx,
                                                0,
                                            );
                                            acc.merge(at);
                                        }
                                    }
                                    acc.local_assign_line = ctx.cur_line;
                                    vars.entry(format!("{base}.{sf}")).or_default().merge(acc);
                                }
                                for (sf, of_i, ol_i) in &cal.self_field_http_writes {
                                    vars.entry(format!("{base}.{sf}")).or_default().merge(
                                        TaintVal {
                                            param_bits: 0,
                                            has_http_source: true,
                                            origin_file: *of_i,
                                            origin_line: *ol_i,
                                            local_assign_line: ctx.cur_line,
                                            sanitized_cwes: 0,
                                        },
                                    );
                                }
                            }
                            return;
                        }
                    }
                }
            }
        }
    }
    let (mut tv, _) = eval_expr_taint(rhs, vars, ctx, 0);
    tv.local_assign_line = ctx.cur_line;
    for lv in lhs_vars {
        vars.insert(lv.clone(), tv);
        if let Some(sub) = lv.strip_prefix("this.").or_else(|| lv.strip_prefix("self.")) {
            vars.insert(format!("self.{sub}"), tv);
            vars.insert(format!("this.{sub}"), tv);
        } else if !lv.contains('.') {
            let pfx = format!("{}.", lv.trim_start_matches('$'));
            vars.retain(|k, _| !k.starts_with(&pfx));
        }
    }
}

struct ComputedReturnSummary {
    is_sanitizer: bool,
    ret_sanitized_cwes: u16,
    ret_bits: u32,
    ret_http: bool,
    ret_origin: (usize, usize),
    ret_field_bits: HashMap<String, u32>,
    ret_field_http: HashMap<String, (usize, usize)>,
    self_param_writes: Vec<(String, u32)>,
    self_http_writes: Vec<(String, usize, usize)>,
}

fn recompute_return_summary(
    fn_id: usize,
    files: &[FileUnit],
    fns: &[FnSummary],
    fns_by_name: &HashMap<String, Vec<usize>>,
) -> ComputedReturnSummary {
    let summary = &fns[fn_id];
    let file = &files[summary.file_idx];
    let mut vars = init_fn_vars(summary);
    let mut ret_bits = 0u32;
    let mut ret_http = false;
    let mut ret_origin = (summary.file_idx, summary.decl_line);
    let mut ret_field_bits: HashMap<String, u32> = HashMap::new();
    let mut ret_field_http: HashMap<String, (usize, usize)> = HashMap::new();
    let mut ret_count = 0usize;
    let mut all_returns_sanitized = true;
    let mut ret_san_cwes: Option<u16> = None;
    let mut wrote_self_fields: HashSet<String> = HashSet::new();

    for stmt in &summary.stmts {
        let stmt_ln = match stmt {
            IrStmt::Assign { line, .. }
            | IrStmt::Return { line, .. }
            | IrStmt::Expr { line, .. } => *line,
        };
        if !file.dominator_kills.is_empty() {
            vars.retain(|v_nm, tv| {
                !is_var_killed_by_dominator_guard(
                    &file.dominator_kills,
                    v_nm,
                    stmt_ln,
                    tv.local_assign_line,
                )
            });
        }
        match stmt {
            IrStmt::Assign { line, lhs_vars, is_destruct, rhs } => {
                let ctx = EvalCtx {
                    caller_file: file,
                    caller_fn: summary,
                    files,
                    fns,
                    fns_by_name,
                    cur_line: *line,
                };
                apply_stmt_call_side_effects(rhs, &mut vars, &ctx);
                for lv in lhs_vars {
                    if let Some(sub) = lv.strip_prefix("this.").or_else(|| lv.strip_prefix("self.")) {
                        wrote_self_fields.insert(sub.to_string());
                    }
                }
                apply_stmt_assignment(lhs_vars, *is_destruct, rhs, &mut vars, &ctx);
            }
            IrStmt::Return { line, expr } => {
                ret_count += 1;
                let ctx = EvalCtx {
                    caller_file: file,
                    caller_fn: summary,
                    files,
                    fns,
                    fns_by_name,
                    cur_line: *line,
                };
                apply_stmt_call_side_effects(expr, &mut vars, &ctx);
                let obj_fields = parse_object_literal_fields(expr);
                if !obj_fields.is_empty() {
                    all_returns_sanitized = false;
                    for (fk, fv) in obj_fields {
                        let (ftv, _) = eval_expr_taint(&fv, &vars, &ctx, 0);
                        if ftv.param_bits != 0 {
                            *ret_field_bits.entry(fk.clone()).or_insert(0) |= ftv.param_bits;
                        } else {
                            ret_field_bits.entry(fk.clone()).or_insert(0);
                        }
                        if ftv.has_http_source {
                            ret_field_http.entry(fk).or_insert((ftv.origin_file, ftv.origin_line));
                        }
                    }
                } else {
                    let (tv, pure_san) = eval_expr_taint(expr, &vars, &ctx, 0);
                    if !pure_san {
                        all_returns_sanitized = false;
                    }
                    if tv.is_tainted() {
                        ret_san_cwes = Some(match ret_san_cwes {
                            Some(prev) => prev & tv.sanitized_cwes,
                            None => tv.sanitized_cwes,
                        });
                    }
                    ret_bits |= tv.param_bits;
                    if tv.has_http_source && !ret_http {
                        ret_http = true;
                        ret_origin = (tv.origin_file, tv.origin_line);
                    }
                }
            }
            IrStmt::Expr { line, expr } => {
                let ctx = EvalCtx {
                    caller_file: file,
                    caller_fn: summary,
                    files,
                    fns,
                    fns_by_name,
                    cur_line: *line,
                };
                apply_stmt_call_side_effects(expr, &mut vars, &ctx);
            }
        }
    }
    let mut self_param_writes: Vec<(String, u32)> = Vec::new();
    let mut self_http_writes: Vec<(String, usize, usize)> = Vec::new();
    let mut sorted_sf: Vec<String> = wrote_self_fields.into_iter().collect();
    sorted_sf.sort();
    for sf in &sorted_sf {
        if let Some(&tv) = vars.get(&format!("self.{sf}")) {
            if tv.param_bits != 0 {
                self_param_writes.push((sf.clone(), tv.param_bits));
            }
            if tv.has_http_source {
                self_http_writes.push((sf.clone(), tv.origin_file, tv.origin_line));
            }
        }
    }
    if ret_count == 0
        && summary.class_name.as_deref() == Some(summary.fn_name.as_str())
        && (!sorted_sf.is_empty() || !self_param_writes.is_empty() || !self_http_writes.is_empty())
    {
        for sf in &sorted_sf {
            ret_field_bits.entry(sf.clone()).or_insert(0);
        }
        for (sf, pbits) in &self_param_writes {
            *ret_field_bits.entry(sf.clone()).or_insert(0) |= *pbits;
            ret_bits |= *pbits;
        }
        for (sf, of_i, ol_i) in &self_http_writes {
            ret_field_http.entry(sf.clone()).or_insert((*of_i, *ol_i));
            if !ret_http {
                ret_http = true;
                ret_origin = (*of_i, *ol_i);
            }
        }
    }
    let is_san = ret_count > 0
        && all_returns_sanitized
        && ret_bits == 0
        && !ret_http
        && ret_field_bits.is_empty()
        && ret_field_http.is_empty();
    let ret_sanitized_cwes = match ret_san_cwes {
        Some(m) => m,
        None => 0,
    };
    ComputedReturnSummary {
        is_sanitizer: is_san,
        ret_sanitized_cwes,
        ret_bits,
        ret_http,
        ret_origin,
        ret_field_bits,
        ret_field_http,
        self_param_writes,
        self_http_writes,
    }
}

struct EmittedCrossFinding {
    sink_file: String,
    sink_line: usize,
    entry_file: String,
    entry_line: usize,
    hop_count: usize,
    call_chain: String,
    cwe: &'static str,
}

pub fn analyze_cross_file_sast_json(raw_json: &str) -> String {
    let Some((root, _)) = parse_j_val(raw_json.as_bytes(), 0, 0) else {
        return "[]".to_string();
    };
    let arr_opt = match &root {
        JsonVal::Arr(a) => Some(a.as_slice()),
        JsonVal::Obj(_) => root.get("files").and_then(|v| v.as_arr()),
        _ => None,
    };
    let Some(items) = arr_opt else {
        return "[]".to_string();
    };

    let mut files: Vec<FileUnit> = Vec::new();
    let mut fns: Vec<FnSummary> = Vec::new();
    let mut next_fn_id = 0usize;

    for item in items {
        let Some(raw_p) = item.get("path").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(raw_c) = item.get("content").and_then(|v| v.as_str()) else {
            continue;
        };
        if raw_c.is_empty() {
            continue;
        }
        let norm_p = normalize_rel_path(raw_p);
        if is_skipped_vendor_or_test(&norm_p) {
            continue;
        }
        let Some(lang) = InterprocLang::from_path(&norm_p) else {
            continue;
        };
        let cfg_sum = analyze_file_ast_cfg_ssa_with_path(raw_c, lang.lexer_lang(), &norm_p);
        let clean_src = cfg_sum.normalized_source;
        let ts_fn_summaries = cfg_sum.functions;
        let (pkg_or_ns, classes, sym_imports, wildcards, mut field_types, imports_cp) =
            parse_imports_and_headers(&clean_src, &norm_p, lang);
        let file_idx = files.len();
        let mut extracted_fns = extract_functions_for_file(
            file_idx,
            &clean_src,
            lang,
            &mut field_types,
            &mut next_fn_id,
        );
        for ef in &mut extracted_fns {
            if let Some(ts_f) = ts_fn_summaries.iter().find(|tf| tf.fn_name == ef.fn_name) {
                if ts_f.returns_taint_source {
                    ef.returns_http_source = true;
                }
                if !ef.param_names.is_empty() && ef.param_names.len() <= 30 {
                    let all_mask = (1u32 << ef.param_names.len()) - 1;
                    if (ts_f.sanitized_param_mask & all_mask) == all_mask && all_mask != 0 {
                        ef.is_sanitizer = true;
                    }
                }
            }
        }
        let mod_keys = build_file_module_keys(&norm_p, lang, &pkg_or_ns, &classes);
        let dir_path = norm_p
            .rsplit_once('/')
            .map(|(d, _)| d.to_string())
            .unwrap_or_default();
        files.push(FileUnit {
            file_idx,
            rel_path: norm_p,
            dir_path,
            lang,
            pkg_or_ns,
            module_keys: mod_keys,
            symbol_imports: sym_imports,
            wildcard_imports: wildcards,
            field_types,
            imports_child_process: imports_cp,
            dominator_kills: cfg_sum.dominator_kills,
        });
        fns.extend(extracted_fns);
    }

    if files.len() < 2 || fns.is_empty() {
        return "[]".to_string();
    }

    apply_workspace_manifest_module_keys(items, &mut files);
    propagate_barrel_reexports(&mut files);

    let mut fns_by_name: HashMap<String, Vec<usize>> = HashMap::new();
    for f in &fns {
        let _ = &files[f.file_idx].dir_path;
        fns_by_name.entry(f.fn_name.clone()).or_default().push(f.fn_id);
    }

    // Build inter-procedural call graph and compute Tarjan SCCs in reverse topological order
    let mut call_adj: Vec<Vec<usize>> = vec![Vec::new(); fns.len()];
    for caller_fid in 0..fns.len() {
        let caller_fn = &fns[caller_fid];
        let caller_file = &files[caller_fn.file_idx];
        for stmt in &caller_fn.stmts {
            let expr_ref = match stmt {
                IrStmt::Assign { rhs, .. } => rhs.as_str(),
                IrStmt::Return { expr, .. } => expr.as_str(),
                IrStmt::Expr { expr, .. } => expr.as_str(),
            };
            for call in extract_calls_outer_and_inner(expr_ref) {
                for cid in resolve_callees(
                    caller_file,
                    caller_fn,
                    call.recv.as_deref(),
                    &call.name,
                    &files,
                    &fns,
                    &fns_by_name,
                ) {
                    if !call_adj[caller_fid].contains(&cid) {
                        call_adj[caller_fid].push(cid);
                    }
                }
            }
        }
    }
    let tarjan_sccs = compute_tarjan_sccs(fns.len(), &call_adj);

    // Pass 2A: Tarjan SCC Reverse-Topological Return-Summary, Field-State & Sanitizer Fixpoint
    for comp in &tarjan_sccs {
        let max_scc_rounds = comp.len().clamp(1, MAX_TAINT_SCC_HOPS);
        for _ in 0..max_scc_rounds {
            let mut changed = false;
            for &fid in comp {
                let upd = recompute_return_summary(fid, &files, &fns, &fns_by_name);
                let target = &mut fns[fid];
                if target.is_sanitizer != upd.is_sanitizer
                    || target.return_sanitized_cwes != upd.ret_sanitized_cwes
                    || target.param_to_return_bits != upd.ret_bits
                    || target.returns_http_source != upd.ret_http
                    || target.return_field_bits != upd.ret_field_bits
                    || target.return_field_http != upd.ret_field_http
                    || target.self_field_param_writes != upd.self_param_writes
                    || target.self_field_http_writes != upd.self_http_writes
                {
                    target.is_sanitizer = upd.is_sanitizer;
                    target.return_sanitized_cwes = upd.ret_sanitized_cwes;
                    target.param_to_return_bits = upd.ret_bits;
                    target.returns_http_source = upd.ret_http;
                    target.return_origin = upd.ret_origin;
                    target.return_field_bits = upd.ret_field_bits;
                    target.return_field_http = upd.ret_field_http;
                    target.self_field_param_writes = upd.self_param_writes;
                    target.self_field_http_writes = upd.self_http_writes;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
    }

    // Pass 2B: Intra-function 0-hop ParamSinks + Cross-File Return-Source Sinks
    let mut best_findings: HashMap<(String, usize, &'static str), EmittedCrossFinding> = HashMap::new();

    for fid in 0..fns.len() {
        let summary = fns[fid].clone();
        let file = &files[summary.file_idx];
        let mut vars = init_fn_vars(&summary);
        let mut prepared_vars: HashSet<String> = HashSet::new();
        let mut safe_ctor_vars: HashSet<String> = HashSet::new();
        if file.lang == InterprocLang::Java {
            let mut saw_simple = false;
            let mut saw_std = false;
            for st_s in &summary.stmts {
                let ex_s = match st_s {
                    IrStmt::Assign { rhs, .. } => rhs.as_str(),
                    IrStmt::Return { expr, .. } | IrStmt::Expr { expr, .. } => expr.as_str(),
                };
                if ex_s.contains("SimpleEvaluationContext") {
                    saw_simple = true;
                }
                if ex_s.contains("StandardEvaluationContext") {
                    saw_std = true;
                }
            }
            if saw_simple && !saw_std {
                prepared_vars.insert("__fn_simple_eval_ctx__".to_string());
            }
        }
        let mut zero_hop_sinks: Vec<ParamSink> = Vec::new();

        for stmt in &summary.stmts {
            let (line, expr_ref, lhs_opt, is_destr) = match stmt {
                IrStmt::Assign { line, lhs_vars, is_destruct, rhs } => (*line, rhs.as_str(), Some(lhs_vars), *is_destruct),
                IrStmt::Return { line, expr } => (*line, expr.as_str(), None, false),
                IrStmt::Expr { line, expr } => (*line, expr.as_str(), None, false),
            };
            if file.lang == InterprocLang::Java {
                if let Some(lhs_vs) = lhs_opt {
                    let rt = expr_ref.trim();
                    for lv in lhs_vs {
                        let cl = lv.trim_start_matches('$');
                        if rt.contains("new SafeConstructor") || rt.contains("SafeConstructor(") {
                            safe_ctor_vars.insert(cl.to_string());
                        }
                        if (rt.starts_with("new Yaml(")
                            || rt.starts_with("new org.yaml.snakeyaml.Yaml("))
                            && (rt.contains("SafeConstructor")
                                || safe_ctor_vars.iter().any(|sc| rt.contains(sc.as_str())))
                        {
                            prepared_vars.insert(format!("__safe_deser__:{cl}"));
                        }
                        if rt.contains(".newDocumentBuilder(")
                            || rt.contains(".newSAXParser(")
                            || rt.contains(".getXMLReader(")
                        {
                            let rf = rt.split('.').next().unwrap_or("").trim();
                            if prepared_vars.contains(&format!("__hardened_xml__:{rf}")) {
                                prepared_vars.insert(format!("__hardened_xml__:{cl}"));
                            }
                        }
                    }
                }
                for c_pre in extract_calls_outer_and_inner(expr_ref) {
                    if let Some(ref rv_p) = c_pre.recv {
                        let r_clean = rv_p.trim();
                        let joined_a = c_pre.args.join(", ");
                        let has_t = joined_a.contains("true") || joined_a.contains("Boolean.TRUE");
                        let has_f = joined_a.contains("false") || joined_a.contains("Boolean.FALSE");
                        let xml_ok = match c_pre.name.as_str() {
                            "setFeature" => {
                                (joined_a.contains("disallow-doctype-decl") && has_t)
                                    || (joined_a.contains("FEATURE_SECURE_PROCESSING") && has_t)
                                    || (joined_a.contains("external-general-entities") && has_f)
                                    || (joined_a.contains("external-parameter-entities") && has_f)
                                    || (joined_a.contains("load-external-dtd") && has_f)
                            }
                            "setProperty" | "setAttribute" => {
                                (joined_a.contains("SUPPORT_DTD") && has_f)
                                    || (joined_a.contains("IS_SUPPORTING_EXTERNAL_ENTITIES") && has_f)
                                    || (joined_a.contains("ACCESS_EXTERNAL_DTD")
                                        && joined_a.contains("\"\""))
                            }
                            "setExpandEntities" => has_f,
                            "setEntityResolver" | "setXMLResolver" => true,
                            _ => false,
                        };
                        if xml_ok {
                            prepared_vars.insert(format!("__hardened_xml__:{r_clean}"));
                        }
                        if matches!(
                            c_pre.name.as_str(),
                            "addPermission" | "allowTypes" | "allowTypesByWildcard" | "setupDefaultSecurity"
                        ) && (joined_a.contains("NoTypePermission.NONE")
                            || c_pre.name != "addPermission")
                        {
                            prepared_vars.insert(format!("__safe_deser__:{r_clean}"));
                        }
                    }
                }
            }
            if !file.dominator_kills.is_empty() {
                vars.retain(|v_nm, tv| {
                    !is_var_killed_by_dominator_guard(
                        &file.dominator_kills,
                        v_nm,
                        line,
                        tv.local_assign_line,
                    )
                });
            }
            let ctx = EvalCtx {
                caller_file: file,
                caller_fn: &summary,
                files: &files,
                fns: &fns,
                fns_by_name: &fns_by_name,
                cur_line: line,
            };

            if let Some(dom_tv) = check_dom_xss_stmt(expr_ref, &vars, &ctx) {
                record_sink_observation(
                    "CWE-79",
                    dom_tv,
                    file.file_idx,
                    line,
                    fid,
                    &summary,
                    &files,
                    &mut zero_hop_sinks,
                    &mut best_findings,
                );
            }

            let cb_vars_opt = augment_stmt_callback_vars(expr_ref, &vars, &ctx);
            let eff_vars = cb_vars_opt.as_ref().unwrap_or(&vars);

            for call in extract_calls_outer_and_inner(expr_ref) {
                if let Some(lhs_vs) = lhs_opt {
                    let nl = call.name.to_ascii_lowercase();
                    if nl == "preparestatement" || (file.lang == InterprocLang::Php && nl == "prepare") {
                        if let Some(a0) = call.args.first() {
                            let (tv0, _) = eval_expr_taint(a0, eff_vars, &ctx, 0);
                            if !tv0.is_tainted() {
                                for lv in lhs_vs {
                                    prepared_vars.insert(lv.clone());
                                }
                            }
                        }
                    }
                }
                let is_in_repo_generic_exec = matches!(
                    call.name.as_str(),
                    "execute" | "query" | "Query" | "Exec"
                ) && !resolve_callees(
                    file,
                    &summary,
                    call.recv.as_deref(),
                    &call.name,
                    &files,
                    &fns,
                    &fns_by_name,
                )
                .is_empty();
                if !is_in_repo_generic_exec {
                    if let Some((cwe, sink_tv)) = classify_sink_call(
                        &call,
                        file.lang,
                        file.imports_child_process,
                        &prepared_vars,
                        eff_vars,
                        &ctx,
                    ) {
                        record_sink_observation(
                            cwe,
                            sink_tv,
                            file.file_idx,
                            line,
                            fid,
                            &summary,
                            &files,
                            &mut zero_hop_sinks,
                            &mut best_findings,
                        );
                    }
                }
            }

            apply_stmt_call_side_effects(expr_ref, &mut vars, &ctx);
            if let Some(lhs_vs) = lhs_opt {
                apply_stmt_assignment(lhs_vs, is_destr, expr_ref, &mut vars, &ctx);
            }
        }
        fns[fid].param_sinks = zero_hop_sinks;
    }

    let scc_eval_order: Vec<usize> = tarjan_sccs.iter().flat_map(|c| c.iter().copied()).collect();

    // Pass 2C: Tarjan SCC Reverse-Topological Multi-Hop Call-Graph & Field-State Sink Propagation
    for _hop_round in 0..MAX_TAINT_SCC_HOPS {
        let snapshot_fns = fns.clone();
        let mut any_new_ps = false;

        for &fid in &scc_eval_order {
            let caller = &snapshot_fns[fid];
            let caller_file = &files[caller.file_idx];
            let mut vars = init_fn_vars(caller);

            for stmt in &caller.stmts {
                let (line, expr_ref, lhs_opt, is_destr) = match stmt {
                    IrStmt::Assign { line, lhs_vars, is_destruct, rhs } => (*line, rhs.as_str(), Some(lhs_vars), *is_destruct),
                    IrStmt::Return { line, expr } => (*line, expr.as_str(), None, false),
                    IrStmt::Expr { line, expr } => (*line, expr.as_str(), None, false),
                };
                if !caller_file.dominator_kills.is_empty() {
                    vars.retain(|v_nm, tv| {
                        !is_var_killed_by_dominator_guard(
                            &caller_file.dominator_kills,
                            v_nm,
                            line,
                            tv.local_assign_line,
                        )
                    });
                }
                let ctx = EvalCtx {
                    caller_file,
                    caller_fn: caller,
                    files: &files,
                    fns: &snapshot_fns,
                    fns_by_name: &fns_by_name,
                    cur_line: line,
                };

                let cb_vars_opt = augment_stmt_callback_vars(expr_ref, &vars, &ctx);
                let eff_vars = cb_vars_opt.as_ref().unwrap_or(&vars);

                for call in extract_calls_outer_and_inner(expr_ref) {
                    if is_builtin_sanitizer_call(call.recv.as_deref(), &call.name) {
                        continue;
                    }
                    let callees = resolve_callees(
                        caller_file,
                        caller,
                        call.recv.as_deref(),
                        &call.name,
                        &files,
                        &snapshot_fns,
                        &fns_by_name,
                    );
                    if callees.is_empty() {
                        continue;
                    }
                    let arg_refs: Vec<&str> = call.args.iter().map(|s| s.as_str()).collect();
                    for cid in callees {
                        let callee = &snapshot_fns[cid];
                        if callee.param_sinks.is_empty() {
                            continue;
                        }
                        let total_slots = (callee.param_names.len() + callee.self_field_reads.len()).min(30);
                        for ps in &callee.param_sinks {
                            if ps.param_idx >= total_slots || ps.visited_fns.contains(&fid) {
                                continue;
                            }
                            let mut matched_arg_clean: Option<&str> = None;
                            if ps.param_idx < callee.param_names.len() {
                                for (a_idx, &raw_a) in arg_refs.iter().enumerate() {
                                    let (bound_idx, clean_a) =
                                        bind_arg_index(a_idx, raw_a, &callee.param_names);
                                    if bound_idx == ps.param_idx {
                                        matched_arg_clean = Some(clean_a);
                                        break;
                                    }
                                }
                            }
                            let arg_tv = if let Some(ref req_prop) = ps.sub_field {
                                if ps.param_idx < callee.param_names.len() {
                                    match matched_arg_clean {
                                        Some(ca) => eval_projected_field_arg_taint(
                                            ca, req_prop, eff_vars, &ctx, 0,
                                        ),
                                        None => TaintVal::default(),
                                    }
                                } else {
                                    eval_callee_arg_and_self_taint(
                                        callee,
                                        call.recv.as_deref(),
                                        &arg_refs,
                                        ps.param_idx,
                                        eff_vars,
                                        &ctx,
                                        0,
                                    )
                                }
                            } else {
                                eval_callee_arg_and_self_taint(
                                    callee,
                                    call.recv.as_deref(),
                                    &arg_refs,
                                    ps.param_idx,
                                    eff_vars,
                                    &ctx,
                                    0,
                                )
                            };
                            if !arg_tv.is_tainted() || arg_tv.is_sanitized_for(ps.cwe) {
                                continue;
                            }
                            let total_hops = ps.hops + 1;
                            if total_hops > MAX_TAINT_SCC_HOPS {
                                continue;
                            }
                            let mut full_steps = Vec::with_capacity(ps.chain_steps.len() + 1);
                            full_steps.push((caller.file_idx, line));
                            full_steps.extend_from_slice(&ps.chain_steps);

                            if arg_tv.has_http_source {
                                let entry_f_idx = caller.file_idx;
                                let entry_ln = line;
                                if entry_f_idx != ps.sink_file_idx {
                                    emit_candidate(
                                        &mut best_findings,
                                        &files,
                                        entry_f_idx,
                                        entry_ln,
                                        ps.sink_file_idx,
                                        ps.sink_line,
                                        total_hops,
                                        &full_steps,
                                        ps.cwe,
                                    );
                                } else if arg_tv.origin_file != ps.sink_file_idx {
                                    let mut orig_steps =
                                        vec![(arg_tv.origin_file, arg_tv.origin_line)];
                                    orig_steps.extend_from_slice(&full_steps);
                                    emit_candidate(
                                        &mut best_findings,
                                        &files,
                                        arg_tv.origin_file,
                                        arg_tv.origin_line,
                                        ps.sink_file_idx,
                                        ps.sink_line,
                                        total_hops,
                                        &orig_steps,
                                        ps.cwe,
                                    );
                                }
                            }

                            if arg_tv.param_bits != 0 && total_hops < MAX_TAINT_SCC_HOPS {
                                for caller_p in 0..30usize {
                                    if (arg_tv.param_bits & (1u32 << caller_p)) == 0 {
                                        continue;
                                    }
                                    let direct_whole_param = ps.sub_field.is_some()
                                        && matched_arg_clean.is_some_and(|ca| {
                                            caller.param_names.get(caller_p).is_some_and(|cpn| {
                                                ca.trim().trim_start_matches('$')
                                                    == cpn.trim_start_matches('$')
                                            })
                                        });
                                    let (eff_cp, eff_sf) = if caller
                                        .param_names
                                        .get(caller_p)
                                        .is_some_and(|n| n.starts_with("__pf__"))
                                    {
                                        if let Some(Some((orig_cp, cp_prop))) =
                                            caller.param_field_bindings.get(caller_p)
                                        {
                                            (*orig_cp, Some(cp_prop.clone()))
                                        } else {
                                            (caller_p, None)
                                        }
                                    } else if direct_whole_param {
                                        (caller_p, ps.sub_field.clone())
                                    } else {
                                        (caller_p, None)
                                    };
                                    let already = fns[fid].param_sinks.iter().any(|ex| {
                                        ex.param_idx == eff_cp
                                            && ex.sub_field == eff_sf
                                            && ex.cwe == ps.cwe
                                            && ex.sink_file_idx == ps.sink_file_idx
                                            && ex.sink_line == ps.sink_line
                                            && ex.hops <= total_hops
                                    });
                                    if !already {
                                        let mut vis = ps.visited_fns.clone();
                                        vis.push(fid);
                                        fns[fid].param_sinks.push(ParamSink {
                                            param_idx: eff_cp,
                                            sub_field: eff_sf,
                                            cwe: ps.cwe,
                                            sink_file_idx: ps.sink_file_idx,
                                            sink_line: ps.sink_line,
                                            hops: total_hops,
                                            chain_steps: full_steps.clone(),
                                            visited_fns: vis,
                                        });
                                        any_new_ps = true;
                                    }
                                }
                            }
                        }
                    }
                }

                apply_stmt_call_side_effects(expr_ref, &mut vars, &ctx);
                if let Some(lhs_vs) = lhs_opt {
                    apply_stmt_assignment(lhs_vs, is_destr, expr_ref, &mut vars, &ctx);
                }
            }
        }
        if !any_new_ps {
            break;
        }
    }

    let mut sorted: Vec<EmittedCrossFinding> = best_findings.into_values().collect();
    sorted.sort_by(|a, b| {
        a.sink_file
            .cmp(&b.sink_file)
            .then_with(|| a.sink_line.cmp(&b.sink_line))
            .then_with(|| a.cwe.cmp(b.cwe))
    });
    serialize_cross_findings(&sorted)
}

#[allow(clippy::too_many_arguments)]
fn record_sink_observation(
    cwe: &'static str,
    sink_tv: TaintVal,
    sink_file_idx: usize,
    sink_line: usize,
    fn_id: usize,
    summary: &FnSummary,
    files: &[FileUnit],
    zero_hop_sinks: &mut Vec<ParamSink>,
    best_findings: &mut HashMap<(String, usize, &'static str), EmittedCrossFinding>,
) {
    if sink_tv.is_sanitized_for(cwe) {
        return;
    }
    if sink_tv.has_http_source && sink_tv.origin_file != sink_file_idx {
        let steps = vec![
            (sink_tv.origin_file, sink_tv.origin_line),
            (sink_file_idx, sink_line),
        ];
        emit_candidate(
            best_findings,
            files,
            sink_tv.origin_file,
            sink_tv.origin_line,
            sink_file_idx,
            sink_line,
            1,
            &steps,
            cwe,
        );
    }
    if sink_tv.param_bits != 0 {
        for p_idx in 0..30usize {
            if (sink_tv.param_bits & (1u32 << p_idx)) == 0 {
                continue;
            }
            let (eff_p, eff_sf) = if summary
                .param_names
                .get(p_idx)
                .is_some_and(|n| n.starts_with("__pf__"))
            {
                if let Some(Some((orig_p, prop))) = summary.param_field_bindings.get(p_idx) {
                    (*orig_p, Some(prop.clone()))
                } else {
                    (p_idx, None)
                }
            } else {
                (p_idx, None)
            };
            let exists = zero_hop_sinks.iter().any(|s| {
                s.param_idx == eff_p
                    && s.sub_field == eff_sf
                    && s.cwe == cwe
                    && s.sink_line == sink_line
            });
            if !exists {
                zero_hop_sinks.push(ParamSink {
                    param_idx: eff_p,
                    sub_field: eff_sf,
                    cwe,
                    sink_file_idx,
                    sink_line,
                    hops: 0,
                    chain_steps: vec![(sink_file_idx, sink_line)],
                    visited_fns: vec![fn_id],
                });
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_candidate(
    best_findings: &mut HashMap<(String, usize, &'static str), EmittedCrossFinding>,
    files: &[FileUnit],
    entry_f_idx: usize,
    entry_line: usize,
    sink_f_idx: usize,
    sink_line: usize,
    hop_count: usize,
    steps: &[(usize, usize)],
    cwe: &'static str,
) {
    if entry_f_idx == sink_f_idx {
        return;
    }
    let sink_path = files[sink_f_idx].rel_path.clone();
    let entry_path = files[entry_f_idx].rel_path.clone();
    let mut chain_parts: Vec<String> = Vec::with_capacity(steps.len());
    for &(fi, ln) in steps {
        let step_s = format!("{}:{}", files[fi].rel_path, ln);
        if chain_parts.last().map(|p| p != &step_s).unwrap_or(true) {
            chain_parts.push(step_s);
        }
    }
    let call_chain = chain_parts.join(" -> ");
    let key = (sink_path.clone(), sink_line, cwe);
    let replace = match best_findings.get(&key) {
        Some(prev) => hop_count < prev.hop_count,
        None => true,
    };
    if replace {
        best_findings.insert(
            key,
            EmittedCrossFinding {
                sink_file: sink_path,
                sink_line,
                entry_file: entry_path,
                entry_line,
                hop_count,
                call_chain,
                cwe,
            },
        );
    }
}

fn serialize_cross_findings(items: &[EmittedCrossFinding]) -> String {
    if items.is_empty() {
        return "[]".to_string();
    }
    let mut out = String::with_capacity(items.len().saturating_mul(420).saturating_add(4));
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let meta = sink_meta_for_cwe(item.cwe);
        out.push_str("{\"cross_file\":true,\"sink_file\":\"");
        json_escape_into(&mut out, &item.sink_file);
        out.push_str("\",\"sink_line\":");
        out.push_str(&item.sink_line.to_string());
        out.push_str(",\"entry_file\":\"");
        json_escape_into(&mut out, &item.entry_file);
        out.push_str("\",\"entry_line\":");
        out.push_str(&item.entry_line.to_string());
        out.push_str(",\"hop_count\":");
        out.push_str(&item.hop_count.to_string());
        out.push_str(",\"call_chain\":\"");
        json_escape_into(&mut out, &item.call_chain);
        out.push_str("\",\"title\":\"");
        json_escape_into(&mut out, meta.title);
        out.push_str("\",\"category\":\"Inter-Procedural Taint Flow (SAST)\",\"severity\":\"");
        out.push_str(meta.severity);
        out.push_str("\",\"cvss\":");
        out.push_str(&format!("{:.1}", meta.cvss));
        out.push_str(",\"vector\":\"");
        out.push_str(meta.vector);
        out.push_str("\",\"cwe\":\"");
        out.push_str(meta.cwe);
        out.push_str("\",\"owasp\":\"");
        json_escape_into(&mut out, meta.owasp);
        out.push_str("\",\"remediation\":\"");
        json_escape_into(&mut out, meta.remediation);
        out.push_str("\",\"rule_id\":\"");
        out.push_str(meta.rule_id);
        out.push_str("\"}");
    }
    out.push(']');
    out
}

fn serialize_json_str_array(out: &mut String, vals: &[String]) {
    out.push('[');
    for (idx, v) in vals.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('"');
        json_escape_into(out, v);
        out.push('"');
    }
    out.push(']');
}

fn join_rel_dir_path(base_dir: &str, sub_raw: &str) -> String {
    let sub = sub_raw.trim().trim_matches(|c| matches!(c, '\'' | '"' | '`'));
    if sub.is_empty() || sub == "." {
        return normalize_rel_path(base_dir);
    }
    if base_dir.is_empty() {
        normalize_rel_path(sub)
    } else {
        normalize_rel_path(&format!("{base_dir}/{sub}"))
    }
}

fn strip_manifest_code_ext(path_s: &str) -> String {
    let mut s = path_s.trim();
    for ext in [
        ".d.ts", ".d.mts", ".d.cts", ".ts", ".tsx", ".mts", ".cts",
        ".js", ".jsx", ".mjs", ".cjs", ".vue", ".py", ".php",
    ] {
        if let Some(rest) = s.strip_suffix(ext) {
            s = rest;
            break;
        }
    }
    s.to_string()
}

fn expand_dist_to_src_twins(norm_stem: &str) -> Vec<String> {
    let mut out = vec![norm_stem.to_string()];
    for build_dir in ["dist", "build", "lib", "out", "esm", "cjs"] {
        let mid = format!("/{build_dir}/");
        if let Some((lhs, rhs)) = norm_stem.split_once(&mid) {
            out.push(format!("{lhs}/src/{rhs}"));
            out.push(format!("{lhs}/{rhs}"));
        } else {
            let pfx = format!("{build_dir}/");
            if let Some(rhs) = norm_stem.strip_prefix(&pfx) {
                out.push(format!("src/{rhs}"));
                out.push(rhs.to_string());
            }
        }
    }
    out
}

fn extract_pkg_export_target_bounded(val: &JsonVal, depth: usize) -> Option<&str> {
    if depth > 8 {
        return None;
    }
    if let Some(s) = val.as_str() {
        return Some(s);
    }
    for cond_key in ["source", "import", "default", "module", "require", "types"] {
        if let Some(sub) = val.get(cond_key) {
            if let Some(s) = extract_pkg_export_target_bounded(sub, depth + 1) {
                return Some(s);
            }
        }
    }
    None
}

fn extract_pkg_export_target(val: &JsonVal) -> Option<&str> {
    extract_pkg_export_target_bounded(val, 0)
}

fn insert_workspace_key(fu: &mut FileUnit, raw_key: &str) {
    let k = raw_key.trim().trim_end_matches('/');
    if k.is_empty() {
        return;
    }
    fu.module_keys.insert(k.to_string());
    fu.module_keys.insert(k.replace('/', "."));
}

fn apply_workspace_manifest_module_keys(items: &[JsonVal], files: &mut [FileUnit]) {
    if files.is_empty() {
        return;
    }
    let mut exact_aliases: Vec<(String, String)> = Vec::new();
    let mut prefix_aliases: Vec<(String, String, bool)> = Vec::new();

    for item in items {
        let Some(raw_p) = item.get("path").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(raw_c) = item.get("content").and_then(|v| v.as_str()) else {
            continue;
        };
        if raw_c.is_empty() {
            continue;
        }
        let norm_p = normalize_rel_path(raw_p);
        if norm_p.contains("/node_modules/") || norm_p.starts_with("node_modules/") {
            continue;
        }
        let (dir_p, fname) = match norm_p.rsplit_once('/') {
            Some((d, f)) => (d, f),
            None => ("", norm_p.as_str()),
        };
        let fname_low = fname.to_ascii_lowercase();

        if fname_low == "package.json" {
            let Some((doc, _)) = parse_j_val(raw_c.as_bytes(), 0, 0) else {
                continue;
            };
            let pkg_name = doc.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();
            if pkg_name.is_empty() {
                continue;
            }
            for def_entry in ["src/index", "index", "src/main", "lib/index"] {
                let stem = join_rel_dir_path(dir_p, def_entry);
                if !stem.is_empty() {
                    exact_aliases.push((pkg_name.to_string(), stem));
                }
            }
            for fld in ["source", "module", "main", "types"] {
                if let Some(ep) = doc.get(fld).and_then(|v| v.as_str()) {
                    let joined = strip_manifest_code_ext(&join_rel_dir_path(dir_p, ep));
                    for twin in expand_dist_to_src_twins(&joined) {
                        if !twin.is_empty() {
                            exact_aliases.push((pkg_name.to_string(), twin));
                        }
                    }
                }
            }
            if let Some(exp_val) = doc.get("exports") {
                if let Some(s) = exp_val.as_str() {
                    let joined = strip_manifest_code_ext(&join_rel_dir_path(dir_p, s));
                    for twin in expand_dist_to_src_twins(&joined) {
                        if !twin.is_empty() {
                            exact_aliases.push((pkg_name.to_string(), twin));
                        }
                    }
                } else if let JsonVal::Obj(entries) = exp_val {
                    for (ek, ev) in entries {
                        let Some(target_s) = extract_pkg_export_target(ev) else {
                            continue;
                        };
                        let alias_k = if ek == "." {
                            pkg_name.to_string()
                        } else if let Some(sub) = ek.strip_prefix("./") {
                            format!("{pkg_name}/{sub}")
                        } else {
                            continue;
                        };
                        if alias_k.contains('*') && target_s.contains('*') {
                            let a_pfx = alias_k.split('*').next().unwrap_or("").to_string();
                            let t_pfx_raw = target_s.split('*').next().unwrap_or("");
                            let joined_pfx = join_rel_dir_path(dir_p, t_pfx_raw);
                            for twin in expand_dist_to_src_twins(&joined_pfx) {
                                let clean_t = twin.trim_end_matches('/');
                                if !a_pfx.is_empty() && !clean_t.is_empty() {
                                    prefix_aliases.push((a_pfx.clone(), format!("{clean_t}/"), false));
                                }
                            }
                        } else {
                            let joined = strip_manifest_code_ext(&join_rel_dir_path(dir_p, target_s));
                            for twin in expand_dist_to_src_twins(&joined) {
                                if !twin.is_empty() {
                                    exact_aliases.push((alias_k.clone(), twin));
                                }
                            }
                        }
                    }
                }
            }
            let src_dir = join_rel_dir_path(dir_p, "src");
            if !src_dir.is_empty() {
                prefix_aliases.push((format!("{pkg_name}/"), format!("{src_dir}/"), false));
            }
            if !dir_p.is_empty() {
                prefix_aliases.push((format!("{pkg_name}/"), format!("{dir_p}/"), false));
            }
        } else if (fname_low.starts_with("tsconfig") || fname_low.starts_with("jsconfig"))
            && fname_low.ends_with(".json")
        {
            let stripped = strip_comments_for_lang(raw_c.as_bytes(), SourceLang::JsTs);
            let Some((doc, _)) = parse_j_val(&stripped, 0, 0) else {
                continue;
            };
            let Some(co) = doc.get("compilerOptions") else {
                continue;
            };
            let base_url = co.get("baseUrl").and_then(|v| v.as_str()).unwrap_or(".");
            let eff_base = join_rel_dir_path(dir_p, base_url);
            if let Some(JsonVal::Obj(paths_obj)) = co.get("paths") {
                for (pat, arr_val) in paths_obj {
                    let Some(t_arr) = arr_val.as_arr() else {
                        continue;
                    };
                    let clean_pat = pat.trim().trim_start_matches('/');
                    for tv in t_arr {
                        let Some(ts) = tv.as_str() else {
                            continue;
                        };
                        if let (Some(a_stem), Some(t_stem)) = (clean_pat.strip_suffix("/*"), ts.trim().strip_suffix("/*")) {
                            let target_dir = join_rel_dir_path(&eff_base, t_stem);
                            if !a_stem.is_empty() {
                                let t_pfx = if target_dir.is_empty() {
                                    String::new()
                                } else {
                                    format!("{target_dir}/")
                                };
                                prefix_aliases.push((format!("{a_stem}/"), t_pfx, false));
                            }
                        } else {
                            let target_stem = strip_manifest_code_ext(&join_rel_dir_path(&eff_base, ts));
                            if !clean_pat.is_empty() && !target_stem.is_empty() {
                                exact_aliases.push((clean_pat.to_string(), target_stem));
                            }
                        }
                    }
                }
            }
        } else if fname_low == "go.mod" {
            for line in raw_c.lines() {
                let tr = line.trim();
                if let Some(rest) = tr.strip_prefix("module ") {
                    let mod_path = rest.split_whitespace().next().unwrap_or("").trim().trim_matches('"');
                    if !mod_path.is_empty() {
                        exact_aliases.push((mod_path.to_string(), dir_p.to_string()));
                        let d_pfx = if dir_p.is_empty() {
                            String::new()
                        } else {
                            format!("{dir_p}/")
                        };
                        prefix_aliases.push((format!("{mod_path}/"), d_pfx, true));
                    }
                    break;
                }
            }
        } else if fname_low == "composer.json" {
            let Some((doc, _)) = parse_j_val(raw_c.as_bytes(), 0, 0) else {
                continue;
            };
            if let Some(JsonVal::Obj(psr4)) = doc.get("autoload").and_then(|a| a.get("psr-4")) {
                for (ns_raw, p_val) in psr4 {
                    let ns_clean = ns_raw.replace('\\', ".").trim_matches('.').to_string();
                    if ns_clean.is_empty() {
                        continue;
                    }
                    let mut dirs: Vec<&str> = Vec::new();
                    if let Some(s) = p_val.as_str() {
                        dirs.push(s);
                    } else if let Some(arr) = p_val.as_arr() {
                        for it in arr {
                            if let Some(s) = it.as_str() {
                                dirs.push(s);
                            }
                        }
                    }
                    for d_s in dirs {
                        let t_dir = join_rel_dir_path(dir_p, d_s);
                        let t_pfx = if t_dir.is_empty() {
                            String::new()
                        } else {
                            format!("{t_dir}/")
                        };
                        prefix_aliases.push((format!("{ns_clean}."), t_pfx, false));
                    }
                }
            }
        }
    }

    if exact_aliases.is_empty() && prefix_aliases.is_empty() {
        return;
    }

    for fu in files.iter_mut() {
        let stem_owned = match fu.rel_path.rfind('.') {
            Some(dot) => sub_to(&fu.rel_path, dot).to_string(),
            None => fu.rel_path.clone(),
        };
        let stem = stem_owned.as_str();
        let dir_owned = fu.dir_path.clone();
        let no_idx_opt = if fu.lang == InterprocLang::Python {
            stem.strip_suffix("/__init__")
        } else if fu.lang == InterprocLang::JsTs {
            stem.strip_suffix("/index")
        } else {
            None
        };

        for (alias_k, target_stem) in &exact_aliases {
            if fu.lang == InterprocLang::Go {
                if dir_owned == *target_stem {
                    insert_workspace_key(fu, alias_k);
                }
            } else if stem == target_stem.as_str() || no_idx_opt == Some(target_stem.as_str()) {
                insert_workspace_key(fu, alias_k);
            }
        }

        for (alias_pfx, target_pfx, go_dir_mode) in &prefix_aliases {
            if *go_dir_mode {
                if fu.lang != InterprocLang::Go {
                    continue;
                }
                let matched_rest = if target_pfx.is_empty() {
                    Some(dir_owned.as_str())
                } else {
                    dir_owned.strip_prefix(target_pfx.as_str())
                };
                if let Some(rest) = matched_rest {
                    if !rest.is_empty() {
                        insert_workspace_key(fu, &format!("{alias_pfx}{rest}"));
                    }
                }
                continue;
            }
            let matched_rest = if target_pfx.is_empty() {
                Some(stem)
            } else {
                stem.strip_prefix(target_pfx.as_str())
            };
            if let Some(rest) = matched_rest {
                if !rest.is_empty() {
                    let sep_norm = if alias_pfx.ends_with('.') {
                        rest.replace('/', ".")
                    } else {
                        rest.to_string()
                    };
                    insert_workspace_key(fu, &format!("{alias_pfx}{sep_norm}"));
                    if let Some(rest_no_idx) = rest.strip_suffix("/index").or_else(|| rest.strip_suffix("/__init__")) {
                        if !rest_no_idx.is_empty() {
                            let idx_norm = if alias_pfx.ends_with('.') {
                                rest_no_idx.replace('/', ".")
                            } else {
                                rest_no_idx.to_string()
                            };
                            insert_workspace_key(fu, &format!("{alias_pfx}{idx_norm}"));
                        } else {
                            insert_workspace_key(fu, alias_pfx.trim_end_matches(|c| c == '/' || c == '.'));
                        }
                    }
                }
            }
        }
    }
}

fn propagate_barrel_reexports(files: &mut [FileUnit]) {
    let n = files.len();
    if n < 2 {
        return;
    }
    let mut mod_to_files: HashMap<String, Vec<usize>> = HashMap::new();
    for fu in files.iter() {
        for mk in &fu.module_keys {
            mod_to_files.entry(mk.clone()).or_default().push(fu.file_idx);
        }
    }
    for _round in 0..2 {
        let snap: Vec<(HashMap<String, Vec<ImportBinding>>, Vec<String>)> = files
            .iter()
            .map(|f| (f.symbol_imports.clone(), f.wildcard_imports.clone()))
            .collect();
        let mut any_added = false;
        for u in 0..n {
            let mut additions: Vec<(String, ImportBinding)> = Vec::new();
            for (local_sym, bindings) in &snap[u].0 {
                for imp in bindings {
                    let Some(targets) = mod_to_files.get(&imp.mod_hint) else {
                        continue;
                    };
                    let lookup_sym = imp.orig_sym.as_deref().unwrap_or(local_sym.as_str());
                    for &b_idx in targets {
                        if b_idx == u {
                            continue;
                        }
                        if let Some(re_list) = snap[b_idx].0.get(lookup_sym) {
                            for re_b in re_list {
                                additions.push((
                                    local_sym.clone(),
                                    ImportBinding {
                                        mod_hint: re_b.mod_hint.clone(),
                                        orig_sym: re_b.orig_sym.clone().or_else(|| Some(lookup_sym.to_string())),
                                    },
                                ));
                            }
                        }
                        for wc_mod in &snap[b_idx].1 {
                            additions.push((
                                local_sym.clone(),
                                ImportBinding {
                                    mod_hint: wc_mod.clone(),
                                    orig_sym: imp.orig_sym.clone(),
                                },
                            ));
                        }
                    }
                }
            }
            for (loc, nb) in additions {
                let entry = files[u].symbol_imports.entry(loc).or_default();
                let exists = entry
                    .iter()
                    .any(|e| e.mod_hint == nb.mod_hint && e.orig_sym == nb.orig_sym);
                if !exists && entry.len() < 24 {
                    entry.push(nb);
                    any_added = true;
                }
            }
        }
        if !any_added {
            break;
        }
    }
}

pub fn expand_changed_dependents_json(raw_json: &str) -> String {
    let empty_resp = concat!(
        "{\"abi\":1000,\"changed_sast_files\":[],",
        "\"reverse_dependents\":[],\"active_closure\":[],\"edge_count\":0}",
    );
    let Some((root, _)) = parse_j_val(raw_json.as_bytes(), 0, 0) else {
        return empty_resp.to_string();
    };
    let Some(items) = root.get("files").and_then(|v| v.as_arr()) else {
        return empty_resp.to_string();
    };
    let mut changed_norm: HashSet<String> = HashSet::new();
    if let Some(ch_arr) = root.get("changed_files").and_then(|v| v.as_arr()) {
        for cv in ch_arr {
            if let Some(cs) = cv.as_str() {
                let np = normalize_rel_path(cs);
                if !np.is_empty() {
                    changed_norm.insert(np);
                }
            }
        }
    }
    if changed_norm.is_empty() || items.is_empty() {
        return empty_resp.to_string();
    }

    let mut files: Vec<FileUnit> = Vec::new();
    let mut path_to_idx: HashMap<String, usize> = HashMap::new();
    let mut mod_key_to_files: HashMap<String, Vec<usize>> = HashMap::new();

    for item in items {
        let Some(raw_p) = item.get("path").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(raw_c) = item.get("content").and_then(|v| v.as_str()) else {
            continue;
        };
        if raw_c.is_empty() {
            continue;
        }
        let norm_p = normalize_rel_path(raw_p);
        if is_skipped_vendor_or_test(&norm_p) || path_to_idx.contains_key(&norm_p) {
            continue;
        }
        let Some(lang) = InterprocLang::from_path(&norm_p) else {
            continue;
        };
        let stripped = strip_comments_for_lang(raw_c.as_bytes(), lang.lexer_lang());
        let clean_src = String::from_utf8_lossy(&stripped).into_owned();
        let (pkg_or_ns, classes, sym_imports, wildcards, field_types, imports_cp) =
            parse_imports_and_headers(&clean_src, &norm_p, lang);
        let mod_keys = build_file_module_keys(&norm_p, lang, &pkg_or_ns, &classes);
        let file_idx = files.len();
        let dir_path = norm_p
            .rsplit_once('/')
            .map(|(d, _)| d.to_string())
            .unwrap_or_default();
        path_to_idx.insert(norm_p.clone(), file_idx);
        files.push(FileUnit {
            file_idx,
            rel_path: norm_p,
            dir_path,
            lang,
            pkg_or_ns,
            module_keys: mod_keys,
            symbol_imports: sym_imports,
            wildcard_imports: wildcards,
            field_types,
            imports_child_process: imports_cp,
            dominator_kills: Vec::new(),
        });
    }

    let n = files.len();
    if n == 0 {
        return empty_resp.to_string();
    }

    apply_workspace_manifest_module_keys(items, &mut files);
    propagate_barrel_reexports(&mut files);
    for fu in &files {
        for mk in &fu.module_keys {
            mod_key_to_files.entry(mk.clone()).or_default().push(fu.file_idx);
        }
    }

    let mut fwd_edges: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut rev_edges: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut seen_edges: HashSet<(usize, usize)> = HashSet::new();

    for u in 0..n {
        let mut hints: Vec<String> = Vec::new();
        for bindings in files[u].symbol_imports.values() {
            for imp in bindings {
                hints.push(imp.mod_hint.clone());
                if let Some(ref os) = imp.orig_sym {
                    hints.push(os.clone());
                    hints.push(format!("{}.{}", imp.mod_hint, os));
                }
            }
        }
        for wc in &files[u].wildcard_imports {
            hints.push(wc.clone());
        }
        for ty in files[u].field_types.values() {
            hints.extend(normalize_type_aliases(ty));
        }
        for h in hints {
            if let Some(targets) = mod_key_to_files.get(&h) {
                for &v in targets {
                    if u != v && seen_edges.insert((u, v)) {
                        fwd_edges[u].push(v);
                        rev_edges[v].push(u);
                    }
                }
            }
        }
    }

    let mut go_pkg_groups: HashMap<(&str, &str), Vec<usize>> = HashMap::new();
    for u in 0..n {
        if files[u].lang == InterprocLang::Go && !files[u].pkg_or_ns.is_empty() {
            go_pkg_groups
                .entry((files[u].dir_path.as_str(), files[u].pkg_or_ns.as_str()))
                .or_default()
                .push(u);
        }
    }
    for grp in go_pkg_groups.values() {
        if grp.len() >= 2 && grp.len() <= 256 {
            for &u in grp {
                for &v in grp {
                    if u != v && seen_edges.insert((u, v)) {
                        fwd_edges[u].push(v);
                        rev_edges[v].push(u);
                    }
                }
            }
        }
    }

    let mut seed_indices: Vec<usize> = Vec::new();
    for cp in &changed_norm {
        if let Some(&idx) = path_to_idx.get(cp) {
            seed_indices.push(idx);
        }
    }
    seed_indices.sort_unstable();
    seed_indices.dedup();
    if seed_indices.is_empty() {
        return empty_resp.to_string();
    }

    let mut rev_dist: HashMap<usize, usize> = HashMap::new();
    let mut q_rev: Vec<(usize, usize)> = Vec::new();
    for &s in &seed_indices {
        rev_dist.insert(s, 0);
        q_rev.push((s, 0));
    }
    let mut head = 0usize;
    while head < q_rev.len() {
        let (cur, d) = q_rev[head];
        head += 1;
        if d >= MAX_INTERPROC_HOPS {
            continue;
        }
        for &up in &rev_edges[cur] {
            if !rev_dist.contains_key(&up) {
                rev_dist.insert(up, d + 1);
                q_rev.push((up, d + 1));
            }
        }
    }

    let mut fwd_dist: HashMap<usize, usize> = HashMap::new();
    let mut q_fwd: Vec<(usize, usize)> = Vec::new();
    for &s in &seed_indices {
        fwd_dist.insert(s, 0);
        q_fwd.push((s, 0));
    }
    head = 0;
    while head < q_fwd.len() {
        let (cur, d) = q_fwd[head];
        head += 1;
        if d >= MAX_INTERPROC_HOPS {
            continue;
        }
        for &dn in &fwd_edges[cur] {
            if !fwd_dist.contains_key(&dn) {
                fwd_dist.insert(dn, d + 1);
                q_fwd.push((dn, d + 1));
            }
        }
    }

    let mut active_indices: HashSet<usize> = HashSet::new();
    for &idx in rev_dist.keys() {
        active_indices.insert(idx);
        for &callee_f in &fwd_edges[idx] {
            active_indices.insert(callee_f);
        }
    }
    for &idx in fwd_dist.keys() {
        active_indices.insert(idx);
    }

    let mut changed_out: Vec<String> = seed_indices.iter().map(|&i| files[i].rel_path.clone()).collect();
    changed_out.sort();
    let mut rev_out: Vec<String> = rev_dist.keys().map(|&i| files[i].rel_path.clone()).collect();
    rev_out.sort();
    let mut active_out: Vec<String> = active_indices.into_iter().map(|i| files[i].rel_path.clone()).collect();
    active_out.sort();

    let mut out = String::with_capacity(256 + active_out.len() * 48);
    out.push_str("{\"abi\":1000,\"changed_sast_files\":");
    serialize_json_str_array(&mut out, &changed_out);
    out.push_str(",\"reverse_dependents\":");
    serialize_json_str_array(&mut out, &rev_out);
    out.push_str(",\"active_closure\":");
    serialize_json_str_array(&mut out, &active_out);
    out.push_str(",\"edge_count\":");
    out.push_str(&seen_edges.len().to_string());
    out.push('}');
    out
}
