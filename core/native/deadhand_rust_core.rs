// DEADHAND Polyglot Rust Security Kernel (`libdeadhand_rust_core.so` — ABI v1000)
// SPDX-License-Identifier: MIT
// Compiled with: rustc -O --crate-type cdylib deadhand_rust_core.rs -o libdeadhand_rust_core.so
// Memory-safe, zero-dependency Rust FFI kernel accelerating:
//   1. Debian Policy 5.6.12 & RPM Epoch-Upstream-Revision Distro LSC Comparator
//   2. Kahn Topological Wave DAG Planner with Deterministic Tie-Breaking & Cycle Detection
//   3. Single-Pass 6-Language SAST Byte Automaton Pre-Filter (Sharp-Edges / Entry-Point / TOCTOU)
//   4. Official FIRST.org CVSS v3.1 Vector Base Score Engine
//   5. HTTP/Cookie/DOM Clean-Room Technology Fingerprint Automaton & RFC-1123 DNS Validator
//   6. Multi-Hop Attack Graph Scorer, 7-Gate Refuting Triage, Taint v2 & K8s/eBPF Posture Auditor

pub mod rust_attack_graph_scorer;
pub mod rust_cleanroom_nvd_cpe_pack;
pub mod rust_cpe_advisory_engine;
pub mod rust_cpe_consolidator;
pub mod rust_k8s_posture_auditor;
pub mod rust_kernel_selftest;
pub mod rust_kev_cve_part1;
pub mod rust_kev_cve_part2;
pub mod rust_kev_cve_part3;
pub mod rust_sast_lexer_engine;
pub mod rust_js_sourcemap_extractor;
pub mod rust_dast_context_analyzer;
pub mod rust_authz_jwt_analyzer;
pub mod rust_supply_chain_vex;
pub mod rust_vuln_posture_engine;
pub mod rust_sast_sharp_engine;
pub mod rust_html_surface_lexer;
pub mod rust_graph_chain_synthesizer;
pub mod rust_sast_interproc_graph;
pub mod rust_sca_lockfile_parser;
pub mod rust_secret_scanner;
pub mod rust_windows_netos_lsc;
pub mod rust_cis_benchmark_scorer;
pub mod rust_nvt_v3_dag_planner;
pub mod rust_asset_cmdb_correlator;
pub mod rust_declarative_cis_stig;
pub mod rust_sast_ast_cfg_ssa;
pub mod rust_cst_const_container_dfa;
pub mod rust_declarative_sast_rules;
pub mod rust_software_cpe_lsc;
pub mod rust_os_device_fingerprinter;
pub mod rust_cloud_iam_graph;
pub mod rust_sast_4lang_cst_ssa;
pub mod rust_ccpp_buffer_bounds;
pub mod rust_cvss40_calculator;
pub mod rust_spa_rsc_auditor;

use std::collections::{HashMap, HashSet};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::slice;

#[no_mangle]
pub extern "C" fn deadhand_rust_abi_version() -> u32 {
    1000
}

#[inline]
fn trim_ascii(mut s: &[u8]) -> &[u8] {
    while let Some(&first) = s.first() {
        if first.is_ascii_whitespace() {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = s.last() {
        if last.is_ascii_whitespace() {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

#[inline]
fn char_order_deb(ch: Option<u8>) -> i32 {
    match ch {
        Some(b'~') => -2,
        None => -1,
        Some(b'^') => 0,
        Some(c) if c.is_ascii_alphabetic() => c as i32,
        Some(c) => (c as i32) + 256,
    }
}

pub(crate) fn cmp_deb_rpm_part(part_a: &[u8], part_b: &[u8]) -> i32 {
    let (mut i, mut j) = (0usize, 0usize);
    let (la, lb) = (part_a.len(), part_b.len());
    while i < la || j < lb {
        while (i < la && !part_a[i].is_ascii_digit()) || (j < lb && !part_b[j].is_ascii_digit()) {
            let ca = if i < la && !part_a[i].is_ascii_digit() { Some(part_a[i]) } else { None };
            let cb = if j < lb && !part_b[j].is_ascii_digit() { Some(part_b[j]) } else { None };
            let (oa, ob) = (char_order_deb(ca), char_order_deb(cb));
            if oa != ob {
                return if oa < ob { -1 } else { 1 };
            }
            if ca.is_some() { i += 1; }
            if cb.is_some() { j += 1; }
        }
        let mut sa = i;
        while i < la && part_a[i].is_ascii_digit() { i += 1; }
        let mut sb = j;
        while j < lb && part_b[j].is_ascii_digit() { j += 1; }
        while sa < i && part_a[sa] == b'0' { sa += 1; }
        while sb < j && part_b[sb] == b'0' { sb += 1; }
        let da = &part_a[sa..i];
        let db = &part_b[sb..j];
        if da.len() != db.len() {
            return if da.len() < db.len() { -1 } else { 1 };
        }
        if da != db {
            return if da < db { -1 } else { 1 };
        }
    }
    0
}

fn strip_rpm_arch_suffix(mut s: &[u8]) -> &[u8] {
    for ar in [
        b".x86_64".as_slice(),
        b".aarch64".as_slice(),
        b".noarch".as_slice(),
        b".s390x".as_slice(),
        b".ppc64le".as_slice(),
        b".i686".as_slice(),
    ] {
        if s.len() > ar.len() && s.ends_with(ar) {
            s = &s[..s.len() - ar.len()];
            break;
        }
    }
    s
}

fn strip_modular_and_rpm_arch(mut s: &[u8]) -> &[u8] {
    if let Some(at_idx) = s.iter().position(|&b| b == b'@') {
        if at_idx > 0 {
            s = &s[..at_idx];
        }
    }
    s = strip_rpm_arch_suffix(s);
    if let Some(at_idx) = s.iter().position(|&b| b == b'@') {
        if at_idx > 0 {
            s = &s[..at_idx];
        }
    }
    s
}

fn parse_distro_bytes(raw: &[u8]) -> (u64, &[u8], &[u8]) {
    let mut s = strip_modular_and_rpm_arch(trim_ascii(raw));
    let mut epoch = 0u64;
    if let Some(colon) = s.iter().position(|&b| b == b':') {
        let ep_part = &s[..colon];
        if !ep_part.is_empty() && ep_part.iter().all(|b| b.is_ascii_digit()) {
            for &d in ep_part {
                epoch = epoch.saturating_mul(10).saturating_add((d - b'0') as u64);
            }
            s = &s[colon + 1..];
        }
    }
    if let Some(dash) = s.iter().rposition(|&b| b == b'-') {
        return (epoch, &s[..dash], &s[dash + 1..]);
    }
    (epoch, s, b"")
}

pub(crate) fn cmp_distro_ver_bytes(b1: &[u8], b2: &[u8]) -> i32 {
    let (ep1, up1, rev1) = parse_distro_bytes(b1);
    let (ep2, up2, rev2) = parse_distro_bytes(b2);
    if ep1 != ep2 {
        return if ep1 < ep2 { -1 } else { 1 };
    }
    let c_up = cmp_deb_rpm_part(up1, up2);
    if c_up != 0 {
        return c_up;
    }
    cmp_deb_rpm_part(rev1, rev2)
}

const MAX_FFI_SLICE_LEN: usize = 256 * 1024 * 1024;

#[inline]
fn ffi_slice<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if ptr.is_null() || len == 0 || len > MAX_FFI_SLICE_LEN || len > (isize::MAX as usize) {
        None
    } else {
        Some(unsafe { slice::from_raw_parts(ptr, len) })
    }
}

#[no_mangle]
pub extern "C" fn deadhand_rust_compare_distro_versions(
    v1_ptr: *const u8,
    v1_len: usize,
    v2_ptr: *const u8,
    v2_len: usize,
) -> i32 {
    if (v1_len > MAX_FFI_SLICE_LEN && !v1_ptr.is_null()) || (v2_len > MAX_FFI_SLICE_LEN && !v2_ptr.is_null()) {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let b1 = ffi_slice(v1_ptr, v1_len).unwrap_or(&[]);
        let b2 = ffi_slice(v2_ptr, v2_len).unwrap_or(&[]);
        cmp_distro_ver_bytes(b1, b2)
    }))
    .unwrap_or(0)
}

fn write_c_buf(src: &[u8], out_ptr: *mut u8, out_cap: usize) -> bool {
    if out_ptr.is_null() || out_cap == 0 || src.len() >= out_cap || out_cap > (isize::MAX as usize) {
        return false;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(src.as_ptr(), out_ptr, src.len());
        *out_ptr.add(src.len()) = 0;
    }
    true
}

#[no_mangle]
pub extern "C" fn deadhand_rust_topological_waves(
    spec_ptr: *const u8,
    spec_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 2 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe { *out_ptr = 0; }
    if spec_ptr.is_null() || spec_len == 0 {
        return 0;
    }
    let Some(raw_bytes) = ffi_slice(spec_ptr, spec_len) else {
        return -1;
    };
    catch_unwind(AssertUnwindSafe(|| {
        let spec_str = match std::str::from_utf8(raw_bytes) {
            Ok(s) => s,
            Err(_) => return -2,
        };

    let mut ordered_names: Vec<&str> = Vec::new();
    let mut raw_deps: HashMap<&str, Vec<&str>> = HashMap::new();

    for line in spec_str.lines() {
        if line.is_empty() {
            continue;
        }
        let (t_name, dep_blob) = match line.split_once('\t') {
            Some((n, d)) => (n, d),
            None => (line, ""),
        };
        if t_name.is_empty() {
            continue;
        }
        let entry = raw_deps.entry(t_name).or_insert_with(|| {
            ordered_names.push(t_name);
            Vec::new()
        });
        if !dep_blob.is_empty() {
            for dep in dep_blob.split(',') {
                if !dep.is_empty() && !entry.contains(&dep) {
                    entry.push(dep);
                }
            }
        }
    }

    if ordered_names.is_empty() {
        return 0;
    }

    let known: HashSet<&str> = ordered_names.iter().copied().collect();
    let mut in_deg: HashMap<&str, usize> = HashMap::with_capacity(ordered_names.len());
    let mut dependents: HashMap<&str, Vec<&str>> = ordered_names.iter().map(|&n| (n, Vec::new())).collect();
    let rank: HashMap<&str, usize> = ordered_names.iter().enumerate().map(|(i, &n)| (n, i)).collect();

    for &n in &ordered_names {
        let mut deg = 0usize;
        if let Some(deps) = raw_deps.get(n) {
            for &d in deps {
                if known.contains(d) {
                    deg += 1;
                    if let Some(children) = dependents.get_mut(d) {
                        children.push(n);
                    }
                }
            }
        }
        in_deg.insert(n, deg);
    }

    let mut ready: Vec<&str> = ordered_names
        .iter()
        .copied()
        .filter(|n| *in_deg.get(n).unwrap_or(&0) == 0)
        .collect();
    ready.sort_by_key(|n| *rank.get(n).unwrap_or(&0));

    let mut waves: Vec<String> = Vec::new();
    let mut visited = 0usize;

    while !ready.is_empty() {
        let current_wave = ready.clone();
        visited += current_wave.len();
        waves.push(current_wave.join("\t"));
        let mut next_ready: Vec<&str> = Vec::new();
        for done_node in current_wave {
            if let Some(children) = dependents.get(done_node) {
                for &child in children {
                    if let Some(deg) = in_deg.get_mut(child) {
                        *deg -= 1;
                        if *deg == 0 {
                            next_ready.push(child);
                        }
                    }
                }
            }
        }
        next_ready.sort_by_key(|n| *rank.get(n).unwrap_or(&0));
        ready = next_ready;
    }

    if visited != ordered_names.len() {
        let cyclic: Vec<&str> = ordered_names
            .into_iter()
            .filter(|n| *in_deg.get(n).unwrap_or(&0) > 0)
            .collect();
        let cyc_msg = cyclic.join(", ");
        let _ = write_c_buf(cyc_msg.as_bytes(), out_ptr, out_cap);
        return -1;
    }

        let encoded = waves.join("\n");
        if !write_c_buf(encoded.as_bytes(), out_ptr, out_cap) {
            return -2;
        }
        i32::try_from(waves.len()).unwrap_or(i32::MAX)
    }))
    .unwrap_or(-2)
}

#[inline(always)]
fn match_ci_rs(slice: &[u8], lit_lower: &[u8]) -> bool {
    let n = lit_lower.len();
    let Some(sub) = slice.get(..n) else {
        return false;
    };
    if n >= 2 && sub[1].to_ascii_lowercase() != lit_lower[1] {
        return false;
    }
    if n >= 3 && sub[n - 1].to_ascii_lowercase() != lit_lower[n - 1] {
        return false;
    }
    sub.eq_ignore_ascii_case(lit_lower)
}

const fn build_sast_pair_table() -> [u8; 65536] {
    let mut t = [0u8; 65536];
    let pairs: &[([u8; 2], u8)] = &[
        (*b"==", 1), (*b"!=", 1), (*b"eq", 1), (*b"ec", 1), (*b"ex", 1),
        (*b"ve", 1 | 8), (*b"al", 1 | 8), (*b"pa", 1 | 2), (*b"in", 1),
        (*b"po", 2), (*b"pu", 2), (*b".p", 2), (*b".d", 2),
        (*b"de", 2 | 8), (*b"ro", 2), (*b"[h", 2),
        (*b"ba", 4), (*b"wa", 4), (*b"cr", 4), (*b"co", 4 | 8), (*b"qu", 4), (*b"st", 4),
        (*b"en", 8), (*b"pr", 8), (*b"ss", 8), (*b"ge", 8), (*b"tl", 8),
    ];
    let mut k = 0usize;
    while k < pairs.len() {
        let l0 = pairs[k].0[0];
        let l1 = pairs[k].0[1];
        let bits = pairs[k].1;
        let u0 = if l0 >= b'a' && l0 <= b'z' { l0 - 32 } else { l0 };
        let u1 = if l1 >= b'a' && l1 <= b'z' { l1 - 32 } else { l1 };
        t[(l0 as usize) | ((l1 as usize) << 8)] |= bits;
        t[(u0 as usize) | ((l1 as usize) << 8)] |= bits;
        t[(l0 as usize) | ((u1 as usize) << 8)] |= bits;
        t[(u0 as usize) | ((u1 as usize) << 8)] |= bits;
        k += 1;
    }
    t
}

static SAST_PAIR_BITS: [u8; 65536] = build_sast_pair_table();

#[inline(always)]
fn eval_sast_at(rem: &[u8], b0: u8, mask: &mut u32) {
    match b0.to_ascii_lowercase() {
        b'=' => { if (*mask & 1) == 0 && rem.len() >= 2 && rem[1] == b'=' { *mask |= 1; } }
        b'!' => { if (*mask & 1) == 0 && rem.len() >= 2 && rem[1] == b'=' { *mask |= 1; } }
        b'e' => {
            if (*mask & 1) == 0 && (match_ci_rs(rem, b"equals") || match_ci_rs(rem, b"ecb") || match_ci_rs(rem, b"extractall")) { *mask |= 1; }
            if (*mask & 8) == 0 && match_ci_rs(rem, b"environ") { *mask |= 8; }
        }
        b'v' => { if (*mask & 9) != 9 && match_ci_rs(rem, b"verify") { *mask |= 1 | 8; } }
        b'a' => {
            if (*mask & 1) == 0 && match_ci_rs(rem, b"algorithms") { *mask |= 1; }
            if (*mask & 8) == 0 && match_ci_rs(rem, b"allow_all") { *mask |= 8; }
        }
        b'p' => {
            if (*mask & 1) == 0 && match_ci_rs(rem, b"parseclaimsjwt") { *mask |= 1; }
            if (*mask & 2) == 0 && (match_ci_rs(rem, b"postmapping") || match_ci_rs(rem, b"putmapping") || match_ci_rs(rem, b"patchmapping")) { *mask |= 2; }
            if (*mask & 8) == 0 && match_ci_rs(rem, b"process.env") { *mask |= 8; }
        }
        b'i' => { if (*mask & 1) == 0 && match_ci_rs(rem, b"insecureignoresignature") { *mask |= 1; } }
        b'.' => {
            if (*mask & 2) == 0 && (match_ci_rs(rem, b".post(") || match_ci_rs(rem, b".put(") || match_ci_rs(rem, b".delete(") || match_ci_rs(rem, b".patch(")) { *mask |= 2; }
        }
        b'd' => {
            if (*mask & 2) == 0 && match_ci_rs(rem, b"deletemapping") { *mask |= 2; }
            if (*mask & 8) == 0 && match_ci_rs(rem, b"debug") { *mask |= 8; }
        }
        b'r' => { if (*mask & 2) == 0 && match_ci_rs(rem, b"route::") { *mask |= 2; } }
        b'[' => { if (*mask & 2) == 0 && match_ci_rs(rem, b"[http") { *mask |= 2; } }
        b'b' => { if (*mask & 4) == 0 && match_ci_rs(rem, b"balance") { *mask |= 4; } }
        b'w' => { if (*mask & 4) == 0 && match_ci_rs(rem, b"wallet") { *mask |= 4; } }
        b'c' => {
            if (*mask & 4) == 0 && (match_ci_rs(rem, b"credit") || match_ci_rs(rem, b"coupon_count")) { *mask |= 4; }
            if (*mask & 8) == 0 && (match_ci_rs(rem, b"config") || match_ci_rs(rem, b"cors")) { *mask |= 8; }
        }
        b'q' => { if (*mask & 4) == 0 && match_ci_rs(rem, b"quota") { *mask |= 4; } }
        b's' => {
            if (*mask & 4) == 0 && match_ci_rs(rem, b"stock") { *mask |= 4; }
            if (*mask & 8) == 0 && match_ci_rs(rem, b"ssl") { *mask |= 8; }
        }
        b'g' => { if (*mask & 8) == 0 && match_ci_rs(rem, b"getenv") { *mask |= 8; } }
        b't' => { if (*mask & 8) == 0 && match_ci_rs(rem, b"tls") { *mask |= 8; } }
        _ => {}
    }
}

#[no_mangle]
pub extern "C" fn deadhand_rust_sast_prefilter_mask(data_ptr: *const u8, data_len: usize) -> u32 {
    if data_ptr.is_null() || data_len < 2 || data_len > MAX_FFI_SLICE_LEN {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let data = unsafe { slice::from_raw_parts(data_ptr, data_len) };
        let mut mask = 0u32;
        let lim = data_len - 1;
        let mut i = 0usize;
        while i + 4 <= lim {
            let inv = (!mask) as u8;
            let w0 = (data[i] as usize) | ((data[i + 1] as usize) << 8);
            let w1 = (data[i + 1] as usize) | ((data[i + 2] as usize) << 8);
            let w2 = (data[i + 2] as usize) | ((data[i + 3] as usize) << 8);
            let w3 = (data[i + 3] as usize) | ((data[i + 4] as usize) << 8);
            if ((SAST_PAIR_BITS[w0] | SAST_PAIR_BITS[w1] | SAST_PAIR_BITS[w2] | SAST_PAIR_BITS[w3]) & inv) == 0 {
                i += 4;
                continue;
            }
            let end_s = i + 4;
            while i < end_s {
                let ws = (data[i] as usize) | ((data[i + 1] as usize) << 8);
                if (SAST_PAIR_BITS[ws] & ((!mask) as u8)) != 0 {
                    eval_sast_at(&data[i..], data[i], &mut mask);
                }
                i += 1;
            }
            if mask == 0x0F {
                return mask;
            }
        }
        while i < lim {
            let ws = (data[i] as usize) | ((data[i + 1] as usize) << 8);
            if (SAST_PAIR_BITS[ws] & ((!mask) as u8)) != 0 {
                eval_sast_at(&data[i..], data[i], &mut mask);
                if mask == 0x0F {
                    return mask;
                }
            }
            i += 1;
        }
        mask
    }))
    .unwrap_or(0)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_cvss31_score(vec_ptr: *const u8, vec_len: usize) -> f64 {
    if vec_ptr.is_null() || vec_len == 0 || vec_len > MAX_FFI_SLICE_LEN {
        return 0.0;
    }
    catch_unwind(AssertUnwindSafe(|| {
    let raw_bytes = unsafe { slice::from_raw_parts(vec_ptr, vec_len) };
    let vec_str = match std::str::from_utf8(raw_bytes) {
        Ok(s) => s.trim(),
        Err(_) => return 0.0,
    };
    let low_pfx = vec_str.as_bytes();
    let has_v3_hdr = low_pfx.len() >= 9
        && low_pfx.get(..5).map(|p| p.eq_ignore_ascii_case(b"CVSS:")).unwrap_or(false)
        && (&low_pfx[5..9] == b"3.1/" || &low_pfx[5..9] == b"3.0/");
    if !has_v3_hdr {
        return 0.0;
    }

    let (mut av, mut ac, mut ui, mut c_w, mut i_w, mut a_w): (f64, f64, f64, f64, f64, f64) =
        (-1.0, -1.0, -1.0, -1.0, -1.0, -1.0);
    let (mut pr_tok, mut scope_tok) = (0u8, 0u8);

    for (idx, tok) in vec_str.split('/').enumerate() {
        if idx == 0 {
            continue;
        }
        let Some((k_raw, v_raw)) = tok.split_once(':') else {
            return 0.0;
        };
        let vb = v_raw.trim().as_bytes();
        if vb.len() != 1 {
            return 0.0;
        }
        let v_up = vb[0].to_ascii_uppercase();
        if k_raw.eq_ignore_ascii_case("AV") {
            if av >= 0.0 { return 0.0; }
            av = match v_up { b'N' => 0.85, b'A' => 0.62, b'L' => 0.55, b'P' => 0.20, _ => return 0.0 };
        } else if k_raw.eq_ignore_ascii_case("AC") {
            if ac >= 0.0 { return 0.0; }
            ac = match v_up { b'L' => 0.77, b'H' => 0.44, _ => return 0.0 };
        } else if k_raw.eq_ignore_ascii_case("PR") {
            if pr_tok != 0 { return 0.0; }
            if matches!(v_up, b'N' | b'L' | b'H') { pr_tok = v_up; } else { return 0.0; }
        } else if k_raw.eq_ignore_ascii_case("UI") {
            if ui >= 0.0 { return 0.0; }
            ui = match v_up { b'N' => 0.85, b'R' => 0.62, _ => return 0.0 };
        } else if k_raw.eq_ignore_ascii_case("S") {
            if scope_tok != 0 { return 0.0; }
            if matches!(v_up, b'U' | b'C') { scope_tok = v_up; } else { return 0.0; }
        } else if k_raw.eq_ignore_ascii_case("C") {
            if c_w >= 0.0 { return 0.0; }
            c_w = match v_up { b'H' => 0.56, b'L' => 0.22, b'N' => 0.0, _ => return 0.0 };
        } else if k_raw.eq_ignore_ascii_case("I") {
            if i_w >= 0.0 { return 0.0; }
            i_w = match v_up { b'H' => 0.56, b'L' => 0.22, b'N' => 0.0, _ => return 0.0 };
        } else if k_raw.eq_ignore_ascii_case("A") {
            if a_w >= 0.0 { return 0.0; }
            a_w = match v_up { b'H' => 0.56, b'L' => 0.22, b'N' => 0.0, _ => return 0.0 };
        } else {
            return 0.0;
        }
    }

    if av < 0.0 || ac < 0.0 || ui < 0.0 || c_w < 0.0 || i_w < 0.0 || a_w < 0.0 || pr_tok == 0 || scope_tok == 0 {
        return 0.0;
    }
    let scope_changed = scope_tok == b'C';
    let pr = match pr_tok {
        b'N' => 0.85,
        b'L' => if scope_changed { 0.68 } else { 0.62 },
        b'H' => if scope_changed { 0.50 } else { 0.27 },
        _ => return 0.0,
    };

    let iss = 1.0 - ((1.0 - c_w) * (1.0 - i_w) * (1.0 - a_w));
    if iss <= 0.0 {
        return 0.0;
    }
    let impact = if scope_changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
    } else {
        6.42 * iss
    };
    let exploitability = 8.22 * av * ac * pr * ui;
    let raw: f64 = if scope_changed {
        (1.08_f64 * (impact + exploitability)).min(10.0_f64)
    } else {
        (impact + exploitability).min(10.0_f64)
    };
    (((raw * 100_000.0_f64).round()) / 10_000.0_f64).ceil() / 10.0_f64
    }))
    .unwrap_or(0.0)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_is_valid_dns_label(ptr: *const u8, len: usize) -> i32 {
    if ptr.is_null() || len == 0 || len > 63 {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let s = unsafe { slice::from_raw_parts(ptr, len) };
        if s[0] == b'-' || s[len - 1] == b'-' {
            return 0;
        }
        for &b in s {
            let low = b.to_ascii_lowercase();
            if !(low.is_ascii_lowercase() || low.is_ascii_digit() || low == b'-') {
                return 0;
            }
        }
        1
    }))
    .unwrap_or(0)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_tech_fingerprint_mask(data_ptr: *const u8, data_len: usize) -> u32 {
    if data_ptr.is_null() || data_len < 4 || data_len > MAX_FFI_SLICE_LEN {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
    let data = unsafe { slice::from_raw_parts(data_ptr, data_len) };
    let mut mask = 0u32;
    for i in 0..data_len {
        let rem = &data[i..];
        match rem[0].to_ascii_lowercase() {
            b'c' => {
                if (mask & 1) == 0 && (match_ci_rs(rem, b"cf-ray") || match_ci_rs(rem, b"cloudflare") || match_ci_rs(rem, b"cloudfront")) { mask |= 1; }
                if (mask & 4) == 0 && match_ci_rs(rem, b"csrftoken") { mask |= 4; }
            }
            b'x' => {
                if (mask & 1) == 0 && (match_ci_rs(rem, b"x-amz-cf-id") || match_ci_rs(rem, b"x-fastly") || match_ci_rs(rem, b"x-akamai")) { mask |= 1; }
                if (mask & 64) == 0 && (match_ci_rs(rem, b"x-kong-") || match_ci_rs(rem, b"x-envoy-")) { mask |= 64; }
                if (mask & 256) == 0 && match_ci_rs(rem, b"x-litellm-") { mask |= 256; }
            }
            b'_' => {
                if (mask & 2) == 0 && (match_ci_rs(rem, b"__next_data__") || match_ci_rs(rem, b"__nuxt__")) { mask |= 2; }
                if (mask & 128) == 0 && match_ci_rs(rem, b"_gitlab_session") { mask |= 128; }
            }
            b'/' => {
                if (mask & 2) == 0 && (match_ci_rs(rem, b"/_next/static/") || match_ci_rs(rem, b"/_nuxt/")) { mask |= 2; }
                if (mask & 8) == 0 && (match_ci_rs(rem, b"/wp-content/") || match_ci_rs(rem, b"/wp-includes/") || match_ci_rs(rem, b"/bitrix/")) { mask |= 8; }
            }
            b'l' => {
                if (mask & 4) == 0 && match_ci_rs(rem, b"laravel_session") { mask |= 4; }
            }
            b'j' => {
                if (mask & 4) == 0 && match_ci_rs(rem, b"jsessionid") { mask |= 4; }
                if (mask & 8) == 0 && match_ci_rs(rem, b"joomla!") { mask |= 8; }
            }
            b'k' => {
                if (mask & 16) == 0 && match_ci_rs(rem, b"keycloak") { mask |= 16; }
            }
            b's' => {
                if (mask & 32) == 0 && match_ci_rs(rem, b"supabase.co") { mask |= 32; }
            }
            b'g' => {
                if (mask & 128) == 0 && match_ci_rs(rem, b"grafanabootdata") { mask |= 128; }
            }
            b'a' => {
                if (mask & 4) == 0 && match_ci_rs(rem, b"asp.net_sessionid") { mask |= 4; }
                if (mask & 16) == 0 && match_ci_rs(rem, b"auth_session_id") { mask |= 16; }
                if (mask & 64) == 0 && match_ci_rs(rem, b"apisix") { mask |= 64; }
                if (mask & 128) == 0 && match_ci_rs(rem, b"atlassian.xsrf") { mask |= 128; }
            }
            _ => {}
        }
        if mask == 0x1FF {
            break;
        }
    }
    mask
    }))
    .unwrap_or(0)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_kev_cve_count() -> u32 {
    rust_kev_cve_part3::total_kev_cve_count()
}

#[no_mangle]
pub extern "C" fn deadhand_rust_cpe_count() -> u32 {
    rust_cpe_advisory_engine::CPE_PRODUCTS.len() as u32
}

#[no_mangle]
pub extern "C" fn deadhand_rust_lookup_cve_json(
    cve_ptr: *const u8,
    cve_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 2 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe { *out_ptr = 0; }
    if cve_ptr.is_null() || cve_len == 0 {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(cve_ptr, cve_len) else {
            return 0;
        };
        let cve_str = match std::str::from_utf8(raw) {
            Ok(s) => s,
            Err(_) => return 0,
        };
        if let Some(json_s) = rust_kev_cve_part3::lookup_cve_json(cve_str) {
            if write_c_buf(json_s.as_bytes(), out_ptr, out_cap) {
                return 1;
            }
            return -2;
        }
        0
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_consolidate_cpe_json(
    obs_ptr: *const u8,
    obs_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe { *out_ptr = 0; }
    if obs_ptr.is_null() || obs_len == 0 {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(obs_ptr, obs_len) else {
            return -1;
        };
        let obs_str = match std::str::from_utf8(raw) {
            Ok(s) => s,
            Err(_) => return -1,
        };
        let json_s = rust_cpe_consolidator::consolidate_cpe_and_audit_json(obs_str);
        if write_c_buf(json_s.as_bytes(), out_ptr, out_cap) {
            return 1;
        }
        -2
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_strip_comments(
    src_ptr: *const u8,
    src_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 2 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe { *out_ptr = 0; }
    if src_ptr.is_null() || src_len == 0 {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(src_ptr, src_len) else {
            return -1;
        };
        let cleaned = rust_sast_lexer_engine::strip_comments_preserve_lines(raw);
        if cleaned.len() <= i32::MAX as usize && write_c_buf(&cleaned, out_ptr, out_cap) {
            return cleaned.len() as i32;
        }
        -2
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_lexical_metrics(
    src_ptr: *const u8,
    src_len: usize,
) -> u64 {
    if src_ptr.is_null() || src_len == 0 || src_len > MAX_FFI_SLICE_LEN {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let raw = unsafe { slice::from_raw_parts(src_ptr, src_len) };
        let (_, _, fp) = rust_sast_lexer_engine::lexical_scope_metrics(raw);
        fp
    }))
    .unwrap_or(0)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_strip_comments_lang(
    src_ptr: *const u8,
    src_len: usize,
    lang_ptr: *const u8,
    lang_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 2 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe { *out_ptr = 0; }
    if src_ptr.is_null() || src_len == 0 {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(src_ptr, src_len) else {
            return -1;
        };
        let ltag = if lang_ptr.is_null() || lang_len == 0 {
            &[][..]
        } else if let Some(lt) = ffi_slice(lang_ptr, lang_len) {
            lt
        } else {
            return -1;
        };
        let lang = rust_sast_lexer_engine::SourceLang::from_tag_or_sniff(ltag, raw);
        let cleaned = rust_sast_lexer_engine::strip_comments_for_lang(raw, lang);
        if cleaned.len() <= i32::MAX as usize && write_c_buf(&cleaned, out_ptr, out_cap) {
            return cleaned.len() as i32;
        }
        -2
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_triage_brocards_score(
    tsv_ptr: *const u8,
    tsv_len: usize,
    qod: i32,
) -> i32 {
    if tsv_ptr.is_null() || tsv_len == 0 || tsv_len > MAX_FFI_SLICE_LEN {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let raw = unsafe { slice::from_raw_parts(tsv_ptr, tsv_len) };
        let s = match std::str::from_utf8(raw) {
            Ok(v) => v,
            Err(_) => return 0,
        };
        let mut parts = s.splitn(5, '\t');
        let sev = parts.next().unwrap_or("");
        let cwe = parts.next().unwrap_or("");
        let asset = parts.next().unwrap_or("");
        let ev = parts.next().unwrap_or("");
        let rem = parts.next().unwrap_or("");
        rust_cpe_consolidator::evaluate_seven_triage_brocards(sev, cwe, asset, ev, rem, qod)
    }))
    .unwrap_or(0)
}

fn path_has_object_id_segment(path_s: &str) -> bool {
    let clean = path_s.split('?').next().unwrap_or("");
    for seg in clean.split('/') {
        let st = seg.trim();
        if st.is_empty() {
            continue;
        }
        if st == "{param}" {
            return true;
        }
        let sb = st.as_bytes();
        if (sb[0] == b'v' || sb[0] == b'V') && sb.len() >= 2 && sb[1..].iter().all(|c| c.is_ascii_digit() || *c == b'.') {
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
        if sb.len() >= 4
            && (st.contains('_') || st.contains('-'))
            && sb.iter().any(|c| c.is_ascii_digit())
        {
            return true;
        }
    }
    false
}

fn extract_json_id_pairs<'a>(body: &'a str) -> Vec<(&'a str, &'a str)> {
    const ID_KEYS: &[&str] = &[
        "id", "uuid", "_id", "user_id", "userId", "account_id", "accountId",
        "order_id", "orderId", "owner_id", "ownerId", "email",
    ];
    let mut out = Vec::new();
    let bytes = body.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' {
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
            let key = &body[ks..ke];
            i = ke + 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b':' && ID_KEYS.iter().any(|k| *k == key) {
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i < bytes.len() {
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
                            if ve > vs {
                                let val = &body[vs..ve];
                                if val != "null" && val != "0" {
                                    out.push((key, val));
                                }
                            }
                            i = ve + 1;
                            continue;
                        }
                    } else if bytes[i].is_ascii_digit() {
                        let vs = i;
                        let mut ve = vs;
                        while ve < bytes.len() && (bytes[ve].is_ascii_digit() || bytes[ve] == b'.') {
                            ve += 1;
                        }
                        let val = &body[vs..ve];
                        if val != "0" {
                            out.push((key, val));
                        }
                        i = ve;
                        continue;
                    }
                }
            }
            continue;
        }
        i += 1;
    }
    out
}

#[no_mangle]
pub extern "C" fn deadhand_rust_verify_access_diff(
    path_ptr: *const u8,
    path_len: usize,
    body_a_ptr: *const u8,
    body_a_len: usize,
    body_b_ptr: *const u8,
    body_b_len: usize,
) -> i32 {
    if path_ptr.is_null()
        || path_len == 0
        || path_len > MAX_FFI_SLICE_LEN
        || body_a_ptr.is_null()
        || body_a_len < 16
        || body_a_len > MAX_FFI_SLICE_LEN
        || body_b_ptr.is_null()
        || body_b_len < 16
        || body_b_len > MAX_FFI_SLICE_LEN
    {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let p_raw = unsafe { slice::from_raw_parts(path_ptr, path_len) };
        let a_raw = unsafe { slice::from_raw_parts(body_a_ptr, body_a_len) };
        let b_raw = unsafe { slice::from_raw_parts(body_b_ptr, body_b_len) };
        let (Ok(path_s), Ok(body_a), Ok(body_b)) = (
            std::str::from_utf8(p_raw),
            std::str::from_utf8(a_raw),
            std::str::from_utf8(b_raw),
        ) else {
            return 0;
        };
        if !path_has_object_id_segment(path_s) {
            return 0;
        }
        let ids_a = extract_json_id_pairs(body_a);
        let ids_b = extract_json_id_pairs(body_b);
        if !ids_a.is_empty() && !ids_b.is_empty() {
            for (ka, va) in &ids_a {
                if ids_b.iter().any(|(kb, vb)| kb == ka && vb == va) {
                    return 1;
                }
            }
            return 0;
        }
        let ta = body_a.trim();
        let tb = body_b.trim();
        if ta.len() >= 32 && ta == tb { 1 } else { 0 }
    }))
    .unwrap_or(0)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_score_attack_graph(
    tsv_ptr: *const u8,
    tsv_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe { *out_ptr = 0; }
    if tsv_ptr.is_null() || tsv_len == 0 {
        return if write_c_buf(b"[]", out_ptr, out_cap) { 0 } else { -2 };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(tsv_ptr, tsv_len) else {
            return -1;
        };
        let Ok(tsv_s) = std::str::from_utf8(raw) else {
            return -1;
        };
        let json_s = rust_attack_graph_scorer::score_attack_graph_json(tsv_s);
        if write_c_buf(json_s.as_bytes(), out_ptr, out_cap) {
            return 1;
        }
        -2
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_refute_triage_7gate(
    tsv_ptr: *const u8,
    tsv_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe { *out_ptr = 0; }
    if tsv_ptr.is_null() || tsv_len == 0 {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(tsv_ptr, tsv_len) else {
            return -1;
        };
        let Ok(tsv_s) = std::str::from_utf8(raw) else {
            return -1;
        };
        let json_s = rust_attack_graph_scorer::refute_triage_seven_gates_json(tsv_s);
        if write_c_buf(json_s.as_bytes(), out_ptr, out_cap) {
            return 1;
        }
        -2
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_taint_flow_v2(
    src_ptr: *const u8,
    src_len: usize,
    lang_ptr: *const u8,
    lang_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe { *out_ptr = 0; }
    if src_ptr.is_null() || src_len == 0 {
        return if write_c_buf(b"[]", out_ptr, out_cap) { 0 } else { -2 };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(src_raw) = ffi_slice(src_ptr, src_len) else {
            return -1;
        };
        let ltag = if lang_ptr.is_null() || lang_len == 0 {
            &[][..]
        } else if let Some(lt) = ffi_slice(lang_ptr, lang_len) {
            lt
        } else {
            return -1;
        };
        let json_s = rust_attack_graph_scorer::analyze_taint_flow_v2_json(src_raw, ltag);
        if write_c_buf(json_s.as_bytes(), out_ptr, out_cap) {
            return 1;
        }
        -2
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_audit_k8s_posture(
    yaml_ptr: *const u8,
    yaml_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe { *out_ptr = 0; }
    if yaml_ptr.is_null() || yaml_len == 0 {
        return if write_c_buf(b"[]", out_ptr, out_cap) { 0 } else { -2 };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(yaml_ptr, yaml_len) else {
            return -1;
        };
        let Ok(yaml_s) = std::str::from_utf8(raw) else {
            return -1;
        };
        let json_s = rust_k8s_posture_auditor::audit_k8s_posture_json(yaml_s);
        if write_c_buf(json_s.as_bytes(), out_ptr, out_cap) {
            return 1;
        }
        -2
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_extract_js_surface_json(
    src_ptr: *const u8,
    src_len: usize,
    url_ptr: *const u8,
    url_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe { *out_ptr = 0; }
    if src_ptr.is_null() || src_len == 0 {
        return if write_c_buf(b"{}", out_ptr, out_cap) { 0 } else { -2 };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(src_raw) = ffi_slice(src_ptr, src_len) else {
            return -1;
        };
        let url_s = if url_ptr.is_null() || url_len == 0 {
            ""
        } else if let Some(u_raw) = ffi_slice(url_ptr, url_len) {
            std::str::from_utf8(u_raw).unwrap_or("")
        } else {
            return -1;
        };
        let json_s = rust_js_sourcemap_extractor::extract_js_surface_json(src_raw, url_s);
        if write_c_buf(json_s.as_bytes(), out_ptr, out_cap) {
            return 1;
        }
        -2
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_parse_sourcemap_json(
    map_ptr: *const u8,
    map_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe { *out_ptr = 0; }
    if map_ptr.is_null() || map_len == 0 {
        return if write_c_buf(b"{\"valid\":false}", out_ptr, out_cap) { 0 } else { -2 };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(map_raw) = ffi_slice(map_ptr, map_len) else {
            return -1;
        };
        let json_s = rust_js_sourcemap_extractor::parse_sourcemap_bundle_json(map_raw);
        if write_c_buf(json_s.as_bytes(), out_ptr, out_cap) {
            return 1;
        }
        -2
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_distro_pkg_comparable(
    inst_ptr: *const u8,
    inst_len: usize,
    fix_ptr: *const u8,
    fix_len: usize,
) -> i32 {
    if inst_ptr.is_null()
        || fix_ptr.is_null()
        || inst_len == 0
        || fix_len == 0
        || inst_len > MAX_FFI_SLICE_LEN
        || fix_len > MAX_FFI_SLICE_LEN
    {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let inst_b = unsafe { slice::from_raw_parts(inst_ptr, inst_len) };
        let fix_b = unsafe { slice::from_raw_parts(fix_ptr, fix_len) };
        if rust_attack_graph_scorer::is_distro_pkg_comparable_notus(inst_b, fix_b) {
            1
        } else {
            0
        }
    }))
    .unwrap_or(0)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_threat_bt_score(
    base_cvss: f64,
    is_kev: i32,
    epss_prob: f64,
    qod: i32,
    acr: i32,
) -> f64 {
    catch_unwind(AssertUnwindSafe(|| {
        rust_attack_graph_scorer::compute_threat_bt_score(base_cvss, is_kev != 0, epss_prob, qod, acr)
    }))
    .unwrap_or(0.0)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_is_authentic_secret(
    val_ptr: *const u8,
    val_len: usize,
) -> i32 {
    if val_ptr.is_null() || val_len == 0 || val_len > MAX_FFI_SLICE_LEN {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let val_b = unsafe { slice::from_raw_parts(val_ptr, val_len) };
        if rust_attack_graph_scorer::is_authentic_secret_token(val_b) {
            1
        } else {
            0
        }
    }))
    .unwrap_or(0)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_kernel_selftest() -> i32 {
    catch_unwind(AssertUnwindSafe(|| rust_kernel_selftest::run_all_rust_kernel_selftests())).unwrap_or(-99)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_verify_reflection_context_json(
    body_ptr: *const u8,
    body_len: usize,
    ctype_ptr: *const u8,
    ctype_len: usize,
    marker_ptr: *const u8,
    marker_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe {
        *out_ptr = 0;
    }
    if body_ptr.is_null() || body_len == 0 || marker_ptr.is_null() || marker_len == 0 {
        return if write_c_buf(b"{\"executable\":false,\"verdict\":\"SAFE_EMPTY\"}", out_ptr, out_cap) {
            0
        } else {
            -2
        };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let (Some(body_b), Some(marker_b)) = (ffi_slice(body_ptr, body_len), ffi_slice(marker_ptr, marker_len)) else {
            return -1;
        };
        let ctype_b = if ctype_ptr.is_null() || ctype_len == 0 {
            &b"text/html"[..]
        } else if let Some(ct) = ffi_slice(ctype_ptr, ctype_len) {
            ct
        } else {
            return -1;
        };
        let json_s = rust_dast_context_analyzer::analyze_reflection_context_json(body_b, ctype_b, marker_b);
        if write_c_buf(json_s.as_bytes(), out_ptr, out_cap) {
            1
        } else {
            -2
        }
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_verify_authz_ownership_json(
    tsv_ptr: *const u8,
    tsv_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe {
        *out_ptr = 0;
    }
    if tsv_ptr.is_null() || tsv_len == 0 {
        return if write_c_buf(b"[]", out_ptr, out_cap) { 0 } else { -2 };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(tsv_ptr, tsv_len) else {
            return -1;
        };
        let Ok(tsv_s) = std::str::from_utf8(raw) else {
            return -1;
        };
        let json_s = rust_authz_jwt_analyzer::verify_authz_ownership_tsv_json(tsv_s);
        if write_c_buf(json_s.as_bytes(), out_ptr, out_cap) {
            1
        } else {
            -2
        }
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_audit_jwt_and_oidc_json(
    tsv_ptr: *const u8,
    tsv_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe {
        *out_ptr = 0;
    }
    if tsv_ptr.is_null() || tsv_len == 0 {
        return if write_c_buf(b"[]", out_ptr, out_cap) { 0 } else { -2 };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(tsv_ptr, tsv_len) else {
            return -1;
        };
        let Ok(tsv_s) = std::str::from_utf8(raw) else {
            return -1;
        };
        let json_s = rust_authz_jwt_analyzer::audit_jwt_and_oidc_tsv_json(tsv_s);
        if write_c_buf(json_s.as_bytes(), out_ptr, out_cap) {
            1
        } else {
            -2
        }
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_verify_sca_reachability_json(
    tsv_ptr: *const u8,
    tsv_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe {
        *out_ptr = 0;
    }
    if tsv_ptr.is_null() || tsv_len == 0 {
        return if write_c_buf(b"[]", out_ptr, out_cap) { 0 } else { -2 };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(tsv_ptr, tsv_len) else {
            return -1;
        };
        let Ok(tsv_s) = std::str::from_utf8(raw) else {
            return -1;
        };
        let json_s = rust_supply_chain_vex::verify_sca_reachability_tsv_json(tsv_s);
        if write_c_buf(json_s.as_bytes(), out_ptr, out_cap) {
            1
        } else {
            -2
        }
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_verify_token_checksum_json(
    tsv_ptr: *const u8,
    tsv_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe {
        *out_ptr = 0;
    }
    if tsv_ptr.is_null() || tsv_len == 0 {
        return if write_c_buf(b"[]", out_ptr, out_cap) { 0 } else { -2 };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(tsv_ptr, tsv_len) else {
            return -1;
        };
        let Ok(tsv_s) = std::str::from_utf8(raw) else {
            return -1;
        };
        let json_s = rust_supply_chain_vex::verify_token_checksum_tsv_json(tsv_s);
        if write_c_buf(json_s.as_bytes(), out_ptr, out_cap) {
            1
        } else {
            -2
        }
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_compute_chokepoint_remediations_json(
    tsv_ptr: *const u8,
    tsv_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe {
        *out_ptr = 0;
    }
    if tsv_ptr.is_null() || tsv_len == 0 {
        return if write_c_buf(b"[]", out_ptr, out_cap) { 0 } else { -2 };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(tsv_ptr, tsv_len) else {
            return -1;
        };
        let Ok(tsv_s) = std::str::from_utf8(raw) else {
            return -1;
        };
        let json_s = rust_supply_chain_vex::compute_chokepoint_remediations_tsv_json(tsv_s);
        if write_c_buf(json_s.as_bytes(), out_ptr, out_cap) {
            1
        } else {
            -2
        }
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_audit_http_posture_json(
    tsv_ptr: *const u8,
    tsv_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe {
        *out_ptr = 0;
    }
    if tsv_ptr.is_null() || tsv_len == 0 {
        return if write_c_buf(b"{\"findings\":[],\"jwt_cookies\":[]}", out_ptr, out_cap) { 0 } else { -2 };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(tsv_ptr, tsv_len) else {
            return -1;
        };
        let Ok(tsv_s) = std::str::from_utf8(raw) else {
            return -1;
        };
        let json_s = rust_vuln_posture_engine::audit_http_and_tls_posture_tsv_json(tsv_s);
        if write_c_buf(json_s.as_bytes(), out_ptr, out_cap) { 1 } else { -2 }
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_audit_open_ports_json(
    tsv_ptr: *const u8,
    tsv_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe {
        *out_ptr = 0;
    }
    if tsv_ptr.is_null() || tsv_len == 0 {
        return if write_c_buf(b"[]", out_ptr, out_cap) { 0 } else { -2 };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(tsv_ptr, tsv_len) else {
            return -1;
        };
        let Ok(tsv_s) = std::str::from_utf8(raw) else {
            return -1;
        };
        let json_s = rust_vuln_posture_engine::audit_open_ports_posture_tsv_json(tsv_s);
        if write_c_buf(json_s.as_bytes(), out_ptr, out_cap) { 1 } else { -2 }
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_consolidate_js_surface_json(
    tsv_ptr: *const u8,
    tsv_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe {
        *out_ptr = 0;
    }
    if tsv_ptr.is_null() || tsv_len == 0 {
        return if write_c_buf(b"[]", out_ptr, out_cap) { 0 } else { -2 };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(tsv_ptr, tsv_len) else {
            return -1;
        };
        let Ok(tsv_s) = std::str::from_utf8(raw) else {
            return -1;
        };
        let json_s = rust_vuln_posture_engine::consolidate_js_surface_tsv_json(tsv_s);
        if write_c_buf(json_s.as_bytes(), out_ptr, out_cap) { 1 } else { -2 }
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_is_exempt_cookie(
    name_ptr: *const u8,
    name_len: usize,
) -> i32 {
    if name_ptr.is_null() || name_len == 0 || name_len > MAX_FFI_SLICE_LEN {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let raw = unsafe { slice::from_raw_parts(name_ptr, name_len) };
        let Ok(name_s) = std::str::from_utf8(raw) else {
            return 0;
        };
        if rust_vuln_posture_engine::is_exempt_cookie_name_rs(name_s) {
            1
        } else {
            0
        }
    }))
    .unwrap_or(0)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_canonicalize_finding_json(
    tsv_ptr: *const u8,
    tsv_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe {
        *out_ptr = 0;
    }
    if tsv_ptr.is_null() || tsv_len == 0 {
        return if write_c_buf(b"{}", out_ptr, out_cap) { 0 } else { -2 };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(tsv_ptr, tsv_len) else {
            return -1;
        };
        let Ok(tsv_s) = std::str::from_utf8(raw) else {
            return -1;
        };
        let json_s = rust_attack_graph_scorer::canonicalize_finding_tsv_json(tsv_s);
        if write_c_buf(json_s.as_bytes(), out_ptr, out_cap) { 1 } else { -2 }
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_analyze_sast_polyglot_json(
    tsv_ptr: *const u8,
    tsv_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe {
        *out_ptr = 0;
    }
    if tsv_ptr.is_null() || tsv_len == 0 {
        return if write_c_buf(b"[]", out_ptr, out_cap) { 0 } else { -2 };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(tsv_ptr, tsv_len) else {
            return -1;
        };
        let Ok(tsv_s) = std::str::from_utf8(raw) else {
            return -1;
        };
        let json_s = rust_sast_sharp_engine::analyze_sast_polyglot_payload_json(tsv_s);
        if write_c_buf(json_s.as_bytes(), out_ptr, out_cap) { 1 } else { -2 }
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_audit_iac_and_cicd_json(
    tsv_ptr: *const u8,
    tsv_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe {
        *out_ptr = 0;
    }
    if tsv_ptr.is_null() || tsv_len == 0 {
        return if write_c_buf(b"[]", out_ptr, out_cap) { 0 } else { -2 };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(tsv_ptr, tsv_len) else {
            return -1;
        };
        let Ok(tsv_s) = std::str::from_utf8(raw) else {
            return -1;
        };
        let json_s = rust_k8s_posture_auditor::audit_iac_and_cicd_payload_json(tsv_s);
        if write_c_buf(json_s.as_bytes(), out_ptr, out_cap) { 1 } else { -2 }
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_extract_html_surface_json(
    html_ptr: *const u8,
    html_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe {
        *out_ptr = 0;
    }
    if html_ptr.is_null() || html_len == 0 {
        return if write_c_buf(b"{}", out_ptr, out_cap) { 0 } else { -2 };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(html_ptr, html_len) else {
            return -1;
        };
        let Ok(html_s) = std::str::from_utf8(raw) else {
            return -1;
        };
        let json_s = rust_html_surface_lexer::extract_html_surface_json(html_s);
        if write_c_buf(json_s.as_bytes(), out_ptr, out_cap) { 1 } else { -2 }
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_correlate_and_build_chains_json(
    json_ptr: *const u8,
    json_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe {
        *out_ptr = 0;
    }
    if json_ptr.is_null() || json_len == 0 {
        return if write_c_buf(b"{}", out_ptr, out_cap) { 0 } else { -2 };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(json_ptr, json_len) else {
            return -1;
        };
        let Ok(json_s) = std::str::from_utf8(raw) else {
            return -1;
        };
        let out_s = rust_graph_chain_synthesizer::correlate_and_build_chains_json(json_s);
        if write_c_buf(out_s.as_bytes(), out_ptr, out_cap) { 1 } else { -2 }
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_analyze_cross_file_sast_json(
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe {
        *out_ptr = 0;
    }
    if in_ptr.is_null() || in_len == 0 {
        return if write_c_buf(b"[]", out_ptr, out_cap) { 0 } else { -2 };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(in_ptr, in_len) else {
            return -1;
        };
        let Ok(in_str) = std::str::from_utf8(raw) else {
            return -1;
        };
        let out_s = rust_sast_interproc_graph::analyze_cross_file_sast_json(in_str);
        if write_c_buf(out_s.as_bytes(), out_ptr, out_cap) {
            1
        } else {
            -2
        }
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_analyze_ast_cfg_ssa_json(
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe {
                *out_ptr = 0;
            }
        }
        return -2;
    }
    unsafe {
        *out_ptr = 0;
    }
    if in_ptr.is_null() || in_len == 0 {
        return if write_c_buf(b"{\"abi\":1000,\"files\":[]}", out_ptr, out_cap) {
            0
        } else {
            -2
        };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(in_ptr, in_len) else {
            return -1;
        };
        let Ok(in_str) = std::str::from_utf8(raw) else {
            return -1;
        };
        let out_s = rust_sast_ast_cfg_ssa::analyze_ast_cfg_ssa_json(in_str);
        if write_c_buf(out_s.as_bytes(), out_ptr, out_cap) {
            1
        } else {
            -2
        }
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_parse_lockfiles_json(
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe {
        *out_ptr = 0;
    }
    if in_ptr.is_null() || in_len == 0 {
        return if write_c_buf(b"{}", out_ptr, out_cap) { 0 } else { -2 };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(in_ptr, in_len) else {
            return -1;
        };
        let Ok(in_str) = std::str::from_utf8(raw) else {
            return -1;
        };
        let out_s = rust_sca_lockfile_parser::parse_lockfiles_payload_json(in_str);
        if write_c_buf(out_s.as_bytes(), out_ptr, out_cap) {
            1
        } else {
            -2
        }
    }))
    .unwrap_or(-1)
}

fn json_esc_lsc(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 4);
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

fn is_apk_rev_bytes(rev: &[u8]) -> bool {
    rev.len() >= 2
        && (rev[0] == b'r' || rev[0] == b'R')
        && rev[1..].iter().all(|b| b.is_ascii_digit())
}

fn upstream_branch_matches(up_i: &[u8], rev_i: &[u8], up_f: &[u8], rev_f: &[u8]) -> bool {
    let mut it_i = up_i.split(|&b| b == b'.');
    let mut it_f = up_f.split(|&b| b == b'.');
    let s0_i = it_i.next();
    let s0_f = it_f.next();
    if s0_i.is_none() || s0_i != s0_f {
        return false;
    }
    if (rev_i.is_empty() && rev_f.is_empty()) || is_apk_rev_bytes(rev_i) || is_apk_rev_bytes(rev_f) {
        return true;
    }
    it_i.next() == it_f.next()
}

pub(crate) fn match_distro_lsc_batch_payload_json(in_str: &str) -> String {
    use rust_k8s_posture_auditor::{parse_j_val, JsonVal};
    let Some((root, _)) = parse_j_val(in_str.as_bytes(), 0, 0) else {
        return "{\"abi\":1000,\"matches\":[]}".to_string();
    };
    let pkgs_slice: &[JsonVal] = if let Some(arr) = root.get("packages").and_then(|v| v.as_arr()) {
        arr
    } else if let Some(arr) = root.as_arr() {
        arr
    } else {
        return "{\"abi\":1000,\"matches\":[]}".to_string();
    };
    let mut out_items: Vec<String> = Vec::new();
    for p_node in pkgs_slice {
        let pkg_name = p_node.get("pkg").and_then(|v| v.as_str()).unwrap_or("").trim();
        let inst_ver = p_node.get("installed").and_then(|v| v.as_str()).unwrap_or("").trim();
        if pkg_name.is_empty() || inst_ver.is_empty() {
            continue;
        }
        let (ep_i, up_i, rev_i) = parse_distro_bytes(inst_ver.as_bytes());
        if up_i.is_empty() {
            continue;
        }
        let Some(cands) = p_node.get("candidates").and_then(|v| v.as_arr()) else {
            continue;
        };
        let mut matched_cves: Vec<String> = Vec::new();
        let mut seen_cves: HashSet<String> = HashSet::new();
        let mut best_cvss = 0.0f64;
        let mut best_cwe = "CWE-1104".to_string();
        let mut best_fixed = String::new();
        for c_node in cands {
            let cve = c_node.get("cve").and_then(|v| v.as_str()).unwrap_or("").trim();
            let min_v = c_node.get("min_ver").or_else(|| c_node.get("min")).and_then(|v| v.as_str()).unwrap_or("*").trim();
            let fix_v = c_node.get("fixed_ver").or_else(|| c_node.get("max_ver")).or_else(|| c_node.get("fixed")).and_then(|v| v.as_str()).unwrap_or("").trim();
            if cve.is_empty() || fix_v.is_empty() || fix_v == "*" || fix_v == "0" || fix_v.contains(' ') || fix_v.starts_with("0~") {
                continue;
            }
            if !rust_attack_graph_scorer::is_distro_pkg_comparable_notus(inst_ver.as_bytes(), fix_v.as_bytes()) {
                continue;
            }
            let (ep_f, up_f, rev_f) = parse_distro_bytes(fix_v.as_bytes());
            if up_f.is_empty() || ep_i != ep_f || !upstream_branch_matches(up_i, rev_i, up_f, rev_f) {
                continue;
            }
            if !min_v.is_empty() && min_v != "*" && min_v != "0" {
                let (ep_m, up_m, rev_m) = parse_distro_bytes(min_v.as_bytes());
                if !up_m.is_empty() {
                    let below_min = if min_v.contains(':') {
                        if ep_i != ep_m {
                            ep_i < ep_m
                        } else {
                            let c_up = cmp_deb_rpm_part(up_i, up_m);
                            if c_up != 0 { c_up < 0 } else { cmp_deb_rpm_part(rev_i, rev_m) < 0 }
                        }
                    } else {
                        let c_up = cmp_deb_rpm_part(up_i, up_m);
                        if c_up != 0 { c_up < 0 } else { cmp_deb_rpm_part(rev_i, rev_m) < 0 }
                    };
                    if below_min {
                        continue;
                    }
                }
            }
            if cmp_distro_ver_bytes(inst_ver.as_bytes(), fix_v.as_bytes()) < 0 {
                if seen_cves.insert(cve.to_string()) {
                    matched_cves.push(cve.to_string());
                }
                let cvss_v = c_node.get("cvss").and_then(|v| v.as_str()).and_then(|s| s.trim().parse::<f64>().ok()).filter(|v| v.is_finite()).unwrap_or(0.0);
                let cwe_v = c_node.get("cwe").and_then(|v| v.as_str()).unwrap_or("").trim();
                if cvss_v > best_cvss {
                    best_cvss = cvss_v;
                    if !cwe_v.is_empty() {
                        best_cwe = cwe_v.to_string();
                    }
                } else if best_cvss == 0.0 && !cwe_v.is_empty() && best_cwe == "CWE-1104" {
                    best_cwe = cwe_v.to_string();
                }
                if best_fixed.is_empty() || cmp_distro_ver_bytes(best_fixed.as_bytes(), fix_v.as_bytes()) < 0 {
                    best_fixed = fix_v.to_string();
                }
            }
        }
        if !matched_cves.is_empty() && !best_fixed.is_empty() {
            let eff_cvss = if best_cvss > 0.0 { best_cvss } else { 7.5 };
            let sev = if eff_cvss >= 9.0 { "Critical" } else if eff_cvss >= 7.0 { "High" } else { "Medium" };
            let cves_json: Vec<String> = matched_cves.iter().map(|c| format!("\"{}\"", json_esc_lsc(c))).collect();
            out_items.push(format!(
                "{{\"pkg\":\"{}\",\"installed\":\"{}\",\"fixed_ver\":\"{}\",\"cves\":[{}],\"cvss\":{:.1},\"severity\":\"{}\",\"cwe\":\"{}\",\"qod\":97}}",
                json_esc_lsc(pkg_name), json_esc_lsc(inst_ver), json_esc_lsc(&best_fixed), cves_json.join(","), eff_cvss, sev, json_esc_lsc(&best_cwe),
            ));
        }
    }
    format!("{{\"abi\":1000,\"matches\":[{}]}}", out_items.join(","))
}

#[no_mangle]
pub extern "C" fn deadhand_rust_match_distro_lsc_batch_json(
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe {
        *out_ptr = 0;
    }
    if in_ptr.is_null() || in_len == 0 {
        return if write_c_buf(b"{}", out_ptr, out_cap) { 0 } else { -2 };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(in_ptr, in_len) else {
            return -1;
        };
        let Ok(in_str) = std::str::from_utf8(raw) else {
            return -1;
        };
        let out_s = match_distro_lsc_batch_payload_json(in_str);
        if write_c_buf(out_s.as_bytes(), out_ptr, out_cap) {
            1
        } else {
            -2
        }
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_scan_secrets_verified_json(
    src_ptr: *const u8,
    src_len: usize,
    asset_ptr: *const u8,
    asset_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe {
        *out_ptr = 0;
    }
    if src_ptr.is_null() || src_len == 0 {
        return if write_c_buf(b"{}", out_ptr, out_cap) { 0 } else { -2 };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(src_raw) = ffi_slice(src_ptr, src_len) else {
            return -1;
        };
        let Ok(src_s) = std::str::from_utf8(src_raw) else {
            return -1;
        };
        let asset_s = if asset_ptr.is_null() || asset_len == 0 {
            ""
        } else {
            let Some(a_raw) = ffi_slice(asset_ptr, asset_len) else {
                return -1;
            };
            let Ok(a_s) = std::str::from_utf8(a_raw) else {
                return -1;
            };
            a_s
        };
        let out_s = rust_secret_scanner::scan_secrets_verified_json(src_s, asset_s);
        if write_c_buf(out_s.as_bytes(), out_ptr, out_cap) {
            1
        } else {
            -2
        }
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_expand_changed_dependents_json(
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe {
        *out_ptr = 0;
    }
    if in_ptr.is_null() || in_len == 0 {
        return if write_c_buf(b"{}", out_ptr, out_cap) { 0 } else { -2 };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(in_ptr, in_len) else {
            return -1;
        };
        let Ok(in_str) = std::str::from_utf8(raw) else {
            return -1;
        };
        let out_s = rust_sast_interproc_graph::expand_changed_dependents_json(in_str);
        if write_c_buf(out_s.as_bytes(), out_ptr, out_cap) {
            1
        } else {
            -2
        }
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_evaluate_windows_lsc_json(
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe {
        *out_ptr = 0;
    }
    if in_ptr.is_null() || in_len == 0 {
        return if write_c_buf(b"{}", out_ptr, out_cap) { 0 } else { -2 };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(in_ptr, in_len) else {
            return -1;
        };
        let Ok(in_str) = std::str::from_utf8(raw) else {
            return -1;
        };
        let out_s = rust_windows_netos_lsc::evaluate_windows_lsc_json(in_str);
        if write_c_buf(out_s.as_bytes(), out_ptr, out_cap) {
            1
        } else {
            -2
        }
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_audit_netos_config_json(
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe {
        *out_ptr = 0;
    }
    if in_ptr.is_null() || in_len == 0 {
        return if write_c_buf(b"{}", out_ptr, out_cap) { 0 } else { -2 };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(in_ptr, in_len) else {
            return -1;
        };
        let Ok(in_str) = std::str::from_utf8(raw) else {
            return -1;
        };
        let out_s = rust_windows_netos_lsc::audit_netos_config_json(in_str);
        if write_c_buf(out_s.as_bytes(), out_ptr, out_cap) {
            1
        } else {
            -2
        }
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_score_cis_benchmark_json(
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe {
        *out_ptr = 0;
    }
    if in_ptr.is_null() || in_len == 0 {
        return if write_c_buf(b"{}", out_ptr, out_cap) { 0 } else { -2 };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(in_ptr, in_len) else {
            return -1;
        };
        let Ok(in_str) = std::str::from_utf8(raw) else {
            return -1;
        };
        let out_s = rust_cis_benchmark_scorer::score_cis_benchmark_json(in_str);
        if write_c_buf(out_s.as_bytes(), out_ptr, out_cap) {
            1
        } else {
            -2
        }
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_plan_nvt_v3_dag_json(
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe {
        *out_ptr = 0;
    }
    if in_ptr.is_null() || in_len == 0 {
        return if write_c_buf(b"{}", out_ptr, out_cap) { 0 } else { -2 };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(in_ptr, in_len) else {
            return -1;
        };
        let Ok(in_str) = std::str::from_utf8(raw) else {
            return -1;
        };
        let out_s = rust_nvt_v3_dag_planner::plan_nvt_v3_dag_json(in_str);
        if write_c_buf(out_s.as_bytes(), out_ptr, out_cap) {
            1
        } else {
            -2
        }
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_resolve_asset_identity_json(
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe {
        *out_ptr = 0;
    }
    if in_ptr.is_null() || in_len == 0 {
        return if write_c_buf(b"{}", out_ptr, out_cap) { 0 } else { -2 };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(in_ptr, in_len) else {
            return -1;
        };
        let Ok(in_str) = std::str::from_utf8(raw) else {
            return -1;
        };
        let out_s = rust_asset_cmdb_correlator::resolve_asset_identity_json(in_str);
        if write_c_buf(out_s.as_bytes(), out_ptr, out_cap) {
            1
        } else {
            -2
        }
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_evaluate_declarative_benchmarks_json(
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe {
        *out_ptr = 0;
    }
    if in_ptr.is_null() || in_len == 0 {
        return if write_c_buf(b"{}", out_ptr, out_cap) { 0 } else { -2 };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(in_ptr, in_len) else {
            return -1;
        };
        let Ok(in_str) = std::str::from_utf8(raw) else {
            return -1;
        };
        let out_s = rust_declarative_cis_stig::evaluate_declarative_benchmarks_json(in_str);
        if write_c_buf(out_s.as_bytes(), out_ptr, out_cap) {
            1
        } else {
            -2
        }
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_eval_declarative_sast_rules_json(
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe {
        *out_ptr = 0;
    }
    if in_ptr.is_null() || in_len == 0 {
        return if write_c_buf(b"{}", out_ptr, out_cap) { 0 } else { -2 };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(in_ptr, in_len) else {
            return -1;
        };
        let Ok(in_str) = std::str::from_utf8(raw) else {
            return -1;
        };
        let out_s = rust_declarative_sast_rules::evaluate_declarative_sast_rules_json(in_str);
        if write_c_buf(out_s.as_bytes(), out_ptr, out_cap) {
            1
        } else {
            -2
        }
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_evaluate_installed_software_cpe_json(
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe {
        *out_ptr = 0;
    }
    if in_ptr.is_null() || in_len == 0 {
        return if write_c_buf(b"{}", out_ptr, out_cap) { 0 } else { -2 };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(in_ptr, in_len) else {
            return -1;
        };
        let Ok(in_str) = std::str::from_utf8(raw) else {
            return -1;
        };
        let out_s = rust_software_cpe_lsc::evaluate_installed_software_cpe_json(in_str);
        if write_c_buf(out_s.as_bytes(), out_ptr, out_cap) {
            1
        } else {
            -2
        }
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_fingerprint_os_and_device_json(
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe {
        *out_ptr = 0;
    }
    if in_ptr.is_null() || in_len == 0 {
        return if write_c_buf(b"{}", out_ptr, out_cap) { 0 } else { -2 };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(in_ptr, in_len) else {
            return -1;
        };
        let Ok(in_str) = std::str::from_utf8(raw) else {
            return -1;
        };
        let out_s = rust_os_device_fingerprinter::fingerprint_os_and_device_json(in_str);
        if write_c_buf(out_s.as_bytes(), out_ptr, out_cap) {
            1
        } else {
            -2
        }
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_evaluate_cloud_cspm_graph_json(
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe {
        *out_ptr = 0;
    }
    if in_ptr.is_null() || in_len == 0 {
        return if write_c_buf(b"{}", out_ptr, out_cap) { 0 } else { -2 };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(in_ptr, in_len) else {
            return -1;
        };
        let Ok(in_str) = std::str::from_utf8(raw) else {
            return -1;
        };
        let out_s = rust_cloud_iam_graph::evaluate_cloud_cspm_graph_json(in_str);
        if write_c_buf(out_s.as_bytes(), out_ptr, out_cap) {
            1
        } else {
            -2
        }
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_compute_cvss40_json(
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe {
        *out_ptr = 0;
    }
    if in_ptr.is_null() || in_len == 0 {
        return if write_c_buf(b"{}", out_ptr, out_cap) { 0 } else { -2 };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(in_ptr, in_len) else {
            return -1;
        };
        let Ok(in_str) = std::str::from_utf8(raw) else {
            return -1;
        };
        let out_s = rust_cvss40_calculator::compute_cvss40_json(in_str);
        if write_c_buf(out_s.as_bytes(), out_ptr, out_cap) {
            1
        } else {
            -2
        }
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn deadhand_rust_audit_spa_hydration_rsc_json(
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if out_ptr.is_null() {
        return -1;
    }
    if out_cap < 4 {
        if out_cap > 0 {
            unsafe { *out_ptr = 0; }
        }
        return -2;
    }
    unsafe {
        *out_ptr = 0;
    }
    if in_ptr.is_null() || in_len == 0 {
        return if write_c_buf(b"{}", out_ptr, out_cap) { 0 } else { -2 };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = ffi_slice(in_ptr, in_len) else {
            return -1;
        };
        let Ok(in_str) = std::str::from_utf8(raw) else {
            return -1;
        };
        let out_s = rust_spa_rsc_auditor::audit_spa_hydration_rsc_json(in_str);
        if write_c_buf(out_s.as_bytes(), out_ptr, out_cap) {
            1
        } else {
            -2
        }
    }))
    .unwrap_or(-1)
}







