// DEADHAND Bosqich 6: Official FIRST.org CVSS v4.0 MacroVector & Severity-Distance Calculator
// Implements CVSS:4.0 Base + Threat + Environmental (CVSS-BTE) Equivalence Classes (EQ1..EQ6),
// official 270-entry FIRST MacroVector lookup table, proportional severity-distance interpolation,
// and automatic CVSS:3.1 -> CVSS:4.0 canonical vector upgrade (`0` .unwrap()/.expect()).
// SPDX-License-Identifier: MIT

use std::collections::HashMap;

const MACRO_VECTOR_LOOKUP: [(&str, f64); 270] = [
    ("000000", 10.0), ("000001", 9.9), ("000010", 9.8), ("000011", 9.5), ("000020", 9.5), ("000021", 9.2),
    ("000100", 10.0), ("000101", 9.6), ("000110", 9.3), ("000111", 8.7), ("000120", 9.1), ("000121", 8.1),
    ("000200", 9.3),  ("000201", 9.0), ("000210", 8.9), ("000211", 8.0), ("000220", 8.1), ("000221", 6.8),
    ("001000", 9.8),  ("001001", 9.5), ("001010", 9.5), ("001011", 9.2), ("001020", 9.0), ("001021", 8.4),
    ("001100", 9.3),  ("001101", 9.2), ("001110", 8.9), ("001111", 8.1), ("001120", 8.1), ("001121", 6.5),
    ("001200", 8.8),  ("001201", 8.0), ("001210", 7.8), ("001211", 7.0), ("001220", 6.9), ("001221", 4.8),
    ("002001", 9.2),  ("002011", 8.2), ("002021", 7.2),
    ("002101", 7.9),  ("002111", 6.9), ("002121", 5.0),
    ("002201", 6.9),  ("002211", 5.5), ("002221", 2.7),
    ("010000", 9.9),  ("010001", 9.7), ("010010", 9.5), ("010011", 9.2), ("010020", 9.2), ("010021", 8.5),
    ("010100", 9.5),  ("010101", 9.1), ("010110", 9.0), ("010111", 8.3), ("010120", 8.4), ("010121", 7.1),
    ("010200", 9.2),  ("010201", 8.1), ("010210", 8.2), ("010211", 7.1), ("010220", 7.2), ("010221", 5.3),
    ("011000", 9.5),  ("011001", 9.3), ("011010", 9.2), ("011011", 8.5), ("011020", 8.5), ("011021", 7.3),
    ("011100", 9.2),  ("011101", 8.2), ("011110", 8.0), ("011111", 7.2), ("011120", 7.0), ("011121", 5.9),
    ("011200", 8.4),  ("011201", 7.0), ("011210", 7.1), ("011211", 5.2), ("011220", 5.0), ("011221", 3.0),
    ("012001", 8.6),  ("012011", 7.5), ("012021", 5.2),
    ("012101", 7.1),  ("012111", 5.2), ("012121", 2.9),
    ("012201", 6.3),  ("012211", 2.9), ("012221", 1.7),
    ("100000", 9.8),  ("100001", 9.5), ("100010", 9.4), ("100011", 8.7), ("100020", 9.1), ("100021", 8.1),
    ("100100", 9.4),  ("100101", 8.9), ("100110", 8.6), ("100111", 7.4), ("100120", 7.7), ("100121", 6.4),
    ("100200", 8.7),  ("100201", 7.5), ("100210", 7.4), ("100211", 6.3), ("100220", 6.3), ("100221", 4.9),
    ("101000", 9.4),  ("101001", 8.9), ("101010", 8.8), ("101011", 7.7), ("101020", 7.6), ("101021", 6.7),
    ("101100", 8.6),  ("101101", 7.6), ("101110", 7.4), ("101111", 5.8), ("101120", 5.9), ("101121", 5.0),
    ("101200", 7.2),  ("101201", 5.7), ("101210", 5.7), ("101211", 5.2), ("101220", 5.2), ("101221", 2.5),
    ("102001", 8.3),  ("102011", 7.0), ("102021", 5.4),
    ("102101", 6.5),  ("102111", 5.8), ("102121", 2.6),
    ("102201", 5.3),  ("102211", 2.1), ("102221", 1.3),
    ("110000", 9.5),  ("110001", 9.0), ("110010", 8.8), ("110011", 7.6), ("110020", 7.6), ("110021", 7.0),
    ("110100", 9.0),  ("110101", 7.7), ("110110", 7.5), ("110111", 6.2), ("110120", 6.1), ("110121", 5.3),
    ("110200", 7.7),  ("110201", 6.6), ("110210", 6.8), ("110211", 5.9), ("110220", 5.2), ("110221", 3.0),
    ("111000", 8.9),  ("111001", 7.8), ("111010", 7.6), ("111011", 6.7), ("111020", 6.2), ("111021", 5.8),
    ("111100", 7.4),  ("111101", 5.9), ("111110", 5.7), ("111111", 5.7), ("111120", 4.7), ("111121", 2.3),
    ("111200", 6.1),  ("111201", 5.2), ("111210", 5.7), ("111211", 2.9), ("111220", 2.4), ("111221", 1.6),
    ("112001", 7.1),  ("112011", 5.9), ("112021", 3.0),
    ("112101", 5.8),  ("112111", 2.6), ("112121", 1.5),
    ("112201", 2.3),  ("112211", 1.3), ("112221", 0.6),
    ("200000", 9.3),  ("200001", 8.7), ("200010", 8.6), ("200011", 7.2), ("200020", 7.5), ("200021", 5.8),
    ("200100", 8.6),  ("200101", 7.4), ("200110", 7.4), ("200111", 6.1), ("200120", 5.6), ("200121", 3.4),
    ("200200", 7.0),  ("200201", 5.4), ("200210", 5.2), ("200211", 4.0), ("200220", 4.0), ("200221", 2.2),
    ("201000", 8.5),  ("201001", 7.5), ("201010", 7.4), ("201011", 5.5), ("201020", 6.2), ("201021", 5.1),
    ("201100", 7.2),  ("201101", 5.7), ("201110", 5.5), ("201111", 4.1), ("201120", 4.6), ("201121", 1.9),
    ("201200", 5.3),  ("201201", 3.6), ("201210", 3.4), ("201211", 1.9), ("201220", 1.9), ("201221", 0.8),
    ("202001", 6.4),  ("202011", 5.1), ("202021", 2.0),
    ("202101", 4.7),  ("202111", 2.1), ("202121", 1.1),
    ("202201", 2.4),  ("202211", 0.9), ("202221", 0.4),
    ("210000", 8.8),  ("210001", 7.5), ("210010", 7.3), ("210011", 5.3), ("210020", 6.0), ("210021", 5.0),
    ("210100", 7.3),  ("210101", 5.5), ("210110", 5.9), ("210111", 4.0), ("210120", 4.1), ("210121", 2.0),
    ("210200", 5.4),  ("210201", 4.3), ("210210", 4.5), ("210211", 2.2), ("210220", 2.0), ("210221", 1.1),
    ("211000", 7.5),  ("211001", 5.5), ("211010", 5.8), ("211011", 4.5), ("211020", 4.0), ("211021", 2.1),
    ("211100", 6.1),  ("211101", 5.1), ("211110", 4.8), ("211111", 1.8), ("211120", 2.0), ("211121", 0.9),
    ("211200", 4.6),  ("211201", 1.8), ("211210", 1.7), ("211211", 0.7), ("211220", 0.8), ("211221", 0.2),
    ("212001", 5.3),  ("212011", 2.4), ("212021", 1.4),
    ("212101", 2.4),  ("212111", 1.2), ("212121", 0.5),
    ("212201", 1.0),  ("212211", 0.3), ("212221", 0.1),
];

fn lookup_macro_score(mv: &str) -> Option<f64> {
    MACRO_VECTOR_LOOKUP
        .binary_search_by_key(&mv, |&(k, _)| k)
        .ok()
        .map(|idx| MACRO_VECTOR_LOOKUP[idx].1)
}

pub fn severity_from_cvss40(score: f64) -> &'static str {
    if score <= 0.0 {
        "None"
    } else if score < 4.0 {
        "Low"
    } else if score < 7.0 {
        "Medium"
    } else if score < 9.0 {
        "High"
    } else {
        "Critical"
    }
}

fn upgrade_cvss31_to_cvss40(v31: &str) -> Option<String> {
    let trimmed = v31.trim();
    let rest = trimmed
        .strip_prefix("CVSS:3.1/")
        .or_else(|| trimmed.strip_prefix("CVSS:3.0/"))?;
    let mut m: HashMap<&str, &str> = HashMap::new();
    for seg in rest.split('/') {
        if let Some((k, v)) = seg.split_once(':') {
            m.insert(k.trim(), v.trim());
        }
    }
    let av = *m.get("AV").unwrap_or(&"N");
    let ac = *m.get("AC").unwrap_or(&"L");
    let pr = *m.get("PR").unwrap_or(&"N");
    let ui_31 = *m.get("UI").unwrap_or(&"N");
    let ui = if ui_31 == "R" { "A" } else { "N" };
    let scope = *m.get("S").unwrap_or(&"U");
    let vc = *m.get("C").unwrap_or(&"N");
    let vi = *m.get("I").unwrap_or(&"N");
    let va = *m.get("A").unwrap_or(&"N");
    let (sc, si, sa) = if scope == "C" {
        (
            if vc != "N" { "L" } else { "N" },
            if vi != "N" { "L" } else { "N" },
            if va != "N" { "L" } else { "N" },
        )
    } else {
        ("N", "N", "N")
    };
    Some(format!(
        "CVSS:4.0/AV:{av}/AC:{ac}/AT:N/PR:{pr}/UI:{ui}/VC:{vc}/VI:{vi}/VA:{va}/SC:{sc}/SI:{si}/SA:{sa}"
    ))
}

fn eff_metric<'a>(m: &'a HashMap<String, String>, base_k: &str, mod_k: &str, default_v: &'a str) -> &'a str {
    if let Some(mv) = m.get(mod_k) {
        let s = mv.as_str();
        if !s.is_empty() && s != "X" {
            return s;
        }
    }
    if let Some(bv) = m.get(base_k) {
        let s = bv.as_str();
        if !s.is_empty() && s != "X" {
            return s;
        }
    }
    default_v
}

fn av_level(v: &str) -> i32 {
    match v { "N" => 0, "A" => 1, "L" => 2, "P" => 3, _ => -1 }
}
fn pr_level(v: &str) -> i32 {
    match v { "N" => 0, "L" => 1, "H" => 2, _ => -1 }
}
fn ui_level(v: &str) -> i32 {
    match v { "N" => 0, "P" => 1, "A" => 2, _ => -1 }
}
fn ac_level(v: &str) -> i32 {
    match v { "L" => 0, "H" => 1, _ => -1 }
}
fn at_level(v: &str) -> i32 {
    match v { "N" => 0, "P" => 1, _ => -1 }
}
fn cia_level(v: &str) -> i32 {
    match v { "S" => 0, "H" => 1, "L" => 2, "N" => 3, _ => -1 }
}
fn req_level(v: &str) -> i32 {
    match v { "H" | "X" => 0, "M" => 1, "L" => 2, _ => -1 }
}

pub fn evaluate_cvss40_vector(raw_vector: &str) -> Result<(String, String, f64, &'static str), &'static str> {
    let mut vec_str = raw_vector.trim().to_string();
    if vec_str.starts_with("CVSS:3.1/") || vec_str.starts_with("CVSS:3.0/") {
        if let Some(upgraded) = upgrade_cvss31_to_cvss40(&vec_str) {
            vec_str = upgraded;
        }
    }
    let body = vec_str
        .strip_prefix("CVSS:4.0/")
        .ok_or("invalid_cvss40_prefix")?;
    let mut m: HashMap<String, String> = HashMap::new();
    for seg in body.split('/') {
        let Some((k, v)) = seg.split_once(':') else {
            return Err("malformed_cvss40_segment");
        };
        let key = k.trim().to_ascii_uppercase();
        let val = v.trim().to_ascii_uppercase();
        if key.is_empty() || val.is_empty() {
            return Err("empty_cvss40_metric");
        }
        if m.insert(key, val).is_some() {
            return Err("duplicate_cvss40_metric");
        }
    }

    for req_base in ["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"] {
        if !m.contains_key(req_base) {
            return Err("missing_mandatory_cvss40_base_metric");
        }
    }

    let b_av = m.get("AV").map(String::as_str).unwrap_or("");
    let b_ac = m.get("AC").map(String::as_str).unwrap_or("");
    let b_at = m.get("AT").map(String::as_str).unwrap_or("");
    let b_pr = m.get("PR").map(String::as_str).unwrap_or("");
    let b_ui = m.get("UI").map(String::as_str).unwrap_or("");
    let b_vc = m.get("VC").map(String::as_str).unwrap_or("");
    let b_vi = m.get("VI").map(String::as_str).unwrap_or("");
    let b_va = m.get("VA").map(String::as_str).unwrap_or("");
    let b_sc = m.get("SC").map(String::as_str).unwrap_or("");
    let b_si = m.get("SI").map(String::as_str).unwrap_or("");
    let b_sa = m.get("SA").map(String::as_str).unwrap_or("");

    if av_level(b_av) < 0 || ac_level(b_ac) < 0 || at_level(b_at) < 0 || pr_level(b_pr) < 0 || ui_level(b_ui) < 0 {
        return Err("invalid_cvss40_exploitability_value");
    }
    if cia_level(b_vc) <= 0 || cia_level(b_vi) <= 0 || cia_level(b_va) <= 0 || cia_level(b_sc) <= 0 {
        return Err("invalid_cvss40_vulnerable_impact_value");
    }
    if cia_level(b_si) <= 0 || cia_level(b_sa) <= 0 {
        return Err("invalid_cvss40_base_subsequent_impact_value");
    }

    let av = eff_metric(&m, "AV", "MAV", "N");
    let ac = eff_metric(&m, "AC", "MAC", "L");
    let at = eff_metric(&m, "AT", "MAT", "N");
    let pr = eff_metric(&m, "PR", "MPR", "N");
    let ui = eff_metric(&m, "UI", "MUI", "N");
    let vc = eff_metric(&m, "VC", "MVC", "N");
    let vi = eff_metric(&m, "VI", "MVI", "N");
    let va = eff_metric(&m, "VA", "MVA", "N");
    let sc = eff_metric(&m, "SC", "MSC", "N");
    let si = eff_metric(&m, "SI", "MSI", "N");
    let sa = eff_metric(&m, "SA", "MSA", "N");
    let e = eff_metric(&m, "E", "E", "A");
    let cr = eff_metric(&m, "CR", "CR", "H");
    let ir = eff_metric(&m, "IR", "IR", "H");
    let ar = eff_metric(&m, "AR", "AR", "H");

    if av_level(av) < 0 || ac_level(ac) < 0 || at_level(at) < 0 || pr_level(pr) < 0 || ui_level(ui) < 0 {
        return Err("invalid_cvss40_exploitability_value");
    }
    if cia_level(vc) <= 0 || cia_level(vi) <= 0 || cia_level(va) <= 0 || cia_level(sc) <= 0 {
        return Err("invalid_cvss40_vulnerable_impact_value");
    }
    if cia_level(si) < 0 || cia_level(sa) < 0 || req_level(cr) < 0 || req_level(ir) < 0 || req_level(ar) < 0 {
        return Err("invalid_cvss40_subsequent_or_req_value");
    }
    if !matches!(e, "A" | "P" | "U") {
        return Err("invalid_cvss40_threat_maturity");
    }

    let mut canon_vec = format!(
        "CVSS:4.0/AV:{b_av}/AC:{b_ac}/AT:{b_at}/PR:{b_pr}/UI:{b_ui}/VC:{b_vc}/VI:{b_vi}/VA:{b_va}/SC:{b_sc}/SI:{b_si}/SA:{b_sa}"
    );
    for opt_k in [
        "E", "CR", "IR", "AR", "MAV", "MAC", "MAT", "MPR", "MUI", "MVC", "MVI", "MVA", "MSC", "MSI", "MSA",
    ] {
        if let Some(ov) = m.get(opt_k) {
            if !ov.is_empty() && ov != "X" {
                canon_vec.push('/');
                canon_vec.push_str(opt_k);
                canon_vec.push(':');
                canon_vec.push_str(ov);
            }
        }
    }

    if vc == "N" && vi == "N" && va == "N" && sc == "N" && si == "N" && sa == "N" {
        return Ok((canon_vec, "212221".to_string(), 0.0, "None"));
    }

    let eq1: u8 = if av == "N" && pr == "N" && ui == "N" {
        0
    } else if (av == "N" || pr == "N" || ui == "N") && av != "P" {
        1
    } else {
        2
    };

    let eq2: u8 = if ac == "L" && at == "N" { 0 } else { 1 };

    let eq3: u8 = if vc == "H" && vi == "H" {
        0
    } else if vc == "H" || vi == "H" || va == "H" {
        1
    } else {
        2
    };

    let eq4: u8 = if si == "S" || sa == "S" {
        0
    } else if sc == "H" || si == "H" || sa == "H" {
        1
    } else {
        2
    };

    let eq5: u8 = match e {
        "A" => 0,
        "P" => 1,
        _ => 2,
    };

    let eq6: u8 = if (cr == "H" && vc == "H") || (ir == "H" && vi == "H") || (ar == "H" && va == "H") {
        0
    } else {
        1
    };

    let mv = format!("{eq1}{eq2}{eq3}{eq4}{eq5}{eq6}");
    let base_val = lookup_macro_score(&mv).ok_or("invalid_cvss40_macrovector")?;

    // Severity distances within each Equivalence Class relative to highest-severity vector in that EQ
    let dist_eq1 = match eq1 {
        0 => 0.0,
        1 => {
            let d_av = (av_level(av) - 0).max(0) as f64;
            let d_pr = (pr_level(pr) - 0).max(0) as f64;
            let d_ui = (ui_level(ui) - 0).max(0) as f64;
            (d_av + d_pr + d_ui - 1.0).max(0.0)
        }
        _ => {
            if av == "P" {
                (pr_level(pr) + ui_level(ui)) as f64
            } else {
                ((av_level(av) - 1).max(0) + (pr_level(pr) - 1).max(0) + (ui_level(ui) - 1).max(0)) as f64
            }
        }
    };
    let max_sev_eq1 = match eq1 { 0 => 1.0, 1 => 4.0, _ => 5.0 };

    let dist_eq2 = if eq2 == 0 {
        0.0
    } else {
        (ac_level(ac) + at_level(at) - 1).max(0) as f64
    };
    let max_sev_eq2 = if eq2 == 0 { 1.0 } else { 2.0 };

    let dist_eq36 = ((cia_level(vc) - 1).max(0)
        + (cia_level(vi) - 1).max(0)
        + (cia_level(va) - 1).max(0)
        + req_level(cr)
        + req_level(ir)
        + req_level(ar)) as f64;
    let base_dist_eq36 = match (eq3, eq6) {
        (0, 0) => 0.0,
        (0, 1) => 1.0,
        (1, 0) => 1.0,
        (1, 1) => 2.0,
        (2, 1) => 3.0,
        _ => 0.0,
    };
    let adj_dist_eq36 = (dist_eq36 - base_dist_eq36).max(0.0);
    let max_sev_eq36 = match (eq3, eq6) {
        (0, 0) => 7.0,
        (0, 1) => 6.0,
        (1, 0) => 8.0,
        (1, 1) => 8.0,
        _ => 10.0,
    };

    let dist_eq4 = match eq4 {
        0 => ((cia_level(sc) - 1).max(0) + cia_level(si) + cia_level(sa)) as f64,
        1 => (((cia_level(sc) - 1).max(0) + (cia_level(si) - 1).max(0) + (cia_level(sa) - 1).max(0)) - 0).max(0) as f64,
        _ => (((cia_level(sc) - 2).max(0) + (cia_level(si) - 2).max(0) + (cia_level(sa) - 2).max(0))).max(0) as f64,
    };
    let max_sev_eq4 = match eq4 { 0 => 6.0, 1 => 5.0, _ => 4.0 };

    let step = 0.1_f64;
    let mut avail_count = 0.0_f64;
    let mut prop_sum = 0.0_f64;

    if eq1 < 2 {
        if let Some(next_v) = lookup_macro_score(&format!("{}{eq2}{eq3}{eq4}{eq5}{eq6}", eq1 + 1)) {
            let avail = base_val - next_v;
            if avail >= 0.0 {
                avail_count += 1.0;
                let pct = (dist_eq1 / max_sev_eq1).clamp(0.0, 1.0);
                prop_sum += (avail - step).max(0.0) * pct;
            }
        }
    }
    if eq2 < 1 {
        if let Some(next_v) = lookup_macro_score(&format!("{eq1}{}{eq3}{eq4}{eq5}{eq6}", eq2 + 1)) {
            let avail = base_val - next_v;
            if avail >= 0.0 {
                avail_count += 1.0;
                let pct = (dist_eq2 / max_sev_eq2).clamp(0.0, 1.0);
                prop_sum += (avail - step).max(0.0) * pct;
            }
        }
    }
    let next_eq36 = match (eq3, eq6) {
        (0, 0) => lookup_macro_score(&format!("{eq1}{eq2}1{eq4}{eq5}0"))
            .into_iter()
            .chain(lookup_macro_score(&format!("{eq1}{eq2}0{eq4}{eq5}1")))
            .fold(None, |acc: Option<f64>, x| Some(acc.map_or(x, |a| a.max(x)))),
        (1, 1) => lookup_macro_score(&format!("{eq1}{eq2}2{eq4}{eq5}1")),
        (0, 1) => lookup_macro_score(&format!("{eq1}{eq2}1{eq4}{eq5}1")),
        (1, 0) => lookup_macro_score(&format!("{eq1}{eq2}1{eq4}{eq5}1"))
            .into_iter()
            .chain(lookup_macro_score(&format!("{eq1}{eq2}2{eq4}{eq5}1")))
            .fold(None, |acc: Option<f64>, x| Some(acc.map_or(x, |a| a.max(x)))),
        _ => None,
    };
    if let Some(next_v) = next_eq36 {
        let avail = base_val - next_v;
        if avail >= 0.0 {
            avail_count += 1.0;
            let pct = (adj_dist_eq36 / max_sev_eq36).clamp(0.0, 1.0);
            prop_sum += (avail - step).max(0.0) * pct;
        }
    }
    if eq4 < 2 {
        if let Some(next_v) = lookup_macro_score(&format!("{eq1}{eq2}{eq3}{}{eq5}{eq6}", eq4 + 1)) {
            let avail = base_val - next_v;
            if avail >= 0.0 {
                avail_count += 1.0;
                let pct = (dist_eq4 / max_sev_eq4).clamp(0.0, 1.0);
                prop_sum += (avail - step).max(0.0) * pct;
            }
        }
    }
    if eq5 < 2 {
        if let Some(next_v) = lookup_macro_score(&format!("{eq1}{eq2}{eq3}{eq4}{}{eq6}", eq5 + 1)) {
            let avail = base_val - next_v;
            if avail >= 0.0 {
                avail_count += 1.0;
            }
        }
    }

    let mean_dist = if avail_count > 0.0 { prop_sum / avail_count } else { 0.0 };
    let raw_score = (base_val - mean_dist).clamp(0.0, 10.0);
    let rounded = ((raw_score * 10.0) + 0.500001).floor() / 10.0;
    let final_score = rounded.clamp(0.0, 10.0);
    Ok((canon_vec, mv, final_score, severity_from_cvss40(final_score)))
}

fn extract_json_string_field(raw: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let pos = raw.find(&needle)?;
    let after_k = &raw[pos + needle.len()..];
    let colon = after_k.find(':')?;
    let after_c = after_k[colon + 1..].trim_start();
    if !after_c.starts_with('"') {
        return None;
    }
    let bytes = after_c.as_bytes();
    let mut out: Vec<u8> = Vec::new();
    let mut i = 1usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            let esc = bytes[i + 1];
            match esc {
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'\\' | b'"' | b'/' => out.push(esc),
                b'u' if i + 5 < bytes.len() => {
                    if let Ok(hx) = std::str::from_utf8(&bytes[i + 2..i + 6]) {
                        if let Ok(cp) = u32::from_str_radix(hx, 16) {
                            if let Some(ch) = char::from_u32(cp) {
                                let mut tmp = [0u8; 4];
                                out.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
                                i += 6;
                                continue;
                            }
                        }
                    }
                    out.push(esc);
                }
                _ => out.push(esc),
            }
            i += 2;
            continue;
        }
        if b == b'"' {
            return String::from_utf8(out).ok();
        }
        out.push(b);
        i += 1;
    }
    None
}

fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

pub fn compute_cvss40_json(in_str: &str) -> String {
    let trimmed = in_str.trim();
    let candidate = if trimmed.starts_with("CVSS:") {
        trimmed.to_string()
    } else if let Some(v) = extract_json_string_field(trimmed, "vector") {
        v
    } else if let Some(v) = extract_json_string_field(trimmed, "cvss_vector") {
        v
    } else {
        String::new()
    };

    if candidate.is_empty() {
        return "{\"abi\":1000,\"ok\":false,\"error\":\"missing_cvss_vector\"}".to_string();
    }

    match evaluate_cvss40_vector(&candidate) {
        Ok((canon_vec, mv, score, sev)) => format!(
            "{{\"abi\":1000,\"ok\":true,\"vector\":\"{}\",\"macro_vector\":\"{}\",\"score\":{:.1},\"severity\":\"{}\"}}",
            escape_json_str(&canon_vec),
            escape_json_str(&mv),
            score,
            sev
        ),
        Err(err_code) => format!(
            "{{\"abi\":1000,\"ok\":false,\"error\":\"{}\"}}",
            escape_json_str(err_code)
        ),
    }
}
