// DEADHAND Rust HostKB Topological Detect->Gate->Verify NVT v3 DAG Planner (ABI v1000)
// SPDX-License-Identifier: MIT
// Pure-std memory-safe Kahn DAG planner with LSC-over-Banner backport suppression (0 .unwrap()/.expect()).

use std::collections::{HashMap, HashSet, VecDeque};

use crate::rust_k8s_posture_auditor::{parse_j_val, JsonVal};

fn j_esc_dag(raw: &str) -> String {
    let mut s = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        match ch {
            '"' => s.push_str("\\\""),
            '\\' => s.push_str("\\\\"),
            '\n' | '\r' | '\t' => s.push(' '),
            c if (c as u32) >= 0x20 => s.push(c),
            _ => {}
        }
    }
    s
}

fn j_str_arr(items: &[String]) -> String {
    let mut out = String::from("[");
    for (idx, it) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('"');
        out.push_str(&j_esc_dag(it));
        out.push('"');
    }
    out.push(']');
    out
}

struct NvtV3RuleMeta {
    id: String,
    phase: String,
    detection_mode: String,
    depends_on: Vec<String>,
    sets_kb: Vec<String>,
    require_kb: Vec<String>,
    require_any_kb: Vec<String>,
    exclude_kb: Vec<String>,
    require_ports: Vec<String>,
}

fn as_obj_field<'a>(obj: &'a [(String, JsonVal)], key: &str) -> Option<&'a JsonVal> {
    for (k, v) in obj {
        if k == key {
            return Some(v);
        }
    }
    None
}

fn as_str_val(v: Option<&JsonVal>) -> String {
    match v {
        Some(JsonVal::Str(s)) => s.trim().to_string(),
        Some(JsonVal::Bool(b)) => {
            if *b {
                "true".to_string()
            } else {
                "false".to_string()
            }
        }
        _ => String::new(),
    }
}

fn as_str_vec(v: Option<&JsonVal>) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(JsonVal::Arr(arr)) = v {
        for item in arr {
            let s = as_str_val(Some(item));
            if !s.is_empty() {
                out.push(s);
            }
        }
    }
    out
}

fn normalize_fact_token(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

fn kb_matches_token_with_dyn(
    kb_tokens: &HashSet<String>,
    kb_keys: &HashSet<String>,
    dyn_keys: &HashSet<String>,
    expr: &str,
) -> bool {
    let norm = normalize_fact_token(expr);
    if norm.is_empty() {
        return false;
    }
    if kb_tokens.contains(&norm) {
        return true;
    }
    if let Some((k_part, _)) = norm.split_once('=') {
        return dyn_keys.contains(k_part.trim());
    }
    kb_keys.contains(&norm)
}

fn kb_matches_token(kb_tokens: &HashSet<String>, kb_keys: &HashSet<String>, expr: &str) -> bool {
    let empty_dyn: HashSet<String> = HashSet::new();
    kb_matches_token_with_dyn(kb_tokens, kb_keys, &empty_dyn, expr)
}

pub fn plan_nvt_v3_dag_json(input_json: &str) -> String {
    let Some((root, _)) = parse_j_val(input_json.as_bytes(), 0, 0) else {
        return String::from(
            "{\"abi\":1000,\"ok\":false,\"error\":\"invalid_json\",\"eligible_detect_ids\":[],\"eligible_verify_ids\":[],\"waves\":[]}",
        );
    };
    let JsonVal::Obj(root_obj) = root else {
        return String::from(
            "{\"abi\":1000,\"ok\":false,\"error\":\"root_not_object\",\"eligible_detect_ids\":[],\"eligible_verify_ids\":[],\"waves\":[]}",
        );
    };

    let mut kb_tokens: HashSet<String> = HashSet::new();
    let mut kb_keys: HashSet<String> = HashSet::new();
    let mut open_ports: HashSet<String> = HashSet::new();

    if let Some(JsonVal::Obj(kb_obj)) = as_obj_field(&root_obj, "host_kb") {
        for (raw_k, raw_v) in kb_obj {
            let k_low = normalize_fact_token(raw_k);
            if k_low.is_empty() {
                continue;
            }
            let vals = match raw_v {
                JsonVal::Arr(_) => as_str_vec(Some(raw_v)),
                _ => {
                    let sv = as_str_val(Some(raw_v));
                    if sv.is_empty() {
                        Vec::new()
                    } else {
                        vec![sv]
                    }
                }
            };
            if !vals.is_empty() {
                kb_keys.insert(k_low.clone());
            }
            for val in vals {
                let v_low = normalize_fact_token(&val);
                if v_low.is_empty() {
                    continue;
                }
                kb_tokens.insert(format!("{}={}", k_low, v_low));
                if k_low == "ports/tcp" || k_low == "ports/udp" || k_low == "ports" {
                    let p_digits: String = v_low.chars().take_while(|c| c.is_ascii_digit()).collect();
                    if !p_digits.is_empty() {
                        open_ports.insert(p_digits);
                    }
                    open_ports.insert(v_low);
                }
            }
        }
    }

    let lsc_verified = kb_matches_token(&kb_tokens, &kb_keys, "lsc/verified=true");

    let mut parsed_rules: Vec<NvtV3RuleMeta> = Vec::new();
    let mut seen_rule_ids: HashSet<String> = HashSet::new();
    if let Some(JsonVal::Arr(r_arr)) = as_obj_field(&root_obj, "rules") {
        for r_item in r_arr {
            let JsonVal::Obj(r_obj) = r_item else {
                continue;
            };
            let rid = as_str_val(as_obj_field(r_obj, "id"));
            if rid.is_empty() || seen_rule_ids.contains(&rid) {
                continue;
            }
            seen_rule_ids.insert(rid.clone());
            let mut phase = as_str_val(as_obj_field(r_obj, "phase")).to_ascii_lowercase();
            if phase != "detect" && phase != "verify" {
                let sets = as_str_vec(as_obj_field(r_obj, "sets_kb"));
                phase = if !sets.is_empty() {
                    String::from("detect")
                } else {
                    String::from("verify")
                };
            }
            let det_mode = as_str_val(as_obj_field(r_obj, "detection_mode")).to_ascii_lowercase();
            parsed_rules.push(NvtV3RuleMeta {
                id: rid,
                phase,
                detection_mode: det_mode,
                depends_on: as_str_vec(as_obj_field(r_obj, "depends_on")),
                sets_kb: as_str_vec(as_obj_field(r_obj, "sets_kb")),
                require_kb: as_str_vec(as_obj_field(r_obj, "require_kb")),
                require_any_kb: as_str_vec(as_obj_field(r_obj, "require_any_kb")),
                exclude_kb: as_str_vec(as_obj_field(r_obj, "exclude_kb")),
                require_ports: as_str_vec(as_obj_field(r_obj, "require_ports")),
            });
        }
    }

    let all_known_ids: HashSet<String> = parsed_rules.iter().map(|r| r.id.clone()).collect();
    let mut suppressed_lsc_banner_ids: Vec<String> = Vec::new();
    let mut skipped_kb_ids: Vec<String> = Vec::new();
    let mut stage1_rules: Vec<&NvtV3RuleMeta> = Vec::new();
    let mut producible_tokens: HashSet<String> = kb_tokens.clone();
    let mut producible_keys: HashSet<String> = kb_keys.clone();
    let mut producer_by_fact: HashMap<String, Vec<String>> = HashMap::new();

    for rule in &parsed_rules {
        if lsc_verified && rule.detection_mode == "banner_heuristic" {
            suppressed_lsc_banner_ids.push(rule.id.clone());
            continue;
        }
        let mut excluded = false;
        for ex in &rule.exclude_kb {
            if kb_matches_token(&kb_tokens, &kb_keys, ex) {
                excluded = true;
                break;
            }
        }
        if excluded {
            skipped_kb_ids.push(rule.id.clone());
            continue;
        }
        if !open_ports.is_empty() && !rule.require_ports.is_empty() {
            let mut port_ok = false;
            for rp in &rule.require_ports {
                let rp_norm = normalize_fact_token(rp);
                let rp_digits: String = rp_norm.chars().take_while(|c| c.is_ascii_digit()).collect();
                if open_ports.contains(&rp_norm) || (!rp_digits.is_empty() && open_ports.contains(&rp_digits)) {
                    port_ok = true;
                    break;
                }
            }
            if !port_ok {
                skipped_kb_ids.push(rule.id.clone());
                continue;
            }
        }
        stage1_rules.push(rule);
    }

    let stage1_ids: HashSet<String> = stage1_rules.iter().map(|r| r.id.clone()).collect();
    let mut stage1_deps_map: HashMap<&str, &[String]> = HashMap::new();
    for r in &stage1_rules {
        stage1_deps_map.insert(r.id.as_str(), r.depends_on.as_slice());
    }
    let is_in_dep_cycle = |start: &str, target: &str| -> bool {
        let mut stack: Vec<&str> = vec![start];
        let mut vis: HashSet<&str> = HashSet::new();
        while let Some(cur) = stack.pop() {
            if cur == target {
                return true;
            }
            if !vis.insert(cur) {
                continue;
            }
            if let Some(& nxt_list) = stage1_deps_map.get(cur) {
                for nx in nxt_list {
                    stack.push(nx.as_str());
                }
            }
        }
        false
    };
    let mut producible_dyn_keys: HashSet<String> = HashSet::new();

    // Monotonic forward fixed-point KB closure so ungrounded/skipped rules never pollute producible_tokens
    let mut kb_eligible_ids: HashSet<String> = HashSet::new();
    let mut eligible_round: HashMap<String, usize> = HashMap::new();
    let mut cur_round = 0usize;
    loop {
        cur_round += 1;
        let mut progressed = false;
        let mut round_new: Vec<&NvtV3RuleMeta> = Vec::new();
        for rule in &stage1_rules {
            if kb_eligible_ids.contains(&rule.id) {
                continue;
            }
            let has_missing_or_skipped_dep = rule.depends_on.iter().any(|d| {
                d != &rule.id && (!all_known_ids.contains(d) || !stage1_ids.contains(d))
            });
            if has_missing_or_skipped_dep {
                continue;
            }
            let non_cyclic_deps_unmet = rule.depends_on.iter().any(|d| {
                d != &rule.id && !kb_eligible_ids.contains(d) && !is_in_dep_cycle(d, &rule.id)
            });
            if non_cyclic_deps_unmet {
                continue;
            }
            let mut req_ok = true;
            for rk in &rule.require_kb {
                if !kb_matches_token_with_dyn(&producible_tokens, &producible_keys, &producible_dyn_keys, rk) {
                    req_ok = false;
                    break;
                }
            }
            if req_ok && !rule.require_any_kb.is_empty() {
                let mut any_ok = false;
                for rak in &rule.require_any_kb {
                    if kb_matches_token_with_dyn(&producible_tokens, &producible_keys, &producible_dyn_keys, rak) {
                        any_ok = true;
                        break;
                    }
                }
                if !any_ok {
                    req_ok = false;
                }
            }
            if req_ok {
                round_new.push(rule);
            }
        }
        for rule in round_new {
            kb_eligible_ids.insert(rule.id.clone());
            eligible_round.insert(rule.id.clone(), cur_round);
            progressed = true;
            let self_or_dep_cyclic = rule.depends_on.iter().any(|d| is_in_dep_cycle(d, &rule.id));
            if !self_or_dep_cyclic {
                for sk in &rule.sets_kb {
                    let norm_sk = normalize_fact_token(sk);
                    if !norm_sk.is_empty() {
                        producible_tokens.insert(norm_sk.clone());
                        producer_by_fact
                            .entry(norm_sk.clone())
                            .or_default()
                            .push(rule.id.clone());
                        if let Some((k_part, v_part)) = norm_sk.split_once('=') {
                            let k_clean = k_part.trim().to_string();
                            if v_part.contains("{{") {
                                producible_dyn_keys.insert(k_clean.clone());
                            }
                            producible_keys.insert(k_clean.clone());
                            producer_by_fact
                                .entry(k_clean)
                                .or_default()
                                .push(rule.id.clone());
                        } else {
                            producible_keys.insert(norm_sk);
                        }
                    }
                }
            }
        }
        if !progressed {
            break;
        }
    }

    // Joint fixed-point pruning of skipped/suppressed depends_on targets and downstream KB facts
    loop {
        let mut pruned_any = false;
        for rule in &stage1_rules {
            if !kb_eligible_ids.contains(&rule.id) {
                continue;
            }
            let missing_known_dep = rule
                .depends_on
                .iter()
                .any(|d| d != &rule.id && (!all_known_ids.contains(d) || !kb_eligible_ids.contains(d)));
            let mut req_ok = !missing_known_dep;
            if req_ok {
                for rk in &rule.require_kb {
                    if !kb_matches_token_with_dyn(&producible_tokens, &producible_keys, &producible_dyn_keys, rk) {
                        req_ok = false;
                        break;
                    }
                }
            }
            if req_ok && !rule.require_any_kb.is_empty() {
                let mut any_ok = false;
                for rak in &rule.require_any_kb {
                    if kb_matches_token_with_dyn(&producible_tokens, &producible_keys, &producible_dyn_keys, rak) {
                        any_ok = true;
                        break;
                    }
                }
                if !any_ok {
                    req_ok = false;
                }
            }
            if !req_ok {
                kb_eligible_ids.remove(&rule.id);
                pruned_any = true;
            }
        }
        if !pruned_any {
            break;
        }
        producible_tokens = kb_tokens.clone();
        producible_keys = kb_keys.clone();
        producible_dyn_keys.clear();
        producer_by_fact.clear();
        for rule in &stage1_rules {
            if !kb_eligible_ids.contains(&rule.id) {
                continue;
            }
            if rule.depends_on.iter().any(|d| is_in_dep_cycle(d, &rule.id)) {
                continue;
            }
            for sk in &rule.sets_kb {
                let norm_sk = normalize_fact_token(sk);
                if !norm_sk.is_empty() {
                    producible_tokens.insert(norm_sk.clone());
                    producer_by_fact
                        .entry(norm_sk.clone())
                        .or_default()
                        .push(rule.id.clone());
                    if let Some((k_part, v_part)) = norm_sk.split_once('=') {
                        let k_clean = k_part.trim().to_string();
                        if v_part.contains("{{") {
                            producible_dyn_keys.insert(k_clean.clone());
                        }
                        producible_keys.insert(k_clean.clone());
                        producer_by_fact
                            .entry(k_clean)
                            .or_default()
                            .push(rule.id.clone());
                    } else {
                        producible_keys.insert(norm_sk);
                    }
                }
            }
        }
    }

    let mut active_rules: Vec<&NvtV3RuleMeta> = Vec::new();
    let mut active_ids: HashSet<String> = HashSet::new();
    for rule in stage1_rules {
        if !kb_eligible_ids.contains(&rule.id) {
            skipped_kb_ids.push(rule.id.clone());
            continue;
        }
        active_ids.insert(rule.id.clone());
        active_rules.push(rule);
    }

    // Build Kahn topological dependency graph (edges: prerequisite -> dependent; self-loops retained for cycle rejection)
    let mut in_deg: HashMap<String, usize> = HashMap::new();
    let mut adj: HashMap<String, Vec<String>> = HashMap::new();
    let mut phase_by_id: HashMap<String, String> = HashMap::new();
    for rule in &active_rules {
        in_deg.insert(rule.id.clone(), 0);
        adj.insert(rule.id.clone(), Vec::new());
        phase_by_id.insert(rule.id.clone(), rule.phase.clone());
    }

    for rule in &active_rules {
        let mut prereqs: HashSet<String> = HashSet::new();
        for dep in &rule.depends_on {
            if active_ids.contains(dep) {
                prereqs.insert(dep.clone());
            }
        }
        let any_kb_already_satisfied = !rule.require_any_kb.is_empty()
            && rule
                .require_any_kb
                .iter()
                .any(|rak| kb_matches_token(&kb_tokens, &kb_keys, rak));
        let any_slice: &[String] = if any_kb_already_satisfied {
            &[]
        } else {
            &rule.require_any_kb
        };
        let r_round = eligible_round.get(&rule.id).copied().unwrap_or(usize::MAX);
        let r_is_verify = rule.phase != "detect";
        let can_depend_on_kb_prod = |p_id: &String| -> bool {
            if p_id == &rule.id || !active_ids.contains(p_id) {
                return false;
            }
            let p_round = eligible_round.get(p_id).copied().unwrap_or(0);
            if p_round < r_round {
                return true;
            }
            r_is_verify && phase_by_id.get(p_id).map(|s| s.as_str()) == Some("detect")
        };
        for req_expr in rule.require_kb.iter().chain(any_slice.iter()) {
            let norm = normalize_fact_token(req_expr);
            if !kb_matches_token(&kb_tokens, &kb_keys, &norm) {
                if let Some(prods) = producer_by_fact.get(&norm) {
                    for p_id in prods {
                        if can_depend_on_kb_prod(p_id) {
                            prereqs.insert(p_id.clone());
                        }
                    }
                } else if let Some((k_part, _)) = norm.split_once('=') {
                    let k_clean = k_part.trim();
                    if producible_dyn_keys.contains(k_clean) {
                        if let Some(prods) = producer_by_fact.get(k_clean) {
                            for p_id in prods {
                                if can_depend_on_kb_prod(p_id) {
                                    prereqs.insert(p_id.clone());
                                }
                            }
                        }
                    }
                }
            }
        }
        for pre in prereqs {
            if let Some(edges) = adj.get_mut(&pre) {
                edges.push(rule.id.clone());
            }
            if let Some(d) = in_deg.get_mut(&rule.id) {
                *d += 1;
            }
        }
    }

    let mut ready: Vec<String> = in_deg
        .iter()
        .filter_map(|(k, &d)| if d == 0 { Some(k.clone()) } else { None })
        .collect();
    ready.sort();

    let mut waves: Vec<Vec<String>> = Vec::new();
    let mut eligible_detect_ids: Vec<String> = Vec::new();
    let mut eligible_verify_ids: Vec<String> = Vec::new();
    let mut scheduled_count = 0usize;
    let mut queue: VecDeque<Vec<String>> = VecDeque::new();
    if !ready.is_empty() {
        queue.push_back(ready);
    }

    while let Some(cur_wave) = queue.pop_front() {
        if cur_wave.is_empty() {
            break;
        }
        let mut next_wave: Vec<String> = Vec::new();
        for rid in &cur_wave {
            scheduled_count += 1;
            if phase_by_id.get(rid).map(|s| s.as_str()) == Some("detect") {
                eligible_detect_ids.push(rid.clone());
            } else {
                eligible_verify_ids.push(rid.clone());
            }
            if let Some(neighbors) = adj.get(rid) {
                for nb in neighbors {
                    if let Some(d) = in_deg.get_mut(nb) {
                        *d -= 1;
                        if *d == 0 {
                            next_wave.push(nb.clone());
                        }
                    }
                }
            }
        }
        next_wave.sort();
        waves.push(cur_wave);
        if !next_wave.is_empty() {
            queue.push_back(next_wave);
        }
    }

    let mut rejected_cyclic_ids: Vec<String> = Vec::new();
    if scheduled_count < active_rules.len() {
        for (rid, &deg) in &in_deg {
            if deg > 0 {
                rejected_cyclic_ids.push(rid.clone());
            }
        }
        rejected_cyclic_ids.sort();
    }

    let mut waves_json = String::from("[");
    for (w_idx, w) in waves.iter().enumerate() {
        if w_idx > 0 {
            waves_json.push(',');
        }
        waves_json.push_str(&j_str_arr(w));
    }
    waves_json.push(']');

    format!(
        "{{\"abi\":1000,\"ok\":true,\"lsc_verified\":{},\"eligible_detect_ids\":{},\"eligible_verify_ids\":{},\"waves\":{},\"suppressed_lsc_banner_ids\":{},\"skipped_kb_ids\":{},\"rejected_cyclic_ids\":{}}}",
        if lsc_verified { "true" } else { "false" },
        j_str_arr(&eligible_detect_ids),
        j_str_arr(&eligible_verify_ids),
        waves_json,
        j_str_arr(&suppressed_lsc_banner_ids),
        j_str_arr(&skipped_kb_ids),
        j_str_arr(&rejected_cyclic_ids),
    )
}
