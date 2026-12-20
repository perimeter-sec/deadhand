// DEADHAND Rust Kubernetes Admission, Pod Security & eBPF SecurityContext Auditor (ABI v1000)
// SPDX-License-Identifier: MIT
// Audits multi-document Kubernetes YAML manifests for:
//   1. Fail-open Admission Webhooks (`failurePolicy: Ignore` -> CWE-636)
//   2. Privileged pods, hostPID/hostNetwork/hostIPC & sensitive hostPath mounts (`CWE-250`)
//   3. Unguarded eBPF/kernel capabilities (`BPF`, `SYS_ADMIN`, `PERFMON`, `SYS_PTRACE`, `SYS_MODULE`)
//      when `seccompProfile: RuntimeDefault/Localhost` isolation is missing (`CWE-250`)

fn json_esc_k8s(raw: &str) -> String {
    let mut s = String::with_capacity(raw.len() + 4);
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

fn json_esc_preserve_nl(raw: &str) -> String {
    let mut s = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        match ch {
            '"' => s.push_str("\\\""),
            '\\' => s.push_str("\\\\"),
            '\n' => s.push_str("\\n"),
            '\r' => s.push_str("\\r"),
            '\t' => s.push_str("\\t"),
            c if (c as u32) >= 0x20 => s.push(c),
            _ => {}
        }
    }
    s
}

fn split_yaml_docs_with_offset(src: &str) -> Vec<(usize, &str)> {
    let mut docs: Vec<(usize, &str)> = Vec::new();
    let mut start_byte = 0usize;
    let mut start_line = 1usize;
    let mut cur_line = 1usize;
    let mut idx = 0usize;
    for raw_ln in src.split_inclusive('\n') {
        let trimmed = raw_ln.trim();
        if trimmed == "---" || trimmed == "..." {
            if idx > start_byte {
                docs.push((start_line, &src[start_byte..idx]));
            }
            start_byte = idx + raw_ln.len();
            start_line = cur_line + 1;
        }
        idx += raw_ln.len();
        cur_line += 1;
    }
    if start_byte < src.len() {
        docs.push((start_line, &src[start_byte..]));
    }
    docs
}

pub fn audit_k8s_posture_json(yaml_src: &str) -> String {
    let mut findings: Vec<String> = Vec::new();
    let sensitive_mounts = [
        "/var/run/docker.sock",
        "/run/containerd/containerd.sock",
        "/etc/kubernetes",
        "/var/lib/kubelet",
        "/proc",
        "/sys",
    ];
    let kernel_ebpf_caps = ["BPF", "SYS_ADMIN", "PERFMON", "SYS_PTRACE", "SYS_MODULE"];

    for (base_line, doc) in split_yaml_docs_with_offset(yaml_src) {
        let mut kind = "";
        let mut meta_name = "default-workload";
        let mut has_seccomp = false;
        let mut priv_line = 0usize;
        let mut host_ns_line = 0usize;
        let mut host_ns_flag = "";
        let mut host_path_line = 0usize;
        let mut host_path_val = "";
        let mut fail_open_line = 0usize;
        let mut ebpf_cap_line = 0usize;
        let mut ebpf_cap_name = "";
        let mut in_caps_add = false;
        let mut add_indent = 0usize;
        let mut in_host_path = false;
        let mut host_path_indent = 0usize;
        let mut in_seccomp = false;
        let mut seccomp_indent = 0usize;

        for (offset, raw_ln) in doc.lines().enumerate() {
            let lno = base_line + offset;
            let raw_no_comment = strip_yaml_inline_comment_k8s(raw_ln);
            let trimmed = raw_no_comment.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let indent = raw_no_comment.len() - raw_no_comment.trim_start().len();
            if in_caps_add && indent <= add_indent && !trimmed.starts_with('-') {
                in_caps_add = false;
            }
            if in_host_path && indent <= host_path_indent {
                in_host_path = false;
            }
            if in_seccomp && indent <= seccomp_indent {
                in_seccomp = false;
            }
            if trimmed == "hostPath:" || trimmed.starts_with("hostPath:") {
                in_host_path = true;
                host_path_indent = indent;
            }
            if let Some(sp_rest) = trimmed.strip_prefix("seccompProfile:") {
                in_seccomp = true;
                seccomp_indent = indent;
                if sp_rest.contains("RuntimeDefault") || sp_rest.contains("Localhost") {
                    has_seccomp = true;
                } else if sp_rest.contains("Unconfined") {
                    has_seccomp = false;
                }
            }
            if let Some(rest) = trimmed.strip_prefix("kind:") {
                kind = rest.trim().trim_matches(|c| c == '"' || c == '\'');
            } else if indent <= 4 {
                if let Some(rest) = trimmed.strip_prefix("name:") {
                    let cand = rest.trim().trim_matches(|c| c == '"' || c == '\'');
                    if !cand.is_empty() && meta_name == "default-workload" {
                        meta_name = cand;
                    }
                }
            }
            if in_seccomp {
                if let Some(tv_r) = trimmed.strip_prefix("type:") {
                    let tv = tv_r.trim().trim_matches(|c| c == '"' || c == '\'');
                    if tv == "RuntimeDefault" || tv == "Localhost" {
                        has_seccomp = true;
                    } else if tv == "Unconfined" {
                        has_seccomp = false;
                    }
                }
            }
            if trimmed == "privileged: true" && priv_line == 0 {
                priv_line = lno;
            }
            if host_ns_line == 0 {
                for ns_key in &["hostPID: true", "hostNetwork: true", "hostIPC: true"] {
                    if trimmed == *ns_key {
                        host_ns_line = lno;
                        host_ns_flag = ns_key;
                        break;
                    }
                }
            }
            if in_host_path {
                if let Some(p_rest) = trimmed.strip_prefix("path:") {
                    let pv = p_rest.trim().trim_matches(|c| c == '"' || c == '\'');
                    let benign_meta = matches!(pv, "/etc/os-release" | "/etc/localtime" | "/etc/timezone");
                    if host_path_line == 0 && !benign_meta {
                        for sm in &sensitive_mounts {
                            if pv == *sm || pv.starts_with(&format!("{}/", sm)) || pv == "/" || pv == "/etc" || pv.starts_with("/etc/") {
                                host_path_line = lno;
                                host_path_val = pv;
                                break;
                            }
                        }
                    }
                }
            }
            if let Some(fp_rest) = trimmed.strip_prefix("failurePolicy:") {
                let fpv = fp_rest.trim().trim_matches(|c| c == '"' || c == '\'');
                if fpv.eq_ignore_ascii_case("Ignore") && fail_open_line == 0 {
                    fail_open_line = lno;
                }
            }
            if let Some(rest_add) = trimmed.strip_prefix("add:") {
                in_caps_add = true;
                add_indent = indent;
                let inline_caps = rest_add.trim();
                for cap in &kernel_ebpf_caps {
                    if inline_caps.contains(cap) && ebpf_cap_line == 0 {
                        ebpf_cap_line = lno;
                        ebpf_cap_name = cap;
                    }
                }
            } else if in_caps_add && trimmed.starts_with('-') {
                let item = trimmed.trim_start_matches('-').trim().trim_matches(|c| c == '"' || c == '\'');
                let norm = item.strip_prefix("CAP_").unwrap_or(item);
                for cap in &kernel_ebpf_caps {
                    if norm == *cap && ebpf_cap_line == 0 {
                        ebpf_cap_line = lno;
                        ebpf_cap_name = cap;
                    }
                }
            }
        }

        let is_webhook = kind == "ValidatingWebhookConfiguration" || kind == "MutatingWebhookConfiguration";
        let is_workload = matches!(
            kind,
            "Pod" | "Deployment" | "DaemonSet" | "StatefulSet" | "ReplicaSet" | "Job" | "CronJob"
        );

        if is_webhook && fail_open_line > 0 {
            findings.push(format!(
                "{{\"line\":{},\"cwe\":\"CWE-636\",\"severity\":\"High\",\"kind\":\"{}\",\"name\":\"{}\",\"rule\":\"K8S_WEBHOOK_FAIL_OPEN\",\"detail\":\"Admission webhook sets failurePolicy: Ignore\"}}",
                fail_open_line, json_esc_k8s(kind), json_esc_k8s(meta_name)
            ));
        }
        if is_workload && priv_line > 0 {
            findings.push(format!(
                "{{\"line\":{},\"cwe\":\"CWE-250\",\"severity\":\"Critical\",\"kind\":\"{}\",\"name\":\"{}\",\"rule\":\"K8S_PRIVILEGED_CONTAINER\",\"detail\":\"Workload enables securityContext.privileged: true\"}}",
                priv_line, json_esc_k8s(kind), json_esc_k8s(meta_name)
            ));
        }
        if is_workload && host_ns_line > 0 {
            findings.push(format!(
                "{{\"line\":{},\"cwe\":\"CWE-250\",\"severity\":\"High\",\"kind\":\"{}\",\"name\":\"{}\",\"rule\":\"K8S_HOST_NAMESPACE_SHARING\",\"detail\":\"Workload shares host namespace ({})\"}}",
                host_ns_line, json_esc_k8s(kind), json_esc_k8s(meta_name), json_esc_k8s(host_ns_flag)
            ));
        }
        if is_workload && host_path_line > 0 {
            findings.push(format!(
                "{{\"line\":{},\"cwe\":\"CWE-250\",\"severity\":\"Critical\",\"kind\":\"{}\",\"name\":\"{}\",\"rule\":\"K8S_SENSITIVE_HOSTPATH\",\"detail\":\"Workload mounts sensitive node path ({})\"}}",
                host_path_line, json_esc_k8s(kind), json_esc_k8s(meta_name), json_esc_k8s(host_path_val)
            ));
        }
        if is_workload && ebpf_cap_line > 0 && !has_seccomp {
            findings.push(format!(
                "{{\"line\":{},\"cwe\":\"CWE-250\",\"severity\":\"High\",\"kind\":\"{}\",\"name\":\"{}\",\"rule\":\"K8S_UNCONFINED_EBPF_CAPABILITY\",\"detail\":\"Workload grants CAP_{} without RuntimeDefault/Localhost seccompProfile\"}}",
                ebpf_cap_line, json_esc_k8s(kind), json_esc_k8s(meta_name), json_esc_k8s(ebpf_cap_name)
            ));
        }
    }

    format!("[{}]", findings.join(","))
}

fn strip_yaml_inline_comment_k8s(raw_ln: &str) -> &str {
    let mut in_sq = false;
    let mut in_dq = false;
    let mut prev_esc = false;
    let mut prev_ws = true;
    for (idx, ch) in raw_ln.char_indices() {
        if prev_esc {
            prev_esc = false;
            prev_ws = false;
            continue;
        }
        if ch == '\\' && in_dq {
            prev_esc = true;
            prev_ws = false;
            continue;
        }
        if ch == '\'' && !in_dq {
            in_sq = !in_sq;
        } else if ch == '"' && !in_sq {
            in_dq = !in_dq;
        } else if ch == '#' && !in_sq && !in_dq && prev_ws {
            return raw_ln.get(..idx).unwrap_or(raw_ln);
        }
        prev_ws = ch.is_ascii_whitespace();
    }
    raw_ln
}

fn is_valid_dockerfile_from_line(ln: &str) -> bool {
    if !strip_ci_ascii(ln, b"FROM ").map(|r| !r.trim().is_empty()).unwrap_or(false) {
        return false;
    }
    let toks: Vec<&str> = ln.split_whitespace().collect();
    let mut img_idx = 0usize;
    for (idx, tk) in toks.iter().enumerate().skip(1) {
        if !tk.starts_with("--") {
            img_idx = idx;
            break;
        }
    }
    if img_idx == 0 {
        return false;
    }
    !(img_idx + 1 < toks.len()
        && !toks[img_idx + 1].eq_ignore_ascii_case("AS")
        && !toks[img_idx + 1].starts_with('#'))
}

fn push_iac_item(out: &mut Vec<String>, title: &str, sev: &str, cvss: f64, cwe: &str, rem: &str) {
    out.push(format!(
        "{{\"title\":\"{}\",\"severity\":\"{}\",\"cvss\":{:.1},\"cwe\":\"{}\",\"remediation\":\"{}\"}}",
        json_esc_k8s(title), json_esc_k8s(sev), cvss, json_esc_k8s(cwe), json_esc_k8s(rem)
    ));
}

fn contains_ci_word(hay_low: &str, word_low: &str) -> bool {
    let hb = hay_low.as_bytes();
    let wb = word_low.as_bytes();
    if wb.is_empty() || hb.len() < wb.len() {
        return false;
    }
    let is_w = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut i = 0usize;
    while i + wb.len() <= hb.len() {
        if &hb[i..i + wb.len()] == wb {
            let l_ok = i == 0 || !is_w(hb[i - 1]);
            let r_ok = i + wb.len() == hb.len() || !is_w(hb[i + wb.len()]);
            if l_ok && r_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn has_pipe_to_shell(line: &str) -> bool {
    let low = line.to_ascii_lowercase();
    for (p_idx, _) in low.match_indices('|') {
        let left = &low[..p_idx];
        if !(contains_ci_word(left, "curl") || contains_ci_word(left, "wget")) {
            continue;
        }
        let mut right = low[p_idx + 1..].trim_start();
        if let Some(r_sudo) = right.strip_prefix("sudo") {
            if r_sudo.starts_with(char::is_whitespace) {
                right = r_sudo.trim_start();
            }
        }
        for sh_w in &["bash", "zsh", "sh"] {
            if let Some(after) = right.strip_prefix(sh_w) {
                if after.is_empty() || !after.as_bytes()[0].is_ascii_alphanumeric() {
                    return true;
                }
            }
        }
    }
    false
}
fn strip_ci_ascii<'a>(s: &'a str, pfx: &[u8]) -> Option<&'a str> {
    if s.as_bytes()
        .get(..pfx.len())
        .map(|b| b.eq_ignore_ascii_case(pfx))
        .unwrap_or(false)
    {
        Some(&s[pfx.len()..])
    } else {
        None
    }
}

fn audit_dockerfile_rs(content: &str, out: &mut Vec<String>) {
    let lines: Vec<&str> = content
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    if !lines.iter().any(|l| is_valid_dockerfile_from_line(l)) {
        return;
    }
    let mut stages: Vec<Vec<&str>> = Vec::new();
    for ln in &lines {
        if is_valid_dockerfile_from_line(ln) {
            stages.push(vec![*ln]);
        } else if let Some(last_st) = stages.last_mut() {
            last_st.push(*ln);
        }
    }
    if let Some(final_stage) = stages.last() {
        let from_low = final_stage[0].to_ascii_lowercase();
        if !from_low.contains("from scratch") {
            let mut last_user = "root";
            for sln in final_stage {
                if let Some(u_rest) = strip_ci_ascii(sln, b"USER ") {
                    let u_arg = u_rest.trim();
                    if !u_arg.is_empty() {
                        last_user = u_arg.split(':').next().unwrap_or("root").trim();
                    }
                }
            }
            let lu_low = last_user.to_ascii_lowercase();
            if lu_low == "root" || lu_low == "0" || lu_low.is_empty() {
                push_iac_item(
                    out,
                    "Container Image Runs as Root User in Final Stage (CIS Docker 4.1)",
                    "Medium", 5.8, "CWE-250",
                    "Dockerfile yakuniy bosqichida imtiyozsiz foydalanuvchi (`USER nonroot` yoki `USER 10001`) ko'rsating.",
                );
            }
        }
    }
    let mut joined_lines: Vec<String> = Vec::new();
    let mut cur_buf = String::new();
    for raw_ln in content.lines() {
        let lt = raw_ln.trim_start();
        if lt.starts_with('#') {
            continue;
        }
        let rt = lt.trim_end();
        if let Some(stripped_bs) = rt.strip_suffix('\\') {
            cur_buf.push_str(stripped_bs.trim_end());
            cur_buf.push(' ');
        } else {
            cur_buf.push_str(rt);
            let fin = cur_buf.trim().to_string();
            cur_buf.clear();
            if !fin.is_empty() && !fin.starts_with('#') {
                joined_lines.push(fin);
            }
        }
    }
    let tail_fin = cur_buf.trim().to_string();
    if !tail_fin.is_empty() && !tail_fin.starts_with('#') {
        joined_lines.push(tail_fin);
    }
    let mut stage_aliases: Vec<String> = Vec::new();
    for ln in &joined_lines {
        if strip_ci_ascii(ln, b"FROM ").map(|r| !r.trim().is_empty()).unwrap_or(false) {
            let toks: Vec<&str> = ln.split_whitespace().collect();
            let mut img_ref = "";
            let mut img_idx = 0usize;
            for (idx, tk) in toks.iter().enumerate().skip(1) {
                if !tk.starts_with("--") {
                    img_ref = *tk;
                    img_idx = idx;
                    break;
                }
            }
            // Reject embedded Python heredoc `from <module> import <sym>` lines inside `RUN <<'PY'`
            if img_idx + 1 < toks.len()
                && !toks[img_idx + 1].eq_ignore_ascii_case("AS")
                && !toks[img_idx + 1].starts_with('#')
            {
                continue;
            }
            let mut alias_name = String::new();
            let mut ti = 1usize;
            while ti + 1 < toks.len() {
                if toks[ti].eq_ignore_ascii_case("AS") {
                    alias_name = toks[ti + 1].to_ascii_lowercase();
                }
                ti += 1;
            }
            let img_low = img_ref.to_ascii_lowercase();
            if !img_low.is_empty()
                && img_low != "scratch"
                && !stage_aliases.iter().any(|a| a == &img_low)
                && !img_low.contains("@sha256:")
                && !img_low.starts_with('$')
                && (!img_low.contains(':') || img_low.ends_with(":latest"))
            {
                push_iac_item(
                    out,
                    &format!("Dockerfile Base Image Uses Unpinned or ':latest' Tag ({})", img_ref),
                    "Medium", 5.3, "CWE-1188",
                    "Konteyner bazaviy obrazini aniq versiya yoki `@sha256:` digest bilan qadang (`:latest` ishlatmang).",
                );
            }
            if !alias_name.is_empty() {
                stage_aliases.push(alias_name);
            }
        }
    }
    for jln in &joined_lines {
        if strip_ci_ascii(jln, b"RUN ").is_some() && has_pipe_to_shell(jln) {
            push_iac_item(
                out,
                "Dockerfile Pipes Unverified Remote Script Directly to Shell (RUN curl|sh)",
                "High", 8.2, "CWE-494",
                "Masofaviy skriptlarni SHA-256 xesh tekshiruvisiz to'g'ridan-to'g'ri `sh`/`bash` ga uzatmang.",
            );
            break;
        }
    }
    let mut found_chmod = false;
    for jln in &joined_lines {
        if found_chmod {
            break;
        }
        let jlow = jln.to_ascii_lowercase();
        if jlow.starts_with("run ") && jlow.contains("chmod ") {
            let toks: Vec<&str> = jlow.split_whitespace().collect();
            for wi in 0..toks.len() {
                if toks[wi] == "chmod" {
                    let mode_tok = if wi + 2 < toks.len() && toks[wi + 1] == "-r" {
                        toks[wi + 2]
                    } else if wi + 1 < toks.len() {
                        toks[wi + 1]
                    } else {
                        ""
                    };
                    if matches!(mode_tok, "777" | "0777" | "a+rwx") {
                        push_iac_item(
                            out,
                            "Dockerfile Grants World-Writable Permissions (chmod 777)",
                            "Medium", 6.1, "CWE-732",
                            "Konteyner fayllarida `chmod 777` o'rniga minimal ruxsatlar (`chmod 750` / `640`) o'rnating.",
                        );
                        found_chmod = true;
                        break;
                    }
                }
            }
        }
    }
    let sec_suffixes = ["PASSWORD", "PASSWD", "SECRET", "API_KEY", "PRIVATE_KEY", "ACCESS_TOKEN"];
    for jln in &joined_lines {
        if let Some(env_rest) = strip_ci_ascii(jln, b"ENV ").or_else(|| strip_ci_ascii(jln, b"ARG ")) {
            let rest = env_rest.trim();
            let (k_raw, v_raw) = if let Some((k, v)) = rest.split_once('=') {
                (k.trim(), v.trim())
            } else if let Some((k, v)) = rest.split_once(char::is_whitespace) {
                (k.trim(), v.trim())
            } else {
                ("", "")
            };
            let k_up = k_raw.to_ascii_uppercase();
            let v_clean = v_raw.trim_matches(|c| c == '"' || c == '\'');
            if sec_suffixes.iter().any(|sf| k_up.ends_with(sf))
                && v_clean.len() >= 8
                && !v_clean.starts_with('$')
                && v_clean.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-@!#%^&*".contains(&b))
            {
                push_iac_item(
                    out,
                    "Hardcoded Credential in Dockerfile ENV/ARG Instruction",
                    "High", 7.8, "CWE-798",
                    "Maxfiy kalitlarni `ENV`/`ARG` qatlamlarida saqlamang; Docker BuildKit `--secret` ishlating.",
                );
                break;
            }
        }
    }
}
fn strip_hcl_comments_rs(content: &str) -> String {
    let mut no_block = String::with_capacity(content.len());
    let cb = content.as_bytes();
    let mut bi = 0usize;
    let mut in_str = false;
    while bi < cb.len() {
        if in_str {
            if cb[bi] == b'\\' && bi + 1 < cb.len() {
                if let Some(s) = content.get(bi..bi + 2) {
                    no_block.push_str(s);
                    bi += 2;
                    continue;
                }
            }
            if cb[bi] == b'"' {
                in_str = false;
            }
            if let Some(ch) = content.get(bi..).and_then(|s| s.chars().next()) {
                no_block.push(ch);
                bi += ch.len_utf8();
            } else {
                bi += 1;
            }
            continue;
        }
        if cb[bi] == b'"' {
            in_str = true;
            no_block.push('"');
            bi += 1;
            continue;
        }
        if bi + 1 < cb.len() && cb[bi] == b'/' && cb[bi + 1] == b'*' {
            bi += 2;
            let mut closed = false;
            while bi + 1 < cb.len() {
                if cb[bi] == b'*' && cb[bi + 1] == b'/' {
                    bi += 2;
                    closed = true;
                    break;
                }
                if cb[bi] == b'\n' {
                    no_block.push('\n');
                }
                bi += 1;
            }
            if !closed {
                if bi < cb.len() && cb[bi] == b'\n' {
                    no_block.push('\n');
                }
                bi = cb.len();
            }
            continue;
        }
        if let Some(ch) = content.get(bi..).and_then(|s| s.chars().next()) {
            no_block.push(ch);
            bi += ch.len_utf8();
        } else {
            bi += 1;
        }
    }

    let mut out = String::with_capacity(no_block.len());
    for raw_ln in no_block.lines() {
        let lt = raw_ln.trim_start();
        if lt.starts_with('#') || lt.starts_with("//") {
            continue;
        }
        let bytes = raw_ln.as_bytes();
        let mut in_q = false;
        let mut cut = bytes.len();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'"' && (i == 0 || bytes[i - 1] != b'\\') {
                in_q = !in_q;
            } else if !in_q {
                if bytes[i] == b'#' && i > 0 && bytes[i - 1].is_ascii_whitespace() {
                    cut = i;
                    break;
                }
                if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' && (i == 0 || bytes[i - 1] != b':') {
                    cut = i;
                    break;
                }
            }
            i += 1;
        }
        out.push_str(raw_ln.get(..cut).unwrap_or(raw_ln));
        out.push('\n');
    }
    out
}

fn has_hcl_kv(clean: &str, key: &str, expected: &[&str]) -> bool {
    let mut rest = clean;
    while let Some(eq_i) = rest.find('=') {
        let lhs = rest[..eq_i].trim_end();
        let k_tok = lhs
            .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
            .next()
            .unwrap_or("");
        let after = rest[eq_i + 1..].trim_start();
        if k_tok == key && !after.starts_with('=') {
            let val = if let Some(qs) = after.strip_prefix('"') {
                qs.split('"').next().unwrap_or("")
            } else {
                after
                    .split(|c: char| c.is_ascii_whitespace() || matches!(c, ',' | '}' | ']' | ';'))
                    .next()
                    .unwrap_or("")
            };
            if expected.iter().any(|e| val == *e) {
                return true;
            }
        }
        rest = &rest[eq_i + 1..];
    }
    false
}

fn is_hcl_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn find_matching_brace(s: &str, open_idx: usize) -> Option<usize> {
    let b = s.as_bytes();
    if open_idx >= b.len() || b[open_idx] != b'{' {
        return None;
    }
    let mut depth = 1usize;
    let mut i = open_idx + 1;
    let mut in_q = false;
    while i < b.len() {
        if in_q {
            if b[i] == b'\\' {
                i += 2;
                continue;
            }
            if b[i] == b'"' {
                in_q = false;
            }
            i += 1;
            continue;
        }
        match b[i] {
            b'"' => in_q = true,
            b'{' => depth += 1,
            b'}' => {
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

fn enclosing_brace_slice(s: &str, target_idx: usize) -> &str {
    let b = s.as_bytes();
    let mut stack: Vec<usize> = Vec::new();
    let mut i = 0usize;
    let mut in_q = false;
    while i < b.len() && i < target_idx {
        if in_q {
            if b[i] == b'\\' {
                i += 2;
                continue;
            }
            if b[i] == b'"' {
                in_q = false;
            }
            i += 1;
            continue;
        }
        match b[i] {
            b'"' => in_q = true,
            b'{' => stack.push(i),
            b'}' => {
                let _ = stack.pop();
            }
            _ => {}
        }
        i += 1;
    }
    if let Some(open_i) = stack.last().copied() {
        if let Some(close_i) = find_matching_brace(s, open_i) {
            if close_i > target_idx {
                return &s[open_i + 1..close_i];
            }
        }
    }
    s
}

fn has_terraform_imdsv1_rs(clean: &str) -> bool {
    let cb = clean.as_bytes();
    let mut meta_ranges: Vec<(usize, usize)> = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = clean[pos..].find("metadata_options") {
        let idx = pos + rel;
        let after_kw = idx + 16;
        let is_plain = (idx == 0 || (!is_hcl_ident_byte(cb[idx - 1]) && cb[idx - 1] != b'"'))
            && (after_kw == cb.len() || !is_hcl_ident_byte(cb[after_kw]));
        let is_dyn = idx >= 2
            && cb[idx - 1] == b'"'
            && after_kw < cb.len()
            && cb[after_kw] == b'"'
            && clean[..idx - 1]
                .trim_end()
                .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
                .next()
                == Some("dynamic");
        if is_plain || is_dyn {
            let mut k = if is_dyn { after_kw + 1 } else { after_kw };
            while k < cb.len() && cb[k].is_ascii_whitespace() {
                k += 1;
            }
            if k < cb.len() && cb[k] == b'=' {
                k += 1;
                while k < cb.len() && cb[k].is_ascii_whitespace() {
                    k += 1;
                }
            }
            if k < cb.len() && cb[k] == b'{' {
                if let Some(end_b) = find_matching_brace(clean, k) {
                    let blk = &clean[k + 1..end_b];
                    if has_hcl_kv(blk, "http_tokens", &["optional"])
                        && !has_hcl_kv(blk, "http_endpoint", &["disabled"])
                    {
                        return true;
                    }
                    meta_ranges.push((k, end_b + 1));
                    pos = end_b + 1;
                    continue;
                }
            }
        }
        pos = after_kw;
    }
    let mut hpos = 0usize;
    while let Some(rel) = clean[hpos..].find("http_tokens") {
        let idx = hpos + rel;
        let after_ht = idx + 11;
        hpos = after_ht;
        if meta_ranges.iter().any(|(s, e)| idx >= *s && idx < *e) {
            continue;
        }
        let left_ok = idx == 0 || !is_hcl_ident_byte(cb[idx - 1]);
        let right_ok = after_ht == cb.len() || !is_hcl_ident_byte(cb[after_ht]);
        if !left_ok || !right_ok {
            continue;
        }
        let local_scope = enclosing_brace_slice(clean, idx);
        if has_hcl_kv(local_scope, "http_tokens", &["optional"])
            && !has_hcl_kv(local_scope, "http_endpoint", &["disabled"])
        {
            return true;
        }
    }
    false
}

fn strip_nested_nginx_locations(body: &str) -> String {
    let bb = body.as_bytes();
    let mut out = String::with_capacity(body.len());
    let mut cur = 0usize;
    while let Some(rel) = body[cur..].find("location") {
        let li = cur + rel;
        let after_kw = li + 8;
        let left_ok = li == 0 || {
            let p = bb[li - 1];
            !p.is_ascii_alphanumeric() && p != b'_' && p != b'-' && p != b'$'
        };
        if left_ok && after_kw < bb.len() && bb[after_kw].is_ascii_whitespace() {
            if let Some(br_rel) = body[after_kw..].find('{') {
                let hdr = &body[after_kw..after_kw + br_rel];
                if !hdr.contains(';') && !hdr.contains('}') {
                    let open_i = after_kw + br_rel;
                    if let Some(end_i) = find_matching_brace(body, open_i) {
                        out.push_str(&body[cur..li]);
                        out.push(';');
                        cur = end_i + 1;
                        continue;
                    }
                }
            }
        }
        out.push_str(&body[cur..after_kw]);
        cur = after_kw;
    }
    out.push_str(&body[cur..]);
    out
}

fn audit_terraform_rs(content: &str) -> (String, Vec<String>) {
    let clean = strip_hcl_comments_rs(content);
    let mut out: Vec<String> = Vec::new();
    if has_hcl_kv(&clean, "acl", &["public-read", "public-read-write"]) {
        push_iac_item(
            &mut out,
            "Terraform Cloud Storage Public ACL Configured",
            "High", 8.2, "CWE-284",
            "`acl = \"private\"` va `aws_s3_bucket_public_access_block` resursini yoqing.",
        );
    }
    if has_hcl_kv(&clean, "publicly_accessible", &["true"]) {
        push_iac_item(
            &mut out,
            "Terraform Database Instance Configured as Publicly Accessible",
            "High", 7.8, "CWE-284",
            "RDS/ma'lumotlar bazasi resursida `publicly_accessible = false` o'rnating.",
        );
    }
    if has_hcl_kv(&clean, "storage_encrypted", &["false"]) {
        push_iac_item(
            &mut out,
            "Terraform Storage Encryption Explicitly Disabled",
            "Medium", 6.5, "CWE-311",
            "Disk va ma'lumotlar omborida `storage_encrypted = true` (KMS) yoqing.",
        );
    }
    if has_terraform_imdsv1_rs(&clean) {
        push_iac_item(
            &mut out,
            "Terraform Compute Instance Enables Unauthenticated IMDSv1 (http_tokens = optional)",
            "Medium", 6.8, "CWE-918",
            "`metadata_options` blokida `http_tokens = \"required\"` (IMDSv2) majburiy qiling.",
        );
    }
    let cb = clean.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = clean[pos..].find("ingress") {
        let idx = pos + rel;
        let after_kw = idx + 7;
        let is_plain = (idx == 0 || (!is_hcl_ident_byte(cb[idx - 1]) && cb[idx - 1] != b'"'))
            && (after_kw == cb.len() || !is_hcl_ident_byte(cb[after_kw]));
        let is_dyn = idx >= 2
            && cb[idx - 1] == b'"'
            && after_kw < cb.len()
            && cb[after_kw] == b'"'
            && clean[..idx - 1]
                .trim_end()
                .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
                .next()
                == Some("dynamic");
        if is_plain || is_dyn {
            let mut k = if is_dyn { after_kw + 1 } else { after_kw };
            while k < cb.len() && cb[k].is_ascii_whitespace() {
                k += 1;
            }
            if k < cb.len() && cb[k] == b'=' {
                k += 1;
                while k < cb.len() && cb[k].is_ascii_whitespace() {
                    k += 1;
                }
            }
            if k < cb.len() && cb[k] == b'{' {
                if let Some(end_b) = find_matching_brace(&clean, k) {
                    let blk = &clean[k + 1..end_b];
                    let open_world = blk.contains("0.0.0.0/0") || blk.contains("::/0");
                    let all_proto = has_hcl_kv(blk, "protocol", &["-1", "all"]);
                    let all_ports = all_proto
                        || (has_hcl_kv(blk, "from_port", &["0"]) && has_hcl_kv(blk, "to_port", &["0", "65535"]));
                    if open_world
                        && (all_ports
                            || has_hcl_kv(blk, "from_port", &["22", "3389", "3306", "5432", "6379", "27017"])
                            || has_hcl_kv(blk, "to_port", &["22", "3389", "3306", "5432", "6379", "27017"]))
                    {
                        push_iac_item(
                            &mut out,
                            "Terraform Security Group Exposes Admin/DB Port to 0.0.0.0/0",
                            "High", 8.2, "CWE-284",
                            "SSH/RDP va ma'lumotlar bazasi portlari uchun `0.0.0.0/0` o'rniga aniq VPN CIDR belgilang.",
                        );
                        break;
                    }
                    pos = end_b + 1;
                    continue;
                }
            }
        }
        pos = after_kw;
    }
    (clean, out)
}
fn audit_nginx_rs(content: &str, out: &mut Vec<String>) {
    let mut clean = String::with_capacity(content.len());
    for ln in content.lines() {
        let mut in_sq = false;
        let mut in_dq = false;
        let mut esc = false;
        for ch in ln.chars() {
            if esc {
                esc = false;
                clean.push(ch);
                continue;
            }
            if ch == '\\' && (in_sq || in_dq) {
                esc = true;
                clean.push(ch);
                continue;
            }
            if ch == '\'' && !in_dq {
                in_sq = !in_sq;
                clean.push(ch);
            } else if ch == '"' && !in_sq {
                in_dq = !in_dq;
                clean.push(ch);
            } else if ch == '#' && !in_sq && !in_dq {
                break;
            } else {
                clean.push(ch);
            }
        }
        clean.push('\n');
    }
    let toks: Vec<&str> = clean.split_whitespace().collect();
    for wi in 0..toks.len() {
        if toks[wi] == "autoindex" && wi + 1 < toks.len() && toks[wi + 1].trim_end_matches(';') == "on" {
            push_iac_item(
                out,
                "Nginx Configuration Enables Directory Listing (autoindex on)",
                "Medium", 5.3, "CWE-548",
                "`nginx.conf` ichida `autoindex off;` o'rnating.",
            );
            break;
        }
    }
    for stmt in clean.split(';') {
        let st = stmt.trim();
        if let Some( idx ) = st.find("ssl_protocols") {
            let after = &st[idx + 13..];
            if after.split_whitespace().any(|t| matches!(t, "TLSv1" | "TLSv1.0" | "TLSv1.1")) {
                push_iac_item(
                    out,
                    "Nginx Enables Deprecated TLSv1.0 / TLSv1.1 Protocols",
                    "Medium", 5.9, "CWE-326",
                    "`ssl_protocols TLSv1.2 TLSv1.3;` o'rnating.",
                );
                break;
            }
        }
    }
    let cb = clean.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = clean[pos..].find("location") {
        let li = pos + rel;
        let after_kw = li + 8;
        let left_ok = li == 0 || {
            let p = cb[li - 1];
            !p.is_ascii_alphanumeric() && p != b'_' && p != b'-' && p != b'$'
        };
        if !left_ok || after_kw >= cb.len() || !cb[after_kw].is_ascii_whitespace() {
            pos = after_kw;
            continue;
        }
        let after = &clean[after_kw..];
        if let Some(brace_rel) = after.find('{') {
            let loc_p = after[..brace_rel].trim();
            if loc_p.contains(';') || loc_p.contains('}') {
                pos = after_kw;
                continue;
            }
            let open_idx = after_kw + brace_rel;
            if let Some(end_idx) = find_matching_brace(&clean, open_idx) {
                let body = &clean[open_idx + 1..end_idx];
                if loc_p.starts_with('/')
                    && loc_p.len() > 1
                    && !loc_p.ends_with('/')
                    && loc_p[1..]
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'/' | b'.'))
                {
                    let own_body = strip_nested_nginx_locations(body);
                    let has_slash_alias = own_body
                        .split(|c| matches!(c, ';' | '{' | '}'))
                        .any(|st| {
                            let mut it = st.split_whitespace();
                            matches!(it.next(), Some("alias"))
                                && it
                                    .next()
                                    .map(|p| {
                                        let u = p.trim_matches(|c| c == '"' || c == '\'');
                                        u.starts_with('/') && u.ends_with('/')
                                    })
                                    .unwrap_or(false)
                        });
                    if has_slash_alias {
                        push_iac_item(
                            out,
                            &format!("Nginx Off-By-Slash Alias Path Traversal Misconfiguration ({})", loc_p),
                            "High", 7.5, "CWE-22",
                            &format!("`location {}/` oxiriga `/` belgisini qo'shing (alias bilan mos bo'lsin).", loc_p),
                        );
                        break;
                    }
                }
                pos = open_idx + 1;
                continue;
            }
        }
        pos = after_kw;
    }
}
#[derive(Clone, Debug)]
pub(crate) enum JsonVal {
    Null,
    Bool(bool),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(Vec<(String, JsonVal)>),
}

impl JsonVal {
    pub(crate) fn get(&self, key: &str) -> Option<&JsonVal> {
        if let JsonVal::Obj(entries) = self {
            for (k, v) in entries {
                if k == key {
                    return Some(v);
                }
            }
        }
        None
    }
    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            JsonVal::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
    pub(crate) fn as_bool(&self) -> Option<bool> {
        match self {
            JsonVal::Bool(b) => Some(*b),
            _ => None,
        }
    }
    pub(crate) fn as_arr(&self) -> Option<&[JsonVal]> {
        match self {
            JsonVal::Arr(a) => Some(a.as_slice()),
            _ => None,
        }
    }
    pub(crate) fn as_obj(&self) -> Option<&[(String, JsonVal)]> {
        match self {
            JsonVal::Obj(o) => Some(o.as_slice()),
            _ => None,
        }
    }
}

fn skip_ws_j(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    i
}

fn parse_j_str(b: &[u8], mut i: usize) -> Option<(String, usize)> {
    if i >= b.len() || b[i] != b'"' {
        return None;
    }
    i += 1;
    let mut out = String::new();
    while i < b.len() {
        let ch = b[i];
        if ch == b'"' {
            return Some((out, i + 1));
        }
        if ch == b'\\' {
            i += 1;
            if i >= b.len() {
                return None;
            }
            match b[i] {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'b' => out.push('\x08'),
                b'f' => out.push('\x0c'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    if i + 4 >= b.len() {
                        return None;
                    }
                    let hex_s = std::str::from_utf8(&b[i + 1..i + 5]).ok()?;
                    let cp = u32::from_str_radix(hex_s, 16).ok()?;
                    if (0xD800..=0xDBFF).contains(&cp)
                        && i + 10 < b.len()
                        && b[i + 5] == b'\\'
                        && b[i + 6] == b'u'
                    {
                        if let Ok(low_hex) = std::str::from_utf8(&b[i + 7..i + 11]) {
                            if let Ok(low_cp) = u32::from_str_radix(low_hex, 16) {
                                if (0xDC00..=0xDFFF).contains(&low_cp) {
                                    let full_cp = 0x10000 + ((cp - 0xD800) << 10) + (low_cp - 0xDC00);
                                    if let Some(uc) = char::from_u32(full_cp) {
                                        out.push(uc);
                                        i += 10;
                                        i += 1;
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                    if let Some(uc) = char::from_u32(cp) {
                        out.push(uc);
                    } else {
                        out.push('\u{FFFD}');
                    }
                    i += 4;
                }
                other => {
                    if other < 0x80 {
                        out.push(other as char);
                    } else {
                        let mut end_u = i + 1;
                        while end_u < b.len() && (b[end_u] & 0xC0) == 0x80 {
                            end_u += 1;
                        }
                        out.push_str(&String::from_utf8_lossy(&b[i..end_u]));
                        i = end_u;
                        continue;
                    }
                }
            }
            i += 1;
        } else {
            let start = i;
            i += 1;
            while i < b.len() && b[i] != b'"' && b[i] != b'\\' {
                i += 1;
            }
            out.push_str(&String::from_utf8_lossy(&b[start..i]));
        }
    }
    None
}
pub(crate) fn parse_j_val(b: &[u8], idx: usize, depth: usize) -> Option<(JsonVal, usize)> {
    if depth > 64 {
        return None;
    }
    let mut i = skip_ws_j(b, idx);
    if i >= b.len() {
        return None;
    }
    match b[i] {
        b'"' => {
            let (s, ni) = parse_j_str(b, i)?;
            Some((JsonVal::Str(s), ni))
        }
        b'[' => {
            i = skip_ws_j(b, i + 1);
            let mut arr = Vec::new();
            if i < b.len() && b[i] == b']' {
                return Some((JsonVal::Arr(arr), i + 1));
            }
            while i < b.len() {
                let (v, ni) = parse_j_val(b, i, depth + 1)?;
                arr.push(v);
                i = skip_ws_j(b, ni);
                if i < b.len() && b[i] == b',' {
                    i = skip_ws_j(b, i + 1);
                } else if i < b.len() && b[i] == b']' {
                    return Some((JsonVal::Arr(arr), i + 1));
                } else {
                    return None;
                }
            }
            None
        }
        b'{' => {
            i = skip_ws_j(b, i + 1);
            let mut obj = Vec::new();
            if i < b.len() && b[i] == b'}' {
                return Some((JsonVal::Obj(obj), i + 1));
            }
            while i < b.len() {
                let (k, ni) = parse_j_str(b, i)?;
                i = skip_ws_j(b, ni);
                if i >= b.len() || b[i] != b':' {
                    return None;
                }
                let (v, vi) = parse_j_val(b, i + 1, depth + 1)?;
                obj.push((k, v));
                i = skip_ws_j(b, vi);
                if i < b.len() && b[i] == b',' {
                    i = skip_ws_j(b, i + 1);
                } else if i < b.len() && b[i] == b'}' {
                    return Some((JsonVal::Obj(obj), i + 1));
                } else {
                    return None;
                }
            }
            None
        }
        b't' if i + 4 <= b.len() && &b[i..i + 4] == b"true" => Some((JsonVal::Bool(true), i + 4)),
        b'f' if i + 5 <= b.len() && &b[i..i + 5] == b"false" => Some((JsonVal::Bool(false), i + 5)),
        b'n' if i + 4 <= b.len() && &b[i..i + 4] == b"null" => Some((JsonVal::Null, i + 4)),
        c if c.is_ascii_digit() || (c == b'-' && i + 1 < b.len() && b[i + 1].is_ascii_digit()) => {
            let start = i;
            i += 1;
            while i < b.len() && matches!(b[i], b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-') {
                i += 1;
            }
            Some((JsonVal::Str(String::from_utf8_lossy(&b[start..i]).into_owned()), i))
        }
        _ => None,
    }
}
fn audit_compose_ast_rs(ast: &JsonVal, out: &mut Vec<String>) {
    let Some(svcs) = ast.get("services").and_then(|v| v.as_obj()) else {
        return;
    };
    for (svc_name, cfg) in svcs {
        if cfg.as_obj().is_none() {
            continue;
        }
        if cfg.get("privileged").and_then(|v| v.as_bool()) == Some(true) {
            push_iac_item(
                out,
                &format!("Privileged Container Mode Enabled in Compose ('{}')", svc_name),
                "Critical", 9.0, "CWE-250",
                &format!("`{}` xizmatidan `privileged: true` ni olib tashlang.", svc_name),
            );
        }
        if let Some(vols) = cfg.get("volumes").and_then(|v| v.as_arr()) {
            if vols.iter().any(|v| v.as_str().map(|s| s.contains("docker.sock")).unwrap_or(false)) {
                push_iac_item(
                    out,
                    &format!("Host Docker Socket Mounted in Container ('{}')", svc_name),
                    "Critical", 9.3, "CWE-250",
                    "`/var/run/docker.sock` ulanishini olib tashlang — u host root imtiyoziga chiqish imkonini beradi.",
                );
            }
        }
        let net_m = cfg.get("network_mode").and_then(|v| v.as_str()).unwrap_or("");
        let pid_m = cfg.get("pid").and_then(|v| v.as_str()).unwrap_or("");
        if net_m.eq_ignore_ascii_case("host") || pid_m.eq_ignore_ascii_case("host") {
            push_iac_item(
                out,
                &format!("Host Network/PID Namespace Shared in Compose ('{}')", svc_name),
                "High", 7.5, "CWE-668",
                "`network_mode: host` / `pid: host` o'rniga izolyatsiyalangan bridge tarmog'idan foydalaning.",
            );
        }
        if let Some(caps) = cfg.get("cap_add").and_then(|v| v.as_arr()) {
            let mut bad_caps: Vec<String> = Vec::new();
            for c in caps {
                if let Some(cs) = c.as_str() {
                    let up = cs.to_ascii_uppercase();
                    let norm = up.strip_prefix("CAP_").unwrap_or(&up);
                    if matches!(norm, "ALL" | "SYS_ADMIN" | "SYS_PTRACE" | "SYS_MODULE" | "DAC_READ_SEARCH" | "NET_ADMIN") {
                        bad_caps.push(norm.to_string());
                    }
                }
            }
            if !bad_caps.is_empty() {
                let joined = bad_caps.join(", ");
                push_iac_item(
                    out,
                    &format!("Dangerous Linux Capabilities Added in Compose ('{}': {})", svc_name, joined),
                    "High", 8.4, "CWE-250",
                    &format!("`{}` konteyneridan xavfli Linux capability (`{}`) ruxsatlarini olib tashlang va `cap_drop: [ALL]` qo'llang.", svc_name, joined),
                );
            }
        }
        if let Some(sopts) = cfg.get("security_opt").and_then(|v| v.as_arr()) {
            let unconfined = sopts.iter().any(|o| {
                let low = o.as_str().unwrap_or("").to_ascii_lowercase().replace(' ', "");
                low.contains("seccomp:unconfined") || low.contains("seccomp=unconfined") || low.contains("apparmor:unconfined")
            });
            if unconfined {
                push_iac_item(
                    out,
                    &format!("Container Seccomp/AppArmor Confinement Disabled in Compose ('{}')", svc_name),
                    "High", 7.8, "CWE-250",
                    "`seccomp:unconfined` / `apparmor:unconfined` ni olib tashlab, default kernel filtrini yoqing.",
                );
            }
        }
    }
}
fn audit_k8s_ast_rs(ast: &JsonVal, out: &mut Vec<String>) {
    let docs: Vec<&JsonVal> = match ast {
        JsonVal::Arr(arr) => arr.iter().collect(),
        JsonVal::Obj(_) => vec![ast],
        _ => return,
    };
    for doc in docs {
        let Some(_) = doc.as_obj() else {
            continue;
        };
        let kind = doc.get("kind").and_then(|v| v.as_str()).unwrap_or("");
        let res_name = doc
            .get("metadata")
            .and_then(|m| m.get("name"))
            .and_then(|n| n.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(kind);
        if kind == "ValidatingWebhookConfiguration" || kind == "MutatingWebhookConfiguration" {
            if let Some(whs) = doc.get("webhooks").and_then(|v| v.as_arr()) {
                if whs.iter().any(|w| {
                    w.get("failurePolicy")
                        .and_then(|v| v.as_str())
                        .map(|s| s.eq_ignore_ascii_case("Ignore"))
                        .unwrap_or(false)
                }) {
                    push_iac_item(
                        out,
                        &format!("Kubernetes Admission Webhook Configured Fail-Open ({}: failurePolicy=Ignore)", res_name),
                        "High", 8.0, "CWE-636",
                        "Admission webhook konfiguratsiyasida `failurePolicy: Fail` o'rnating.",
                    );
                }
            }
            continue;
        }
        if kind == "ClusterRole" || kind == "Role" {
            if let Some(rules) = doc.get("rules").and_then(|v| v.as_arr()) {
                for rl in rules {
                    let verbs = rl.get("verbs").and_then(|v| v.as_arr()).unwrap_or(&[]);
                    let rsrcs = rl.get("resources").and_then(|v| v.as_arr()).unwrap_or(&[]);
                    let v_star = verbs.iter().any(|v| v.as_str() == Some("*"));
                    let r_crit = rsrcs.iter().any(|r| matches!(r.as_str(), Some("*" | "secrets" | "pods/exec")));
                    if v_star && r_crit {
                        push_iac_item(
                            out,
                            &format!("Kubernetes {} Grants Wildcard / Cluster-Admin Privileges ({})", kind, res_name),
                            "Critical", 9.1, "CWE-269",
                            &format!("`{}` rolida `*` (wildcard) huquqlardan voz keching va eng kam imtiyoz tamoyilini qo'llang.", res_name),
                        );
                        break;
                    }
                }
            }
            continue;
        }
        if kind == "ClusterRoleBinding" || kind == "RoleBinding" {
            if let Some(subjs) = doc.get("subjects").and_then(|v| v.as_arr()) {
                for subj in subjs {
                    let sname = subj.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    if sname == "system:unauthenticated" || sname == "system:anonymous" {
                        push_iac_item(
                            out,
                            &format!("Kubernetes {} Binds Anonymous/Unauthenticated Principal ({})", kind, res_name),
                            "Critical", 9.8, "CWE-306",
                            &format!("`{}` bog'lamasidan `{}` subyektini zudlik bilan olib tashlang.", res_name, sname),
                        );
                        break;
                    }
                }
            }
            continue;
        }
        if kind == "Secret" && doc.get("apiVersion").and_then(|v| v.as_str()) == Some("v1") {
            let mut has_plain = false;
            for sec_k in &["stringData", "data"] {
                if let Some(entries) = doc.get(sec_k).and_then(|v| v.as_obj()) {
                    for (_, sv) in entries {
                        if let Some(s) = sv.as_str() {
                            let ts = s.trim();
                            if ts.len() >= 10
                                && !ts.starts_with('$')
                                && !ts.starts_with("${")
                                && !ts.contains("{{")
                                && !ts.starts_with('<')
                                && !ts.starts_with("ENC(")
                            {
                                has_plain = true;
                                break;
                            }
                        }
                    }
                }
            }
            if has_plain {
                push_iac_item(
                    out,
                    &format!("Cleartext Kubernetes Secret Manifest Committed in Code ({})", res_name),
                    "High", 8.1, "CWE-798",
                    "Git repozitoriyda ochiq `kind: Secret` saqlamang; `SealedSecrets` yoki `ExternalSecrets` ishlating.",
                );
            }
            continue;
        }
        if kind == "Ingress" {
            if let Some(ann) = doc.get("metadata").and_then(|m| m.get("annotations")).and_then(|a| a.as_obj()) {
                let bad_snip = ann.iter().any(|(k, _)| {
                    let kl = k.to_ascii_lowercase();
                    kl.contains("configuration-snippet")
                        || kl.contains("server-snippet")
                        || kl.contains("stream-snippet")
                        || kl.contains("modsecurity-snippet")
                });
                if bad_snip {
                    push_iac_item(
                        out,
                        &format!("Kubernetes Ingress Dangerous Snippet Annotation ({})", res_name),
                        "Critical", 9.0, "CWE-94",
                        "`allow-snippet-annotations: \"false\"` o'rnating va `configuration-snippet`/`server-snippet` annotatsiyalarini olib tashlang.",
                    );
                }
            }
            continue;
        }
        if !matches!(kind, "Pod" | "Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet" | "Job" | "CronJob") {
            continue;
        }
        let Some(spec_root) = doc.get("spec") else {
            continue;
        };
        let pod_spec = if kind == "CronJob" {
            spec_root
                .get("jobTemplate")
                .and_then(|jt| jt.get("spec"))
                .and_then(|js| js.get("template"))
                .and_then(|t| t.get("spec"))
        } else {
            spec_root.get("template").and_then(|t| t.get("spec")).or(Some(spec_root))
        };
        let Some(ps) = pod_spec else {
            continue;
        };
        if ps.as_obj().is_none() {
            continue;
        }
        if ps.get("hostNetwork").and_then(|v| v.as_bool()) == Some(true)
            || ps.get("hostPID").and_then(|v| v.as_bool()) == Some(true)
            || ps.get("hostIPC").and_then(|v| v.as_bool()) == Some(true)
        {
            push_iac_item(
                out,
                &format!("Kubernetes Pod Shares Host Network/PID Namespace ({})", res_name),
                "High", 7.8, "CWE-250",
                "Kubernetes Pod spetsifikatsiyasida `hostNetwork: false` va `hostPID: false` o'rnating.",
            );
        }
        if let Some(vols) = ps.get("volumes").and_then(|v| v.as_arr()) {
            for vol in vols {
                let hp = vol.get("hostPath").and_then(|h| h.get("path")).and_then(|p| p.as_str()).unwrap_or("");
                let hp_benign_meta = matches!(hp, "/etc/os-release" | "/etc/localtime" | "/etc/timezone");
                let hp_sens = !hp_benign_meta
                    && (matches!(hp, "/" | "/etc" | "/var/run/docker.sock" | "/run/containerd/containerd.sock" | "/proc" | "/sys" | "/etc/kubernetes" | "/var/lib/kubelet")
                        || hp.starts_with("/etc/")
                        || hp.starts_with("/proc/")
                        || hp.starts_with("/sys/"));
                if hp_sens {
                    push_iac_item(
                        out,
                        &format!("Sensitive Kubernetes hostPath Volume Mounted ({}: {})", res_name, hp),
                        "Critical", 9.0, "CWE-250",
                        "Podlarda sezgir host kataloglarini (`hostPath`) ulashni taqiqlang.",
                    );
                }
            }
        }
        let pod_seccomp = ps
            .get("securityContext")
            .and_then(|sc| sc.get("seccompProfile"))
            .and_then(|sp| sp.get("type"))
            .and_then(|t| t.as_str())
            .map(|s| s == "RuntimeDefault" || s == "Localhost")
            .unwrap_or(false);
        let mut ebpf_flagged = false;
        for ctr_key in &["containers", "initContainers", "ephemeralContainers"] {
            if let Some(ctrs) = ps.get(ctr_key).and_then(|v| v.as_arr()) {
                for ctr in ctrs {
                    let Some(sc) = ctr.get("securityContext") else {
                        continue;
                    };
                    if sc.get("privileged").and_then(|v| v.as_bool()) == Some(true) {
                        push_iac_item(
                            out,
                            &format!("Kubernetes Privileged Container Specification ({})", res_name),
                            "Critical", 9.1, "CWE-250",
                            "`securityContext.privileged: false` va `allowPrivilegeEscalation: false` o'rnating.",
                        );
                    }
                    let ctr_seccomp = sc
                        .get("seccompProfile")
                        .and_then(|sp| sp.get("type"))
                        .and_then(|t| t.as_str())
                        .map(|s| s == "RuntimeDefault" || s == "Localhost")
                        .unwrap_or(pod_seccomp);
                    if let Some(caps) = sc.get("capabilities").and_then(|c| c.get("add")).and_then(|a| a.as_arr()) {
                        let mut bad_k: Vec<String> = Vec::new();
                        let mut has_ebpf = false;
                        for c in caps {
                            if let Some(cs) = c.as_str() {
                                let up = cs.to_ascii_uppercase();
                                let norm = up.strip_prefix("CAP_").unwrap_or(&up);
                                if matches!(norm, "ALL" | "SYS_ADMIN" | "SYS_PTRACE" | "SYS_MODULE" | "DAC_READ_SEARCH") {
                                    bad_k.push(norm.to_string());
                                }
                                if matches!(norm, "BPF" | "SYS_ADMIN" | "PERFMON" | "SYS_PTRACE" | "SYS_MODULE") {
                                    has_ebpf = true;
                                }
                            }
                        }
                        if !bad_k.is_empty() {
                            push_iac_item(
                                out,
                                &format!("Kubernetes Container Adds High-Risk Linux Capabilities ({}: {})", res_name, bad_k.join(", ")),
                                "High", 8.4, "CWE-250",
                                "`securityContext.capabilities.drop: [\"ALL\"]` o'rnating va `SYS_ADMIN`/`ALL` imtiyozlarini olib tashlang.",
                            );
                        }
                        if has_ebpf && !ctr_seccomp && !ebpf_flagged {
                            ebpf_flagged = true;
                            push_iac_item(
                                out,
                                &format!("Kubernetes Workload Grants Unconfined eBPF/Kernel Capability ({})", res_name),
                                "High", 8.3, "CWE-250",
                                "`seccompProfile.type: RuntimeDefault` yoqing yoki `CAP_BPF`/`CAP_PERFMON` imtiyozlarini olib tashlang.",
                            );
                        }
                    }
                }
            }
        }
    }
}
fn collect_ast_strings(v: &JsonVal, out: &mut Vec<String>) {
    match v {
        JsonVal::Str(s) => out.push(s.clone()),
        JsonVal::Arr(arr) => {
            for item in arr {
                collect_ast_strings(item, out);
            }
        }
        JsonVal::Obj(obj) => {
            for (_, val) in obj {
                collect_ast_strings(val, out);
            }
        }
        _ => {}
    }
}

fn audit_helm_ansible_ast_rs(filename: &str, ast: &JsonVal, out: &mut Vec<String>) {
    let fn_low = filename.to_ascii_lowercase();
    if fn_low.starts_with("values") {
        if let Some(entries) = ast.as_obj() {
            let sc = ast.get("securityContext").or_else(|| ast.get("containerSecurityContext"));
            if sc.and_then(|s| s.get("privileged")).and_then(|v| v.as_bool()) == Some(true) {
                push_iac_item(
                    out,
                    &format!("Helm Chart Values Enables Privileged Container ({})", filename),
                    "Critical", 9.1, "CWE-250",
                    "`values.yaml` da `securityContext.privileged: false` o'rnating.",
                );
            }
            for (k, v) in entries {
                let kl = k.to_ascii_lowercase();
                if (kl.contains("password") || kl.contains("secretkey") || kl.contains("apikey"))
                    && v.as_str().is_some()
                {
                    let vs = v.as_str().unwrap_or("").trim();
                    let vl = vs.to_ascii_lowercase();
                    if vs.len() >= 8
                        && !vs.bytes().all(|b| b.is_ascii_digit())
                        && !matches!(vl.as_str(), "changeme" | "password" | "secret")
                        && !vs.starts_with("{{")
                        && !vs.starts_with("${")
                        && !vs.starts_with("ENC(")
                    {
                        push_iac_item(
                            out,
                            &format!("Hardcoded Credential in Helm Values ({}: {})", filename, k),
                            "High", 8.1, "CWE-798",
                            "`values.yaml` da ochiq parol saqlamang; `existingSecret` dan foydalaning.",
                        );
                        break;
                    }
                }
            }
        }
    } else if let Some(plays) = ast.as_arr() {
        let is_ansible = plays.iter().any(|p| p.get("tasks").is_some() || p.get("hosts").is_some());
        if !is_ansible {
            return;
        }
        let mut disable_tls = false;
        let mut pipe_sh = false;
        fn walk_ansible(node: &JsonVal, disable_tls: &mut bool, pipe_sh: &mut bool) {
            match node {
                JsonVal::Arr(arr) => {
                    for it in arr {
                        walk_ansible(it, disable_tls, pipe_sh);
                    }
                }
                JsonVal::Obj(entries) => {
                    for (k, v) in entries {
                        let kl = k.to_ascii_lowercase();
                        if kl == "validate_certs" {
                            if v.as_bool() == Some(false)
                                || v.as_str().map(|s| matches!(s.to_ascii_lowercase().as_str(), "false" | "no")).unwrap_or(false)
                            {
                                *disable_tls = true;
                            }
                        } else if matches!(kl.as_str(), "shell" | "command" | "ansible.builtin.shell" | "ansible.builtin.command") {
                            if let Some(cmd_s) = v.as_str() {
                                if has_pipe_to_shell(cmd_s) {
                                    *pipe_sh = true;
                                }
                            } else if let Some(cmd_s) = v.get("cmd").and_then(|c| c.as_str()) {
                                if has_pipe_to_shell(cmd_s) {
                                    *pipe_sh = true;
                                }
                            }
                        } else {
                            walk_ansible(v, disable_tls, pipe_sh);
                        }
                    }
                }
                _ => {}
            }
        }
        walk_ansible(ast, &mut disable_tls, &mut pipe_sh);
        if disable_tls {
            push_iac_item(
                out,
                &format!("Ansible Playbook Disables TLS Certificate Validation ({})", filename),
                "Medium", 5.9, "CWE-295",
                "Ansible vazifalarida `validate_certs: true` saqlang.",
            );
        }
        if pipe_sh {
            push_iac_item(
                out,
                &format!("Ansible Playbook Pipes Unverified Remote Script to Shell ({})", filename),
                "High", 8.2, "CWE-829",
                "`get_url` moduli orqali `checksum:` tekshiruvi bilan yuklab oling.",
            );
        }
    }
}
fn has_gha_untrusted_expr(s: &str) -> bool {
    let low = s.to_ascii_lowercase();
    let mut rest = low.as_str();
    while let Some(idx) = rest.find("${{") {
        let after = &rest[idx + 3..];
        let Some(end_i) = after.find("}}") else {
            break;
        };
        let expr = after[..end_i].trim();
        if expr == "github.head_ref" {
            return true;
        }
        if let Some(ev) = expr.strip_prefix("github.event.") {
            if ev.starts_with("issue.title")
                || ev.starts_with("issue.body")
                || ev.starts_with("pull_request.title")
                || ev.starts_with("pull_request.body")
                || ev.starts_with("comment.body")
                || ev.starts_with("review.body")
                || ev.starts_with("head_ref")
                || (ev.starts_with("commits[") && ev.contains("].message"))
            {
                return true;
            }
        }
        rest = &after[end_i + 2..];
    }
    false
}

fn trigger_has_prt(on_val: &JsonVal) -> bool {
    match on_val {
        JsonVal::Str(s) => s == "pull_request_target",
        JsonVal::Arr(arr) => arr.iter().any(|x| x.as_str() == Some("pull_request_target")),
        JsonVal::Obj(entries) => entries.iter().any(|(k, _)| k == "pull_request_target"),
        _ => false,
    }
}

fn is_ai_gha_uses(uses_s: &str) -> bool {
    let low = uses_s.trim().to_ascii_lowercase();
    [
        "anthropics/claude-code-action",
        "google-github-actions/run-gemini-cli",
        "google-gemini/gemini-cli-action",
        "openai/codex-action",
        "actions/ai-inference",
    ]
    .iter()
    .any(|p| low == *p || low.starts_with(&format!("{}@", p)))
}

fn has_step_output_eval(run_s: &str) -> bool {
    for ln in run_s.lines() {
        let low = ln.to_ascii_lowercase();
        if !low.contains("${{") || !low.contains("steps.") || !low.contains(".outputs.") {
            continue;
        }
        if contains_ci_word(&low, "eval") || low.contains("sh -c") || low.contains("bash -c") {
            return true;
        }
    }
    false
}

fn walk_gha_bypass(n: &JsonVal, f: &mut bool) {
    match n {
        JsonVal::Str(s) => {
            let l = s.to_ascii_lowercase();
            if l.contains("danger-full-access")
                || (contains_ci_word(&l, "yolo") && l.contains("--yolo"))
                || l.contains("--dangerously-skip-permissions")
                || s.contains("Bash(*)")
            {
                *f = true;
            }
        }
        JsonVal::Arr(a) => a.iter().for_each(|x| walk_gha_bypass(x, f)),
        JsonVal::Obj(o) => {
            for (k, v) in o {
                let kl = k.to_ascii_lowercase();
                if matches!(kl.as_str(), "allowed_non_write_users" | "allow_users" | "allow-users")
                    && v.as_str().map(|s| s.trim() == "*").unwrap_or(false)
                {
                    *f = true;
                }
                walk_gha_bypass(v, f);
            }
        }
        _ => {}
    }
}
fn collect_tainted_env_map(env_node: Option<&JsonVal>, dst: &mut Vec<String>) {
    if let Some(entries) = env_node.and_then(|v| v.as_obj()) {
        for (ek, ev) in entries {
            if ev.as_str().map(has_gha_untrusted_expr).unwrap_or(false) {
                dst.push(ek.clone());
            }
        }
    }
}

fn audit_gha_ast_rs(ast: &JsonVal, out: &mut Vec<String>) {
    let has_prt = ast.get("on").or_else(|| ast.get("true")).map(trigger_has_prt).unwrap_or(false);
    let (mut prt_ck, mut run_bad, mut has_ai, mut ai_prompt, mut ai_bp, mut ai_ev) =
        (false, false, false, false, false, false);
    let mut wf_env = Vec::new();
    collect_tainted_env_map(ast.get("env"), &mut wf_env);

    if let Some(jobs) = ast.get("jobs").and_then(|v| v.as_obj()) {
        for (_, job) in jobs {
            let mut j_env = wf_env.clone();
            collect_tainted_env_map(job.get("env"), &mut j_env);
            let Some(steps) = job.get("steps").and_then(|v| v.as_arr()) else {
                continue;
            };
            for st in steps {
                let mut s_env = j_env.clone();
                collect_tainted_env_map(st.get("env"), &mut s_env);
                let uses_s = st.get("uses").and_then(|v| v.as_str()).unwrap_or("");
                if has_prt && uses_s.to_ascii_lowercase().starts_with("actions/checkout") {
                    let mut ws = Vec::new();
                    if let Some(w) = st.get("with") {
                        collect_ast_strings(w, &mut ws);
                    }
                    if ws.iter().any(|s| {
                        let l = s.to_ascii_lowercase();
                        l.contains("pull_request.head") || l.contains("github.head_ref")
                    }) {
                        prt_ck = true;
                    }
                }
                if is_ai_gha_uses(uses_s) {
                    has_ai = true;
                }
                if let Some(rs) = st.get("run").and_then(|v| v.as_str()) {
                    if rs.lines().filter(|l| !l.trim_start().starts_with('#')).any(has_gha_untrusted_expr) {
                        run_bad = true;
                    }
                    if has_step_output_eval(rs) {
                        ai_ev = true;
                    }
                }
                if let Some(wobj) = st.get("with").and_then(|v| v.as_obj()) {
                    for (wk, wv) in wobj {
                        if matches!(
                            wk.to_ascii_lowercase().as_str(),
                            "prompt" | "direct_prompt" | "instructions" | "system_prompt"
                        ) {
                            if let Some(ps) = wv.as_str() {
                                let ns = ps.replace(' ', "");
                                if has_gha_untrusted_expr(ps)
                                    || s_env.iter().any(|vn| {
                                        ps.contains(&format!("${}", vn))
                                            || ps.contains(&format!("${{{}}}", vn))
                                            || ns.contains(&format!("${{{{env.{}}}}}", vn))
                                    })
                                {
                                    ai_prompt = true;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    if has_ai {
        walk_gha_bypass(ast, &mut ai_bp);
    }
    if prt_ck {
        push_iac_item(
            out, "GitHub Actions pull_request_target Checks Out Untrusted PR Code",
            "Critical", 9.3, "CWE-829",
            "`pull_request_target` ichida tashqi fork kodini `actions/checkout` qilmang; imtiyozsiz `pull_request` triggeridan foydalaning.",
        );
    }
    if run_bad {
        push_iac_item(
            out, "GitHub Actions Untrusted Event Context Interpolated in Shell 'run:'",
            "High", 8.6, "CWE-78",
            "`${{ github.event.* }}` qiymatini to'g'ridan-to'g'ri `run:` qatoriga yozmang; uni `env:` o'zgaruvchisi orqali uzating.",
        );
    }
    if has_ai && ai_prompt {
        push_iac_item(
            out, "AI-Agent GitHub Actions Workflow Prompt Receives Untrusted Event Input",
            "Critical", 9.1, "CWE-77",
            "Tashqi PR/Issue matnini (`github.event.*`) AI agent promptiga bevosita yoki `env:` orqali qo'shmang; faqat tasdiqlangan metama'lumotlar va `contents: read` ruxsatini bering.",
        );
    }
    if has_ai && ai_bp {
        push_iac_item(
            out, "Over-Permissive AI-Agent CI Sandbox or Wildcard Trigger Allowlist",
            "High", 8.4, "CWE-250",
            "CI/CD AI agentlarida `--yolo`, `danger-full-access`, `Bash(*)` va `allowed_non_write_users: '*'` sozlamalarini o'chiring.",
        );
    }
    if has_ai && ai_ev {
        push_iac_item(
            out, "Unsafe Shell Evaluation of AI-Agent Step Output in Workflow",
            "Critical", 9.3, "CWE-94",
            "AI agent chiqishini (`steps.<id>.outputs.*`) hech qachon `eval` yoki `sh -c` orqali ishga tushirmang.",
        );
    }
}
fn is_secret_app_key(k_raw: &str) -> bool {
    let kl = k_raw.trim().to_ascii_lowercase();
    matches!(
        kl.as_str(),
        "spring.datasource.password"
            | "spring.data.redis.password"
            | "jwt.secret"
            | "app.jwt.secret"
            | "aws_secret_access_key"
            | "aws.secret_access_key"
            | "aws.secret-access-key"
            | "aws.secretaccesskey"
            | "jwt_secret"
            | "db_password"
            | "secret_key"
    )
}

fn is_non_dummy_secret_val(v_raw: &str) -> bool {
    let vs = v_raw.trim().trim_matches(|c| c == '"' || c == '\'');
    if vs.len() < 10
        || vs.contains(char::is_whitespace)
        || vs.starts_with('$')
        || vs.starts_with("${")
        || vs.contains("{{")
        || vs.starts_with('<')
        || vs.starts_with("ENC(")
        || vs.contains('#')
    {
        return false;
    }
    !matches!(
        vs.to_ascii_lowercase().as_str(),
        "changeme"
            | "password"
            | "password123"
            | "secretkey"
            | "your_secret_here"
            | "replace_me"
            | "example_secret"
            | "development"
    )
}

fn audit_gitlab_ast_rs(ast: &JsonVal, out: &mut Vec<String>) {
    let mut has_pipe = false;
    let mut has_sec = false;
    fn walk_gl(node: &JsonVal, hp: &mut bool, hs: &mut bool) {
        if let Some(entries) = node.as_obj() {
            for (k, v) in entries {
                if is_secret_app_key(k) {
                    if let Some(sv) = v.as_str() {
                        if is_non_dummy_secret_val(sv) {
                            *hs = true;
                        }
                    }
                }
                if matches!(k.as_str(), "script" | "before_script" | "after_script") {
                    let mut cmds = Vec::new();
                    collect_ast_strings(v, &mut cmds);
                    if cmds.iter().any(|c| has_pipe_to_shell(c)) {
                        *hp = true;
                    }
                } else {
                    walk_gl(v, hp, hs);
                }
            }
        }
    }
    walk_gl(ast, &mut has_pipe, &mut has_sec);
    if has_pipe {
        push_iac_item(
            out,
            "Unverified Remote Script Piped to Shell in .gitlab-ci.yml",
            "High", 8.1, "CWE-829",
            "`curl ... | bash` o'rniga skriptni yuklab olib SHA-256 nazorat yig'indisini tekshiring.",
        );
    }
    if has_sec {
        push_iac_item(
            out,
            "Hardcoded Secret Variable in .gitlab-ci.yml",
            "High", 8.2, "CWE-798",
            "Maxfiy kalitlarni `.gitlab-ci.yml` ichida emas, GitLab Protected/Masked CI Variables bo'limida saqlang.",
        );
    }
}
fn audit_registry_and_app_rs(mode: &str, filename: &str, content: &str, out: &mut Vec<String>) {
    let fn_low = filename.to_ascii_lowercase();
    if mode == "REGISTRY_CFG" {
        if fn_low == ".npmrc" || fn_low == ".pypirc" {
            for raw_ln in content.lines() {
                let s = raw_ln.trim();
                if s.is_empty() || s.starts_with('#') || s.starts_with(';') {
                    continue;
                }
                if let Some((lhs, rhs)) = s.split_once('=') {
                    let kl = lhs.rsplit(':').next().unwrap_or(lhs).trim().to_ascii_lowercase();
                    let val = rhs.trim();
                    if (kl == "_password" || (kl.starts_with('_') && kl.ends_with("authtoken")))
                        && val.len() >= 10
                        && !val.contains(char::is_whitespace)
                        && !val.contains('#')
                        && !val.starts_with('$')
                        && !val.starts_with("${")
                    {
                        push_iac_item(
                            out,
                            &format!("Hardcoded Package Registry Auth Token in {}", filename),
                            "High", 8.1, "CWE-798",
                            &format!("`{}` ichida ochiq token saqlamang; `${{NPM_TOKEN}}` muhit o'zgaruvchisidan foydalaning.", filename),
                        );
                        break;
                    }
                }
            }
        }
        return;
    }
    if fn_low == "jenkinsfile" {
        let mut hit_jenkins = false;
        for ln in content.lines() {
            let lb = ln.as_bytes();
            let mut pos = 0usize;
            while let Some(rel) = ln[pos..].find("sh") {
                let si = pos + rel;
                pos = si + 2;
                let left_ok = si == 0 || (!lb[si - 1].is_ascii_alphanumeric() && lb[si - 1] != b'_');
                let right_ok = si + 2 < lb.len()
                    && (lb[si + 2].is_ascii_whitespace() || matches!(lb[si + 2], b'(' | b'"'));
                if !left_ok || !right_ok {
                    continue;
                }
                let mut after = ln[si + 2..].trim_start();
                if let Some(in_paren) = after.strip_prefix('(') {
                    after = in_paren.trim_start();
                    if let Some(after_sc) = after.strip_prefix("script:") {
                        after = after_sc.trim_start();
                    }
                }
                if let Some(q_rest) = after.strip_prefix('"') {
                    let qb = q_rest.as_bytes();
                    let mut qi = 0usize;
                    while qi < qb.len() {
                        if qb[qi] == b'\\' {
                            qi += 2;
                            continue;
                        }
                        if qb[qi] == b'"' {
                            break;
                        }
                        qi += 1;
                    }
                    let body = q_rest.get(..qi.min(qb.len())).unwrap_or("");
                    if body.contains("${params.") || body.contains("$params.") || body.contains("${ params.") {
                        push_iac_item(
                            out,
                            "Unsafe Groovy Parameter Interpolation in Jenkinsfile 'sh' Step",
                            "High", 8.6, "CWE-78",
                            "`sh \"... ${params.X}\"` o'rniga `withEnv` + bir tirnoqli `sh '... $X'` ishlating.",
                        );
                        hit_jenkins = true;
                        break;
                    }
                }
            }
            if hit_jenkins {
                break;
            }
        }
    } else if matches!(fn_low.as_str(), "application.properties" | "application.yml" | "application.yaml" | ".env.production") {
        for ln in content.lines() {
            let s = ln.trim();
            if s.is_empty() || s.starts_with('#') {
                continue;
            }
            let kv = s.split_once('=').or_else(|| s.split_once(':'));
            if let Some((k, v)) = kv {
                if is_secret_app_key(k) && is_non_dummy_secret_val(v) {
                    push_iac_item(
                        out,
                        &format!("Hardcoded Production Credential in {}", filename),
                        "High", 8.2, "CWE-798",
                        &format!("`{}` ichida ochiq parol/kalit saqlamang; Vault yoki `${{ENV_VAR}}` orqali uzating.", filename),
                    );
                    break;
                }
            }
        }
    }
}

pub fn audit_iac_and_cicd_payload_json(payload: &str) -> String {
    let Some((hdr, body)) = payload.split_once('\n') else {
        return "[]".to_string();
    };
    let mut parts = hdr.splitn(2, '\t');
    let mode = parts.next().unwrap_or("").trim();
    let filename = parts.next().unwrap_or("").trim();
    let mut out: Vec<String> = Vec::new();
    match mode {
        "DOCKERFILE" => audit_dockerfile_rs(body, &mut out),
        "TERRAFORM" => {
            let (clean, tf_items) = audit_terraform_rs(body);
            return format!(
                "{{\"clean\":\"{}\",\"findings\":[{}]}}",
                json_esc_preserve_nl(&clean),
                tf_items.join(",")
            );
        }
        "NGINX" => audit_nginx_rs(body, &mut out),
        "COMPOSE_AST" => {
            if let Some((ast, _)) = parse_j_val(body.as_bytes(), 0, 0) {
                audit_compose_ast_rs(&ast, &mut out);
            }
        }
        "K8S_AST" => {
            if let Some((ast, _)) = parse_j_val(body.as_bytes(), 0, 0) {
                audit_k8s_ast_rs(&ast, &mut out);
            }
        }
        "HELM_ANSIBLE_AST" => {
            if let Some((ast, _)) = parse_j_val(body.as_bytes(), 0, 0) {
                audit_helm_ansible_ast_rs(filename, &ast, &mut out);
            }
        }
        "GHA_AST" => {
            if let Some((ast, _)) = parse_j_val(body.as_bytes(), 0, 0) {
                audit_gha_ast_rs(&ast, &mut out);
            }
        }
        "GITLAB_AST" => {
            if let Some((ast, _)) = parse_j_val(body.as_bytes(), 0, 0) {
                audit_gitlab_ast_rs(&ast, &mut out);
            }
        }
        "REGISTRY_CFG" | "APP_CFG" => audit_registry_and_app_rs(mode, filename, body, &mut out),
        _ => {}
    }
    format!("[{}]", out.join(","))
}
