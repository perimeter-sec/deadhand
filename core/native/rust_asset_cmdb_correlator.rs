// DEADHAND Rust Multi-Signal OS/Hardware Asset Identity Consolidator (ABI v1000)
// SPDX-License-Identifier: MIT
// Pure-std memory-safe 7-tier enterprise asset CMDB correlator (0 .unwrap()/.expect()).
// Correlation Hierarchy:
//   1. agent_id (mTLS Fleet Sensor UUID - weight 100)
//   2. smb_machine_guid (SMB2/WinRM Host GUID - weight 98)
//   3. ssh_hostkey_sha256 (Cryptographic SSHv2 Host Key - weight 96)
//   4. tls_spki_sha256 (Non-wildcard X.509 Leaf SPKI - weight 90)
//   5. mac_address (Normalized IEEE 802 MAC, filtering zero/broadcast - weight 88)
//   6. fqdn / netbios_name (Canonicalized FQDN - weight 82)
//   7. ip (Fallback IPv4/IPv6 when no higher-tier cryptographic signal conflicts - weight 70)

use std::collections::HashSet;

use crate::rust_k8s_posture_auditor::{parse_j_val, JsonVal};

fn j_esc_cmdb(raw: &str) -> String {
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

fn j_arr_cmdb(items: &[String]) -> String {
    let mut out = String::from("[");
    for (idx, it) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('"');
        out.push_str(&j_esc_cmdb(it));
        out.push('"');
    }
    out.push(']');
    out
}

fn j_int_arr_cmdb(items: &[u16]) -> String {
    let mut out = String::from("[");
    for (idx, it) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&it.to_string());
    }
    out.push(']');
    out
}

fn obj_get<'a>(obj: &'a [(String, JsonVal)], key: &str) -> Option<&'a JsonVal> {
    for (k, v) in obj {
        if k == key {
            return Some(v);
        }
    }
    None
}

fn val_str(v: Option<&JsonVal>) -> String {
    match v {
        Some(JsonVal::Str(s)) => s.trim().to_string(),
        Some(JsonVal::Bool(b)) => {
            if *b {
                String::from("true")
            } else {
                String::from("false")
            }
        }
        _ => String::new(),
    }
}

fn val_str_vec(v: Option<&JsonVal>) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(JsonVal::Arr(arr)) = v {
        for item in arr {
            let s = val_str(Some(item));
            if !s.is_empty() && !out.contains(&s) {
                out.push(s);
            }
        }
    }
    out
}

fn val_ports_vec(v: Option<&JsonVal>) -> Vec<u16> {
    let mut out = Vec::new();
    if let Some(JsonVal::Arr(arr)) = v {
        for item in arr {
            let s = val_str(Some(item));
            if let Ok(p) = s.parse::<u16>() {
                if p > 0 && !out.contains(&p) {
                    out.push(p);
                }
            }
        }
    }
    out.sort_unstable();
    out
}

fn normalize_mac(raw: &str) -> String {
    let mut hex_chars: Vec<char> = Vec::with_capacity(12);
    for ch in raw.trim().chars() {
        if ch.is_ascii_hexdigit() {
            hex_chars.push(ch.to_ascii_lowercase());
        } else if ch != ':' && ch != '-' && ch != '.' {
            return String::new();
        }
    }
    if hex_chars.len() != 12 {
        return String::new();
    }
    let all_zero = hex_chars.iter().all(|&c| c == '0');
    let all_f = hex_chars.iter().all(|&c| c == 'f');
    if all_zero || all_f {
        return String::new();
    }
    let mut formatted = String::with_capacity(17);
    for pair in 0..6 {
        if pair > 0 {
            formatted.push(':');
        }
        formatted.push(hex_chars[pair * 2]);
        formatted.push(hex_chars[pair * 2 + 1]);
    }
    formatted
}

fn fnv1a_128_hex(seed_str: &str) -> String {
    let bytes = seed_str.as_bytes();
    let mut h1: u64 = 0xcbf29ce484222325;
    let mut h2: u64 = 0x84222325cbf29ce4;
    for (idx, &b) in bytes.iter().enumerate() {
        h1 ^= b as u64;
        h1 = h1.wrapping_mul(0x100000001b3);
        h2 ^= (b as u64) ^ ((idx as u64) & 0xFF);
        h2 = h2.wrapping_mul(0x100000001b3).rotate_left(5);
    }
    format!("ast_{:016x}{:08x}", h1, (h2 & 0xFFFF_FFFF))
}

#[derive(Clone)]
struct CmdbAssetRecord {
    asset_uid: String,
    primary_ip: String,
    ip_history: Vec<String>,
    fqdn: String,
    hostname: String,
    mac_address: String,
    oui_vendor: String,
    os_family: String,
    os_version: String,
    agent_id: String,
    smb_machine_guid: String,
    ssh_hostkey_sha256: String,
    tls_spki_sha256: String,
    cert_is_wildcard: bool,
    open_ports: Vec<u16>,
    criticality: String,
    correlation_source: String,
    correlation_confidence: u8,
    matched_existing: bool,
    dhcp_ip_changed: bool,
}

fn classify_os_and_criticality(
    os_hint: &str,
    banners: &str,
    fqdn: &str,
    ports: &[u16],
) -> (String, String, String) {
    let blob = format!("{} {} {}", os_hint, banners, fqdn).to_ascii_lowercase();
    let has_port = |p: u16| ports.binary_search(&p).is_ok();

    let os_family = if blob.contains("pan-os")
        || blob.contains("fortios")
        || blob.contains("fortigate")
        || blob.contains("ios-xe")
        || blob.contains("cisco ios")
        || blob.contains("junos")
    {
        String::from("Network-OS")
    } else if has_port(102)
        || has_port(502)
        || has_port(4840)
        || has_port(20000)
        || has_port(44818)
        || blob.contains("simatic")
        || blob.contains("plc")
        || blob.contains("scada")
        || blob.contains("opc-ua")
    {
        String::from("OT-ICS")
    } else if has_port(9100)
        || blob.contains("jetdirect")
        || blob.contains("laserjet")
        || blob.contains("ipp/")
    {
        String::from("Printer-IoT")
    } else if blob.contains("windows")
        || blob.contains("microsoft-httpapi")
        || blob.contains("winrm")
        || blob.contains("ms-wbt-server")
        || (has_port(445) && (has_port(135) || has_port(3389) || has_port(5985) || has_port(88)))
    {
        String::from("Windows")
    } else if blob.contains("kubernetes") || blob.contains("kube-apiserver") || has_port(6443) {
        String::from("Container-K8s")
    } else if blob.contains("ubuntu")
        || blob.contains("debian")
        || blob.contains("alpine")
        || blob.contains("rocky")
        || blob.contains("almalinux")
        || blob.contains("rhel")
        || blob.contains("linux")
        || blob.contains("openssh")
        || has_port(22)
    {
        String::from("Linux")
    } else {
        String::from("Unknown")
    };

    let os_ver = if !os_hint.trim().is_empty() {
        os_hint.trim().to_string()
    } else if blob.contains("ubuntu") {
        String::from("Ubuntu Linux")
    } else if blob.contains("debian") {
        String::from("Debian GNU/Linux")
    } else if os_family == "Windows" {
        String::from("Microsoft Windows Server")
    } else {
        String::new()
    };

    let fqdn_low = fqdn.to_ascii_lowercase();
    let is_dc_host = fqdn_low.strip_prefix("dc").is_some_and(|rest| {
        rest.is_empty()
            || rest.as_bytes()[0].is_ascii_digit()
            || matches!(rest.as_bytes()[0], b'-' | b'_' | b'.')
    });
    let criticality = if (has_port(88) && has_port(389))
        || has_port(636)
        || has_port(6443)
        || is_dc_host
        || fqdn_low.contains("vault")
    {
        String::from("Tier-0-Identity")
    } else if os_family == "Network-OS" || os_family == "OT-ICS" {
        String::from("Tier-2-Network-OT")
    } else if os_family == "Windows" || os_family == "Linux" {
        String::from("Tier-1-Server")
    } else {
        String::from("Standard")
    };

    (os_family, os_ver, criticality)
}

fn normalize_ssh_hostkey_fp(raw: &str) -> String {
    let t = raw.trim();
    if t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return t.to_ascii_lowercase();
    }
    t.to_string()
}

fn parse_existing_asset(obj: &[(String, JsonVal)]) -> Option<CmdbAssetRecord> {
    let uid = val_str(obj_get(obj, "asset_uid"));
    if uid.is_empty() {
        return None;
    }
    let primary_ip = val_str(obj_get(obj, "primary_ip"));
    let mut ip_hist = val_str_vec(obj_get(obj, "ip_history"));
    if !primary_ip.is_empty() && !ip_hist.contains(&primary_ip) {
        ip_hist.push(primary_ip.clone());
    }
    let fqdn = val_str(obj_get(obj, "fqdn"))
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let cert_cn = val_str(obj_get(obj, "cert_cn"))
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let cert_is_wildcard = fqdn.starts_with("*.")
        || cert_cn.starts_with("*.")
        || val_str(obj_get(obj, "cert_is_wildcard")).eq_ignore_ascii_case("true");
    let tls_spki = if cert_is_wildcard {
        String::new()
    } else {
        val_str(obj_get(obj, "tls_spki_sha256")).to_ascii_lowercase()
    };
    Some(CmdbAssetRecord {
        asset_uid: uid,
        primary_ip,
        ip_history: ip_hist,
        fqdn: fqdn.clone(),
        hostname: val_str(obj_get(obj, "hostname"))
            .trim_end_matches('.')
            .to_ascii_lowercase(),
        mac_address: normalize_mac(&val_str(obj_get(obj, "mac_address"))),
        oui_vendor: val_str(obj_get(obj, "oui_vendor")),
        os_family: val_str(obj_get(obj, "os_family")),
        os_version: val_str(obj_get(obj, "os_version")),
        agent_id: val_str(obj_get(obj, "agent_id")),
        smb_machine_guid: val_str(obj_get(obj, "smb_machine_guid")).to_ascii_lowercase(),
        ssh_hostkey_sha256: normalize_ssh_hostkey_fp(&val_str(obj_get(obj, "ssh_hostkey_sha256"))),
        tls_spki_sha256: tls_spki,
        cert_is_wildcard,
        open_ports: val_ports_vec(obj_get(obj, "open_ports")),
        criticality: val_str(obj_get(obj, "criticality")),
        correlation_source: val_str(obj_get(obj, "correlation_source")),
        correlation_confidence: 90,
        matched_existing: true,
        dhcp_ip_changed: false,
    })
}

fn has_conflicting_strong_identity(a: &CmdbAssetRecord, b: &CmdbAssetRecord) -> bool {
    if !a.agent_id.is_empty() && !b.agent_id.is_empty() && a.agent_id != b.agent_id {
        return true;
    }
    if !a.smb_machine_guid.is_empty()
        && !b.smb_machine_guid.is_empty()
        && a.smb_machine_guid != b.smb_machine_guid
    {
        return true;
    }
    if !a.ssh_hostkey_sha256.is_empty()
        && !b.ssh_hostkey_sha256.is_empty()
        && a.ssh_hostkey_sha256 != b.ssh_hostkey_sha256
    {
        return true;
    }
    if !a.mac_address.is_empty() && !b.mac_address.is_empty() && a.mac_address != b.mac_address {
        return true;
    }
    false
}

fn match_tier(existing: &CmdbAssetRecord, cand: &CmdbAssetRecord) -> Option<(&'static str, u8)> {
    if !cand.agent_id.is_empty() && existing.agent_id == cand.agent_id {
        return Some(("agent_id", 100));
    }
    let agent_conflict = !existing.agent_id.is_empty()
        && !cand.agent_id.is_empty()
        && existing.agent_id != cand.agent_id;
    if !cand.smb_machine_guid.is_empty()
        && existing.smb_machine_guid == cand.smb_machine_guid
        && !agent_conflict
    {
        return Some(("smb_machine_guid", 98));
    }
    let smb_conflict = !existing.smb_machine_guid.is_empty()
        && !cand.smb_machine_guid.is_empty()
        && existing.smb_machine_guid != cand.smb_machine_guid;
    if !cand.ssh_hostkey_sha256.is_empty()
        && existing.ssh_hostkey_sha256 == cand.ssh_hostkey_sha256
        && !agent_conflict
        && !smb_conflict
    {
        return Some(("ssh_hostkey_sha256", 96));
    }
    if !cand.tls_spki_sha256.is_empty()
        && !cand.cert_is_wildcard
        && !existing.cert_is_wildcard
        && existing.tls_spki_sha256 == cand.tls_spki_sha256
        && !has_conflicting_strong_identity(existing, cand)
    {
        return Some(("tls_spki_sha256", 90));
    }
    if !cand.mac_address.is_empty()
        && existing.mac_address == cand.mac_address
        && !has_conflicting_strong_identity(existing, cand)
    {
        return Some(("mac_address", 88));
    }
    if !cand.fqdn.is_empty()
        && !cand.fqdn.starts_with("*.")
        && existing.fqdn == cand.fqdn
        && !has_conflicting_strong_identity(existing, cand)
    {
        return Some(("fqdn", 82));
    }
    if !cand.primary_ip.is_empty()
        && existing.primary_ip == cand.primary_ip
        && !has_conflicting_strong_identity(existing, cand)
    {
        return Some(("ip", 70));
    }
    None
}

fn derive_new_uid(cand: &CmdbAssetRecord) -> (&'static str, u8, String) {
    if !cand.agent_id.is_empty() {
        return ("agent_id", 100, fnv1a_128_hex(&format!("agent:{}", cand.agent_id)));
    }
    if !cand.smb_machine_guid.is_empty() {
        return (
            "smb_machine_guid",
            98,
            fnv1a_128_hex(&format!("smb:{}", cand.smb_machine_guid)),
        );
    }
    if !cand.ssh_hostkey_sha256.is_empty() {
        return (
            "ssh_hostkey_sha256",
            96,
            fnv1a_128_hex(&format!("ssh:{}", cand.ssh_hostkey_sha256)),
        );
    }
    if !cand.tls_spki_sha256.is_empty() && !cand.cert_is_wildcard {
        return (
            "tls_spki_sha256",
            90,
            fnv1a_128_hex(&format!("spki:{}", cand.tls_spki_sha256)),
        );
    }
    if !cand.mac_address.is_empty() {
        return (
            "mac_address",
            88,
            fnv1a_128_hex(&format!("mac:{}", cand.mac_address)),
        );
    }
    if !cand.fqdn.is_empty() && !cand.fqdn.starts_with("*.") {
        return ("fqdn", 82, fnv1a_128_hex(&format!("fqdn:{}", cand.fqdn)));
    }
    ("ip", 70, fnv1a_128_hex(&format!("ip:{}", cand.primary_ip)))
}

pub fn resolve_asset_identity_json(input_json: &str) -> String {
    let Some((root, _)) = parse_j_val(input_json.as_bytes(), 0, 0) else {
        return String::from(
            "{\"abi\":1000,\"ok\":false,\"error\":\"invalid_json\",\"resolved_assets\":[]}",
        );
    };
    let JsonVal::Obj(root_obj) = root else {
        return String::from(
            "{\"abi\":1000,\"ok\":false,\"error\":\"root_not_object\",\"resolved_assets\":[]}",
        );
    };

    let mut catalog: Vec<CmdbAssetRecord> = Vec::new();
    if let Some(JsonVal::Arr(ex_arr)) = obj_get(&root_obj, "existing_assets") {
        for item in ex_arr {
            if let JsonVal::Obj(o) = item {
                if let Some(rec) = parse_existing_asset(o) {
                    catalog.push(rec);
                }
            }
        }
    }

    let mut emitted_indices: Vec<usize> = Vec::new();
    let mut emitted_set: HashSet<usize> = HashSet::new();
    let mut dhcp_rotations_detected: usize = 0;

    if let Some(JsonVal::Arr(obs_arr)) = obj_get(&root_obj, "observations") {
        for item in obs_arr {
            let JsonVal::Obj(o) = item else {
                continue;
            };
            let ip = val_str(obj_get(o, "ip"));
            let mut fqdn = val_str(obj_get(o, "fqdn"))
                .trim_end_matches('.')
                .to_ascii_lowercase();
            let cert_cn = val_str(obj_get(o, "cert_cn"))
                .trim_end_matches('.')
                .to_ascii_lowercase();
            let cert_is_wildcard = cert_cn.starts_with("*.") || fqdn.starts_with("*.");
            if fqdn.is_empty() && !cert_cn.is_empty() && !cert_cn.starts_with("*.") {
                fqdn = cert_cn;
            }
            let hostname = {
                let h = val_str(obj_get(o, "hostname"))
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                if !h.is_empty() {
                    h
                } else if let Some((short_h, _)) = fqdn.split_once('.') {
                    short_h.to_string()
                } else {
                    fqdn.clone()
                }
            };
            let agent_id = val_str(obj_get(o, "agent_id"));
            let smb_guid = val_str(obj_get(o, "smb_machine_guid")).to_ascii_lowercase();
            let ssh_hk = normalize_ssh_hostkey_fp(&val_str(obj_get(o, "ssh_hostkey_sha256")));
            let tls_spki = if cert_is_wildcard {
                String::new()
            } else {
                val_str(obj_get(o, "tls_spki_sha256")).to_ascii_lowercase()
            };
            let mac = normalize_mac(&val_str(obj_get(o, "mac_address")));
            let oui_vendor = val_str(obj_get(o, "oui_vendor"));
            let os_hint = val_str(obj_get(o, "os_release"));
            let banners = val_str(obj_get(o, "banners"));
            let ports = val_ports_vec(obj_get(o, "open_ports"));

            if ip.is_empty()
                && fqdn.is_empty()
                && agent_id.is_empty()
                && ssh_hk.is_empty()
                && smb_guid.is_empty()
                && mac.is_empty()
            {
                continue;
            }

            let (os_fam, os_ver, crit) =
                classify_os_and_criticality(&os_hint, &banners, &fqdn, &ports);

            let cand = CmdbAssetRecord {
                asset_uid: String::new(),
                primary_ip: ip.clone(),
                ip_history: if ip.is_empty() { Vec::new() } else { vec![ip.clone()] },
                fqdn,
                hostname,
                mac_address: mac,
                oui_vendor,
                os_family: os_fam,
                os_version: os_ver,
                agent_id,
                smb_machine_guid: smb_guid,
                ssh_hostkey_sha256: ssh_hk,
                tls_spki_sha256: tls_spki,
                cert_is_wildcard,
                open_ports: ports,
                criticality: crit,
                correlation_source: String::new(),
                correlation_confidence: 0,
                matched_existing: false,
                dhcp_ip_changed: false,
            };

            let mut best_idx: Option<usize> = None;
            let mut best_src: &'static str = "ip";
            let mut best_conf: u8 = 0;

            for (idx, ex) in catalog.iter().enumerate() {
                if let Some((src, conf)) = match_tier(ex, &cand) {
                    if conf > best_conf {
                        best_conf = conf;
                        best_src = src;
                        best_idx = Some(idx);
                    }
                }
            }

            if let Some(m_idx) = best_idx {
                let rec = &mut catalog[m_idx];
                if !cand.primary_ip.is_empty() && rec.primary_ip != cand.primary_ip {
                    if !rec.primary_ip.is_empty() {
                        rec.dhcp_ip_changed = true;
                        dhcp_rotations_detected += 1;
                    }
                    rec.primary_ip = cand.primary_ip.clone();
                }
                if !cand.primary_ip.is_empty() && !rec.ip_history.contains(&cand.primary_ip) {
                    rec.ip_history.push(cand.primary_ip.clone());
                }
                if !cand.fqdn.is_empty() && (rec.fqdn.is_empty() || !cand.fqdn.starts_with("*.")) {
                    rec.fqdn = cand.fqdn;
                }
                if !cand.hostname.is_empty() {
                    rec.hostname = cand.hostname;
                }
                if !cand.mac_address.is_empty() {
                    rec.mac_address = cand.mac_address;
                }
                if !cand.oui_vendor.is_empty() {
                    rec.oui_vendor = cand.oui_vendor;
                }
                if cand.os_family != "Unknown" || rec.os_family.is_empty() {
                    rec.os_family = cand.os_family;
                }
                if !cand.os_version.is_empty() {
                    rec.os_version = cand.os_version;
                }
                if !cand.agent_id.is_empty() {
                    rec.agent_id = cand.agent_id;
                }
                if !cand.smb_machine_guid.is_empty() {
                    rec.smb_machine_guid = cand.smb_machine_guid;
                }
                if !cand.ssh_hostkey_sha256.is_empty() {
                    rec.ssh_hostkey_sha256 = cand.ssh_hostkey_sha256;
                }
                if !cand.tls_spki_sha256.is_empty() && !cand.cert_is_wildcard {
                    rec.tls_spki_sha256 = cand.tls_spki_sha256;
                }
                for p in cand.open_ports {
                    if !rec.open_ports.contains(&p) {
                        rec.open_ports.push(p);
                    }
                }
                rec.open_ports.sort_unstable();
                if cand.criticality != "Standard" || rec.criticality.is_empty() {
                    rec.criticality = cand.criticality;
                }
                rec.correlation_source = best_src.to_string();
                rec.correlation_confidence = best_conf;
                if emitted_set.insert(m_idx) {
                    emitted_indices.push(m_idx);
                }
            } else {
                let mut fresh = cand;
                let (src, conf, uid) = derive_new_uid(&fresh);
                fresh.asset_uid = uid;
                fresh.correlation_source = src.to_string();
                fresh.correlation_confidence = conf;
                fresh.matched_existing = false;
                let n_idx = catalog.len();
                catalog.push(fresh);
                if emitted_set.insert(n_idx) {
                    emitted_indices.push(n_idx);
                }
            }
        }
    }

    let mut arr_json = String::from("[");
    for (out_pos, &c_idx) in emitted_indices.iter().enumerate() {
        if out_pos > 0 {
            arr_json.push(',');
        }
        let r = &catalog[c_idx];
        arr_json.push_str(&format!(
            "{{\"asset_uid\":\"{}\",\"primary_ip\":\"{}\",\"ip_history\":{},\"fqdn\":\"{}\",\
\"hostname\":\"{}\",\"mac_address\":\"{}\",\"oui_vendor\":\"{}\",\"os_family\":\"{}\",\
\"os_version\":\"{}\",\"agent_id\":\"{}\",\"smb_machine_guid\":\"{}\",\"ssh_hostkey_sha256\":\"{}\",\
\"tls_spki_sha256\":\"{}\",\"open_ports\":{},\"criticality\":\"{}\",\
\"correlation_source\":\"{}\",\"correlation_confidence\":{},\"matched_existing\":{},\
\"dhcp_ip_changed\":{}}}",
            j_esc_cmdb(&r.asset_uid),
            j_esc_cmdb(&r.primary_ip),
            j_arr_cmdb(&r.ip_history),
            j_esc_cmdb(&r.fqdn),
            j_esc_cmdb(&r.hostname),
            j_esc_cmdb(&r.mac_address),
            j_esc_cmdb(&r.oui_vendor),
            j_esc_cmdb(&r.os_family),
            j_esc_cmdb(&r.os_version),
            j_esc_cmdb(&r.agent_id),
            j_esc_cmdb(&r.smb_machine_guid),
            j_esc_cmdb(&r.ssh_hostkey_sha256),
            j_esc_cmdb(&r.tls_spki_sha256),
            j_int_arr_cmdb(&r.open_ports),
            j_esc_cmdb(&r.criticality),
            j_esc_cmdb(&r.correlation_source),
            r.correlation_confidence,
            if r.matched_existing { "true" } else { "false" },
            if r.dhcp_ip_changed { "true" } else { "false" },
        ));
    }
    arr_json.push(']');

    format!(
        "{{\"abi\":1000,\"ok\":true,\"resolved_count\":{},\"dhcp_rotations_detected\":{},\"resolved_assets\":{}}}",
        emitted_indices.len(),
        dhcp_rotations_detected,
        arr_json
    )
}
