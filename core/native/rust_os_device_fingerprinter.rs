// DEADHAND Rust Multi-Signal OS & Hardware Device Fingerprinter (ABI v1000)
// SPDX-License-Identifier: MIT
// Fuses 6 passive/active signal families (TCP IP_TTL/Window/MSS/Options, TLS JA4S/Cert,
// SMB2 NTLMSSP OSVersion, SSH Banner, SNMP sysObjectID/sysDescr, HTTP/Service Banner & IEEE MAC OUI)
// into deterministic NIST CPE 2.3 `cpe:2.3:o:...` and `hardware_class` classifications with 0 extra packets.

use crate::rust_k8s_posture_auditor::{parse_j_val, JsonVal};

fn j_esc_fp(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' | '\r' | '\t' => out.push(' '),
            c if (c as u32) >= 0x20 => out.push(c),
            _ => {}
        }
    }
    out
}

fn j_get_str<'a>(obj: &'a [(String, JsonVal)], key: &str) -> &'a str {
    for (k, v) in obj {
        if k == key {
            if let Some(s) = v.as_str() {
                return s.trim();
            }
        }
    }
    ""
}

fn j_get_i32(obj: &[(String, JsonVal)], key: &str) -> i32 {
    for (k, v) in obj {
        if k == key {
            if let Some(s) = v.as_str() {
                if let Ok(iv) = s.trim().parse::<i32>() {
                    return iv;
                }
                if let Ok(fv) = s.trim().parse::<f64>() {
                    return fv as i32;
                }
            }
        }
    }
    0
}

fn normalize_initial_ttl(observed_ttl: i32) -> i32 {
    if observed_ttl <= 0 {
        return 0;
    }
    if observed_ttl <= 32 {
        return 32;
    }
    if observed_ttl <= 64 {
        return 64;
    }
    if observed_ttl <= 128 {
        return 128;
    }
    255
}

fn clean_cpe_ver_tok(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '.' || ch == '-' || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else if !out.is_empty() {
            break;
        }
    }
    let trimmed = out.trim_matches(|c: char| c == '.' || c == '-' || c == '_');
    if trimmed.is_empty() {
        "*".to_string()
    } else {
        trimmed.to_string()
    }
}

fn extract_ver_after_kw(hay_low: &str, kw_low: &str) -> String {
    let Some(pos) = hay_low.find(kw_low) else {
        return "*".to_string();
    };
    let rest = &hay_low[pos + kw_low.len()..];
    let trimmed = rest.trim_start_matches(|c: char| c == ' ' || c == '/' || c == '_' || c == '-' || c == ':' || c == 'v');
    let cand = clean_cpe_ver_tok(trimmed);
    if cand.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
        cand
    } else {
        "*".to_string()
    }
}

struct HostFpOutcome {
    host: String,
    os_cpe23: String,
    hardware_cpe23: String,
    os_family: String,
    os_name: String,
    hardware_class: String,
    initial_ttl: i32,
    confidence: i32,
    signals: Vec<&'static str>,
}

fn evaluate_single_host_fp(obj: &[(String, JsonVal)]) -> HostFpOutcome {
    let host_s = {
        let h = j_get_str(obj, "host");
        if !h.is_empty() {
            h.to_string()
        } else {
            j_get_str(obj, "ip").to_string()
        }
    };
    let obs_ttl = {
        let t = j_get_i32(obj, "tcp_ttl");
        if t > 0 { t } else { j_get_i32(obj, "ttl") }
    };
    let init_ttl = normalize_initial_ttl(obs_ttl);
    let tcp_win = {
        let w = j_get_i32(obj, "tcp_window");
        if w > 0 { w } else { j_get_i32(obj, "window") }
    };
    let tcp_mss = {
        let m = j_get_i32(obj, "tcp_mss");
        if m > 0 { m } else { j_get_i32(obj, "mss") }
    };
    let tcp_opts = j_get_str(obj, "tcp_options").to_ascii_uppercase();
    let tls_ja4s = j_get_str(obj, "tls_ja4s").to_ascii_lowercase();
    let tls_cert = j_get_str(obj, "tls_cert_subject").to_ascii_lowercase();
    let ntlm_ver = j_get_str(obj, "ntlm_os_version");
    let ssh_bnr = j_get_str(obj, "ssh_banner").to_ascii_lowercase();
    let snmp_oid = j_get_str(obj, "snmp_sys_object_id").trim_start_matches('.').to_string();
    let snmp_desc = j_get_str(obj, "snmp_sys_descr").to_ascii_lowercase();
    let http_srv = j_get_str(obj, "http_server").to_ascii_lowercase();
    let svc_bnr = j_get_str(obj, "service_banners").to_ascii_lowercase();
    let mac_vendor = j_get_str(obj, "mac_oui_vendor").to_ascii_lowercase();

    let combined_text = format!("{} {} {} {} {}", ssh_bnr, snmp_desc, http_srv, svc_bnr, tls_cert);

    let mut os_vendor = "generic";
    let mut os_prod = "unknown_os";
    let mut os_ver = "*".to_string();
    let mut os_family = "unknown";
    let mut os_name = "Unclassified Network Host".to_string();
    let mut hw_class = "server_or_host";
    let mut hw_cpe = String::new();
    let mut score: i32 = 0;
    let mut signals: Vec<&'static str> = Vec::new();

    // Tier 1A: SMB2 / NTLMSSP Cryptographic Challenge OSVersion (exact build truth)
    if !ntlm_ver.is_empty() {
        let parts: Vec<&str> = ntlm_ver.split('.').collect();
        let b_num = parts.get(2).and_then(|s| s.parse::<i32>().ok()).unwrap_or(0);
        os_vendor = "microsoft";
        os_family = "windows";
        os_ver = clean_cpe_ver_tok(ntlm_ver);
        if b_num >= 26100 {
            os_prod = "windows_server_2025";
            os_name = format!("Microsoft Windows Server 2025 (Build {})", b_num);
        } else if b_num == 20348 {
            os_prod = "windows_server_2022";
            os_name = "Microsoft Windows Server 2022 (Build 20348)".to_string();
        } else if b_num >= 22000 {
            os_prod = "windows_11";
            os_name = format!("Microsoft Windows 11 (Build {})", b_num);
        } else if b_num >= 19041 && b_num <= 19049 {
            os_prod = "windows_10";
            os_name = format!("Microsoft Windows 10 (Build {})", b_num);
        } else if b_num == 17763 {
            os_prod = "windows_server_2019";
            os_name = "Microsoft Windows Server 2019 (Build 17763)".to_string();
        } else if b_num == 14393 {
            os_prod = "windows_server_2016";
            os_name = "Microsoft Windows Server 2016 (Build 14393)".to_string();
        } else {
            os_prod = "windows_server";
            os_name = format!("Microsoft Windows ({})", ntlm_ver);
        }
        score += 70;
        signals.push("ntlmssp_os_build");
    }

    // Tier 1B: SNMP sysObjectID Enterprise PEN (RFC 3418 authoritative vendor MIB)
    if !snmp_oid.is_empty() {
        if snmp_oid.starts_with("1.3.6.1.4.1.9.") {
            os_vendor = "cisco";
            os_prod = if combined_text.contains("nx-os") { "nx-os" } else if combined_text.contains("ios-xe") || combined_text.contains("ios xe") { "ios_xe" } else { "ios" };
            os_family = "cisco_ios";
            os_ver = extract_ver_after_kw(&combined_text, "version ");
            os_name = "Cisco Network OS".to_string();
            hw_class = "network_appliance";
            hw_cpe = "cpe:2.3:h:cisco:router_switch:*:*:*:*:*:*:*:*".to_string();
            score += 65;
            signals.push("snmp_oid_cisco");
        } else if snmp_oid.starts_with("1.3.6.1.4.1.2636.") {
            os_vendor = "juniper";
            os_prod = "junos";
            os_family = "junos";
            os_ver = extract_ver_after_kw(&combined_text, "junos ");
            os_name = "Juniper JUNOS".to_string();
            hw_class = "network_appliance";
            hw_cpe = "cpe:2.3:h:juniper:netscreen_router:*:*:*:*:*:*:*:*".to_string();
            score += 65;
            signals.push("snmp_oid_juniper");
        } else if snmp_oid.starts_with("1.3.6.1.4.1.12356.") {
            os_vendor = "fortinet";
            os_prod = "fortios";
            os_family = "fortios";
            os_ver = extract_ver_after_kw(&combined_text, "fortios ");
            os_name = "Fortinet FortiOS".to_string();
            hw_class = "network_appliance";
            hw_cpe = "cpe:2.3:h:fortinet:fortigate:*:*:*:*:*:*:*:*".to_string();
            score += 65;
            signals.push("snmp_oid_fortinet");
        } else if snmp_oid.starts_with("1.3.6.1.4.1.25461.") {
            os_vendor = "paloaltonetworks";
            os_prod = "pan-os";
            os_family = "panos";
            os_ver = extract_ver_after_kw(&combined_text, "pan-os ");
            os_name = "Palo Alto Networks PAN-OS".to_string();
            hw_class = "network_appliance";
            hw_cpe = "cpe:2.3:h:paloaltonetworks:pa-series:*:*:*:*:*:*:*:*".to_string();
            score += 65;
            signals.push("snmp_oid_paloalto");
        } else if snmp_oid.starts_with("1.3.6.1.4.1.14988.") {
            os_vendor = "mikrotik";
            os_prod = "routeros";
            os_family = "routeros";
            os_ver = extract_ver_after_kw(&combined_text, "routeros ");
            os_name = "MikroTik RouterOS".to_string();
            hw_class = "network_appliance";
            score += 65;
            signals.push("snmp_oid_mikrotik");
        } else if snmp_oid.starts_with("1.3.6.1.4.1.6876.") {
            os_vendor = "vmware";
            os_prod = "esxi";
            os_family = "esxi";
            os_ver = extract_ver_after_kw(&combined_text, "esxi ");
            os_name = "VMware ESXi Hypervisor".to_string();
            hw_class = "hypervisor";
            score += 65;
            signals.push("snmp_oid_vmware");
        } else if snmp_oid.starts_with("1.3.6.1.4.1.4329.") || snmp_oid.starts_with("1.3.6.1.4.1.4196.") {
            os_vendor = "siemens";
            os_prod = "simatic_s7_firmware";
            os_family = "ot_rtos";
            os_name = "Siemens SIMATIC PLC Firmware".to_string();
            hw_class = "ot_ics_plc";
            hw_cpe = "cpe:2.3:h:siemens:simatic_s7:*:*:*:*:*:*:*:*".to_string();
            score += 65;
            signals.push("snmp_oid_siemens_ot");
        } else if snmp_oid.starts_with("1.3.6.1.4.1.8072.") && score == 0 {
            os_vendor = "linux";
            os_prod = "linux_kernel";
            os_family = "linux";
            os_ver = extract_ver_after_kw(&snmp_desc, "linux ");
            os_name = "Linux (Net-SNMP)".to_string();
            score += 45;
            signals.push("snmp_oid_netsnmp_linux");
        }
    }

    // Tier 2: Explicit Service / SSH / Hypervisor / OT / Medical / BMC Banners
    if score < 65 {
        if combined_text.contains("vmware esxi") || combined_text.contains("vmware vcenter") {
            os_vendor = "vmware";
            os_prod = if combined_text.contains("vcenter") { "vcenter_server" } else { "esxi" };
            os_family = "esxi";
            os_ver = extract_ver_after_kw(&combined_text, if os_prod == "esxi" { "esxi " } else { "vcenter " });
            os_name = "VMware ESXi / vSphere".to_string();
            hw_class = "hypervisor";
            score += 55;
            signals.push("banner_vmware_esxi");
        } else if combined_text.contains("proxmox") || combined_text.contains("pve-api-daemon") {
            os_vendor = "proxmox";
            os_prod = "virtual_environment";
            os_family = "proxmox";
            os_ver = extract_ver_after_kw(&combined_text, "pve-api-daemon/");
            if os_ver == "*" {
                os_ver = extract_ver_after_kw(&combined_text, "proxmox ve ");
            }
            os_name = "Proxmox Virtual Environment (Debian Kernel)".to_string();
            hw_class = "hypervisor";
            score += 55;
            signals.push("banner_proxmox_ve");
        } else if combined_text.contains("ubuntu") {
            os_vendor = "canonical";
            os_prod = "ubuntu_linux";
            os_family = "ubuntu";
            if combined_text.contains("3ubuntu0") || combined_text.contains("22.04") || combined_text.contains("jammy") {
                os_ver = "22.04".to_string();
            } else if combined_text.contains("24.04") || combined_text.contains("noble") {
                os_ver = "24.04".to_string();
            } else if combined_text.contains("20.04") || combined_text.contains("focal") {
                os_ver = "20.04".to_string();
            }
            os_name = if os_ver != "*" { format!("Ubuntu Linux {}", os_ver) } else { "Ubuntu Linux".to_string() };
            score += 50;
            signals.push("banner_ubuntu");
        } else if combined_text.contains("debian") || combined_text.contains("+deb12") || combined_text.contains("+deb11") {
            os_vendor = "debian";
            os_prod = "debian_linux";
            os_family = "debian";
            if combined_text.contains("deb12") || combined_text.contains("bookworm") {
                os_ver = "12".to_string();
            } else if combined_text.contains("deb11") || combined_text.contains("bullseye") {
                os_ver = "11".to_string();
            }
            os_name = if os_ver != "*" { format!("Debian GNU/Linux {}", os_ver) } else { "Debian GNU/Linux".to_string() };
            score += 50;
            signals.push("banner_debian");
        } else if combined_text.contains("openssh_for_windows") || combined_text.contains("microsoft-iis") || combined_text.contains("microsoft-httpapi") {
            if os_family != "windows" {
                os_vendor = "microsoft";
                os_prod = "windows_server";
                os_family = "windows";
                os_name = "Microsoft Windows Server".to_string();
            }
            score += 48;
            signals.push("banner_windows_service");
        } else if combined_text.contains("freebsd") {
            os_vendor = "freebsd";
            os_prod = "freebsd";
            os_family = "freebsd";
            os_ver = extract_ver_after_kw(&combined_text, "freebsd ");
            os_name = "FreeBSD".to_string();
            score += 50;
            signals.push("banner_freebsd");
        } else if combined_text.contains("redfish") || combined_text.contains("idrac") || combined_text.contains("integrated lights-out") || combined_text.contains("ami mega-rac") {
            os_vendor = if combined_text.contains("idrac") { "dell" } else if combined_text.contains("lights-out") { "hpe" } else { "dmtf" };
            os_prod = if os_vendor == "dell" { "idrac_firmware" } else if os_vendor == "hpe" { "ilo_firmware" } else { "redfish_bmc_firmware" };
            os_family = "bmc_firmware";
            os_name = "Out-of-Band BMC Firmware (Redfish/IPMI)".to_string();
            hw_class = "bmc_out_of_band";
            score += 55;
            signals.push("banner_bmc_redfish");
        } else if {
            let has_fins_word = combined_text
                .as_bytes()
                .windows(4)
                .enumerate()
                .any(|(idx, w)| {
                    w == b"fins"
                        && (idx == 0 || !combined_text.as_bytes()[idx - 1].is_ascii_alphanumeric())
                        && (idx + 4 == combined_text.len() || !combined_text.as_bytes()[idx + 4].is_ascii_alphanumeric())
                });
            combined_text.contains("omron") || has_fins_word || combined_text.contains("simatic") || combined_text.contains("modbus")
        } {
            let has_fins_word = combined_text
                .as_bytes()
                .windows(4)
                .enumerate()
                .any(|(idx, w)| {
                    w == b"fins"
                        && (idx == 0 || !combined_text.as_bytes()[idx - 1].is_ascii_alphanumeric())
                        && (idx + 4 == combined_text.len() || !combined_text.as_bytes()[idx + 4].is_ascii_alphanumeric())
                });
            os_vendor = if combined_text.contains("omron") || has_fins_word { "omron" } else { "siemens" };
            os_prod = if os_vendor == "omron" { "cj2m_plc_firmware" } else { "simatic_s7_firmware" };
            os_family = "ot_rtos";
            os_name = "Industrial OT/ICS PLC Controller".to_string();
            hw_class = "ot_ics_plc";
            score += 52;
            signals.push("banner_ot_plc");
        } else if combined_text.contains("dicom") || combined_text.contains("orthanc") || combined_text.contains("dcm4chee") || combined_text.contains("hl7") {
            if os_family == "unknown" {
                os_vendor = "linux";
                os_prod = "linux_kernel";
                os_family = "linux";
                os_name = "Healthcare PACS / Medical Imaging Gateway".to_string();
            }
            hw_class = "medical_imaging_iot";
            score += 42;
            signals.push("banner_medical_dicom_hl7");
        }
    }

    // Tier 3: Passive/Active TCP/IP Stack Fingerprint (Initial TTL + Window + MSS + Option Layout)
    if init_ttl == 128 {
        signals.push("tcp_ttl_128_windows");
        if os_family == "unknown" {
            os_vendor = "microsoft";
            os_prod = "windows_server";
            os_family = "windows";
            os_name = "Microsoft Windows (TCP/IP Stack TTL~128)".to_string();
            score += 32;
        } else if os_family == "windows" {
            score += 18;
        }
        if tcp_opts.contains("W8") && tcp_opts.contains(",S") {
            score += 10;
            signals.push("tcp_opts_win10_11_srv2022");
        }
    } else if init_ttl == 255 {
        signals.push("tcp_ttl_255_netos");
        if os_family == "unknown" {
            os_vendor = "cisco";
            os_prod = "ios";
            os_family = "cisco_ios";
            os_name = "Network Appliance / Router OS (TCP/IP Stack TTL~255)".to_string();
            hw_class = "network_appliance";
            score += 32;
        } else {
            score += 16;
        }
    } else if init_ttl == 64 {
        signals.push("tcp_ttl_64_unix");
        let is_bsd_macos_opts = tcp_opts.contains("W6") && tcp_opts.contains(",E");
        if os_family == "unknown" {
            if is_bsd_macos_opts && tcp_win == 65535 {
                os_vendor = "apple";
                os_prod = "macos";
                os_family = "macos";
                os_name = "macOS / BSD Darwin (TCP/IP Stack TTL~64 W6+EOL)".to_string();
                score += 34;
                signals.push("tcp_opts_darwin_bsd");
            } else {
                os_vendor = "linux";
                os_prod = "linux_kernel";
                os_family = "linux";
                os_name = "Linux Kernel 5.x/6.x (TCP/IP Stack TTL~64)".to_string();
                score += 30;
            }
        } else {
            score += 16;
        }
        if !is_bsd_macos_opts && tcp_opts.starts_with('M') && tcp_opts.contains(",S,T") {
            score += 10;
            signals.push("tcp_opts_linux_modern");
        }
        if tcp_mss > 0 && tcp_mss <= 1380 {
            signals.push("tcp_mss_vpn_tunnel");
        }
    }

    // Tier 4: TLS JA4S & IEEE L2 MAC OUI Hardware Class Refinement
    if !tls_ja4s.is_empty() {
        signals.push("tls_ja4s_profile");
        score += 6;
    }
    if !mac_vendor.is_empty() {
        if mac_vendor.contains("vmware") || mac_vendor.contains("qemu") || mac_vendor.contains("kvm")
            || mac_vendor.contains("hyper-v") || mac_vendor.contains("xensource") || mac_vendor.contains("virtualbox")
        {
            if hw_class == "server_or_host" {
                hw_class = "virtual_machine";
            }
            signals.push("mac_oui_virtual_nic");
            score += 8;
        } else if mac_vendor.contains("cisco") || mac_vendor.contains("juniper") || mac_vendor.contains("fortinet")
            || mac_vendor.contains("palo alto") || mac_vendor.contains("mikrotik") || mac_vendor.contains("arista")
        {
            hw_class = "network_appliance";
            signals.push("mac_oui_network_vendor");
            score += 10;
        } else if mac_vendor.contains("siemens") || mac_vendor.contains("omron") || mac_vendor.contains("rockwell")
            || mac_vendor.contains("schneider") || mac_vendor.contains("abb")
        {
            hw_class = "ot_ics_plc";
            signals.push("mac_oui_ot_plc");
            score += 10;
        } else if mac_vendor.contains("hewlett") || mac_vendor.contains("canon") || mac_vendor.contains("brother")
            || mac_vendor.contains("ricoh") || mac_vendor.contains("zebra")
        {
            if hw_class == "server_or_host" && (combined_text.contains("printer") || combined_text.contains("jetdirect") || combined_text.contains("ipp")) {
                hw_class = "printer_iot";
            }
            signals.push("mac_oui_enterprise_hw");
            score += 6;
        }
    }

    let conf = if score <= 0 { 0 } else { score.min(99) };
    let cpe23 = format!("cpe:2.3:o:{}:{}:{}:*:*:*:*:*:*:*", os_vendor, os_prod, os_ver);

    HostFpOutcome {
        host: host_s,
        os_cpe23: cpe23,
        hardware_cpe23: hw_cpe,
        os_family: os_family.to_string(),
        os_name,
        hardware_class: hw_class.to_string(),
        initial_ttl: init_ttl,
        confidence: conf,
        signals,
    }
}

fn render_outcome_json(o: &HostFpOutcome) -> String {
    let sig_list: Vec<String> = o.signals.iter().map(|s| format!("\"{}\"", s)).collect();
    format!(
        "{{\"host\":\"{}\",\"os_cpe23\":\"{}\",\"hardware_cpe23\":\"{}\",\"os_family\":\"{}\",\"os_name\":\"{}\",\"hardware_class\":\"{}\",\"initial_ttl\":{},\"confidence\":{},\"matched_signals\":[{}]}}",
        j_esc_fp(&o.host),
        j_esc_fp(&o.os_cpe23),
        j_esc_fp(&o.hardware_cpe23),
        j_esc_fp(&o.os_family),
        j_esc_fp(&o.os_name),
        j_esc_fp(&o.hardware_class),
        o.initial_ttl,
        o.confidence,
        sig_list.join(",")
    )
}

pub fn fingerprint_os_and_device_json(raw_json: &str) -> String {
    let trimmed = raw_json.trim();
    if trimmed.is_empty() {
        return "{\"abi\":1000,\"count\":0,\"results\":[]}".to_string();
    }
    let Some((root, _)) = parse_j_val(trimmed.as_bytes(), 0, 0) else {
        return "{\"abi\":1000,\"error\":\"invalid_json\",\"count\":0,\"results\":[]}".to_string();
    };
    match &root {
        JsonVal::Obj(pairs) => {
            for (k, v) in pairs {
                if k == "hosts" {
                    if let JsonVal::Arr(arr) = v {
                        let mut rendered: Vec<String> = Vec::with_capacity(arr.len());
                        for item in arr {
                            if let JsonVal::Obj(hp) = item {
                                rendered.push(render_outcome_json(&evaluate_single_host_fp(hp)));
                            }
                        }
                        return format!(
                            "{{\"abi\":1000,\"count\":{},\"results\":[{}]}}",
                            rendered.len(),
                            rendered.join(",")
                        );
                    }
                }
            }
            let single = evaluate_single_host_fp(pairs);
            let s_json = render_outcome_json(&single);
            format!("{{\"abi\":1000,\"count\":1,\"result\":{},\"results\":[{}]}}", s_json, s_json)
        }
        JsonVal::Arr(arr) => {
            let mut rendered: Vec<String> = Vec::with_capacity(arr.len());
            for item in arr {
                if let JsonVal::Obj(hp) = item {
                    rendered.push(render_outcome_json(&evaluate_single_host_fp(hp)));
                }
            }
            format!(
                "{{\"abi\":1000,\"count\":{},\"results\":[{}]}}",
                rendered.len(),
                rendered.join(",")
            )
        }
        _ => "{\"abi\":1000,\"count\":0,\"results\":[]}".to_string(),
    }
}
