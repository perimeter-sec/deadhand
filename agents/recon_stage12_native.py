"""
DEADHAND Native Stage 1 & Stage 2 Network Discovery Bridge
=========================================================
Integrates the standalone Go DNS/Wildcard/AXFR/X.509/CDN/VirtualHost/Takeover engine
(`fast_go_recon_dns`), C++17 Multi-Host/CIDR `epoll` TCP prober
(`fast_epoll_multi_host_probe`), C++17 non-root UDP datagram prober
(`fast_udp_service_probe`), and Go 64-Port/AD Socket Verifier (`fast_go_probe_sockets`)
for standalone operation without external CLI dependencies.
"""
from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import re
import threading
import urllib.parse
from pathlib import Path

from core.models import resolve_writable_runtime_dir
from core.native_bridge import (
    fast_epoll_multi_host_probe,
    fast_go_probe_sockets,
    fast_go_recon_dns,
    fast_udp_service_probe,
    promote_demux_http_service_py,
)
from core.plugin_runner import QoD
from core.scope_guard import ScopeGuard

ROOT_DIR = Path(__file__).resolve().parent.parent

TOP_150_ENTERPRISE_TCP_PORTS: list[int] = [
    21, 22, 23, 25, 53, 69, 79, 80, 81, 82, 83, 84, 85, 88, 110, 111, 135, 139, 143, 389,
    443, 444, 445, 464, 465, 512, 513, 514, 515, 587, 591, 593, 636, 800, 801, 808, 873,
    990, 993, 995, 1022, 1080, 1099, 1194, 1433, 1500, 1521, 1723, 1883, 2049, 2082, 2083,
    2086, 2087, 2095, 2096, 2181, 2222, 2375, 2376, 2379, 2380, 3000, 3001, 3128, 3260,
    3268, 3269, 3306, 3389, 3690, 4000, 4200, 4443, 4505, 4506, 4848, 5000, 5001, 5005,
    5044, 5432, 5601, 5672, 5900, 5901, 5984, 5985, 5986, 6000, 6379, 6443, 6667, 7000,
    7001, 7002, 7077, 7474, 8000, 8001, 8006, 8008, 8009, 8010, 8042, 8069, 8080, 8081,
    8082, 8083, 8086, 8087, 8088, 8089, 8090, 8091, 8161, 8181, 8200, 8300, 8443, 8500,
    8545, 8761, 8800, 8834, 8880, 8883, 8888, 8983, 9000, 9001, 9002, 9042, 9060, 9080,
    9090, 9091, 9092, 9100, 9200, 9300, 9418, 9443, 9870, 9999, 10000, 10250, 10255,
    11211, 15672, 16379, 18080, 27017, 27018, 28017, 50000, 50070, 61616,
]

OFFLINE_CDN_CIDRS: tuple[tuple[str, str], ...] = (
    ("Cloudflare", "173.245.48.0/20"), ("Cloudflare", "103.21.244.0/22"), ("Cloudflare", "103.22.200.0/22"),
    ("Cloudflare", "103.31.4.0/22"), ("Cloudflare", "141.101.64.0/18"), ("Cloudflare", "108.162.192.0/18"),
    ("Cloudflare", "190.93.240.0/20"), ("Cloudflare", "188.114.96.0/20"), ("Cloudflare", "197.234.240.0/22"),
    ("Cloudflare", "198.41.128.0/17"), ("Cloudflare", "162.158.0.0/15"), ("Cloudflare", "104.16.0.0/13"),
    ("Cloudflare", "104.24.0.0/14"), ("Cloudflare", "172.64.0.0/13"), ("Cloudflare", "131.0.72.0/22"),
    ("Cloudflare", "2400:cb00::/32"), ("Cloudflare", "2606:4700::/32"),
    ("CloudFront", "13.32.0.0/15"), ("CloudFront", "13.35.0.0/16"), ("CloudFront", "13.224.0.0/14"),
    ("CloudFront", "18.64.0.0/14"), ("CloudFront", "52.84.0.0/15"), ("CloudFront", "54.182.0.0/16"),
    ("CloudFront", "54.192.0.0/16"), ("CloudFront", "54.230.0.0/16"), ("CloudFront", "65.8.0.0/16"),
    ("CloudFront", "99.84.0.0/16"), ("CloudFront", "108.156.0.0/14"), ("CloudFront", "143.204.0.0/16"),
    ("CloudFront", "205.251.192.0/19"),
    ("Fastly", "23.235.32.0/20"), ("Fastly", "43.249.72.0/22"), ("Fastly", "104.156.80.0/20"),
    ("Fastly", "146.75.0.0/16"), ("Fastly", "151.101.0.0/16"), ("Fastly", "199.232.0.0/16"),
    ("Imperva", "199.83.128.0/21"), ("Imperva", "198.143.32.0/19"), ("Imperva", "149.126.72.0/21"),
    ("Imperva", "107.154.0.0/16"), ("Imperva", "45.60.0.0/16"), ("Imperva", "45.223.0.0/16"),
    ("Akamai", "23.32.0.0/11"), ("Akamai", "23.64.0.0/14"), ("Akamai", "23.192.0.0/11"),
    ("Akamai", "104.64.0.0/10"), ("Akamai", "184.24.0.0/13"), ("Akamai", "184.84.0.0/14"),
    ("DDoS-Guard", "185.178.208.0/22"), ("DDoS-Guard", "186.2.160.0/20"), ("DDoS-Guard", "190.115.16.0/20"),
    ("DDoS-Guard", "77.220.207.0/24"),
    ("Qrator", "178.248.232.0/21"), ("Qrator", "95.213.255.0/24"), ("Qrator", "185.88.180.0/22"),
)

_PARSED_CDN_NETS: list[tuple[str, ipaddress.IPv4Network | ipaddress.IPv6Network]] = [
    (prov, ipaddress.ip_network(cidr, strict=False)) for prov, cidr in OFFLINE_CDN_CIDRS
]


def classify_ip_cdn_offline(ip_str: str, cname_str: str = "") -> str:
    cn = (cname_str or "").strip().lower()
    if "cloudflare" in cn:
        return "Cloudflare"
    if "cloudfront.net" in cn:
        return "CloudFront"
    if any(k in cn for k in ("akamai", "edgekey.net", "edgesuite.net")):
        return "Akamai"
    if "fastly.net" in cn:
        return "Fastly"
    if "incapdns.net" in cn or "imperva" in cn:
        return "Imperva"
    if "ddos-guard" in cn:
        return "DDoS-Guard"
    if "qrator" in cn:
        return "Qrator"
    try:
        ip_obj = ipaddress.ip_address((ip_str or "").strip())
    except ValueError:
        return ""
    for prov, net in _PARSED_CDN_NETS:
        if ip_obj.version == net.version and ip_obj in net:
            return prov
    return ""


def enrich_asn_and_isp_intel_offline(db, project_id: int, log_fn) -> int:
    bundle = db.get_project_bundle(project_id)
    domains = bundle.get("domains", [])
    updated = 0
    for d in domains:
        ip_s = (d.get("ip") or "").strip()
        if not ip_s:
            continue
        try:
            ip_obj = ipaddress.ip_address(ip_s)
        except ValueError:
            continue
        cdn_prov = classify_ip_cdn_offline(ip_s, d.get("cname", ""))
        subnet = ".".join(ip_s.split(".")[:3]) + ".0/24" if ip_s.count(".") == 3 else ip_s
        if ip_obj.is_loopback:
            isp_lbl = "Loopback Interface"
        elif ip_obj.is_private:
            isp_lbl = "RFC1918 Private Network"
        elif cdn_prov:
            isp_lbl = f"{cdn_prov} Edge Network"
        else:
            isp_lbl = "Direct Origin Infrastructure"
        recs = json.loads(d.get("records_json") or "{}")
        recs["asn_intel"] = {
            "asn": cdn_prov or "DIRECT-ORIGIN",
            "isp": isp_lbl,
            "location": "Offline-CIDR",
            "subnet": subnet,
            "label": cdn_prov or isp_lbl,
        }
        cdn_val = d.get("cdn_waf") or cdn_prov
        db.upsert_domain(
            project_id, d["domain"], ip=ip_s, cname=d.get("cname", ""),
            records=recs, cdn_waf=cdn_val, source=d.get("source", ""),
        )
        updated += 1
    if updated:
        log_fn(f"[DEADHAND Offline CIDR & Subnet Mapper] {updated} ta host IP bo'yicha CDN/Origin va /24 Subnet klassifikatsiyalandi.")
    return updated


def run_native_go_stage1_dns(
    agent,
    project_id: int,
    primary_target: str,
    scope: ScopeGuard,
    log_fn,
    max_wordlist_items: int = 350,
    extra_candidates: list[str] | set[str] | None = None,
    only_unresolved: bool = False,
) -> dict:
    t_info = ScopeGuard.classify_target(primary_target)
    kind = str(t_info.get("kind") or "domain")
    bundle = agent.db.get_project_bundle(project_id)
    existing_doms = bundle.get("domains", [])

    from agents.cli_orchestrator import _get_session_proxy_url
    proxy_u = _get_session_proxy_url(agent)

    if kind == "cidr":
        cidr_ips = scope.expand_in_scope_targets(primary_target, max_cidr_hosts=256)
        log_fn(f"[DEADHAND Native CIDR Scope] {primary_target} -> {len(cidr_ips)} ta in-scope IPv4/IPv6 host C++17 epoll skaneriga tayyorlandi.")
        return {"kind": "cidr", "cidr_ips": cidr_ips, "direct_origin_ips": cidr_ips}

    if kind == "ip":
        ip_host = str(t_info["host"])
        exp_p = t_info.get("explicit_port")
        exp_sch = str(t_info.get("scheme") or "")
        dial_ip = (
            f"{ScopeGuard.format_url_host(ip_host)}:{exp_p}"
            if exp_p and (exp_p in (443, 8443, 9443) or exp_sch == "https")
            else ip_host
        )
        agent.db.upsert_domain(project_id, ip_host, ip=ip_host, source="primary_ip")
        go_rep = fast_go_recon_dns(
            {
                "apex_domain": "",
                "known_ips": [dial_ip],
                "proxy_url": proxy_u,
                "qps_limit": 100,
                "timeout_ms": 1400,
                "enable_tls_inspect": True,
                "enable_ptr_sweep": not bool(proxy_u),
            },
            timeout_s=15.0,
        )
        for nd in go_rep.get("resolved_domains") or []:
            ptr_h = (nd.get("ptr_host") or "").strip().lower()
            if ptr_h and scope.is_in_scope(ptr_h)[0]:
                with agent._cache_lock:
                    agent._host_to_ip[ptr_h] = ip_host
                from agents.recon_agent import register_virtual_host_ip
                register_virtual_host_ip(ptr_h, ip_host, scope_id=str(project_id))
                agent.db.upsert_domain(project_id, ptr_h, ip=ip_host, records={"PTR": [ptr_h]}, source="go_ptr")
            tls_c = nd.get("tls_cert") or {}
            for san in tls_c.get("sans") or []:
                c_san = str(san).lower().lstrip("*.")
                if c_san and scope.is_in_scope(c_san)[0]:
                    with agent._cache_lock:
                        agent._host_to_ip[c_san] = ip_host
                    from agents.recon_agent import register_virtual_host_ip
                    register_virtual_host_ip(c_san, ip_host, scope_id=str(project_id))
                    agent.db.upsert_domain(
                        project_id, c_san, ip=ip_host, records={"tls_san_origin": ip_host}, source="go_tls_san",
                    )
        return {"kind": "ip", "cidr_ips": [ip_host], "direct_origin_ips": [ip_host]}

    apex = str(t_info.get("apex") or ScopeGuard.extract_apex_domain(primary_target))
    is_priv_zone = bool(t_info.get("is_private"))
    if only_unresolved:
        cand_set = {
            (d.get("domain") or "").strip().lower()
            for d in existing_doms
            if not d.get("ip") and not d.get("cname") and scope.is_in_scope(d.get("domain") or "")[0]
        }
        if extra_candidates:
            cand_set.update(c.strip().lower() for c in extra_candidates if c and scope.is_in_scope(c)[0])
        if not cand_set:
            return {"kind": "domain", "direct_origin_ips": []}
    else:
        cand_set = {str(t_info.get("host") or primary_target), apex}
        pre_origin_ips: list[str] = []
        for d in existing_doms:
            dn = (d.get("domain") or "").strip().lower()
            dip = (d.get("ip") or "").strip()
            dcn = (d.get("cname") or "").strip()
            if dip and not classify_ip_cdn_offline(dip, dcn) and dip not in pre_origin_ips:
                pre_origin_ips.append(dip)
            if dn and not dip and not dcn and scope.is_in_scope(dn)[0]:
                cand_set.add(dn)
        if extra_candidates:
            already_res = {(d.get("domain") or "").strip().lower() for d in existing_doms if d.get("ip") or d.get("cname")}
            for ec in extra_candidates:
                ec_l = str(ec or "").strip().lower()
                if ec_l and ec_l not in already_res and scope.is_in_scope(ec_l)[0]:
                    cand_set.add(ec_l)

    is_psl_apex = ScopeGuard._is_multi_label_psl(apex)
    if is_psl_apex:
        cand_set = {c for c in cand_set if c and scope.is_in_scope(c)[0]}
    wl_cands = (
        ROOT_DIR / "intel" / "wordlists" / "subdomains_seclists.txt",
        resolve_writable_runtime_dir(ROOT_DIR) / "intel" / "wordlists" / "subdomains_seclists.txt",
        ROOT_DIR / "intel" / "wordlists" / "subdomains.txt",
    )
    wl_path = next((p for p in wl_cands if p.is_file()), wl_cands[0])
    eff_wl = 0 if (only_unresolved or is_psl_apex) else min(int(max_wordlist_items), 450)
    req_payload = {
        "apex_domain": apex,
        "candidate_subdomains": sorted(cand_set)[:600],
        "known_ips": [] if only_unresolved else pre_origin_ips[:8],
        "proxy_url": proxy_u,
        "wordlist_path": str(wl_path) if (wl_path.is_file() and not only_unresolved and not is_psl_apex and not proxy_u) else "",
        "max_wordlist_items": 0 if (proxy_u or is_psl_apex) else eff_wl,
        "qps_limit": 260,
        "timeout_ms": 950,
        "enable_tls_inspect": not only_unresolved,
        "enable_vhost_fuzz": (not only_unresolved) and (not is_psl_apex) and (not bool(proxy_u)),
        "enable_axfr": (not only_unresolved) and (not is_psl_apex) and (not bool(proxy_u)),
        "enable_ptr_sweep": (not only_unresolved) and (not is_psl_apex) and (not bool(proxy_u)),
    }
    go_rep = fast_go_recon_dns(req_payload, timeout_s=35.0)
    if not go_rep:
        return {"kind": "domain", "direct_origin_ips": []}

    wc = go_rep.get("wildcard") or {}
    if wc.get("detected"):
        wc_ips = wc.get("wildcard_ips") or []
        log_fn(f"  [GO-WILDCARD-SHIELD] *.{apex} wildcard/sinkhole profili aniqlandi ({', '.join(wc_ips[:4])}) — yolg'on javoblar filtrlandi.")
        if wc_ips and hasattr(agent.db, "_lock"):
            with agent.db._lock, agent.db._get_conn() as conn:
                for wip in wc_ips:
                    conn.execute(
                        "UPDATE domains SET ip = '' WHERE project_id = ? AND ip = ? AND domain NOT IN (?, ?)",
                        (project_id, wip, primary_target, apex),
                    )

    for mx_v in go_rep.get("mx_records") or []:
        mx_h = str(mx_v).split()[-1].rstrip(".").lower() if mx_v else ""
        if mx_h and scope.is_in_scope(mx_h)[0]:
            agent.db.upsert_domain(project_id, mx_h, source="dns_mx")
    for txt_v in go_rep.get("txt_records") or []:
        if "v=spf1" in str(txt_v).lower():
            for inc_h in re.findall(r"include:([a-zA-Z0-9.\-_]+)", str(txt_v)):
                if scope.is_in_scope(inc_h)[0]:
                    agent.db.upsert_domain(project_id, inc_h.lower(), source="dns_spf")

    if go_rep.get("axfr_succeeded"):
        ax_srv = go_rep.get("axfr_server") or "ns"
        ax_list = go_rep.get("axfr_discovered") or []
        agent.db.upsert_finding(
            project_id, "DEADHAND-Recon (Go-AXFR)", f"DNS Zone Transfer (AXFR) Enabled on {ax_srv}",
            "DNS Misconfiguration", "High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "CWE-200", "A05:2021 - Security Misconfiguration", f"{apex} (@{ax_srv})",
            f"RFC 5936 TCP AXFR returned {len(ax_list)} zone hosts: {', '.join(ax_list[:12])}",
            f"DNS server ({ax_srv}) TCP AXFR so'roviga domen zonasini ochiq qaytardi.",
            "DNS serverda allow-transfer (AXFR) ruxsatini faqat ikkilamchi NS IP manzillari bilan cheklang.",
            confidence=QoD.PROTOCOL_VERIFIED,
        )

    for tk in go_rep.get("takeover_hits") or []:
        sub_h = tk.get("subdomain") or ""
        cn_t = tk.get("cname_target") or ""
        prov = tk.get("provider") or "Cloud Provider"
        if sub_h and scope.is_in_scope(sub_h)[0]:
            agent.db.upsert_finding(
                project_id, "DEADHAND-Recon (Go-Takeover)",
                f"[CONFIRMED] Subdomain Takeover via Dangling CNAME ({sub_h} -> {prov})",
                "Subdomain Takeover", "High", 8.2, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N",
                "CWE-350", "A05:2021 - Security Misconfiguration", sub_h,
                tk.get("evidence") or f"{sub_h} -> {cn_t} ({prov})",
                "Subdomen CNAME yozuvi band qilinmagan tashqi bulut resursiga yo'naltirilgan va provayder imzosi bilan tasdiqlandi.",
                "DNS zonasidan eskirgan CNAME yozuvini o'chiring yoki tashqi provayderda resurs nomini band qiling.",
                confidence=QoD.ACTIVE_VERIFIED,
            )

    for nd in go_rep.get("resolved_domains") or []:
        dom = (nd.get("domain") or "").strip().lower()
        if not dom or not scope.is_in_scope(dom)[0]:
            continue
        v4_list = nd.get("ipv4") or []
        v6_list = nd.get("ipv6") or []
        ip_primary = v4_list[0] if v4_list else (v6_list[0] if v6_list else "")
        if (ip_primary.startswith("127.") or ip_primary in ("0.0.0.0", "::1")) and not is_priv_zone:
            agent.db.upsert_finding(
                project_id, "DEADHAND-Recon", f"DNS Subdomain Pointing to Loopback ({dom} -> {ip_primary})",
                "SSRF / DNS Rebinding Gadget", "Low", 3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
                "CWE-918", "A10:2021 - Server-Side Request Forgery (SSRF)", dom,
                f"Subdomain {dom} resolves to loopback address {ip_primary} (SSRF filter bypass gadget).",
                "Subdomen 127.0.0.1 (localhost) manziliga yo'naltirilgan — bu SSRF himoyalarini aylanib o'tishda ishlatilishi mumkin.",
                "Ommaviy DNS zonasidan 127.0.0.1 ga ishora qiluvchi A yozuvlarini o'chiring.",
            )
            agent.db.upsert_domain(project_id, dom, ip="", cname=f"loopback:{ip_primary}", source="DEADHAND-Go-DNS")
            continue
        cname_v = nd.get("cname") or ""
        cdn_v = nd.get("cdn_waf") or classify_ip_cdn_offline(ip_primary, cname_v)
        recs: dict[str, object] = {}
        if v4_list:
            recs["A"] = v4_list
        if v6_list:
            recs["AAAA"] = v6_list
        if cname_v:
            recs["CNAME"] = [cname_v]
        if nd.get("ptr_host"):
            recs["PTR"] = [nd["ptr_host"]]
        if nd.get("tls_cert"):
            recs["tls_cert"] = nd["tls_cert"]
            for san in nd["tls_cert"].get("sans") or []:
                c_san = str(san).lower().lstrip("*.")
                if c_san and c_san != dom and scope.is_in_scope(c_san)[0]:
                    direct_ip = ip_primary if (ip_primary and not cdn_v) else ""
                    if direct_ip:
                        with agent._cache_lock:
                            agent._host_to_ip.setdefault(c_san, direct_ip)
                        from agents.recon_agent import register_virtual_host_ip
                        register_virtual_host_ip(c_san, direct_ip, scope_id=str(project_id))
                    agent.db.upsert_domain(
                        project_id, c_san, ip=direct_ip,
                        records={"tls_san_origin": direct_ip or dom}, source="go_tls_san",
                    )
        agent.db.upsert_domain(
            project_id, dom, ip=ip_primary, cname=cname_v,
            records=recs, cdn_waf=cdn_v, source=nd.get("source") or "DEADHAND-Go-DNS",
        )

    for vh in go_rep.get("discovered_vhosts") or []:
        vhost_name = (vh.get("vhost") or "").strip().lower()
        orig_ip = (vh.get("origin_ip") or "").strip()
        if vhost_name and orig_ip and scope.is_in_scope(vhost_name)[0]:
            with agent._cache_lock:
                agent._host_to_ip[vhost_name] = orig_ip
            from agents.recon_agent import register_virtual_host_ip
            register_virtual_host_ip(vhost_name, orig_ip, scope_id=str(project_id))
            agent.db.upsert_domain(
                project_id, vhost_name, ip=orig_ip,
                records={"vhost_discovery": vh}, source="go_vhost_sni",
            )
            vh_port = int(vh.get("port") or 443)
            vh_code = int(vh.get("status_code") or 200)
            vh_title = str(vh.get("title") or "")[:60]
            agent.db.upsert_finding(
                project_id, "DEADHAND-Origin (Go-VHost)",
                f"Hidden VirtualHost Discovered ({vhost_name} on {orig_ip})",
                "Hidden Infrastructure (VHost)", "High", 7.5,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "CWE-200",
                "A05:2021 - Security Misconfiguration", f"{orig_ip}:{vh_port} (Host: {vhost_name})",
                f"HTTP {vh_code} | Len: {vh.get('body_length', 0)} (Base: {vh.get('base_length', 0)}) | Title: {vh_title}",
                "Ommaviy DNS da mavjud bo'lmagan, biroq Origin IP serverda sozlangan yashirin VirtualHost tasdiqlandi.",
                "Ichki VirtualHost konfiguratsiyalarini faqat ichki tarmoq interfeyslarida tinglaydigan qilib cheklang.",
                confidence=QoD.ACTIVE_VERIFIED,
            )
            log_fn(f"  [GO-VHOST-UNMASK] {vhost_name} -> {orig_ip}:{vh_port} (HTTP {vh_code}, Title: '{vh_title[:40]}')")

    return {
        "kind": "domain",
        "direct_origin_ips": go_rep.get("direct_origin_ips") or [],
        "discovered_vhosts": go_rep.get("discovered_vhosts") or [],
    }


def run_native_cpp_and_go_stage2_ports(
    agent,
    project_id: int,
    primary_target: str,
    scope: ScopeGuard,
    log_fn,
    cidr_ips: list[str] | None = None,
    target_host: str = "",
) -> int:
    bundle = agent.db.get_project_bundle(project_id)
    domains = bundle.get("domains", [])
    if target_host:
        th_low = target_host.strip().lower()
        domains = [d for d in domains if str(d.get("domain") or "").strip().lower() == th_low]
    ip_to_host: dict[str, str] = {}
    for ip_c in cidr_ips or []:
        if ip_c:
            ip_to_host[ip_c] = ip_c
    for d in domains:
        ip_s = (d.get("ip") or "").strip()
        if not ip_s:
            continue
        cdn_s = d.get("cdn_waf") or classify_ip_cdn_offline(ip_s, d.get("cname", ""))
        if not cdn_s:
            if ip_s not in ip_to_host or d["domain"] == ScopeGuard.extract_host(primary_target):
                ip_to_host[ip_s] = d["domain"]

    target_ips = sorted(ip_to_host.keys())[:256]
    if not target_ips:
        return 0

    from agents.cli_orchestrator import _get_session_proxy_url
    proxy_u = _get_session_proxy_url(agent)
    proj_raw = str((bundle.get("project") or {}).get("primary_target") or "")
    explicit_p = ScopeGuard.extract_port(primary_target) or ScopeGuard.extract_port(proj_raw)
    all_loopback_ips = bool(target_ips) and all(
        ip_s in ("127.0.0.1", "::1", "localhost") or ip_s.startswith("127.")
        for ip_s in target_ips
    )
    pin_single_loopback_port = bool(all_loopback_ips and explicit_p and int(explicit_p) > 0)
    if pin_single_loopback_port:
        scan_ports = [int(explicit_p)]
    else:
        scan_ports = sorted(set(TOP_150_ENTERPRISE_TCP_PORTS + ([explicit_p] if explicit_p else [])))
    out_hosts = list(scope.out_of_scope) if scope is not None else []
    multi_hits: dict[str, dict[int, bytes]] = {}
    proxied_sock_cache: dict[str, list[dict]] = {}
    if proxy_u:
        priority_proxy_ports = [
            *([explicit_p] if explicit_p else []),
            80, 443, 8080, 8443, 3000, 5000, 5601, 8000, 8006, 8081, 8200, 8888,
            9000, 9090, 9200, 9443, 22, 3306, 5432, 6379, 27017, 21, 25, 389,
            445, 636, 1433, 1521, 2375, 2376, 3389, 5672, 5985, 6443, 10250, 11211, 15672,
        ]
        ordered_px_ports = list(dict.fromkeys([*priority_proxy_ports, *scan_ports]))[:48]
        log_fn(f"[Go Proxied Socket Sweep] {len(target_ips)} ta host x {len(ordered_px_ports)} TCP port --proxy orqali tekshirilmoqda (0% Real-IP Leak)...")
        for ip_s in target_ips[:16]:
            h_lbl = ip_to_host.get(ip_s, ip_s)
            gp_res = fast_go_probe_sockets(
                ip_s, h_lbl, [(p, p) for p in ordered_px_ports], timeout_ms=1400, proxy_url=proxy_u, out_of_scope=out_hosts
            ) or []
            if gp_res:
                proxied_sock_cache[ip_s] = gp_res
                multi_hits[ip_s] = {int(it["port"]): str(it.get("banner") or "").encode("utf-8") for it in gp_res if int(it.get("port") or 0) > 0}
    else:
        log_fn(f"[C++17 epoll Multi-Host/CIDR Engine] {len(target_ips)} ta Origin/CIDR IP x {len(scan_ports)} TCP port (SYN-Canary himoyasi bilan) tekshirilmoqda...")
        multi_hits = fast_epoll_multi_host_probe(target_ips, scan_ports, timeout_ms=650, max_concurrency=256)

    total_open = 0
    live_ips: list[str] = []
    for ip_s, port_map in sorted(multi_hits.items()):
        if not port_map:
            continue
        live_ips.append(ip_s)
        host_lbl = ip_to_host.get(ip_s, ip_s)
        if host_lbl == ip_s:
            agent.db.upsert_domain(project_id, ip_s, ip=ip_s, source="cpp_cidr_live")
        for p_num, b_bytes in sorted(port_map.items()):
            total_open += 1
            svc_lbl = agent.STANDARD_PORT_SERVICES.get(p_num, "tcp-open")
            b_txt = b_bytes.decode("utf-8", errors="ignore").strip()[:120]
            agent.db.upsert_port(project_id, host_lbl, p_num, "tcp", ip=ip_s, service=svc_lbl, banner=b_txt, source="cpp_epoll_v10")
        log_fn(f"  [+] C++17 epoll ({ip_s} -> {host_lbl}): {len(port_map)} ta ochiq TCP port: {sorted(port_map.keys())}")

    if cidr_ips and live_ips:
        cidr_go = fast_go_recon_dns(
            {
                "apex_domain": "",
                "known_ips": live_ips[:24],
                "proxy_url": proxy_u,
                "enable_tls_inspect": True,
                "enable_ptr_sweep": not bool(proxy_u),
                "timeout_ms": 1300,
            },
            timeout_s=12.0,
        )
        from agents.recon_agent import register_virtual_host_ip
        for nd_c in cidr_go.get("resolved_domains") or []:
            nd_ip = (nd_c.get("ipv4") or [nd_c.get("domain", "")])[0]
            ptr_c = (nd_c.get("ptr_host") or "").strip().lower()
            if ptr_c and nd_ip and scope.is_in_scope(ptr_c)[0]:
                register_virtual_host_ip(ptr_c, nd_ip, scope_id=str(project_id))
                agent.db.upsert_domain(project_id, ptr_c, ip=nd_ip, records={"PTR": [ptr_c]}, source="go_cidr_ptr")
            for san_c in (nd_c.get("tls_cert") or {}).get("sans") or []:
                cs = str(san_c).lower().lstrip("*.")
                if cs and nd_ip and scope.is_in_scope(cs)[0]:
                    register_virtual_host_ip(cs, nd_ip, scope_id=str(project_id))
                    agent.db.upsert_domain(project_id, cs, ip=nd_ip, records={"tls_san_origin": nd_ip}, source="go_cidr_tls_san")

    for ip_s in (live_ips or target_ips)[:16]:
        host_lbl = ip_to_host.get(ip_s, ip_s)
        if not proxy_u and not pin_single_loopback_port:
            udp_hits = fast_udp_service_probe(ip_s, [53, 123, 137, 161, 500, 623, 1900, 5353, 11211], timeout_ms=420)
            if udp_hits and host_lbl == ip_s:
                agent.db.upsert_domain(project_id, ip_s, ip=ip_s, source="cpp_cidr_live")
            for u_port, u_bytes in sorted(udp_hits.items()):
                total_open += 1
                u_svc = {53: "dns", 123: "ntp", 137: "netbios-ns", 161: "snmp", 500: "isakmp-ikev2", 623: "asf-rmcp", 1900: "ssdp", 5353: "mdns", 11211: "memcached-udp"}.get(u_port, "udp-open")
                u_txt = "".join(chr(b) if 32 <= b < 127 else " " for b in u_bytes[:120]).strip()
                agent.db.upsert_port(project_id, host_lbl, u_port, "udp", ip=ip_s, service=u_svc, banner=u_txt[:100], source="cpp_udp_v10")

        tcp_open_set = set((multi_hits.get(ip_s) or {}).keys())
        non_web_specs = [(p, p) for p in sorted(tcp_open_set) if p not in (80, 443)]
        if non_web_specs:
            if proxy_u and ip_s in proxied_sock_cache:
                go_sock_finds = [gf for gf in proxied_sock_cache[ip_s] if int(gf.get("port") or 0) not in (0, 80, 443)]
            else:
                b_hints_ip = {
                    int(pk): bv.decode("utf-8", errors="ignore")
                    for pk, bv in (multi_hits.get(ip_s) or {}).items()
                    if bv
                }
                go_sock_finds = fast_go_probe_sockets(
                    ip_s, host_lbl, non_web_specs[:32], timeout_ms=1500, proxy_url=proxy_u, banner_hints=b_hints_ip, out_of_scope=out_hosts
                )
            stage2_seen_urls: set[str] = set()
            for gf in (go_sock_finds or []):
                p_val = int(gf.get("port") or 0)
                if p_val > 0:
                    cls_svc = str(gf.get("classified_service") or "").strip().lower()
                    svc_raw = str(gf.get("service") or cls_svc or gf.get("category") or "socket-verified").strip()[:40]
                    if cls_svc == "https":
                        svc_store = "https"
                    elif gf.get("use_tls") and "ssl" not in svc_raw.lower() and "https" not in svc_raw.lower():
                        svc_store = f"ssl/{svc_raw}"[:40]
                    else:
                        svc_store = svc_raw
                    agent.db.upsert_port(
                        project_id, host_lbl, p_val, "tcp", ip=ip_s,
                        service=svc_store,
                        version=str(gf.get("version") or gf.get("title") or "")[:80],
                        banner=str(gf.get("banner") or gf.get("evidence") or "")[:140],
                        source="go_socket_v10",
                    )
                    promote_demux_http_service_py(agent.db, project_id, host_lbl, "tcp", gf, stage2_seen_urls)
    return total_open



def run_passive_osint_mesh(agent, project_id: int, domain: str, scope: ScopeGuard, log_fn) -> int:
    t_cls = ScopeGuard.classify_target(domain)
    if t_cls.get("kind") != "domain" or bool(t_cls.get("is_private")):
        return 0
    log_fn(f"[DEADHAND Stage 1] 8 ta Global OSINT Baza (CRT.sh, SubdomainCenter, RapidDNS, CertSpotter, HackerTarget, URLScan, Wayback, OTX) parallel qidiruvi: {domain}")
    discovered: set[tuple[str, str, str]] = set()
    disc_lock = threading.Lock()
    q_dom = urllib.parse.quote(domain, safe="")

    def _add(h: str, ip_h: str, src: str):
        with disc_lock:
            discovered.add((h.strip().lower().lstrip("*."), ip_h, src))

    def fetch_crtsh():
        try:
            r = agent.osint_session.get(f"https://crt.sh/?q=%25.{q_dom}&output=json", timeout=12)
            if r.status_code == 200:
                for item in r.json():
                    for sub in str(item.get("name_value", "")).splitlines():
                        _add(sub, "", "crt.sh")
        except Exception:
            pass

    def fetch_otx():
        try:
            r = agent.osint_session.get(f"https://otx.alienvault.com/api/v1/indicators/domain/{q_dom}/passive_dns", timeout=10)
            if r.status_code == 200:
                for row in r.json().get("passive_dns", []):
                    h = str(row.get("hostname", "")).strip().lower()
                    addr = str(row.get("address", "")).strip()
                    if h:
                        _add(h, addr if re.match(r"^\d+\.\d+\.\d+\.\d+$", addr) else "", "alienvault_otx")
        except Exception:
            pass

    def fetch_hackertarget():
        try:
            r = agent.osint_session.get(f"https://api.hackertarget.com/hostsearch/?q={q_dom}", timeout=10)
            if r.status_code == 200 and "error" not in r.text.lower():
                for line in r.text.splitlines():
                    parts = line.split(",")
                    if parts and "." in parts[0]:
                        ip_h = parts[1].strip() if len(parts) > 1 and re.match(r"^\d+\.\d+\.\d+\.\d+$", parts[1].strip()) else ""
                        _add(parts[0], ip_h, "hackertarget")
        except Exception:
            pass

    def fetch_urlscan():
        try:
            r = agent.osint_session.get(f"https://urlscan.io/api/v1/search/?q=domain:{q_dom}&size=100", timeout=10)
            if r.status_code == 200:
                for res in r.json().get("results", []):
                    for sec in ("page", "task"):
                        d_val = str(res.get(sec, {}).get("domain", "")).strip().lower()
                        ip_v = str(res.get("page", {}).get("ip", "")).strip() if sec == "page" else ""
                        if d_val and (d_val == domain or d_val.endswith("." + domain)):
                            _add(d_val, ip_v if re.match(r"^\d+\.\d+\.\d+\.\d+$", ip_v) else "", "urlscan.io")
        except Exception:
            pass

    def fetch_subdomain_center():
        try:
            r = agent.osint_session.get(f"https://api.subdomain.center/?domain={q_dom}", timeout=10)
            if r.status_code == 200 and isinstance(r.json(), list):
                for sub in r.json():
                    _add(str(sub), "", "subdomain_center")
        except Exception:
            pass

    def fetch_certspotter():
        try:
            r = agent.osint_session.get(f"https://api.certspotter.com/v1/issuances?domain={q_dom}&include_subdomains=true&expand=dns_names", timeout=10)
            if r.status_code == 200 and isinstance(r.json(), list):
                for item in r.json():
                    for d_name in item.get("dns_names", []):
                        _add(str(d_name), "", "certspotter")
        except Exception:
            pass

    def fetch_rapiddns():
        try:
            r = agent.osint_session.get(f"https://rapiddns.io/subdomain/{q_dom}?full=1", timeout=12)
            if r.status_code == 200:
                for m in re.findall(r"([a-zA-Z0-9_\-\.]+\." + re.escape(domain) + r")", r.text):
                    _add(m, "", "rapiddns")
        except Exception:
            pass

    def fetch_wayback_hosts():
        try:
            r = agent.osint_session.get(f"https://web.archive.org/cdx/search/cdx?url=*.{q_dom}/*&output=json&fl=original&collapse=urlkey&limit=250", timeout=12)
            if r.status_code == 200:
                for row in r.json()[1:]:
                    if row:
                        h = ScopeGuard.extract_host(row[0])
                        if h and (h == domain or h.endswith("." + domain)):
                            _add(h, "", "wayback_osint")
        except Exception:
            pass

    ex = concurrent.futures.ThreadPoolExecutor(max_workers=8)
    futures = [
        ex.submit(fn)
        for fn in (
            fetch_crtsh, fetch_otx, fetch_hackertarget, fetch_urlscan,
            fetch_subdomain_center, fetch_certspotter, fetch_rapiddns, fetch_wayback_hosts,
        )
    ]
    concurrent.futures.wait(futures, timeout=16)
    ex.shutdown(wait=False, cancel_futures=True)

    added = 0
    for sub, ip_hint, src in sorted(discovered):
        if "." in sub and scope.is_in_scope(sub)[0]:
            if ip_hint.startswith("127.") or ip_hint in ("0.0.0.0", "::1"):
                agent.db.upsert_finding(
                    project_id, "DEADHAND-Recon", f"DNS Subdomain Pointing to Loopback ({sub} -> {ip_hint})",
                    "SSRF / DNS Rebinding Gadget", "Low", 3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
                    "CWE-918", "A10:2021 - Server-Side Request Forgery (SSRF)", sub,
                    f"Subdomain {sub} resolves to loopback address {ip_hint} (SSRF filter bypass gadget).",
                    "Subdomen 127.0.0.1 (localhost) manziliga yo'naltirilgan — bu SSRF himoyalarini aylanib o'tishda ishlatilishi mumkin.",
                    "Ommaviy DNS zonasidan 127.0.0.1 ga ishora qiluvchi A yozuvlarini o'chiring.",
                )
            agent.db.upsert_domain(project_id, sub, ip=ip_hint, source=src)
            added += 1
    log_fn(f"  [+] Passive OSINT Mesh yakunlandi: {added} ta in-scope subdomen bazaga qo'shildi.")
    return added

