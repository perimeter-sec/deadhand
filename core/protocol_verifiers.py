"""DEADHAND Active Non-Destructive Socket & Protocol NVT Verifiers (Go Kernel Bridge)."""
from __future__ import annotations

import contextlib, ipaddress, re, socket, ssl, struct
from typing import Any
from core.plugin_runner import QoD
from core.scope_guard import ScopeGuard

SUPPORTED_ACTIVE_PORTS = {
    21, 22, 25, 88, 102, 104, 110, 135, 139, 143, 179, 389, 445, 465, 502, 515, 523, 554, 587, 631, 636, 873, 902, 990, 993, 995, 1022, 1080, 1099, 1433, 1521, 1883, 1911, 2049, 2181, 2375, 2376,
    2379, 2380, 2404, 2575, 3200, 3268, 3269, 3299, 3306, 3389, 4100, 4222, 4369, 4840, 4911, 5000, 5005, 5060, 5432, 5671, 5672, 5900, 5984, 5985, 5986, 5989, 6160, 6333, 6379, 6380, 6443, 7001, 7233, 7687, 8000, 8001,
    8006, 8009, 8081, 8086, 8089, 8123, 8200, 8291, 8500, 8883, 9000, 9042, 9090, 9092, 9093, 9100, 9200, 9443, 9600, 9999, 10050, 10250, 10255, 11112, 11211, 11434, 15671, 15672, 16992, 19530, 20000, 26257, 27017, 37777, 44818, 50000, 50051, 50070, 61616,
}
SUPPORTED_UDP_PORTS = {53, 69, 88, 123, 161, 500, 623, 1812, 1900, 3702, 5353, 5683, 9600, 11211, 47808}


def parse_ssh_kexinit_packet(raw_stream: bytes) -> dict[str, list[str]]:
    if not raw_stream or len(raw_stream) < 28:
        return {}
    idx = (raw_stream.find(b"\n") + 1) if raw_stream.startswith(b"SSH-") else 0
    if raw_stream.startswith(b"SSH-") and idx <= 0:
        return {}
    while idx + 22 <= len(raw_stream):
        pkt_len, pad_len = struct.unpack("!I", raw_stream[idx : idx + 4])[0], raw_stream[idx + 4]
        if 16 <= pkt_len <= 32768 and 4 <= pad_len and pad_len + 1 < pkt_len and idx + 4 + pkt_len <= len(raw_stream):
            payload = raw_stream[idx + 5 : idx + 4 + pkt_len - pad_len]
            if len(payload) > 17 and payload[0] == 20:
                pos, lists = 17, []
                for _ in range(8):
                    if pos + 4 > len(payload):
                        break
                    slen = struct.unpack("!I", payload[pos : pos + 4])[0]
                    if pos + 4 + slen > len(payload):
                        break
                    lists.append([x.strip() for x in payload[pos + 4 : pos + 4 + slen].decode("ascii", errors="ignore").split(",") if x.strip()])
                    pos += 4 + slen
                if len(lists) >= 6:
                    return {"kex": lists[0], "host_key": lists[1], "enc": sorted(set(lists[2] + lists[3])), "mac": sorted(set(lists[4] + lists[5]))}
        idx += 1
    return {}

def _fmt_url_host(host: str) -> str:
    h = (host or "").strip()
    return f"[{h}]" if (":" in h and not h.startswith("[")) else h

def _tcp_exchange(host: str, port: int, payloads: list[bytes], timeout: float = 2.6, read_initial: bool = False, use_tls: bool = False, proxy_url: str = "") -> str:
    h_cl = str(host or "").strip().strip("[]")
    if str(proxy_url or "").strip() or not h_cl or h_cl.lower() in ("metadata.google.internal", "metadata.azure.internal", "metadata", "instance-data", "instance-data.ec2.internal"): return ""
    with contextlib.suppress(ValueError):
        if ScopeGuard.is_cloud_metadata_or_nonroutable_ip(ipaddress.ip_address(h_cl)): return ""
    chunks: list[bytes] = []
    with socket.create_connection((host, port), timeout=timeout) as raw_sock:
        raw_sock.settimeout(timeout)
        sock: socket.socket = raw_sock
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        try:
            sock.settimeout(timeout)
            if read_initial:
                with contextlib.suppress(Exception):
                    chunks.append(sock.recv(2048))
            for pl in payloads:
                sock.sendall(pl)
                with contextlib.suppress(Exception):
                    if data := sock.recv(4096):
                        chunks.append(data)
                        continue
                break
        finally:
            if sock is not raw_sock:
                with contextlib.suppress(Exception):
                    sock.close()
    return b"\n".join(chunks).decode("utf-8", errors="ignore")

def _load_proj_scope(db: Any, project_id: int) -> tuple[Any, bool, list[str]]:
    if hasattr(db, "get_project"):
        with contextlib.suppress(Exception):
            pr = db.get_project(project_id) or {}
            in_s, out_s = str(pr.get("in_scope") or "").strip(), str(pr.get("out_of_scope") or "").strip()
            return (ScopeGuard(in_s, out_s) if (in_s or out_s) else None), bool(in_s), [t.strip() for t in re.split(r"[\r\n,;]+", out_s) if t.strip()]
    return None, False, []

def _is_host_out(sg: Any, has_in: bool, host: str, ip_s: str = "", px_on: bool = False) -> bool:
    return bool(sg is not None and ((has_in and not sg.is_in_scope(host, proxy_active=px_on)[0]) or any(sg._matches_rule(h, r, is_out_of_scope=True, allow_dns_lookup=(not px_on)) for h in (host, ip_s) if h for r in sg.out_of_scope)))

def _extract_engine_proxy_url(http_engine: Any) -> str:
    if not isinstance(sp := getattr(getattr(http_engine, "session", None), "proxies", None), dict) or not sp: return ""
    px = str(sp.get("https") or sp.get("http") or sp.get("all") or next(iter(sp.values()), "")).strip()
    return px if px.lower().startswith(("http://", "https://", "socks5://", "socks5h://")) else "http://127.0.0.1:1"

def _probe_enterprise_rpc_and_mgmt(db: Any, http_engine: Any, project_id: int, connect_target: str, target_ip: str, disp_host: str, port: int, connect_port: int | None = None) -> int:
    from core.native_bridge import fast_go_probe_sockets
    sg, has_in, oos_list, px_u = *_load_proj_scope(db, project_id), _extract_engine_proxy_url(http_engine)
    if _is_host_out(sg, has_in, disp_host, target_ip, bool(px_u)): return 0
    go_res = fast_go_probe_sockets(connect_target, disp_host, [(port, connect_port or port)], timeout_ms=2200, proxy_url=px_u, out_of_scope=oos_list)
    return _store_go_socket_items(db, project_id, disp_host, target_ip, "tcp", go_res or [], {})

def _probe_middleware_and_infra_v7(db: Any, http_engine: Any, project_id: int, connect_target: str, target_ip: str, disp_host: str, port: int, connect_port: int | None = None) -> int:
    return _probe_enterprise_rpc_and_mgmt(db, http_engine, project_id, connect_target, target_ip, disp_host, port, connect_port=connect_port)

def _format_socket_evidence(base_ev: str, target_ip: str, aliases: list[str] | None = None) -> str:
    return " | ".join(([f"IP: {target_ip}"] if target_ip else []) + ([f"VHosts: {', '.join(aliases[:6])}"] if aliases else []) + ([base_ev] if base_ev else []))

def _store_go_socket_items(
    db: Any, project_id: int, disp_host: str, target_ip: str, proto: str, items: list[dict[str, Any]],
    ev_map: dict[int, str], aliases_map: dict[int, list[str]] | None = None, seen_urls: set[str] | None = None, kb: Any = None,
) -> int:
    from core.native_bridge import promote_demux_http_service_py
    hits = 0
    for item in items:
        p_num, svc = int(item.get("port") or 0), str(item.get("classified_service") or item.get("service") or "").strip()
        ver, bnr = str(item.get("version") or "").strip(), str(item.get("banner") or "").strip()
        if p_num > 0 and svc and (not ev_map.get(p_num) or svc not in ("tcp-open", "shodan-port", "http-alt", "unknown")):
            db.upsert_port(project_id, disp_host, p_num, proto, ip=target_ip, service=svc, version=ver or str(ev_map.get(p_num) or ""), banner=bnr, source="socket_nvt")
        promote_demux_http_service_py(db, project_id, disp_host, proto, item, seen_urls, kb=kb)
        if item.get("has_finding"):
            sfx = "/udp" if proto == "udp" else ""
            ev_txt = _format_socket_evidence(str(item.get("evidence") or bnr), target_ip, (aliases_map or {}).get(p_num) or [])
            conf_qod = QoD.ACTIVE_VERIFIED if int(item.get("confidence") or 99) >= 99 else QoD.PROTOCOL_VERIFIED
            db.upsert_finding(
                project_id, "DEADHAND-Socket-NVT", str(item.get("title") or f"[CONFIRMED] Socket Service Exposure ({_fmt_url_host(disp_host)}:{p_num}{sfx})"),
                str(item.get("category") or "Protocol Exposure"), str(item.get("severity") or "High"), float(item.get("cvss") or 7.5),
                str(item.get("vector") or ""), str(item.get("cwe") or "CWE-306"), str(item.get("owasp") or "A05:2021 - Security Misconfiguration"),
                str(item.get("asset") or f"{_fmt_url_host(disp_host)}:{p_num}{sfx}"), ev_txt, str(item.get("description") or ""), str(item.get("remediation") or ""), confidence=conf_qod,
            )
            hits += 1
    return hits


def run_active_protocol_verifiers(db: Any, http_engine: Any, project_id: int, ports: list[dict[str, Any]], domains: list[dict[str, Any]], log_fn: Any, kb: Any = None) -> int:
    sg_proj, has_in_sc, oos_list = _load_proj_scope(db, project_id)
    any_dom_ip, non_cdn_dom_ip, ip_to_primary_dom, ip_to_doms, cdn_ips = {}, {}, {}, {}, set()
    dom_rank = lambda d_str: (1 if d_str.startswith("www.") else 0, len(d_str), d_str)
    for d in sorted(domains or [], key=lambda x: dom_rank(str(x.get("domain") or "").lower())):
        dom, dip = str(d.get("domain") or "").strip().lower(), str(d.get("ip") or "").split(",")[0].strip()
        if dom and dip:
            any_dom_ip[dom] = dip
            if dom not in ip_to_doms.setdefault(dip, []):
                ip_to_doms[dip].append(dom)
            if d.get("cdn_waf"):
                cdn_ips.add(dip)
            else:
                ip_to_primary_dom.setdefault(dip, dom)
                non_cdn_dom_ip[dom] = dip
    for pt in sorted(ports or [], key=lambda x: dom_rank(str(x.get("host") or "").lower())):
        rh = str(pt.get("host") or "").strip().lower()
        pip = str(pt.get("ip") or "").strip() or non_cdn_dom_ip.get(rh, "") or any_dom_ip.get(rh, "")
        if rh and pip and rh != pip:
            if rh not in ip_to_doms.setdefault(pip, []):
                ip_to_doms[pip].append(rh)
            if pip not in cdn_ips:
                ip_to_primary_dom.setdefault(pip, rh)
    existing_http_urls: set[str] = set()
    if hasattr(db, "get_project_bundle"):
        with contextlib.suppress(Exception):
            for hs in (db.get_project_bundle(project_id) or {}).get("http_services", []):
                if u_ex := str(hs.get("url") or "").strip().lower():
                    existing_http_urls.update((u_ex, u_ex.rstrip("/")))
    confirmed_open_tcp = {
        (str(p.get("ip") or "").strip() or non_cdn_dom_ip.get(rh_p, "") or any_dom_ip.get(rh_p, "") or rh_p, int(p["port"]))
        for p in (ports or []) if str(p.get("protocol") or "tcp").lower() == "tcp" and int(p.get("port") or 0) > 0
        and str(p.get("source") or "").strip().lower() != "shodan_internetdb" and (rh_p := str(p.get("host") or p.get("ip") or "").strip().lower())
    }

    proxy_u, tcp_tasks, udp_tasks, seen_targets, target_aliases, smb_aliases_by_key = _extract_engine_proxy_url(http_engine), [], [], set(), {}, {}
    for pt in (ports or []):
        proto, pnum = str(pt.get("protocol") or "tcp").lower(), int(pt.get("port") or 0)
        if pnum <= 0 or proto not in ("tcp", "udp") or (proto == "udp" and pnum not in SUPPORTED_UDP_PORTS):
            continue
        raw_h = str(pt.get("host") or pt.get("ip") or "").strip().lower()
        pt_ip = str(pt.get("ip") or "").strip() or non_cdn_dom_ip.get(raw_h, "") or any_dom_ip.get(raw_h, "")
        dedup_k = pt_ip or raw_h
        if (pt_ip and pt_ip in cdn_ips and pt_ip not in ip_to_primary_dom) or not dedup_k:
            continue
        if proto == "tcp" and str(pt.get("source") or "").strip().lower() == "shodan_internetdb" and (dedup_k, pnum) not in confirmed_open_tcp:
            continue
        canon_h = ip_to_primary_dom.get(dedup_k) or raw_h or dedup_k
        if _is_host_out(sg_proj, has_in_sc, canon_h, pt_ip, bool(proxy_u)):
            continue
        if proto == "tcp" and pnum in (80, 443) and str(pt.get("service") or "").lower() in ("http", "https"):
            if f"{'https' if pnum == 443 else 'http'}://{_fmt_url_host(canon_h)}".lower() in existing_http_urls:
                continue
        t_key = (dedup_k, pnum, proto)
        als_list = target_aliases.setdefault(t_key, [])
        for cand_al in ([raw_h] + ip_to_doms.get(dedup_k, [])):
            if cand_al and cand_al not in (canon_h, dedup_k) and cand_al not in als_list:
                als_list.append(cand_al)
        if pnum in (137, 139, 445):
            smb_al = smb_aliases_by_key.setdefault(dedup_k, [])
            for cand_al in ([raw_h] + als_list):
                if cand_al and cand_al not in (canon_h, dedup_k) and cand_al not in smb_al:
                    smb_al.append(cand_al)
        if t_key not in seen_targets:
            seen_targets.add(t_key)
            ver_s, bnr_s = str(pt.get("version") or "").strip(), str(pt.get("banner") or "").strip()
            (udp_tasks if proto == "udp" else tcp_tasks).append((dedup_k, pt_ip, canon_h, pnum, ver_s) if proto == "udp" else (dedup_k, pt_ip, canon_h, pnum, ver_s, bnr_s))

    if not tcp_tasks and not udp_tasks:
        return 0
    tcp_tasks.sort(key=lambda x: (0 if x[3] in SUPPORTED_ACTIVE_PORTS else (2 if x[3] in (80, 443) else 1), x[2], x[3]))
    from core.native_bridge import fast_go_probe_sockets, fast_go_probe_udp_sockets, persist_go_cpe_advisories_to_db
    total_hits, smb_consolidated, ssh_weak_list, other_batches, by_tcp_host, sock_cpe_advs = 0, {}, [], [], {}, []
    for dk, tip, ch, pn, ev, bnr_h in tcp_tasks[:96]:
        by_tcp_host.setdefault((dk, tip or ch, ch), []).append((pn, ev, bnr_h))

    for (dk, conn_h, ch), p_list in by_tcp_host.items():
        has_445, b_hints = any(pn == 445 for pn, _, _ in p_list), {pn: bh for pn, _, bh in p_list if bh}
        go_res = fast_go_probe_sockets(conn_h, ch, [(pn, pn) for pn, _, _ in p_list if not (has_445 and pn == 139)], timeout_ms=2500, proxy_url=proxy_u, banner_hints=b_hints, out_of_scope=oos_list, out_cpe_advisories=sock_cpe_advs)
        if go_res is None: continue
        if has_445 and any(pn == 139 for pn, _, _ in p_list) and not any(int(x.get("port") or 0) == 445 for x in go_res):
            go_res.extend(fast_go_probe_sockets(conn_h, ch, [(139, 139)], timeout_ms=2500, proxy_url=proxy_u, banner_hints=b_hints, out_of_scope=oos_list, out_cpe_advisories=sock_cpe_advs) or [])
        ev_map, als_map = {pn: ev for pn, ev, _ in p_list}, {pn: target_aliases.get((dk, pn, "tcp"), []) for pn, _, _ in p_list}
        tip_s, rem_items = (conn_h if conn_h != ch else ""), []
        for it in go_res:
            p_num, cwe_s, t_low = int(it.get("port") or 0), str(it.get("cwe") or ""), str(it.get("title") or "").lower()
            is_smb = it.get("has_finding") and (cwe_s == "CWE-300" or "smb signing" in t_low) and p_num in (137, 139, 445)
            is_ssh = it.get("has_finding") and cwe_s == "CWE-327" and "ssh" in t_low
            if is_smb or is_ssh:
                svc_i = str(it.get("classified_service") or it.get("service") or "").strip()
                if p_num > 0 and svc_i:
                    db.upsert_port(project_id, ch, p_num, "tcp", ip=tip_s, service=svc_i, version=str(it.get("version") or ev_map.get(p_num) or ""), banner=str(it.get("banner") or ""), source="socket_nvt")
                if is_smb and (dk not in smb_consolidated or float(it.get("cvss") or 6.5) > float(smb_consolidated[dk].get("cvss") or 0)):
                    smb_title = f"[CONFIRMED] SMB Signing Not Required / Legacy SMBv1 ({_fmt_url_host(ch)}:445)"
                    smb_consolidated[dk] = {**it, "port": 445, "title": smb_title, "asset": f"{_fmt_url_host(ch)}:445", "cwe": "CWE-300", "confidence": 99, "canon_h": ch, "target_ip": tip_s, "aliases": smb_aliases_by_key.get(dk, [])}
                elif is_ssh:
                    ssh_weak_list.append({**it, "port": p_num, "confidence": 95, "canon_h": ch, "target_ip": tip_s, "aliases": als_map.get(p_num, [])})
                continue
            rem_items.append(it)
        if rem_items: other_batches.append((ch, tip_s, "tcp", rem_items, ev_map, als_map))

    for smb_it in smb_consolidated.values():
        total_hits += _store_go_socket_items(db, project_id, smb_it["canon_h"], smb_it["target_ip"], "tcp", [smb_it], {445: "1"}, {445: smb_it["aliases"]}, existing_http_urls, kb=kb)
    if len(ssh_weak_list) == 1:
        sw = ssh_weak_list[0]
        sw.update({"title": f"[CONFIRMED] Weak / Legacy SSH Protocol or Algorithm ({_fmt_url_host(sw['canon_h'])}:{sw['port']})", "asset": f"{_fmt_url_host(sw['canon_h'])}:{sw['port']}"})
        total_hits += _store_go_socket_items(db, project_id, sw["canon_h"], sw["target_ip"], "tcp", [sw], {sw["port"]: "1"}, {sw["port"]: sw["aliases"]}, existing_http_urls, kb=kb)
    elif len(ssh_weak_list) > 1:
        ssh_weak_list.sort(key=lambda x: (x["canon_h"], int(x["port"])))
        sw0, h_sums = ssh_weak_list[0], [f"{_fmt_url_host(s['canon_h'])}:{s['port']}" + (f" ({s['target_ip']})" if s["target_ip"] else "") for s in ssh_weak_list[:10]]
        cl_ev = f"Affected SSH Hosts ({len(ssh_weak_list)}): {', '.join(h_sums)} | Sample {sw0.get('evidence') or ''}"
        cl_item = {**sw0, "title": f"[CONFIRMED] Weak / Legacy SSH Protocol or Algorithm (Across {len(ssh_weak_list)} Hosts)", "asset": f"{_fmt_url_host(sw0['canon_h'])}:{sw0['port']} (+{len(ssh_weak_list) - 1} hosts)", "evidence": cl_ev}
        total_hits += _store_go_socket_items(db, project_id, sw0["canon_h"], "", "tcp", [cl_item], {sw0["port"]: "1"}, {}, existing_http_urls, kb=kb)
    for ch, tip_s, pr_s, r_items, ev_m, als_m in other_batches:
        total_hits += _store_go_socket_items(db, project_id, ch, tip_s, pr_s, r_items, ev_m, als_m, existing_http_urls, kb=kb)
    if sock_cpe_advs: total_hits += persist_go_cpe_advisories_to_db(db, project_id, sock_cpe_advs, auto_skip_port_curated=True, sg_wp=sg_proj)

    if udp_tasks and proxy_u:
        if log_fn: log_fn("  [OPSEC] --proxy faol bo'lgani uchun to'g'ridan-to'g'ri UDP paketlar yuborilmadi (0% Real-IP Leak).")
    elif udp_tasks:
        by_udp_host: dict[tuple[str, str, str], list[tuple[int, str]]] = {}
        for dk, tip, ch, pn, ev in udp_tasks[:24]:
            by_udp_host.setdefault((dk, tip or ch, ch), []).append((pn, ev))
        for (dk, conn_h, ch), u_list in by_udp_host.items():
            if u_res := fast_go_probe_udp_sockets(conn_h, ch, [(pn, pn) for pn, _ in u_list], timeout_ms=1600):
                total_hits += _store_go_socket_items(db, project_id, ch, conn_h if conn_h != ch else "", "udp", u_res, {pn: ev for pn, ev in u_list}, {pn: target_aliases.get((dk, pn, "udp"), []) for pn, _ in u_list})
    if total_hits and log_fn: log_fn(f"  [SOCKET-NVT] Jonli protokol tekshiruvi: {total_hits} ta tasdiqlangan xizmat zaifligi/metrikasi aniqlandi.")
    return total_hits
