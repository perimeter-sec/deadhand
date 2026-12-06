"""SPECTRE Active Non-Destructive Socket & Protocol NVT Verifiers (Go Kernel Bridge)."""
from __future__ import annotations

import contextlib, socket, ssl, struct
from typing import Any
from core.plugin_runner import QoD

SUPPORTED_ACTIVE_PORTS = {
    21, 22, 25, 88, 110, 135, 139, 143, 389, 445, 502, 587, 636, 873, 1022, 1080, 1099, 1433, 1521, 1883, 2049, 2181,
    2375, 2376, 2379, 3268, 3269, 3306, 3389, 4222, 5000, 5005, 5060, 5432, 5672, 5900, 5984, 5985, 5986, 6379, 6380,
    6443, 7001, 7687, 8081, 8086, 8123, 8200, 8500, 8883, 9000, 9042, 9092, 9100, 9200, 10050, 10250, 11211, 15672,
    19530, 27017, 50051, 50070, 61616,
}
SUPPORTED_UDP_PORTS = {53, 123, 161, 623, 1900, 11211}


def parse_ssh_kexinit_packet(raw_stream: bytes) -> dict[str, list[str]]:
    if not raw_stream or len(raw_stream) < 28:
        return {}
    idx = (raw_stream.find(b"\n") + 1) if raw_stream.startswith(b"SSH-") else 0
    if raw_stream.startswith(b"SSH-") and idx <= 0:
        return {}
    while idx + 22 <= len(raw_stream):
        pkt_len, pad_len = struct.unpack("!I", raw_stream[idx : idx + 4])[0], raw_stream[idx + 4]
        if 16 <= pkt_len <= 32768 and idx + 4 + pkt_len <= len(raw_stream):
            payload = raw_stream[idx + 5 : idx + 4 + pkt_len - pad_len]
            if len(payload) > 17 and payload[0] == 20:
                pos, lists = 17, []
                for _ in range(8):
                    if pos + 4 > len(payload):
                        break
                    slen = struct.unpack("!I", payload[pos : pos + 4])[0]
                    pos += 4
                    if pos + slen > len(payload):
                        break
                    lists.append([x.strip() for x in payload[pos : pos + slen].decode("ascii", errors="ignore").split(",") if x.strip()])
                    pos += slen
                if len(lists) >= 6:
                    return {"kex": lists[0], "host_key": lists[1], "enc": sorted(set(lists[2] + lists[3])), "mac": sorted(set(lists[4] + lists[5]))}
        idx += 1
    return {}


def _fmt_url_host(host: str) -> str:
    h = (host or "").strip()
    return f"[{h}]" if (":" in h and not h.startswith("[")) else h


def _tcp_exchange(host: str, port: int, payloads: list[bytes], timeout: float = 2.6, read_initial: bool = False, use_tls: bool = False) -> str:
    chunks: list[bytes] = []
    with socket.create_connection((host, port), timeout=timeout) as raw_sock:
        raw_sock.settimeout(timeout)
        sock: socket.socket = raw_sock
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        try:
            sock.settimeout(timeout)
            if read_initial:
                with contextlib.suppress(Exception):
                    chunks.append(sock.recv(2048))
            for pl in payloads:
                sock.sendall(pl)
                try:
                    data = sock.recv(4096)
                    if data:
                        chunks.append(data)
                except Exception:
                    break
        finally:
            if sock is not raw_sock:
                with contextlib.suppress(Exception):
                    sock.close()
    return b"\n".join(chunks).decode("utf-8", errors="ignore")


def _extract_engine_proxy_url(http_engine: Any) -> str:
    sp = getattr(getattr(http_engine, "session", None), "proxies", None) or {}
    return str(sp.get("https") or sp.get("http") or "").strip() if isinstance(sp, dict) else ""


def _probe_enterprise_rpc_and_mgmt(db: Any, http_engine: Any, project_id: int, connect_target: str, target_ip: str, disp_host: str, port: int, connect_port: int | None = None) -> int:
    from core.native_bridge import fast_go_probe_sockets
    go_res = fast_go_probe_sockets(connect_target, disp_host, [(port, connect_port or port)], timeout_ms=2200, proxy_url=_extract_engine_proxy_url(http_engine))
    return _store_go_socket_items(db, project_id, disp_host, target_ip, "tcp", go_res or [], {})


def _probe_middleware_and_infra_v7(db: Any, http_engine: Any, project_id: int, connect_target: str, target_ip: str, disp_host: str, port: int, connect_port: int | None = None) -> int:
    return _probe_enterprise_rpc_and_mgmt(db, http_engine, project_id, connect_target, target_ip, disp_host, port, connect_port=connect_port)


def _format_socket_evidence(base_ev: str, target_ip: str, aliases: list[str] | None = None) -> str:
    parts = ([f"IP: {target_ip}"] if target_ip else []) + ([f"VHosts: {', '.join(aliases[:6])}"] if aliases else [])
    if base_ev:
        parts.append(base_ev)
    return " | ".join(parts)


def _store_go_socket_items(
    db: Any, project_id: int, disp_host: str, target_ip: str, proto: str,
    items: list[dict[str, Any]], ev_map: dict[int, str], aliases_map: dict[int, list[str]] | None = None,
) -> int:
    hits = 0
    for item in items:
        p_num, svc, ver, bnr = int(item.get("port") or 0), str(item.get("service") or ""), str(item.get("version") or ""), str(item.get("banner") or "")
        if svc and (ver or bnr) and not ev_map.get(p_num):
            db.upsert_port(project_id, disp_host, p_num, proto, ip=target_ip, service=svc, version=ver, banner=bnr, source="socket_nvt")
        if item.get("has_finding"):
            sfx = "/udp" if proto == "udp" else ""
            ev_txt = _format_socket_evidence(str(item.get("evidence") or bnr), target_ip, (aliases_map or {}).get(p_num) or [])
            conf_qod = QoD.ACTIVE_VERIFIED if int(item.get("confidence") or 99) >= 99 else QoD.PROTOCOL_VERIFIED
            db.upsert_finding(
                project_id, "SPECTRE-Socket-NVT", str(item.get("title") or f"[CONFIRMED] Socket Service Exposure ({disp_host}:{p_num}{sfx})"),
                str(item.get("category") or "Protocol Exposure"), str(item.get("severity") or "High"), float(item.get("cvss") or 7.5),
                str(item.get("vector") or ""), str(item.get("cwe") or "CWE-306"), str(item.get("owasp") or "A05:2021 - Security Misconfiguration"),
                str(item.get("asset") or f"{disp_host}:{p_num}{sfx}"), ev_txt, str(item.get("description") or ""), str(item.get("remediation") or ""),
                confidence=conf_qod,
            )
            hits += 1
    return hits


def run_active_protocol_verifiers(
    db: Any, http_engine: Any, project_id: int, ports: list[dict[str, Any]], domains: list[dict[str, Any]], log_fn: Any,
) -> int:
    any_dom_ip: dict[str, str] = {}
    non_cdn_dom_ip: dict[str, str] = {}
    ip_to_primary_dom: dict[str, str] = {}
    ip_to_doms: dict[str, list[str]] = {}
    cdn_ips: set[str] = set()
    dom_rank = lambda d_str: (1 if d_str.startswith("www.") else 0, len(d_str), d_str)
    for d in sorted(domains or [], key=lambda x: dom_rank(str(x.get("domain") or "").lower())):
        dom, dip = str(d.get("domain") or "").strip().lower(), str(d.get("ip") or "").strip()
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

    tcp_tasks: list[tuple[str, str, str, int, str]] = []
    udp_tasks: list[tuple[str, str, str, int, str]] = []
    seen_targets: set[tuple[str, int, str]] = set()
    target_aliases: dict[tuple[str, int, str], list[str]] = {}
    smb_aliases_by_key: dict[str, list[str]] = {}
    for pt in (ports or []):
        proto, pnum = str(pt.get("protocol") or "tcp").lower(), int(pt.get("port") or 0)
        if (proto == "tcp" and pnum not in SUPPORTED_ACTIVE_PORTS) or (proto == "udp" and pnum not in SUPPORTED_UDP_PORTS) or proto not in ("tcp", "udp"):
            continue
        raw_h = str(pt.get("host") or pt.get("ip") or "").strip().lower()
        pt_ip = str(pt.get("ip") or "").strip() or non_cdn_dom_ip.get(raw_h, "") or any_dom_ip.get(raw_h, "")
        if (pt_ip and pt_ip in cdn_ips and pt_ip not in ip_to_primary_dom) or not (pt_ip or raw_h):
            continue
        dedup_k = pt_ip or raw_h
        canon_h = ip_to_primary_dom.get(dedup_k) or raw_h or dedup_k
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
            (udp_tasks if proto == "udp" else tcp_tasks).append((dedup_k, pt_ip, canon_h, pnum, str(pt.get("version") or "").strip()))

    if not tcp_tasks and not udp_tasks:
        return 0
    from core.native_bridge import fast_go_probe_sockets, fast_go_probe_udp_sockets
    proxy_u = _extract_engine_proxy_url(http_engine)
    total_hits = 0
    smb_consolidated: dict[str, dict[str, Any]] = {}
    ssh_weak_list: list[dict[str, Any]] = []
    other_batches: list[tuple[str, str, str, list[dict[str, Any]], dict[int, str], dict[int, list[str]]]] = []
    by_tcp_host: dict[tuple[str, str, str], list[tuple[int, str]]] = {}
    for dk, tip, ch, pn, ev in tcp_tasks[:48]:
        by_tcp_host.setdefault((dk, tip or ch, ch), []).append((pn, ev))

    for (dk, conn_h, ch), p_list in by_tcp_host.items():
        has_445 = any(pn == 445 for pn, _ in p_list)
        go_res = fast_go_probe_sockets(conn_h, ch, [(pn, pn) for pn, _ in p_list if not (has_445 and pn == 139)], timeout_ms=2500, proxy_url=proxy_u)
        if go_res is None:
            continue
        if has_445 and any(pn == 139 for pn, _ in p_list) and not any(int(x.get("port") or 0) == 445 for x in go_res):
            go_res.extend(fast_go_probe_sockets(conn_h, ch, [(139, 139)], timeout_ms=2500, proxy_url=proxy_u) or [])
        ev_map = {pn: ev for pn, ev in p_list}
        als_map = {pn: target_aliases.get((dk, pn, "tcp"), []) for pn, _ in p_list}
        tip_s, rem_items = (conn_h if conn_h != ch else ""), []
        for it in go_res:
            p_num, cwe_s, t_low = int(it.get("port") or 0), str(it.get("cwe") or ""), str(it.get("title") or "").lower()
            is_smb = it.get("has_finding") and (cwe_s == "CWE-300" or "smb signing" in t_low) and p_num in (137, 139, 445)
            is_ssh = it.get("has_finding") and cwe_s == "CWE-327" and "ssh" in t_low
            if is_smb or is_ssh:
                if it.get("service") and (it.get("version") or it.get("banner")) and not ev_map.get(p_num):
                    db.upsert_port(project_id, ch, p_num, "tcp", ip=tip_s, service=str(it["service"]), version=str(it.get("version") or ""), banner=str(it.get("banner") or ""), source="socket_nvt")
                if is_smb and (dk not in smb_consolidated or float(it.get("cvss") or 6.5) > float(smb_consolidated[dk].get("cvss") or 0)):
                    smb_consolidated[dk] = {**it, "port": 445, "title": f"[CONFIRMED] SMB Signing Not Required / Legacy SMBv1 ({ch}:445)", "asset": f"{ch}:445", "cwe": "CWE-300", "confidence": 99, "canon_h": ch, "target_ip": tip_s, "aliases": smb_aliases_by_key.get(dk, [])}
                elif is_ssh:
                    ssh_weak_list.append({**it, "port": p_num, "confidence": 95, "canon_h": ch, "target_ip": tip_s, "aliases": als_map.get(p_num, [])})
                continue
            rem_items.append(it)
        if rem_items:
            other_batches.append((ch, tip_s, "tcp", rem_items, ev_map, als_map))

    for smb_it in smb_consolidated.values():
        total_hits += _store_go_socket_items(db, project_id, smb_it["canon_h"], smb_it["target_ip"], "tcp", [smb_it], {445: "1"}, {445: smb_it["aliases"]})
    if len(ssh_weak_list) == 1:
        sw = ssh_weak_list[0]
        sw["title"] = f"[CONFIRMED] Weak / Legacy SSH Protocol or Algorithm ({sw['canon_h']}:{sw['port']})"
        sw["asset"] = f"{sw['canon_h']}:{sw['port']}"
        total_hits += _store_go_socket_items(db, project_id, sw["canon_h"], sw["target_ip"], "tcp", [sw], {sw["port"]: "1"}, {sw["port"]: sw["aliases"]})
    elif len(ssh_weak_list) > 1:
        ssh_weak_list.sort(key=lambda x: (x["canon_h"], int(x["port"])))
        sw0 = ssh_weak_list[0]
        h_sums = [f"{s['canon_h']}:{s['port']}" + (f" ({s['target_ip']})" if s["target_ip"] else "") for s in ssh_weak_list[:10]]
        cl_item = {**sw0, "title": f"[CONFIRMED] Weak / Legacy SSH Protocol or Algorithm (Across {len(ssh_weak_list)} Hosts)", "asset": f"{sw0['canon_h']}:{sw0['port']} (+{len(ssh_weak_list) - 1} hosts)", "evidence": f"Affected SSH Hosts ({len(ssh_weak_list)}): {', '.join(h_sums)} | Sample {sw0.get('evidence') or ''}"}
        total_hits += _store_go_socket_items(db, project_id, sw0["canon_h"], "", "tcp", [cl_item], {sw0["port"]: "1"}, {})
    for ch, tip_s, pr_s, r_items, ev_m, als_m in other_batches:
        total_hits += _store_go_socket_items(db, project_id, ch, tip_s, pr_s, r_items, ev_m, als_m)

    if udp_tasks and proxy_u:
        if log_fn:
            log_fn("  [OPSEC] --proxy faol bo'lgani uchun to'g'ridan-to'g'ri UDP paketlar yuborilmadi (0% Real-IP Leak).")
    else:
        by_udp_host: dict[tuple[str, str, str], list[tuple[int, str]]] = {}
        for dk, tip, ch, pn, ev in udp_tasks[:24]:
            by_udp_host.setdefault((dk, tip or ch, ch), []).append((pn, ev))
        for (dk, conn_h, ch), u_list in by_udp_host.items():
            u_res = fast_go_probe_udp_sockets(conn_h, ch, [(pn, pn) for pn, _ in u_list], timeout_ms=1600)
            if u_res:
                total_hits += _store_go_socket_items(db, project_id, ch, conn_h if conn_h != ch else "", "udp", u_res, {pn: ev for pn, ev in u_list}, {pn: target_aliases.get((dk, pn, "udp"), []) for pn, _ in u_list})
    if total_hits and log_fn:
        log_fn(f"  [SOCKET-NVT] Jonli protokol tekshiruvi: {total_hits} ta tasdiqlangan xizmat zaifligi/metrikasi aniqlandi.")
    return total_hits


