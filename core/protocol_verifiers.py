"""SPECTRE Active Non-Destructive Socket & Protocol NVT Verifiers (Go Kernel Bridge)."""
from __future__ import annotations

import socket
import ssl
import struct
from typing import Any

from core.plugin_runner import QoD

SUPPORTED_ACTIVE_PORTS = {
    21, 22, 25, 88, 110, 135, 139, 143, 389, 445, 502, 587, 636, 873, 1022,
    1080, 1099, 1433, 1521, 1883, 2049, 2181, 2375, 2376, 2379, 3268, 3269,
    3306, 3389, 4222, 5000, 5005, 5060, 5432, 5672, 5900, 5984, 5985, 5986,
    6379, 6380, 6443, 7001, 7687, 8081, 8086, 8123, 8200, 8500, 8883, 9000,
    9042, 9092, 9100, 9200, 10050, 10250, 11211, 15672, 19530, 27017, 50051,
    50070, 61616,
}
SUPPORTED_UDP_PORTS = {53, 123, 161, 623, 1900, 11211}


def parse_ssh_kexinit_packet(raw_stream: bytes) -> dict[str, list[str]]:
    """Parses an RFC 4253 Section 7.1 binary SSH_MSG_KEXINIT (type 20) packet into algorithm lists."""
    if not raw_stream or len(raw_stream) < 28:
        return {}
    idx = 0
    if raw_stream.startswith(b"SSH-"):
        nl_pos = raw_stream.find(b"\n")
        if nl_pos == -1:
            return {}
        idx = nl_pos + 1
    while idx + 22 <= len(raw_stream):
        pkt_len = struct.unpack("!I", raw_stream[idx : idx + 4])[0]
        pad_len = raw_stream[idx + 4]
        if 16 <= pkt_len <= 32768 and idx + 4 + pkt_len <= len(raw_stream):
            payload = raw_stream[idx + 5 : idx + 4 + pkt_len - pad_len]
            if len(payload) > 17 and payload[0] == 20:
                pos = 17  # 1-byte msg_type (20) + 16-byte random cookie
                lists: list[list[str]] = []
                for _ in range(8):
                    if pos + 4 > len(payload):
                        break
                    slen = struct.unpack("!I", payload[pos : pos + 4])[0]
                    pos += 4
                    if pos + slen > len(payload):
                        break
                    s_val = payload[pos : pos + slen].decode("ascii", errors="ignore")
                    lists.append([x.strip() for x in s_val.split(",") if x.strip()])
                    pos += slen
                if len(lists) >= 6:
                    return {
                        "kex": lists[0],
                        "host_key": lists[1],
                        "enc": sorted(set(lists[2] + lists[3])),
                        "mac": sorted(set(lists[4] + lists[5])),
                    }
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
                try:
                    chunks.append(sock.recv(2048))
                except Exception:
                    pass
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
                try:
                    sock.close()
                except Exception:
                    pass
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


def _store_go_socket_items(
    db: Any,
    project_id: int,
    disp_host: str,
    target_ip: str,
    proto: str,
    items: list[dict[str, Any]],
    ev_map: dict[int, str],
) -> int:
    hits = 0
    for item in items:
        p_num = int(item.get("port") or 0)
        svc = str(item.get("service") or "")
        ver = str(item.get("version") or "")
        bnr = str(item.get("banner") or "")
        if svc and (ver or bnr) and not ev_map.get(p_num):
            db.upsert_port(project_id, disp_host, p_num, proto, ip=target_ip, service=svc, version=ver, banner=bnr, source="socket_nvt")
        if item.get("has_finding"):
            sfx = "/udp" if proto == "udp" else ""
            db.upsert_finding(
                project_id,
                "SPECTRE-Socket-NVT",
                str(item.get("title") or f"[CONFIRMED] Socket Service Exposure ({disp_host}:{p_num}{sfx})"),
                str(item.get("category") or "Protocol Exposure"),
                str(item.get("severity") or "High"),
                float(item.get("cvss") or 7.5),
                str(item.get("vector") or ""),
                str(item.get("cwe") or "CWE-306"),
                str(item.get("owasp") or "A05:2021 - Security Misconfiguration"),
                str(item.get("asset") or f"{disp_host}:{p_num}{sfx}"),
                str(item.get("evidence") or bnr),
                str(item.get("description") or ""),
                str(item.get("remediation") or ""),
                confidence=(
                    QoD.ACTIVE_VERIFIED
                    if int(item.get("confidence") or 99) >= 99
                    else QoD.PROTOCOL_VERIFIED
                ),
            )
            hits += 1
    return hits


def run_active_protocol_verifiers(
    db: Any,
    http_engine: Any,
    project_id: int,
    ports: list[dict[str, Any]],
    domains: list[dict[str, Any]],
    log_fn: Any,
) -> int:
    non_cdn_dom_ip: dict[str, str] = {}
    ip_to_primary_dom: dict[str, str] = {}
    cdn_ips: set[str] = set()
    sorted_doms = sorted(
        domains or [],
        key=lambda x: (1 if str(x.get("domain") or "").lower().startswith("www.") else 0, len(str(x.get("domain") or "")), str(x.get("domain") or "")),
    )
    for d in sorted_doms:
        dom = str(d.get("domain") or "").strip().lower()
        dip = str(d.get("ip") or "").strip()
        if dom and dip:
            if d.get("cdn_waf"):
                cdn_ips.add(dip)
            else:
                ip_to_primary_dom.setdefault(dip, dom)
                non_cdn_dom_ip[dom] = dip

    tcp_tasks: list[tuple[str, str, int, str]] = []
    udp_tasks: list[tuple[str, str, int, str]] = []
    seen_targets: set[tuple[str, str, int]] = set()
    for pt in (ports or []):
        proto = str(pt.get("protocol") or "tcp").lower()
        pnum = int(pt.get("port") or 0)
        if proto == "tcp":
            if pnum not in SUPPORTED_ACTIVE_PORTS:
                continue
        elif proto == "udp":
            if pnum not in SUPPORTED_UDP_PORTS:
                continue
        else:
            continue
        raw_h = str(pt.get("host") or pt.get("ip") or "").strip().lower()
        pt_ip = str(pt.get("ip") or "").strip() or non_cdn_dom_ip.get(raw_h, "")
        if pt_ip and pt_ip in cdn_ips and pt_ip not in ip_to_primary_dom:
            continue
        dedup_k = pt_ip or raw_h
        if not dedup_k or (proto, dedup_k, pnum) in seen_targets:
            continue
        seen_targets.add((proto, dedup_k, pnum))
        if raw_h and raw_h in non_cdn_dom_ip and not raw_h.startswith("www."):
            disp_h = raw_h
        else:
            disp_h = ip_to_primary_dom.get(dedup_k, raw_h or dedup_k)
        row_t = (pt_ip, disp_h, pnum, str(pt.get("version") or "").strip())
        if proto == "udp":
            udp_tasks.append(row_t)
        else:
            tcp_tasks.append(row_t)

    if not tcp_tasks and not udp_tasks:
        return 0

    from core.native_bridge import fast_go_probe_sockets, fast_go_probe_udp_sockets

    sess_p = getattr(getattr(http_engine, "session", None), "proxies", None) or {}
    proxy_u = str(sess_p.get("https") or sess_p.get("http") or "").strip() if isinstance(sess_p, dict) else ""

    total_hits = 0
    by_tcp_host: dict[tuple[str, str], list[tuple[int, str]]] = {}
    for tip, dh, pn, ev in tcp_tasks[:48]:
        by_tcp_host.setdefault((tip or dh, dh), []).append((pn, ev))

    for (conn_h, dh), p_list in by_tcp_host.items():
        go_res = fast_go_probe_sockets(conn_h, dh, [(pn, pn) for pn, _ in p_list], timeout_ms=2500, proxy_url=proxy_u)
        if go_res is None:
            continue
        ev_map = {pn: ev for pn, ev in p_list}
        total_hits += _store_go_socket_items(db, project_id, dh, conn_h if conn_h != dh else "", "tcp", go_res, ev_map)

    if udp_tasks and proxy_u:
        if log_fn:
            log_fn("  [OPSEC] --proxy faol bo'lgani uchun to'g'ridan-to'g'ri UDP paketlar yuborilmadi (0% Real-IP Leak).")
    else:
        by_udp_host: dict[tuple[str, str], list[tuple[int, str]]] = {}
        for tip, dh, pn, ev in udp_tasks[:24]:
            by_udp_host.setdefault((tip or dh, dh), []).append((pn, ev))

        for (conn_h, dh), u_list in by_udp_host.items():
            u_res = fast_go_probe_udp_sockets(conn_h, dh, [(pn, pn) for pn, _ in u_list], timeout_ms=1600)
            if u_res:
                ev_map = {pn: ev for pn, ev in u_list}
                total_hits += _store_go_socket_items(db, project_id, dh, conn_h if conn_h != dh else "", "udp", u_res, ev_map)

    if total_hits and log_fn:
        log_fn(f"  [SOCKET-NVT] Jonli protokol tekshiruvi: {total_hits} ta tasdiqlangan xizmat zaifligi/metrikasi aniqlandi.")
    return total_hits


