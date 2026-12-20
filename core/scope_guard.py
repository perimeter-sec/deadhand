from collections.abc import Iterable
import ipaddress
import os
import posixpath
import re
import socket
from urllib.parse import unquote, urlparse, urlsplit

try:
    from urllib3.util import parse_url as urllib3_parse_url
except ImportError:
    urllib3_parse_url = None  # type: ignore[assignment]


class ScopeGuard:
    """
    Rules of Engagement (RoE) Scope Enforcer.
    Har bir domen, IP yoki URL ruxsat berilgan (In-Scope) doirada ekanligini
    va Out-of-Scope ro'yxatiga tushmasligini qat'iy tekshiradi.
    """

    CDN_SIGNATURES = (
        "cloudflare.com",
        "Cloudflare",
        "akamai.net",
        "akamaiedge.net",
        "cloudfront.net",
        "fastly.net",
        "incapdns.net",
        "googleapis.com",
        "gstatic.com",
        "googletagmanager.com",
        "google-analytics.com",
        "facebook.com",
        "doubleclick.net",
    )

    def __init__(self, in_scope_raw: str | Iterable[str] = "", out_of_scope_raw: str | Iterable[str] = ""):
        self.in_scope = self._parse_rules(in_scope_raw)
        self.out_of_scope = self._parse_rules(out_of_scope_raw)
        self._resolved_ip_cache: dict[str, list[ipaddress.IPv4Address | ipaddress.IPv6Address]] = {}

    @staticmethod
    def _unwrap_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
        if getattr(ip_obj, "version", 4) == 4:
            return ip_obj
        mapped = getattr(ip_obj, "ipv4_mapped", None)
        if mapped is not None:
            return mapped
        sixtofour = getattr(ip_obj, "sixtofour", None)
        if sixtofour is not None:
            return sixtofour
        teredo = getattr(ip_obj, "teredo", None)
        if teredo is not None and len(teredo) == 2 and teredo[1] is not None:
            return teredo[1]
        ip16 = ip_obj.packed
        if len(ip16) == 16:
            # RFC 6052 (/96, /64, /56, /48, /40, /32) & RFC 8215 Local-Use (64:ff9b:1::/48) NAT64
            if ip16[:4] == b"\x00\x64\xff\x9b":
                is_std_or_8215 = ip16[4:6] in (b"\x00\x00", b"\x00\x01")
                if is_std_or_8215 and ip16[6:12] == b"\x00" * 6:
                    return ipaddress.IPv4Address(ip16[12:16])
                if ip16[8] == 0:
                    if is_std_or_8215 and ip16[6:8] == b"\x00\x00" and ip16[13:16] == b"\x00" * 3:
                        return ipaddress.IPv4Address(ip16[9:13])
                    if is_std_or_8215 and ip16[6] == 0 and ip16[12:16] == b"\x00" * 4:
                        return ipaddress.IPv4Address(ip16[7:8] + ip16[9:12])
                    if is_std_or_8215 and ip16[11:16] == b"\x00" * 5:
                        return ipaddress.IPv4Address(ip16[6:8] + ip16[9:11])
                    if ip16[4] == 0 and ip16[10:16] == b"\x00" * 6:
                        return ipaddress.IPv4Address(ip16[5:8] + ip16[9:10])
                    if ip16[9:16] == b"\x00" * 7:
                        return ipaddress.IPv4Address(ip16[4:8])
            # RFC 6145 SIIT (::ffff:0:0:0/96)
            if ip16[:8] == b"\x00" * 8 and ip16[8:12] == b"\xff\xff\x00\x00":
                return ipaddress.IPv4Address(ip16[12:16])
            # RFC 5214 ISATAP (::0000:5efe:w.x.y.z or ::0200:5efe:w.x.y.z)
            if ip16[8:12] in (b"\x00\x00\x5e\xfe", b"\x02\x00\x5e\xfe"):
                return ipaddress.IPv4Address(ip16[12:16])
            # Deprecated IPv4-compatible ::a.b.c.d (::/96 excluding :: and ::1)
            if ip16[:12] == b"\x00" * 12 and int.from_bytes(ip16[12:16], "big") > 1:
                return ipaddress.IPv4Address(ip16[12:16])
        return ip_obj

    @classmethod
    def _is_blocked_v4_bytes(cls, b4: bytes) -> bool:
        if len(b4) != 4:
            return True
        if b4[0] == 0 or b4[:2] == b"\xa9\xfe" or b4[0] >= 224:
            return True
        return b4 in (
            b"\x64\x64\x64\xc8",  # 100.100.100.200 Alibaba Cloud IMDS
            b"\xa8\x3f\x81\x10",  # 168.63.129.16 Azure WireServer / IMDS
            b"\xc0\x00\x00\xc0",  # 192.0.0.192 Oracle Cloud legacy IMDS
        )

    @classmethod
    def is_cloud_metadata_or_nonroutable_ip(
        cls, ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address
    ) -> bool:
        if getattr(ip_obj, "version", 4) == 6:
            raw16 = ip_obj.packed
            if ip_obj.is_unspecified or ip_obj.is_multicast or ip_obj.is_link_local:
                return True
            if raw16[:8] == b"\x01\x00\x00\x00\x00\x00\x00\x00":
                return True
            if raw16[:4] == b"\xfd\x00\x0e\xc2":
                return True
            teredo = getattr(ip_obj, "teredo", None)
            if teredo is not None and len(teredo) == 2 and teredo[0] is not None:
                if cls._is_blocked_v4_bytes(teredo[0].packed):
                    return True
        eff = cls._unwrap_ip(ip_obj)
        if getattr(eff, "version", 4) == 4:
            return cls._is_blocked_v4_bytes(eff.packed)
        b16 = eff.packed
        if eff.is_unspecified or eff.is_multicast or eff.is_link_local:
            return True
        if b16[:4] == b"\x00\x64\xff\x9b":  # Malformed 64:ff9b::/32 NAT64 fail-closed
            return True
        if b16[:8] == b"\x01\x00\x00\x00\x00\x00\x00\x00":  # 100::/64 RFC 6666 discard-only
            return True
        return b16[:4] == b"\xfd\x00\x0e\xc2"

    @staticmethod
    def _strip_ipv6_zone_only(h: str) -> str:
        if "%" not in h:
            return h
        prefix, zone = h.split("%", 1)
        if not prefix or not zone:
            return ""
        try:
            ipaddress.IPv6Address(prefix)
            return prefix
        except ValueError:
            return ""

    @staticmethod
    def _normalize_url_path(raw_path: str) -> str:
        p = str(raw_path or "").strip()
        if not p:
            return "/"
        p = p.split("?", 1)[0].split("#", 1)[0]
        for _ in range(2):
            dec = unquote(p)
            if dec == p:
                break
            p = dec
        p = p.replace("\\", "/")
        segs = [seg.split(";", 1)[0] for seg in p.split("/")]
        norm = posixpath.normpath("/" + "/".join(segs))
        if not norm.startswith("/"):
            norm = "/" + norm
        return norm.lower()

    @classmethod
    def _extract_normalized_path(cls, raw_target: str) -> str:
        raw_t = str(raw_target or "").strip()
        if not raw_t:
            return ""
        if raw_t.startswith("//"):
            try:
                return cls._normalize_url_path(urlparse("http:" + raw_t).path or "/")
            except Exception:
                return "/"
        if "://" in raw_t:
            try:
                return cls._normalize_url_path(urlparse(raw_t).path or "/")
            except Exception:
                return "/"
        if raw_t.startswith("/"):
            return cls._normalize_url_path(raw_t)
        if "/" in raw_t and cls._extract_cidr_network(raw_t) is None:
            _, rest_p = raw_t.split("/", 1)
            return cls._normalize_url_path("/" + rest_p)
        return ""

    def _resolve_host_ips(self, host: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        h = (host or "").strip().lower()
        if not h:
            return []
        if h in self._resolved_ip_cache:
            return self._resolved_ip_cache[h]
        ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
        if h == "localhost" or h.endswith(".localhost"):
            ips.append(ipaddress.ip_address("127.0.0.1"))
        else:
            try:
                for res in socket.getaddrinfo(h, None):
                    addr_s = str(res[4][0]).split("%")[0]
                    raw_o = ipaddress.ip_address(addr_s)
                    if raw_o not in ips:
                        ips.append(raw_o)
                    ip_o = self._unwrap_ip(raw_o)
                    if ip_o not in ips:
                        ips.append(ip_o)
            except Exception:
                pass
        if len(self._resolved_ip_cache) < 2048:
            self._resolved_ip_cache[h] = ips
        return ips

    @staticmethod
    def _parse_rules(raw_text: str | Iterable[str]) -> list[str]:
        if not raw_text:
            return []
        chunks = [raw_text] if isinstance(raw_text, str) else [str(x) for x in raw_text if x is not None]
        items: list[str] = []
        for entry in chunks:
            for line in re.split(r"[,;\n\r]+", entry):
                cleaned = line.strip().lower()
                if cleaned and not cleaned.startswith("#"):
                    items.append(cleaned)
        return items

    _VALID_HOST_RE = re.compile(
        r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9\-_]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9\-]{2,59})$"
    )
    _SINGLE_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?$")
    _INTERNAL_TLD_SUFFIXES = (".local", ".internal", ".corp", ".lan", ".htb", ".intranet", ".home", ".localdomain")

    @staticmethod
    def _clean_user_target_token(target: str) -> str:
        raw = str(target or "").strip()
        while len(raw) >= 2 and (
            (raw[0] == raw[-1] and raw[0] in ("'", '"', "`"))
            or (raw[0] == "<" and raw[-1] == ">")
        ):
            raw = raw[1:-1].strip()
        return raw.rstrip(",;")

    @classmethod
    def extract_port(cls, target: str) -> int | None:
        raw = cls._clean_user_target_token(target)
        if not raw or "/" in raw and "://" not in raw and not raw.startswith("//"):
            try:
                ipaddress.ip_network(raw, strict=False)
                return None
            except ValueError:
                pass
        if raw.startswith("//"):
            raw = "http:" + raw
        if "://" in raw:
            try:
                parsed = urlparse(raw)
                if parsed.port and 1 <= int(parsed.port) <= 65535:
                    return int(parsed.port)
            except Exception:
                return None
            return None
        path_stripped = raw.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if path_stripped.startswith("[") and "]" in path_stripped:
            rest = path_stripped[path_stripped.index("]") + 1 :]
            if rest.startswith(":") and rest[1:].isdigit():
                p = int(rest[1:])
                return p if 1 <= p <= 65535 else None
            return None
        if path_stripped.count(":") == 1:
            _, port_s = path_stripped.rsplit(":", 1)
            if port_s.isdigit():
                p = int(port_s)
                return p if 1 <= p <= 65535 else None
        return None

    @classmethod
    def _extract_cidr_network(cls, target: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
        raw = cls._clean_user_target_token(target).lower()
        if not raw or "/" not in raw or "://" in raw or raw.startswith("//"):
            return None
        candidate = raw.split("?", 1)[0].split("#", 1)[0].strip()
        try:
            net = ipaddress.ip_network(candidate, strict=False)
            return net
        except ValueError:
            return None

    @classmethod
    def extract_host(cls, target: str, _allow_wildcard_rule: bool = False) -> str:
        raw = cls._clean_user_target_token(target).lower()
        if not raw or "\\" in raw or any(ord(c) <= 0x20 or ord(c) == 0x7F for c in raw):
            return ""
        if raw.startswith("//"):
            raw = "http:" + raw
        if _allow_wildcard_rule:
            if raw.startswith("*."):
                raw = raw[2:]
            elif "://*." in raw:
                raw = raw.replace("://*.", "://", 1)
        if "://" in raw:
            parsed = urlparse(raw)
            if parsed.username or parsed.password or "@" in (parsed.netloc or ""):
                return ""
            if urllib3_parse_url is not None:
                try:
                    u3 = urllib3_parse_url(raw)
                except Exception:
                    return ""
                if u3.auth:
                    return ""
                h_u3 = cls._strip_ipv6_zone_only((u3.host or "").strip("[]").strip().lower()).strip(".")
            else:
                if not re.fullmatch(r"[a-z][a-z0-9+\-.]*", parsed.scheme or ""):
                    return ""
                sp = urlsplit(raw)
                netloc = sp.netloc or ""
                if "@" in netloc or sp.username or sp.password:
                    return ""
                try:
                    _ = sp.port
                    _ = parsed.port
                except ValueError:
                    return ""
                if netloc.startswith("["):
                    if "]" not in netloc:
                        return ""
                    rem = netloc[netloc.index("]") + 1 :]
                    if rem and not (rem.startswith(":") and rem[1:].isdigit() and 1 <= int(rem[1:]) <= 65535):
                        return ""
                elif netloc.count(":") > 1:
                    return ""
                h_u3 = cls._strip_ipv6_zone_only((sp.hostname or "").strip().lower()).strip(".")
            h_std = cls._strip_ipv6_zone_only((parsed.hostname or "").strip().lower()).strip(".")
            if not h_std or h_std != h_u3:
                return ""
            host = h_std
        else:
            path_stripped = raw.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
            if "@" in path_stripped:
                return ""
            if path_stripped.startswith("[") and "]" in path_stripped:
                end_b = path_stripped.index("]")
                rem_b = path_stripped[end_b + 1 :]
                if rem_b and not (rem_b.startswith(":") and rem_b[1:].isdigit() and 1 <= int(rem_b[1:]) <= 65535):
                    return ""
                host = path_stripped[1:end_b]
            elif path_stripped.count(":") >= 2:
                host = path_stripped
            else:
                host = path_stripped.split(":", 1)[0]
            host = cls._strip_ipv6_zone_only(host)
            host = host.strip(".")
        if "*" in host:
            return ""
        if host and not host.isascii():
            try:
                host = host.encode("idna").decode("ascii")
            except Exception:
                return ""
        return host

    SECOND_LEVEL_TLDS = {
        "co.uk", "org.uk", "ac.uk", "gov.uk",
        "com.uz", "org.uz", "gov.uz", "edu.uz", "net.uz", "mil.uz", "ac.uz",
        "com.tr", "gov.tr", "com.ru", "pp.ua", "co.jp", "com.br", "com.au", "co.za",
    }

    @classmethod
    def _is_multi_label_psl(cls, tail: str) -> bool:
        tail = (tail or "").strip(".").lower()
        if tail in cls.SECOND_LEVEL_TLDS:
            return True
        if "." not in tail:
            return False
        try:
            from core.threat_intel_pack import get_public_suffix_rules
            normal_psl, wildcard_bases, exceptions = get_public_suffix_rules()
            if tail in exceptions:
                return False
            if tail in normal_psl:
                return True
            parent = tail.split(".", 1)[1]
            if parent in wildcard_bases:
                return True
            if not normal_psl:
                from core.native_bridge import fast_go_lookup_psl
                return fast_go_lookup_psl(tail)
            return False
        except Exception:
            return False

    @classmethod
    def extract_apex_domain(cls, target: str) -> str:
        host = cls.extract_host(target, _allow_wildcard_rule=True)
        if not host:
            return ""
        try:
            ipaddress.ip_address(host)
            return host
        except ValueError:
            pass
        parts = host.split(".")
        if len(parts) >= 4 and cls._is_multi_label_psl(".".join(parts[-3:])):
            return ".".join(parts[-4:])
        if len(parts) >= 3:
            last_two = f"{parts[-2]}.{parts[-1]}"
            if cls._is_multi_label_psl(last_two):
                return ".".join(parts[-3:])
            return ".".join(parts[-2:])
        return host

    def _matches_rule(
        self,
        host: str,
        rule: str,
        is_out_of_scope: bool = False,
        *,
        allow_dns_lookup: bool = True,
    ) -> bool:
        raw_rule = (rule or "").strip().lower()
        if not raw_rule or raw_rule.startswith("/"):
            return False

        rule_net = self._extract_cidr_network(raw_rule)
        host_net = self._extract_cidr_network(host)
        if rule_net is not None:
            if host_net is not None:
                if rule_net.version != host_net.version:
                    return False
                return host_net.subnet_of(rule_net)
            try:
                raw_ip = ipaddress.ip_address(host)
                if is_out_of_scope:
                    eff_ip = self._unwrap_ip(raw_ip)
                    return (raw_ip.version == rule_net.version and raw_ip in rule_net) or (
                        eff_ip.version == rule_net.version and eff_ip in rule_net
                    )
                cand_ip = getattr(raw_ip, "ipv4_mapped", None) or raw_ip
                return cand_ip.version == rule_net.version and cand_ip in rule_net
            except ValueError:
                if is_out_of_scope and allow_dns_lookup:
                    return any(
                        ip_o.version == rule_net.version and ip_o in rule_net
                        for ip_o in self._resolve_host_ips(host)
                    )
                return False

        is_wildcard = raw_rule.startswith("*.") or "://*." in raw_rule or raw_rule.startswith("//*.")
        rule_host = self.extract_host(raw_rule, _allow_wildcard_rule=True)
        if not rule_host:
            return False
        if self._is_multi_label_psl(rule_host):
            if is_out_of_scope:
                return host == rule_host or host.endswith("." + rule_host)
            if is_wildcard:
                return False
            return host == rule_host

        if host_net is not None:
            try:
                ip_rule = self._unwrap_ip(ipaddress.ip_address(rule_host))
                return host_net.num_addresses == 1 and ip_rule.version == host_net.version and ip_rule in host_net
            except ValueError:
                return False

        try:
            raw_rule_ip = ipaddress.ip_address(rule_host)
            eff_rule_ip = self._unwrap_ip(raw_rule_ip)
            try:
                raw_host_ip = ipaddress.ip_address(host)
                if is_out_of_scope:
                    eff_host_ip = self._unwrap_ip(raw_host_ip)
                    return raw_host_ip == raw_rule_ip or eff_host_ip == eff_rule_ip
                cand_rule_ip = getattr(raw_rule_ip, "ipv4_mapped", None) or raw_rule_ip
                cand_host_ip = getattr(raw_host_ip, "ipv4_mapped", None) or raw_host_ip
                return cand_rule_ip == cand_host_ip
            except ValueError:
                if is_out_of_scope and allow_dns_lookup:
                    return any(ip_o in (raw_rule_ip, eff_rule_ip) for ip_o in self._resolve_host_ips(host))
                return False
        except ValueError:
            pass

        if is_out_of_scope or is_wildcard:
            return host == rule_host or host.endswith("." + rule_host)

        apex = self.extract_apex_domain(rule_host)
        if rule_host == apex and not self._is_multi_label_psl(apex):
            return host == rule_host or host.endswith("." + rule_host)
        return host == rule_host

    def _matches_oos_path_rule(self, raw_t: str) -> str:
        u_path = self._extract_normalized_path(raw_t)
        if not u_path:
            return ""
        for out_rule in self.out_of_scope:
            if out_rule.startswith("/"):
                r_p = self._normalize_url_path(out_rule).rstrip("/") or "/"
                if u_path == r_p or (r_p != "/" and u_path.startswith(r_p + "/")):
                    return out_rule
        return ""

    def is_out_of_scope(self, target: str, *, proxy_active: bool = False) -> tuple[bool, str]:
        raw_t = str(target or "").strip()
        hit_path_rule = self._matches_oos_path_rule(raw_t)
        if hit_path_rule:
            return True, f"Out-of-Scope path qoidasiga tushdi: {hit_path_rule}"
        target_net = self._extract_cidr_network(raw_t)
        host = str(target_net) if target_net is not None else self.extract_host(raw_t)
        if not host:
            return False, ""
        for out_rule in self.out_of_scope:
            if self._matches_rule(host, out_rule, is_out_of_scope=True, allow_dns_lookup=(not proxy_active)):
                return True, f"Out-of-Scope qoidasiga tushdi: {out_rule}"
        return False, ""

    def is_in_scope(self, target: str, *, proxy_active: bool = False) -> tuple[bool, str]:
        raw_t = str(target or "").strip()
        hit_path_rule = self._matches_oos_path_rule(raw_t)
        if hit_path_rule:
            return False, f"Out-of-Scope path qoidasiga tushdi: {hit_path_rule}"

        target_net = self._extract_cidr_network(target)
        if target_net is not None:
            host = str(target_net)
        else:
            host = self.extract_host(target)
            if not host:
                return False, "Bo'sh yoki noto'g'ri host"
            try:
                ipaddress.ip_address(host)
            except ValueError:
                if not self._VALID_HOST_RE.match(host):
                    if not (self._SINGLE_LABEL_RE.match(host) and any(self.extract_host(r) == host for r in self.in_scope)):
                        return False, f"Noto'g'ri hostname formati ({host})"

        for cdn in self.CDN_SIGNATURES:
            cdn_l = cdn.lower()
            if (host == cdn_l or host.endswith("." + cdn_l)) and not any(
                self._matches_rule(host, r, is_out_of_scope=False, allow_dns_lookup=False) for r in self.in_scope
            ):
                return False, f"Uchinchi tomon CDN/Analitika domeni ({cdn_l})"

        for out_rule in self.out_of_scope:
            if self._matches_rule(host, out_rule, is_out_of_scope=True, allow_dns_lookup=(not proxy_active)):
                return False, f"Out-of-Scope qoidasiga tushdi: {out_rule}"

        if not self.in_scope:
            return False, "In-Scope ro'yxati kiritilmagan"

        for in_rule in self.in_scope:
            if self._matches_rule(host, in_rule, is_out_of_scope=False):
                if target_net is not None and target_net.num_addresses > 1 and self.out_of_scope:
                    rem_nets = [target_net]
                    for out_rule in self.out_of_scope:
                        raw_or = (out_rule or "").strip().lower()
                        if not raw_or or raw_or.startswith("/"):
                            continue
                        ex_net = self._extract_cidr_network(raw_or)
                        if ex_net is None:
                            or_h = self.extract_host(raw_or, _allow_wildcard_rule=True)
                            if or_h:
                                try:
                                    or_ip = self._unwrap_ip(ipaddress.ip_address(or_h))
                                    ex_net = ipaddress.ip_network(f"{or_ip}/{or_ip.max_prefixlen}", strict=False)
                                except ValueError:
                                    ex_net = None
                        if ex_net is None or ex_net.version != target_net.version:
                            continue
                        nxt_nets = []
                        for rn in rem_nets:
                            if not rn.overlaps(ex_net):
                                nxt_nets.append(rn)
                            elif ex_net.supernet_of(rn):
                                continue
                            else:
                                nxt_nets.extend(rn.address_exclude(ex_net))
                        rem_nets = nxt_nets
                        if not rem_nets:
                            break
                    if not rem_nets:
                        return False, "CIDR tarmog'idagi barcha hostlar Out-of-Scope qoidasiga tushdi"
                return True, f"In-Scope ({in_rule})"

        return False, f"'{host}' In-Scope ro'yxatiga mos kelmadi"

    def serialize_native_lists(self) -> tuple[list[str], list[str]]:
        def _norm_item(raw_item: str, *, is_out: bool) -> str:
            s_it = str(raw_item or "").strip()
            if not s_it:
                return ""
            if is_out and s_it.startswith("/") and not s_it.startswith("//"):
                return s_it
            was_wc = s_it.startswith("*.") or "://*." in s_it or s_it.startswith("//*.")
            if s_it.startswith("*."):
                s_it = s_it[2:]
            info = self.classify_target(s_it)
            if info.get("kind") == "cidr":
                return str(info.get("cidr") or s_it)
            h_val = str(info.get("host") or s_it).lower().strip("[]")
            if not is_out and was_wc and self._is_multi_label_psl(h_val):
                return ""
            return h_val

        in_l = [x for x in (_norm_item(s, is_out=False) for s in (self.in_scope or [])) if x]
        out_l = [x for x in (_norm_item(s, is_out=True) for s in (self.out_of_scope or [])) if x]
        return in_l[:2000], out_l[:2000]

    @staticmethod
    def format_url_host(host: str) -> str:
        h_clean = (host or "").strip()
        if ":" in h_clean and not h_clean.startswith("["):
            return f"[{h_clean}]"
        return h_clean

    @classmethod
    def classify_target(cls, target: str) -> dict[str, object]:
        raw = (target or "").strip()
        scheme = ""
        if "://" in raw:
            scheme = raw.split("://", 1)[0].strip().lower()
        net = cls._extract_cidr_network(raw)
        if net is not None:
            cidr_s = str(net)
            return {
                "kind": "cidr",
                "host": cidr_s,
                "apex": cidr_s,
                "explicit_port": None,
                "scheme": "",
                "is_private": bool(net.is_private or net.is_loopback or net.is_link_local),
                "cidr": cidr_s,
                "num_addresses": int(net.num_addresses),
            }
        host = cls.extract_host(raw, _allow_wildcard_rule=True)
        port = cls.extract_port(raw)
        if not host:
            return {
                "kind": "invalid",
                "host": "",
                "apex": "",
                "explicit_port": None,
                "scheme": scheme,
                "is_private": False,
                "cidr": "",
                "num_addresses": 0,
            }
        try:
            ip_obj = ipaddress.ip_address(host)
            eff_ip = cls._unwrap_ip(ip_obj)
            ip_s = str(ip_obj)
            return {
                "kind": "ip",
                "host": ip_s,
                "apex": ip_s,
                "explicit_port": port,
                "scheme": scheme,
                "is_private": bool(eff_ip.is_private or eff_ip.is_loopback or eff_ip.is_link_local),
                "cidr": "",
                "num_addresses": 1,
            }
        except ValueError:
            pass
        apex = cls.extract_apex_domain(host)
        is_priv_dom = (
            host == "localhost"
            or host.endswith(cls._INTERNAL_TLD_SUFFIXES)
            or ("." not in host and bool(cls._SINGLE_LABEL_RE.match(host)))
        )
        return {
            "kind": "domain",
            "host": host,
            "apex": apex or host,
            "explicit_port": port,
            "scheme": scheme,
            "is_private": is_priv_dom,
            "cidr": "",
            "num_addresses": 1,
        }

    @classmethod
    def expand_cidr_hosts(cls, cidr_or_target: str, max_hosts: int = 1024) -> list[str]:
        net = cls._extract_cidr_network(cidr_or_target)
        if net is None:
            info = cls.classify_target(cidr_or_target)
            return [str(info["host"])] if info["kind"] in ("ip", "domain") and info["host"] else []
        cap = max(1, min(int(max_hosts), 4096))
        if net.num_addresses <= 2:
            return [str(ip) for ip in net][:cap]
        out: list[str] = []
        for idx, ip in enumerate(net.hosts()):
            if idx >= cap:
                break
            out.append(str(ip))
        return out

    def expand_in_scope_targets(self, raw_targets: str | Iterable[str], max_cidr_hosts: int = 1024) -> list[str]:
        rules = self._parse_rules(raw_targets)
        out: list[str] = []
        seen: set[str] = set()
        for item in rules:
            net = self._extract_cidr_network(item)
            if net is not None:
                for ip_s in self.expand_cidr_hosts(str(net), max_hosts=max_cidr_hosts):
                    if ip_s not in seen and self.is_in_scope(ip_s)[0]:
                        seen.add(ip_s)
                        out.append(ip_s)
            else:
                host = self.extract_host(item, _allow_wildcard_rule=True)
                if host and host not in seen and self.is_in_scope(host)[0]:
                    seen.add(host)
                    out.append(host)
        return out

    @classmethod
    def extract_seed_path_query(cls, raw_target: str) -> str:
        from urllib.parse import quote

        cleaned = cls._clean_user_target_token(raw_target)
        if not cleaned or cls._extract_cidr_network(cleaned) is not None:
            return ""
        cand = cleaned
        if cand.startswith("//"):
            cand = "https:" + cand
        elif "://" not in cand:
            if "/" not in cand and "?" not in cand:
                return ""
            cand = "https://" + cand
        try:
            sp = urlsplit(cand)
        except Exception:
            return ""
        if (sp.scheme or "").lower() not in ("http", "https"):
            return ""
        raw_path = sp.path or ""
        raw_query = sp.query or ""
        if (not raw_path or raw_path == "/") and not raw_query:
            return ""
        safe_path = quote(unquote(raw_path or "/"), safe="/:@!$&'()*+,;=-._~")
        if not safe_path.startswith("/"):
            safe_path = "/" + safe_path
        safe_query = quote(unquote(raw_query), safe="/?:@!$&'()*+,;=-._~") if raw_query else ""
        return f"{safe_path}?{safe_query}" if safe_query else safe_path

    @classmethod
    def extract_seed_url(cls, raw_target: str) -> str:
        pq = cls.extract_seed_path_query(raw_target)
        if not pq:
            return ""
        info = cls.classify_target(raw_target)
        kind = str(info.get("kind") or "invalid")
        if kind not in ("domain", "ip"):
            return ""
        host = str(info.get("host") or "")
        if not host:
            return ""
        url_host = cls.format_url_host(host)
        port = info.get("explicit_port")
        raw_sch = str(info.get("scheme") or "").lower()
        sch = raw_sch if raw_sch in ("http", "https") else ("http" if port == 80 else "https")
        default_p = 443 if sch == "https" else 80
        port_part = f":{port}" if (port and int(port) != default_p) else ""
        return f"{sch}://{url_host}{port_part}{pq}"

    @classmethod
    def normalize_project_target(cls, raw_target: str) -> tuple[str, str]:
        info = cls.classify_target(raw_target)
        kind = str(info.get("kind") or "invalid")
        if kind == "invalid":
            return "", ""
        if kind == "cidr":
            cidr_s = str(info.get("cidr") or "")
            return cidr_s, cidr_s
        host = str(info.get("host") or "")
        port = info.get("explicit_port")
        scheme = str(info.get("scheme") or "")
        url_host = cls.format_url_host(host)
        keep_scheme = bool(
            port
            and scheme in ("http", "https")
            and (
                (scheme == "https" and port not in (443, 8443, 9443))
                or (scheme == "http" and port in (443, 8443, 9443))
            )
        )
        if kind == "ip":
            base_p = f"{url_host}:{port}" if port else host
            primary = f"{scheme}://{base_p}" if keep_scheme else base_p
            return primary, host
        apex = str(info.get("apex") or host)
        base_p = f"{host}:{port}" if port else host
        primary = f"{scheme}://{base_p}" if keep_scheme else base_p
        if cls._is_multi_label_psl(apex):
            scope_items = [host]
        else:
            scope_items = [host, apex, f"*.{apex}"] if "." in apex else [host, apex]
        return primary, "\n".join(dict.fromkeys(scope_items))

    @classmethod
    def classify_studio_target_and_lsc(cls, raw_target: str, code_path: str = "") -> tuple[str, str]:
        rt = str(raw_target or "").strip()
        cp = str(code_path or "").strip()
        low = rt.lower()
        if low.startswith((
            "oci://", "oci-registry://", "ssh://", "ldap://", "ldaps://",
            "winrm://", "winrms://", "panos://", "fortios://", "iosxe://", "junos://", "netos://",
        )):
            if low.startswith("oci://"):
                return "oci-audit.local", rt
            if low.startswith("oci-registry://"):
                rest = rt[len("oci-registry://") :].lstrip("/")
                if rest.lower().startswith(("http://", "https://")):
                    pu = urlparse(rest)
                    return (pu.hostname or "oci-registry.local"), rt
                clean_rest = rest.split("?", 1)[0].split("#", 1)[0]
                auth_part = clean_rest.split("/", 1)[0]
                if "@" in auth_part:
                    auth_part = auth_part.rsplit("@", 1)[-1]
                has_slash = "/" in clean_rest
                is_bracket_v6 = auth_part.startswith("[") and "]" in auth_part
                if (not has_slash) or (
                    not is_bracket_v6
                    and "." not in auth_part
                    and ":" not in auth_part
                    and auth_part.lower() != "localhost"
                ):
                    return "registry-1.docker.io", rt
                pu_reg = urlparse(
                    "https://" + (f"[{auth_part}]" if (auth_part.count(":") >= 2 and not auth_part.startswith("[")) else auth_part)
                )
                return (pu_reg.hostname or "oci-registry.local"), rt
            if low.startswith(("panos://", "fortios://", "iosxe://", "junos://", "netos://")):
                rest_n = rt.split("://", 1)[1].strip()
                if rest_n.startswith("/") or os.path.isfile(rest_n):
                    return "netos-audit.local", rt
                if rest_n.lower().startswith(("http://", "https://")):
                    sch_n, tail_n = rest_n.split("://", 1)
                    hp_n, sep_n, pth_n = tail_n.partition("/")
                    ui_n, at_n, ho_n = hp_n.rpartition("@")
                    if ho_n.count(":") >= 2 and not ho_n.startswith("["):
                        rest_n = f"{sch_n}://{ui_n}{at_n}[{ho_n}]{sep_n}{pth_n}"
                    pu_n = urlparse(rest_n)
                    return (pu_n.hostname or "netos-audit.local"), rt
                hp_n, sep_n, pth_n = rest_n.partition("/")
                ui_n, at_n, ho_n = hp_n.rpartition("@")
                if ho_n.count(":") >= 2 and not ho_n.startswith("["):
                    rest_n = f"{ui_n}{at_n}[{ho_n}]{sep_n}{pth_n}"
                pu_n = urlparse("https://" + rest_n)
                return (pu_n.hostname or "netos-audit.local"), rt
            sch_s, tail_s = rt.split("://", 1)
            hp_s, sep_s, pth_s = tail_s.partition("/")
            ui_s, at_s, ho_s = hp_s.rpartition("@")
            norm_s = f"{sch_s}://{ui_s}{at_s}[{ho_s}]{sep_s}{pth_s}" if (ho_s.count(":") >= 2 and not ho_s.startswith("[")) else rt
            pu_s = urlparse(norm_s)
            if low.startswith(("winrm://", "winrms://")):
                fallback_h = "winrm-audit.local"
            elif low.startswith(("ldap://", "ldaps://")):
                fallback_h = "ldap-audit.local"
            else:
                fallback_h = "ssh-audit.local"
            return (pu_s.hostname or fallback_h), rt
        if "@" in rt and not low.startswith(("http://", "https://")):
            host_s = rt.rsplit("@", 1)[-1].split("/", 1)[0].strip()
            if host_s.startswith("[") and "]" in host_s:
                v6_h = host_s[1 : host_s.find("]")].strip()
                return (v6_h or "ssh-audit.local"), rt
            if host_s.count(":") == 1:
                h_only, p_cand = host_s.rsplit(":", 1)
                if p_cand.isdigit():
                    host_s = h_only.strip()
            return (host_s or "ssh-audit.local"), rt
        if not rt and cp:
            return "repo-audit.local", ""
        return rt, ""
