from collections.abc import Iterable
import ipaddress
import os
import re
import socket
from urllib.parse import urlparse
from urllib3.util import parse_url as urllib3_parse_url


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
                    ip_o = ipaddress.ip_address(addr_s)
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

    @classmethod
    def extract_port(cls, target: str) -> int | None:
        raw = (target or "").strip()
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
        raw = (target or "").strip().lower()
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
        raw = (target or "").strip().lower()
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
            try:
                u3 = urllib3_parse_url(raw)
            except Exception:
                return ""
            if u3.auth:
                return ""
            h_std = (parsed.hostname or "").strip().lower()
            h_u3 = (u3.host or "").strip("[]").strip().lower()
            if "%" in h_std:
                h_std = h_std.split("%", 1)[0]
            if "%" in h_u3:
                h_u3 = h_u3.split("%", 1)[0]
            h_std = h_std.strip(".")
            h_u3 = h_u3.strip(".")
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
            if "%" in host:
                host = host.split("%", 1)[0]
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

    def _matches_rule(self, host: str, rule: str, is_out_of_scope: bool = False) -> bool:
        raw_rule = (rule or "").strip().lower()
        if not raw_rule:
            return False

        rule_net = self._extract_cidr_network(raw_rule)
        host_net = self._extract_cidr_network(host)
        if rule_net is not None:
            if host_net is not None:
                if rule_net.version != host_net.version:
                    return False
                return host_net.subnet_of(rule_net)
            try:
                ip_obj = ipaddress.ip_address(host)
                return ip_obj in rule_net
            except ValueError:
                if is_out_of_scope:
                    return any(ip_o.version == rule_net.version and ip_o in rule_net for ip_o in self._resolve_host_ips(host))
                return False

        is_wildcard = raw_rule.startswith("*.") or "://*." in raw_rule or raw_rule.startswith("//*.")
        rule_host = self.extract_host(raw_rule, _allow_wildcard_rule=True)
        if not rule_host or self._is_multi_label_psl(rule_host):
            return False

        if host_net is not None:
            try:
                ip_rule = ipaddress.ip_address(rule_host)
                return host_net.num_addresses == 1 and ip_rule in host_net
            except ValueError:
                return False

        try:
            ip_rule = ipaddress.ip_address(rule_host)
            ip_host = ipaddress.ip_address(host)
            return ip_rule == ip_host
        except ValueError:
            pass

        if is_out_of_scope or is_wildcard:
            return host == rule_host or host.endswith("." + rule_host)

        apex = self.extract_apex_domain(rule_host)
        if rule_host == apex and not self._is_multi_label_psl(apex):
            return host == rule_host or host.endswith("." + rule_host)
        return host == rule_host

    def is_in_scope(self, target: str) -> tuple[bool, str]:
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
            if (host == cdn_l or host.endswith("." + cdn_l)) and not any(cdn_l in r for r in self.in_scope):
                return False, f"Uchinchi tomon CDN/Analitika domeni ({cdn_l})"

        for out_rule in self.out_of_scope:
            if self._matches_rule(host, out_rule, is_out_of_scope=True):
                return False, f"Out-of-Scope qoidasiga tushdi: {out_rule}"

        if not self.in_scope:
            return False, "In-Scope ro'yxati kiritilmagan"

        for in_rule in self.in_scope:
            if self._matches_rule(host, in_rule, is_out_of_scope=False):
                if target_net is not None and target_net.num_addresses > 1 and self.out_of_scope:
                    rem = [
                        ip_s for ip_s in self.expand_cidr_hosts(str(target_net), max_hosts=256)
                        if self.is_in_scope(ip_s)[0]
                    ]
                    if not rem:
                        return False, "CIDR tarmog'idagi barcha hostlar Out-of-Scope qoidasiga tushdi"
                return True, f"In-Scope ({in_rule})"

        return False, f"'{host}' In-Scope ro'yxatiga mos kelmadi"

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
            ip_s = str(ip_obj)
            return {
                "kind": "ip",
                "host": ip_s,
                "apex": ip_s,
                "explicit_port": port,
                "scheme": scheme,
                "is_private": bool(ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local),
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
                if rest.startswith(("http://", "https://")):
                    pu = urlparse(rest)
                    return (pu.hostname or "oci-registry.local"), rt
                host_part = rest.split("/", 1)[0]
                return (host_part or "oci-registry.local"), rt
            if low.startswith(("panos://", "fortios://", "iosxe://", "junos://", "netos://")):
                rest_n = rt.split("://", 1)[1].strip()
                if rest_n.startswith("/") or os.path.isfile(rest_n):
                    return "netos-audit.local", rt
                if rest_n.lower().startswith(("http://", "https://")):
                    pu_n = urlparse(rest_n)
                    return (pu_n.hostname or "netos-audit.local"), rt
                pu_n = urlparse("https://" + rest_n)
                return (pu_n.hostname or "netos-audit.local"), rt
            pu_s = urlparse(rt)
            if low.startswith(("winrm://", "winrms://")):
                fallback_h = "winrm-audit.local"
            elif low.startswith(("ldap://", "ldaps://")):
                fallback_h = "ldap-audit.local"
            else:
                fallback_h = "ssh-audit.local"
            return (pu_s.hostname or fallback_h), rt
        if "@" in rt and not low.startswith(("http://", "https://")):
            host_s = rt.rsplit("@", 1)[-1].split("/", 1)[0]
            return (host_s or "ssh-audit.local"), rt
        if not rt and cp:
            return "repo-audit.local", ""
        return rt, ""
