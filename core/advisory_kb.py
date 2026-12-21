"""DEADHAND — Rust-Accelerated Semantic Version, CPE 2.3 & Distro LSC Engine."""
from __future__ import annotations
import json
import re
from pathlib import Path
from typing import Any
from core.native_bridge import (
    fast_compare_distro_versions,
    fast_distro_pkg_comparable,
    fast_rust_consolidate_cpe,
    fast_rust_lookup_cve,
    fast_rust_match_distro_lsc_batch,
    get_rust_lib,
)

_SEMVER_RE = re.compile(
    r"(?i)^(?:\d+:)?v?(\d+)(?:\.(\d+))?(?:\.(\d+))?"
    r"(?:\.(\d+)|p(\d+)|(?!(?:nightly|canary|dev|alpha|beta|milestone|preview|pre|rc)|cr(?![a-z]))([a-z]{1,3})(?![a-z0-9]))?"
    r"(?:[-.~]?(nightly|canary|dev|alpha|beta|milestone|preview|pre|rc|cr)(?:[._-]?(\d+))?(?:[._-][a-z0-9]+)*"
    r"|(?:[-.~]|(?<![a-z]))(a|b|m)(?:[._-]?(\d+))?(?:[._-][a-z0-9]+)*|[.-]?post[._-]?(\d+))?"
)
_NOISE_BRACKETS_RE = re.compile(r"(?i)\[(?:http-title|ssl-cert|http-robots\.txt|http-favicon):[^\]]*\]")
_HTML_TITLE_TAG_RE = re.compile(r"(?is)<title\b[^>]*>.*?</title>")
_RAW_CAT = json.loads((Path(__file__).resolve().parent.parent / "config" / "advisory_catalog.json").read_text(encoding="utf-8"))
_PRODUCT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple((str(p), re.compile(str(pat))) for p, pat in _RAW_CAT["product_patterns"])
_CPE_VENDOR_PRODUCT: dict[str, tuple[str, str]] = {str(k): (str(v[0]), str(v[1])) for k, v in _RAW_CAT["cpe_vendor_product"].items()}
CURATED_CVE_ADVISORIES: tuple[dict[str, Any], ...] = tuple(_RAW_CAT["curated_cve_advisories"])
DISTRO_LSC_ADVISORY_TABLE: tuple[dict[str, Any], ...] = tuple(_RAW_CAT["distro_lsc_advisory_table"])
OFFLINE_DISTRO_LSC_RULES: tuple[dict[str, Any], ...] = DISTRO_LSC_ADVISORY_TABLE

def build_cpe23(product: str, version: str) -> str:
    """Formats a canonical NIST CPE 2.3 string (`cpe:2.3:a:vendor:product:version:...`)."""
    p_key = str(product or "").strip().lower()
    if p_key in _CPE_VENDOR_PRODUCT:
        vendor, p_slug = _CPE_VENDOR_PRODUCT[p_key]
    else:
        fallback_slug = re.sub(r"[^a-z0-9._\-]+", "_", p_key).strip("_") or "unknown"
        vendor, p_slug = fallback_slug, fallback_slug
    clean_v = re.sub(r"[^a-zA-Z0-9._\-]", "", version or "*") or "*"
    return f"cpe:2.3:a:{vendor}:{p_slug}:{clean_v}:*:*:*:*:*:*:*"

_DISTRO_MARKER_RE = re.compile(
    r"(?i)(?:ubuntu|debian|\+deb\d+|\bdeb\d+|\.el(?:7|8|9|10)\b|\.el(?:7|8|9|10)_|\bcentos\b|\bfedora\b|\bredhat\b|\bred\s+hat\b|\brocky\b|\balmalinux\b|\balpine\b|\bwolfi\b|\bchainguard\b|\bsuse\b|\bopensuse\b|\bamzn\d*|\.amzn\d*)"
)
_UBUNTU_2404_SSH_RE = re.compile(r"(?i)9\.6p1\s+ubuntu-\d+ubuntu13\.(\d+)")
_UBUNTU_2204_SSH_RE = re.compile(r"(?i)8\.9p1\s+ubuntu-\d+ubuntu0\.(\d+)")
_DEBIAN_12_SSH_RE = re.compile(r"(?i)9\.2p1[^\n]*deb12u(\d+)")


def is_openssh_cve_2024_6387_backported(raw_text: str) -> bool:
    """Checks exact Canonical Ubuntu / Debian security revision numbers for CVE-2024-6387."""
    m24 = _UBUNTU_2404_SSH_RE.search(raw_text)
    if m24 and int(m24.group(1)) >= 3:
        return True
    m22 = _UBUNTU_2204_SSH_RE.search(raw_text)
    if m22 and int(m22.group(1)) >= 10:
        return True
    md12 = _DEBIAN_12_SSH_RE.search(raw_text)
    if md12 and int(md12.group(1)) >= 3:
        return True
    return False


def parse_semver(version_str: str) -> tuple[int, int, int, int, int] | None:
    """Converts version strings (`2.4.49`, `8.9p1`, `1.0.2za`, `2.4.50-rc1`) into a 5-int tuple."""
    s = (version_str or "").strip()
    m = _SEMVER_RE.match(s)
    if not m:
        return None
    major = int(m.group(1) or 0)
    minor = int(m.group(2) or 0)
    patch = int(m.group(3) or 0)
    if m.group(4):
        sub = int(m.group(4))
    elif m.group(5):
        sub = int(m.group(5))
    elif m.group(6):
        sub = 0
        for ch in m.group(6).lower():
            sub = sub * 26 + (ord(ch) - ord("a") + 1)
    else:
        sub = 0
    if m.group(7):
        tag_l = m.group(7).lower()
        tag_base = {
            "nightly": -450, "canary": -450, "dev": -400,
            "alpha": -300, "beta": -200, "milestone": -150,
            "preview": -150, "pre": -150, "rc": -100, "cr": -100,
        }.get(tag_l, -100)
        tag_num = int(m.group(8)) if m.group(8) else 0
        pre = tag_base + min(tag_num, 89)
    elif m.group(9):
        tag_l = m.group(9).lower()
        tag_base = {"a": -300, "b": -200, "m": -150}.get(tag_l, -200)
        tag_num = int(m.group(10)) if m.group(10) else 0
        pre = tag_base + min(tag_num, 89)
    elif m.group(11):
        if sub == 0:
            sub = int(m.group(11)) or 1
        pre = 0
    else:
        pre = 0
    return (major, minor, patch, sub, pre)


def version_in_range(ver_str: str, min_inclusive: str, max_exclusive: str) -> bool:
    """Returns True if `min_inclusive <= ver_str < max_exclusive`."""
    cur_t = parse_semver(ver_str)
    min_t = parse_semver(min_inclusive)
    max_t = parse_semver(max_exclusive)
    if cur_t is None or min_t is None or max_t is None:
        return False
    return min_t <= cur_t < max_t


def sanitize_banner_text(raw_text: str) -> str:
    """Strips untrusted HTML `<title>` and SSL CN NSE bracket blocks so page titles never trigger CVEs."""
    if not raw_text:
        return ""
    no_title = _HTML_TITLE_TAG_RE.sub(" ", raw_text)
    return _NOISE_BRACKETS_RE.sub(" ", no_title).strip()


def _extract_with_local_context(raw_text: str) -> list[tuple[str, str, str]]:
    """Extracts `(product, version, local_context_window)` isolated per product, merging context for identical `(prod, ver)` across segments."""
    text = sanitize_banner_text(raw_text)
    if not text:
        return []
    found: list[tuple[str, str, str]] = []
    idx_map: dict[tuple[str, str], int] = {}
    for seg in re.split(r"[\r\n|;]+", text):
        seg_s = seg.strip()
        if not seg_s:
            continue
        has_mariadb = "mariadb" in seg_s.lower()
        for prod, pat in _PRODUCT_PATTERNS:
            if prod == "mysql" and has_mariadb:
                continue
            for m in pat.finditer(seg_s):
                if m.start() > 0 and seg_s[m.start() - 1] in ("-", "_") and not seg_s[: m.start()].lower().endswith("ssh-2.0-"):
                    continue
                raw_v = m.group(1)
                ver = raw_v.split(":", 1)[1] if ":" in raw_v and raw_v.split(":", 1)[0].isdigit() else raw_v
                pair = (prod, ver)
                win = seg_s[max(0, m.start() - 24) : min(len(seg_s), m.end() + 56)]
                if pair not in idx_map:
                    idx_map[pair] = len(found)
                    found.append((prod, ver, win))
                else:
                    p0, v0, prev_win = found[idx_map[pair]]
                    if win and win not in prev_win:
                        found[idx_map[pair]] = (p0, v0, f"{prev_win} {win}")
    return found


def extract_product_versions(raw_text: str) -> list[tuple[str, str]]:
    """Extracts `(product, version)` pairs from HTTP headers, tech stacks, or port banners."""
    return [(p, v) for p, v, _ in _extract_with_local_context(raw_text)]


def extract_cpe_inventory(raw_text: str) -> list[str]:
    """Returns canonical NIST CPE 2.3 identifiers for all versioned products in `raw_text`."""
    cpes = [build_cpe23(p, v) for p, v, _ in _extract_with_local_context(raw_text)]
    for rs_item in fast_rust_consolidate_cpe(sanitize_banner_text(raw_text)):
        cpe_s = str(rs_item.get("cpe23") or "")
        if cpe_s:
            cpes.append(cpe_s)
    return list(dict.fromkeys(cpes))


_LINUX_ONLY_PRODUCTS = frozenset({"exim", "dovecot", "vsftpd", "proftpd"})
_WINDOWS_ONLY_PRODUCTS = frozenset({"iis"})


def _infer_os_family_from_hint(hint: str) -> str:
    low = (hint or "").lower()
    if not low:
        return ""
    if any(k in low for k in ("windows", "microsoft-iis", "win32", "win64", "asp.net")):
        if not any(lx in low for lx in ("ubuntu", "debian", "rhel", "centos", "alpine", "linux")):
            return "windows"
    if any(lx in low for lx in ("ubuntu", "debian", "rhel", "centos", "rocky", "almalinux", "alpine", "linux", "freebsd")):
        return "linux"
    return ""


def match_version_advisories(raw_text: str, host_os_hint: str = "") -> list[dict[str, Any]]:
    """
    Matches `(product, version)` pairs extracted from `raw_text` against `CURATED_CVE_ADVISORIES`.
    Evaluates OS distro backport markers strictly within each product's local segment/window,
    applies GVMD-style OS-family Boolean AND gating when `host_os_hint` is known,
    and attaches canonical NIST `cpe23` identifiers.
    """
    extracted = _extract_with_local_context(raw_text)
    if not extracted:
        return []

    os_family = _infer_os_family_from_hint(host_os_hint)
    by_product: dict[str, list[tuple[str, str, dict[str, Any], bool]]] = {}
    try:
        from core.threat_intel_pack import query_offline_cpe_advisories
    except Exception:
        query_offline_cpe_advisories = None

    for prod, ver, local_win in extracted:
        if os_family == "linux" and prod in _WINDOWS_ONLY_PRODUCTS:
            continue
        if os_family == "windows" and prod in _LINUX_ONLY_PRODUCTS:
            continue
        minor_only_srv = prod in ("apache", "nginx") and ver.count(".") < 2
        ssh_bp = is_openssh_cve_2024_6387_backported(local_win)
        for adv in CURATED_CVE_ADVISORIES:
            if adv["product"] != prod:
                continue
            if minor_only_srv and not str(adv.get("cve") or "").startswith("EOL-"):
                continue
            req_os = str(adv.get("os_family") or "").lower()
            if req_os and os_family and req_os != os_family:
                continue
            if prod == "openssh" and adv["cve"] == "CVE-2024-6387" and ssh_bp:
                continue
            if version_in_range(ver, adv["min"], adv["max"]):
                by_product.setdefault(prod, []).append((ver, local_win, adv, True))
        if query_offline_cpe_advisories is not None and not minor_only_srv:
            vend_s, _ = _CPE_VENDOR_PRODUCT.get(prod, (prod, prod))
            for db_adv in query_offline_cpe_advisories(vend_s, prod, ver, banner_context=local_win, max_results=5):
                by_product.setdefault(prod, []).append((ver, local_win, db_adv, False))

    matches: list[dict[str, Any]] = []
    for prod, ver_adv_list in by_product.items():
        best_ver, best_win, best_adv, _ = max(ver_adv_list, key=lambda x: (float(x[2]["cvss"]), 1 if x[3] else 0))
        best = dict(best_adv)
        all_cves: list[str] = []
        covered_tokens: set[str] = set()
        same_ver_items = sorted(
            [it for it in ver_adv_list if it[0] == best_ver],
            key=lambda x: (1 if x[3] else 0, float(x[2]["cvss"])),
            reverse=True,
        )
        for _, _, a, _ in same_ver_items:
            raw_c = str(a.get("cve") or "").strip()
            toks = [t.strip().upper() for t in re.split(r"[/,]+", raw_c) if t.strip()]
            if not toks or all(t in covered_tokens for t in toks):
                continue
            if len(all_cves) < 5:
                all_cves.append(raw_c)
                covered_tokens.update(toks)
        best["cve"] = ", ".join(all_cves)
        best["detected_version"] = best_ver
        best["cpe23"] = build_cpe23(prod, best_ver)
        for cid in list(covered_tokens):
            rs_meta = fast_rust_lookup_cve(cid)
            if rs_meta and rs_meta.get("is_kev"):
                best["is_kev"] = True
                break
            try:
                from core.threat_intel_pack import lookup_cve_offline
                db_meta = lookup_cve_offline(cid)
                if db_meta and db_meta.get("is_kev"):
                    best["is_kev"] = True
                    break
            except Exception:
                pass

        local_distro = bool(_DISTRO_MARKER_RE.search(best_win))
        ssh_bp_best = is_openssh_cve_2024_6387_backported(best_win)
        exact_unpatched_ssh = bool(
            prod == "openssh"
            and not ssh_bp_best
            and (_UBUNTU_2404_SSH_RE.search(best_win) or _UBUNTU_2204_SSH_RE.search(best_win) or _DEBIAN_12_SSH_RE.search(best_win))
        )
        is_pure_eol = bool(covered_tokens) and all(c.startswith("EOL-") for c in covered_tokens)
        best["distro_backport_likely"] = bool(
            local_distro
            and not is_pure_eol
            and not exact_unpatched_ssh
            and prod in (
                "apache", "nginx", "openssh", "php", "openssl", "postfix", "exim",
                "postgresql", "mariadb", "mysql", "redis", "memcached", "proftpd", "vsftpd", "dovecot",
                "bind", "squid", "varnish", "haproxy", "lighttpd", "tomcat", "roundcube", "zabbix",
            )
            and "2.4.49" not in best_ver
            and "2.4.50" not in best_ver
            and "2.3.4" not in best_ver
        )
        matches.append(best)
    return matches


def _char_order_deb(ch: str | None) -> int:
    if ch == "~":
        return -2
    if ch is None:
        return -1
    if ch.isalpha():
        return ord(ch)
    return ord(ch) + 256


def _cmp_deb_rpm_part(part_a: str, part_b: str) -> int:
    """Compares upstream or revision strings using Debian Policy 5.6.12 / RPM lexical+numeric rules."""
    i, j = 0, 0
    la, lb = len(part_a), len(part_b)
    while i < la or j < lb:
        while (i < la and not part_a[i].isdigit()) or (j < lb and not part_b[j].isdigit()):
            ca = part_a[i] if (i < la and not part_a[i].isdigit()) else None
            cb = part_b[j] if (j < lb and not part_b[j].isdigit()) else None
            oa, ob = _char_order_deb(ca), _char_order_deb(cb)
            if oa != ob:
                return -1 if oa < ob else 1
            if ca is not None:
                i += 1
            if cb is not None:
                j += 1
        sa = i
        while i < la and part_a[i].isdigit():
            i += 1
        sb = j
        while j < lb and part_b[j].isdigit():
            j += 1
        va = int(part_a[sa:i]) if sa < i else 0
        vb = int(part_b[sb:j]) if sb < j else 0
        if va != vb:
            return -1 if va < vb else 1
    return 0


def parse_distro_version(ver_str: str) -> tuple[int, str, str]:
    """Splits `[epoch:]upstream_version[-distro_revision]` into `(epoch, upstream, revision)`."""
    s = (ver_str or "").strip()
    epoch = 0
    if ":" in s:
        ep_part, rest = s.split(":", 1)
        if ep_part.isdigit():
            epoch = int(ep_part)
            s = rest
    if "-" in s:
        upstream, revision = s.rsplit("-", 1)
    else:
        upstream, revision = s, ""
    return epoch, upstream, revision


def compare_distro_versions(v1: str, v2: str) -> int:
    """Returns `-1` if `v1 < v2`, `0` if `v1 == v2`, and `1` if `v1 > v2` (Rust FFI accelerated)."""
    rs_cmp = fast_compare_distro_versions(v1, v2)
    if rs_cmp is not None:
        return rs_cmp
    ep1, up1, rev1 = parse_distro_version(v1)
    ep2, up2, rev2 = parse_distro_version(v2)
    if ep1 != ep2:
        return -1 if ep1 < ep2 else 1
    c_up = _cmp_deb_rpm_part(up1, up2)
    if c_up != 0:
        return c_up
    return _cmp_deb_rpm_part(rev1, rev2)


_UBUNTU_CODENAME_TO_VER: dict[str, str] = {
    "bionic": "18.04",
    "focal": "20.04",
    "groovy": "20.10",
    "hirsute": "21.04",
    "impish": "21.10",
    "jammy": "22.04",
    "kinetic": "22.10",
    "lunar": "23.04",
    "mantic": "23.10",
    "noble": "24.04",
    "oracular": "24.10",
}
_DEBIAN_CODENAME_TO_VER: dict[str, str] = {
    "stretch": "9",
    "buster": "10",
    "bullseye": "11",
    "bookworm": "12",
    "trixie": "13",
    "forky": "14",
    "duke": "15",
}


def detect_distro_family(os_release_text: str) -> str:
    raw = os_release_text or ""
    kv: dict[str, str] = {}
    for ln in raw.splitlines():
        s = ln.strip()
        if "=" in s and not s.startswith("#"):
            k, v = s.split("=", 1)
            kv[k.strip().upper()] = v.strip().strip('"').strip("'").lower()
    if "ID" in kv:
        os_id = kv.get("ID", "")
        ver_id = kv.get("VERSION_ID", "") or kv.get("PRETTY_NAME", "")
        codename = kv.get("VERSION_CODENAME", "")
        if os_id == "ubuntu":
            if codename in _UBUNTU_CODENAME_TO_VER:
                return f"ubuntu:{_UBUNTU_CODENAME_TO_VER[codename]}"
            m_ub = re.search(r"\b(18\.04|20\.04|20\.10|21\.04|21\.10|22\.04|22\.10|23\.04|23\.10|24\.04|24\.10)\b", ver_id)
            if m_ub:
                return f"ubuntu:{m_ub.group(1)}"
            for cn, uv in _UBUNTU_CODENAME_TO_VER.items():
                if cn in ver_id:
                    return f"ubuntu:{uv}"
            return ""
        if os_id == "debian":
            if codename in _DEBIAN_CODENAME_TO_VER:
                return f"debian:{_DEBIAN_CODENAME_TO_VER[codename]}"
            for dv in ("15", "14", "13", "12", "11", "10", "9"):
                if ver_id == dv or ver_id.startswith(f"{dv}.") or f" {dv}" in ver_id:
                    return f"debian:{dv}"
            return ""
        if os_id in ("rhel", "rocky", "almalinux", "centos", "ol"):
            for rv in ("10", "9", "8"):
                if ver_id == rv or ver_id.startswith(f"{rv}.") or re.search(rf"\b{rv}(?:\.\d+|\b)", ver_id):
                    return f"rhel:{rv}"
            return ""
        if os_id in ("sles", "suse", "opensuse", "opensuse-leap"):
            for sv in ("16", "15", "12"):
                if ver_id == sv or ver_id.startswith(f"{sv}.") or re.search(rf"\b{sv}(?:\.\d+|\b)", ver_id):
                    return f"suse:{sv}"
            return "suse:15"
        if os_id in ("amzn", "amazon", "amazonlinux"):
            if "2023" in ver_id:
                return "amazon:2023"
            if ver_id == "2" or ver_id.startswith("2."):
                return "amazon:2"
            return "amazon:2023"
        if os_id == "freebsd":
            for fv in ("15", "14", "13", "12"):
                if ver_id == fv or ver_id.startswith(f"{fv}."):
                    return f"freebsd:{fv}"
            return "freebsd"
        if os_id in ("macos", "darwin"):
            for mv in ("15", "14", "13", "12"):
                if ver_id == mv or ver_id.startswith(f"{mv}."):
                    return f"macos:{mv}"
            return "macos"
        if os_id == "alpine":
            m_alp = re.match(r"^v?(\d+\.\d+)", ver_id)
            if m_alp:
                return f"alpine:v{m_alp.group(1)}"
            return ""
        if os_id in ("wolfi", "chainguard", "bitnami"):
            return os_id
        return ""
    low = raw.lower()
    if "wolfi" in low:
        return "wolfi"
    if "chainguard" in low:
        return "chainguard"
    if "bitnami" in low:
        return "bitnami"
    m_alp_raw = re.search(r"\balpine(?:\s+linux)?\s+v?(\d+\.\d+)", low)
    if m_alp_raw:
        return f"alpine:v{m_alp_raw.group(1)}"
    if "ubuntu" in low:
        for cn, uv in _UBUNTU_CODENAME_TO_VER.items():
            if re.search(rf"(?:\b{re.escape(uv)}\b|~{re.escape(uv)}|\b{cn}\b)", low):
                return f"ubuntu:{uv}"
        return ""
    for cn, dv in _DEBIAN_CODENAME_TO_VER.items():
        if ("debian" in low or f"deb{dv}" in low or cn in low) and re.search(
            rf"(?:\bdebian\s+gnu/linux\s+{dv}\b|\b{cn}\b|deb{dv}(?:u\d+|\b))", low
        ):
            return f"debian:{dv}"
    for rv in ("10", "9", "8"):
        if re.search(
            rf"\b(?:red\s+hat(?:\s+enterprise\s+linux)?|rhel|rocky(?:\s+linux)?|alma(?:\s*linux)?|centos(?:\s+stream)?|oracle\s+linux)\s+{rv}(?:\.\d+|\b)",
            low,
        ) or re.search(rf"(?:\bel{rv}(?:_\d+|\b)|\.el{rv})", low):
            return f"rhel:{rv}"
    if "suse" in low or "sles" in low:
        return "suse:12" if "12" in low and "15" not in low else "suse:15"
    if "amazon linux" in low or "amzn2023" in low:
        return "amazon:2" if ("amazon linux 2" in low and "2023" not in low) else "amazon:2023"
    if "freebsd" in low:
        for fv in ("15", "14", "13"):
            if re.search(rf"\bfreebsd\s+{fv}(?:\.\d+|\b)", low):
                return f"freebsd:{fv}"
        return "freebsd"
    if "macos" in low or "mac os x" in low:
        for mv in ("15", "14", "13"):
            if re.search(rf"\bmacos\s+{mv}(?:\.\d+|\b)", low):
                return f"macos:{mv}"
        return "macos"
    return ""


def evaluate_distro_lsc_inventory(
    os_release_text: str,
    pkg_inventory_text: str,
    include_intel_db: bool = False,
    db_path: Path | None = None,
) -> tuple[list[dict[str, Any]], set[str]]:
    """
    Table-driven + `deadhand_intel.db` Distro Local Security Check (LSC) evaluator.
    Compares installed `dpkg`/`rpm`/`apk` package revisions against distro security advisories.
    """
    distro_id = detect_distro_family(os_release_text)
    if not distro_id:
        return [], set()

    from core.threat_intel_pack import (
        _DISTRO_BIN_TO_SRC,
        normalize_dpkg_source_header,
        query_offline_distro_advisories,
    )

    pkgs: dict[str, str] = {}
    pkg_src_meta: dict[str, tuple[str, str]] = {}
    raw_txt = pkg_inventory_text or ""
    if "Package:" in raw_txt and "Version:" in raw_txt:
        cur_p, cur_v, cur_s, cur_st = "", "", "", ""

        def _flush_stanza() -> None:
            if not cur_p or not cur_v:
                return
            st_l = cur_st.lower()
            if st_l and ("not-installed" in st_l or st_l.startswith(("deinstall", "purge"))):
                return
            if st_l and "installed" not in st_l:
                return
            pn = cur_p.split(":", 1)[0].strip().lower()
            pkgs[pn] = cur_v.strip()
            if cur_s:
                pkg_src_meta[pn] = normalize_dpkg_source_header(pn, cur_v.strip(), cur_s)

        for raw_ln in raw_txt.splitlines():
            if not raw_ln.strip():
                _flush_stanza()
                cur_p = cur_v = cur_s = cur_st = ""
                continue
            if raw_ln.startswith("Package:"):
                cur_p = raw_ln[8:].strip()
            elif raw_ln.startswith("Version:"):
                cur_v = raw_ln[8:].strip()
            elif raw_ln.startswith("Source:"):
                cur_s = raw_ln[7:].strip()
            elif raw_ln.startswith("Status:"):
                cur_st = raw_ln[7:].strip()
        _flush_stanza()
    else:
        for raw_ln in raw_txt.splitlines():
            parts = raw_ln.strip().split()
            if len(parts) >= 2:
                p_name = parts[0].split(":", 1)[0].strip().lower()
                p_ver = parts[1].strip()
                pkgs[p_name] = p_ver
                if len(parts) >= 3:
                    src_tail = " ".join(parts[2:])
                    if len(parts) == 4 and not parts[3].startswith("("):
                        s_p = parts[2].split(":", 1)[0].strip().lower()
                        s_v = parts[3].strip()
                        if s_p:
                            pkg_src_meta[p_name] = (s_p, s_v or p_ver)
                    else:
                        pkg_src_meta[p_name] = normalize_dpkg_source_header(p_name, p_ver, src_tail)
    if not pkgs:
        return [], set()

    src_to_bin: dict[str, tuple[str, str]] = {}
    for b_pkg, (s_pkg, s_ver) in pkg_src_meta.items():
        if s_pkg and s_pkg not in pkgs and s_pkg not in src_to_bin:
            src_to_bin[s_pkg] = (b_pkg, s_ver or pkgs[b_pkg])
    for b_pkg, b_ver in pkgs.items():
        s_alias = _DISTRO_BIN_TO_SRC.get(b_pkg)
        if s_alias and s_alias not in pkgs and s_alias not in src_to_bin:
            src_to_bin[s_alias] = (b_pkg, b_ver)

    findings: list[dict[str, Any]] = []
    covered_products: set[str] = set()
    flagged_pkgs: set[str] = set()
    for row in DISTRO_LSC_ADVISORY_TABLE:
        if row["distro"] != distro_id:
            continue
        r_pkg = str(row["pkg"])
        matched_pkg = r_pkg
        inst_ver = pkgs.get(r_pkg)
        if not inst_ver and r_pkg in src_to_bin:
            matched_pkg, inst_ver = src_to_bin[r_pkg]
        if not inst_ver:
            continue
        covered_products.add(str(row["product"]))
        has_rs = get_rust_lib() is not None
        rs_hits = fast_rust_match_distro_lsc_batch(
            [{"pkg": matched_pkg, "installed": inst_ver, "candidates": [{"cve": str(row["cve"]), "min_ver": "*", "fixed_ver": str(row["fixed"]), "cvss": float(row["cvss"]), "cwe": str(row["cwe"])}]}]
        ) if has_rs else None
        is_vuln = bool(rs_hits) if (has_rs and rs_hits is not None) else (
            fast_distro_pkg_comparable(inst_ver, str(row["fixed"])) and compare_distro_versions(inst_ver, str(row["fixed"])) < 0
        )
        if is_vuln:
            item = dict(row)
            item["pkg"] = matched_pkg
            item["installed_version"] = inst_ver
            item["owasp"] = "A06:2021 - Vulnerable and Outdated Components"
            item["cpe23"] = build_cpe23(str(row["product"]), parse_distro_version(inst_ver)[1])
            item["qod"] = 97
            item["qod_score"] = 97
            item["confidence"] = "Confirmed-LSC (QoD: 97%)"
            item["distro_backport_likely"] = False
            findings.append(item)
            flagged_pkgs.add(matched_pkg)
            flagged_pkgs.add(r_pkg)

    if include_intel_db:
        for b_pkg in pkgs:
            exp_src = pkg_src_meta.get(b_pkg, ("", ""))[0]
            canon_src = (exp_src or _DISTRO_BIN_TO_SRC.get(b_pkg, b_pkg)).replace("-server", "")
            covered_products.add(canon_src)
            if canon_src in ("apache2", "httpd"):
                covered_products.add("apache")
        rem_items: list[tuple[str, str, str, str]] = []
        for k, v in pkgs.items():
            if k in flagged_pkgs:
                continue
            sp, sv = pkg_src_meta.get(k, ("", ""))
            if sp and sp in flagged_pkgs:
                continue
            rem_items.append((k, v, sp, sv))
        if rem_items:
            for db_hit in query_offline_distro_advisories(distro_id, rem_items, db_path=db_path):
                covered_products.add(str(db_hit["product"]))
                findings.append(db_hit)

    return findings, covered_products


def evaluate_distro_package_advisory(
    os_release_text: str,
    pkg_inventory_text: str,
    include_intel_db: bool = False,
) -> list[dict[str, Any]]:
    """Convenience wrapper returning confirmed distro LSC advisories."""
    hits, _ = evaluate_distro_lsc_inventory(os_release_text, pkg_inventory_text, include_intel_db=include_intel_db)
    return hits
