"""DEADHAND Software Composition Analysis (SCA) & Offline/OSV Advisory Engine."""
from __future__ import annotations

import json
import os
import re
import threading
from pathlib import Path
from typing import Any

from core.advisory_kb import version_in_range
from core.models import resolve_writable_runtime_dir, walk_safe_repo_files
from core.native_bridge import (
    fast_go_catalog_artifacts_sca,
    fast_go_http_exchange,
    fast_rust_lookup_cve,
    fast_rust_parse_lockfiles,
    fast_rust_sast_polyglot,
    fast_rust_verify_sca_reachability,
)
from core.threat_intel_pack import (
    compare_sca_semver_bounds_py,
    decode_sca_npm_pkg_name_py,
    expand_sca_package_candidates_py,
    normalize_sca_ecosystem_name_py,
    query_offline_sca_advisories,
)

ROOT_DIR = Path(__file__).resolve().parent.parent
RUNTIME_DIR = resolve_writable_runtime_dir(ROOT_DIR)
OSV_CACHE_PATH = RUNTIME_DIR / "workspaces" / "osv_advisory_cache.json"
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"

OFFLINE_SCA_RULES: tuple[dict[str, Any], ...] = tuple(json.loads((ROOT_DIR / "config" / "sca_catalog.json").read_text(encoding="utf-8"))["offline_sca_rules"])


SUPPORTED_MANIFEST_NAMES = {
    "package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
    "composer.json", "composer.lock",
    "requirements.txt", "pipfile.lock", "poetry.lock", "uv.lock", "pyproject.toml",
    "go.mod", "cargo.lock", "gemfile.lock", "pom.xml",
    "build.gradle", "build.gradle.kts", "packages.lock.json",
    "packages.props", "directory.packages.props",
    "pubspec.lock", "mix.lock", "package.resolved",
    "environment.yml", "environment.yaml", "build.sbt",
    ".npmrc", "pip.conf",
}

CISA_KEV_CVES: frozenset[str] = frozenset({
    "CVE-2021-44228", "CVE-2022-22965", "CVE-2023-44487", "CVE-2021-44906",
    "CVE-2022-25845", "CVE-2022-42889", "CVE-2023-37466", "CVE-2023-48022",
    "CVE-2024-1597", "CVE-2024-27198", "CVE-2024-3400",
})


def audit_supply_chain_manifest_risks(filename: str, content: str) -> list[tuple[str, str, float, str, str]]:
    """Supply-Chain Risk Auditor (`CWE-506/427/1104`) delegated to Rust FFI."""
    rep = fast_rust_parse_lockfiles(filename or "", content or "")
    risks = rep.get("risks") if isinstance(rep, dict) else None
    if not isinstance(risks, list):
        return []
    return [
        (
            str(it.get("title") or ""),
            str(it.get("severity") or "Medium"),
            float(it.get("cvss") or 6.5),
            str(it.get("cwe") or "CWE-1104"),
            str(it.get("remediation") or ""),
        )
        for it in risks
        if isinstance(it, dict) and it.get("title")
    ]


def build_purl(eco: str, pkg: str, ver: str) -> str:
    """Builds standardized Package URL (purl)."""
    canon_eco = normalize_sca_ecosystem_name_py(eco)
    eco_map = {
        "npm": "npm", "PyPI": "pypi", "Packagist": "composer",
        "Go": "golang", "Maven": "maven", "RubyGems": "gem",
        "crates.io": "cargo", "NuGet": "nuget", "Pub": "pub", "Hex": "hex",
        "SwiftPM": "swift", "Conda": "conda",
    }
    p_type = eco_map.get(canon_eco, canon_eco.lower())
    clean_p = pkg.strip()
    if p_type == "maven" and ":" in clean_p:
        clean_p = clean_p.replace(":", "/", 1)
    elif p_type == "npm":
        clean_p = decode_sca_npm_pkg_name_py(clean_p)
        if clean_p.startswith("@"):
            clean_p = "%40" + clean_p[1:]
    return f"pkg:{p_type}/{clean_p}@{ver}"



def parse_manifest_dependencies(filename: str, content: str) -> list[tuple[str, str, str]]:
    """Extracts `(ecosystem, package_name, clean_version)` tuples across 20 manifest & lockfile formats via Rust FFI."""
    rep = fast_rust_parse_lockfiles(filename or "", content or "")
    deps = rep.get("dependencies") if isinstance(rep, dict) else None
    if not isinstance(deps, list):
        return []
    return [
        (str(d["ecosystem"]), str(d["name"]), str(d["version"]))
        for d in deps
        if isinstance(d, dict) and d.get("ecosystem") and d.get("name") and d.get("version")
    ]


def _load_osv_cache() -> dict[str, list[str]]:
    if OSV_CACHE_PATH.is_file() and not OSV_CACHE_PATH.is_symlink():
        try:
            return json.loads(OSV_CACHE_PATH.read_text(encoding="utf-8"))
        except Exception:
            return {}
    return {}


_PUBLIC_NPM_SCOPES = (
    "@angular/", "@apollo/", "@aws-sdk/", "@azure/", "@babel/", "@emotion/", "@esbuild/",
    "@fastify/", "@google-cloud/", "@graphql-tools/", "@hapi/", "@mui/", "@nestjs/",
    "@next/", "@nuxt/", "@opentelemetry/", "@playwright/", "@prisma/", "@radix-ui/",
    "@reduxjs/", "@rollup/", "@sentry/", "@supabase/", "@swc/", "@tanstack/",
    "@testing-library/", "@trpc/", "@types/", "@vitejs/", "@vue/",
)


_PRIVATE_PKG_TOKEN_RE = re.compile(r"(?:^|[@/_.-])(?:internal|corp|private|intranet)(?:$|[/._-])")
_KNOWN_PUBLIC_PKG_EXEMPTIONS = frozenset({"internal-slot", "internal-ip"})


def _is_private_or_scoped_pkg(pkg: str) -> bool:
    low = (pkg or "").strip().lower()
    if low in _KNOWN_PUBLIC_PKG_EXEMPTIONS:
        return False
    if _PRIVATE_PKG_TOKEN_RE.search(low):
        return True
    if low.startswith("@") and not low.startswith(_PUBLIC_NPM_SCOPES):
        return True
    return False


def _valid_requests_proxies(proxies: dict[str, str] | None) -> tuple[bool, dict[str, str] | None]:
    if not proxies:
        return True, None
    clean: dict[str, str] = {}
    for k, v in proxies.items():
        vs = str(v or "").strip()
        if not vs:
            continue
        if not vs.lower().startswith(("http://", "https://", "socks5://", "socks5h://")):
            return False, None
        clean[str(k)] = vs
    return True, (clean or None)


def match_dependencies_advisories(
    deps: list[tuple[str, str, str]],
    allow_online_osv: bool = True,
    use_intel_db: bool = True,
    proxies: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    if not deps:
        return []
    hits_map: dict[tuple[str, str, str], dict[str, Any]] = {}
    for eco, pkg, ver in deps:
        canon_eco, _norm_pkg, cand_pkgs = expand_sca_package_candidates_py(eco, pkg, ver)
        cand_low = {c.lower() for c in cand_pkgs}
        for rl in OFFLINE_SCA_RULES:
            if rl["eco"] == canon_eco and rl["pkg"].lower() in cand_low and compare_sca_semver_bounds_py(ver, rl["min"], rl["max"]):
                cur = hits_map.get((eco, pkg, ver))
                if cur:
                    if rl["cve"] not in cur["cves"]:
                        cur["cves"].append(rl["cve"])
                    if float(rl["cvss"]) > cur["cvss"]:
                        cur["cvss"] = float(rl["cvss"])
                        cur["sev"] = rl["sev"]
                else:
                    hits_map[(eco, pkg, ver)] = {
                        "eco": canon_eco, "pkg": pkg, "ver": ver, "cves": [rl["cve"]],
                        "sev": rl["sev"], "cvss": float(rl["cvss"]),
                        "epss": 0.0, "epss_percentile": 0.0, "kev": False, "is_kev": False,
                    }

    if use_intel_db:
        db_hits = query_offline_sca_advisories(deps)
        for key_t, db_item in db_hits.items():
            cur = hits_map.get(key_t)
            db_cve_set = {str(c).upper() for c in db_item["cves"]}
            if cur:
                for cid in db_item["cves"]:
                    if cid not in cur["cves"] and len(cur["cves"]) < 32:
                        cur["cves"].append(cid)
                if float(db_item["cvss"]) > cur["cvss"]:
                    cur["cvss"] = float(db_item["cvss"])
                    cur["sev"] = db_item["sev"]
                if float(db_item.get("epss") or 0.0) > float(cur.get("epss") or 0.0):
                    cur["epss"] = float(db_item["epss"])
                if float(db_item.get("epss_percentile") or 0.0) > float(cur.get("epss_percentile") or 0.0):
                    cur["epss_percentile"] = float(db_item["epss_percentile"])
                if db_item.get("is_kev") or db_item.get("kev"):
                    cur["kev"] = True
                    cur["is_kev"] = True
                cur["_btree_cves"] = db_cve_set
            else:
                copied = dict(db_item)
                copied["_btree_cves"] = db_cve_set
                hits_map[key_t] = copied

    cache = _load_osv_cache()
    if allow_online_osv:
        px_ok, clean_px = _valid_requests_proxies(proxies)
        uncached_all = [
            (e, p, v) for e, p, v in deps
            if px_ok
            and (e, p, v) not in hits_map
            and f"{e}:{p}:{v}" not in cache
            and not _is_private_or_scoped_pkg(p)
        ]
        if uncached_all and px_ok:
            px_u = ""
            if clean_px:
                px_u = str(clean_px.get("https") or clean_px.get("http") or clean_px.get("all") or next(iter(clean_px.values()), "")).strip()
            cache_dirty = False
            for off in range(0, min(len(uncached_all), 1000), 200):
                uncached = uncached_all[off : off + 200]
                try:
                    from core.scope_guard import ScopeGuard

                    osv_host = ScopeGuard.extract_host(OSV_BATCH_URL)
                    osv_apex = ScopeGuard.extract_apex_domain(osv_host) if osv_host else ""
                    osv_scope = [h for h in dict.fromkeys([osv_host, osv_apex]) if h]
                    q_list = [{"package": {"name": p, "ecosystem": e}, "version": v} for e, p, v in uncached]
                    rep_osv = fast_go_http_exchange(
                        "POST",
                        OSV_BATCH_URL,
                        headers={"Content-Type": "application/json"},
                        body_bytes=json.dumps({"queries": q_list}),
                        proxy_url=px_u,
                        in_scope_hosts=osv_scope or None,
                        verify_tls=True,
                        require_https=True,
                        follow_redirects=True,
                        strict_block_unscoped_loopback=True,
                        max_bytes=2097152,
                        timeout_ms=4000,
                    )
                    if rep_osv.get("ok") and int(rep_osv.get("status_code") or 0) == 200:
                        osv_obj = json.loads(bytes(rep_osv.get("body_bytes") or b"").decode("utf-8", errors="ignore"))
                        res_arr = osv_obj.get("results", [])
                        for (e, p, v), r_item in zip(uncached, res_arr):
                            v_ids = [str(vo.get("id") or "") for vo in (r_item.get("vulns") or [])[:4] if vo.get("id")]
                            cache[f"{e}:{p}:{v}"] = v_ids
                        cache_dirty = True
                except Exception:
                    break
            if cache_dirty:
                try:
                    if not OSV_CACHE_PATH.is_symlink():
                        OSV_CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
                        tmp_osv = OSV_CACHE_PATH.with_name(f".{OSV_CACHE_PATH.name}.tmp.{os.getpid()}.{threading.get_ident()}")
                        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
                        fd = os.open(str(tmp_osv), flags, 0o600)
                        with os.fdopen(fd, "wb") as fh:
                            fh.write(json.dumps(cache).encode("utf-8"))
                            fh.flush()
                        os.replace(tmp_osv, OSV_CACHE_PATH)
                except Exception:
                    pass
    if cache:
        for eco, pkg, ver in deps:
            cached_ids = cache.get(f"{eco}:{pkg}:{ver}") or []
            if cached_ids:
                cur = hits_map.get((eco, pkg, ver))
                if cur:
                    for cid in cached_ids:
                        if cid not in cur["cves"]:
                            cur["cves"].append(cid)
                else:
                    best_cvss = 7.5
                    best_sev = "High"
                    for cid in cached_ids[:3]:
                        cid_u = str(cid).upper()
                        meta = fast_rust_lookup_cve(cid_u)
                        if not (isinstance(meta, dict) and float(meta.get("cvss") or 0) > 0):
                            try:
                                from core.threat_intel_pack import lookup_cve_offline
                                meta = lookup_cve_offline(cid_u)
                            except Exception:
                                meta = None
                        if isinstance(meta, dict) and float(meta.get("cvss") or 0) > 0:
                            best_cvss = float(meta["cvss"])
                            best_sev = str(meta.get("severity") or "High")
                            break
                    hits_map[(eco, pkg, ver)] = {
                        "eco": eco, "pkg": pkg, "ver": ver, "cves": list(cached_ids[:3]),
                        "sev": best_sev, "cvss": best_cvss,
                    }
    for item in hits_map.values():
        btree_cves: set[str] = item.pop("_btree_cves", set())
        is_k = bool(item.get("is_kev") or item.get("kev"))
        max_ep = float(item.get("epss") or 0.0)
        max_pct = float(item.get("epss_percentile") or 0.0)
        for c in item.get("cves", []):
            cu = str(c).upper()
            if cu in CISA_KEV_CVES:
                is_k = True
            if cu in btree_cves:
                continue
            try:
                from core.threat_intel_pack import lookup_cve_offline
                meta_c = lookup_cve_offline(cu)
                if meta_c is None:
                    meta_c = fast_rust_lookup_cve(cu) or {}
                if bool(meta_c.get("is_kev")):
                    is_k = True
                if float(meta_c.get("epss") or 0.0) > max_ep:
                    max_ep = round(float(meta_c["epss"]), 5)
                if float(meta_c.get("epss_percentile") or 0.0) > max_pct:
                    max_pct = round(float(meta_c["epss_percentile"]), 5)
            except Exception:
                pass
        item["kev"] = is_k
        item["is_kev"] = is_k
        item["epss"] = max_ep
        item["epss_percentile"] = max_pct
    return list(hits_map.values())


_VEX_SOURCE_EXTS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue",
    ".go", ".java", ".kt", ".rs", ".php", ".rb", ".cs",
}

_ECO_SOURCE_EXTS: dict[str, frozenset[str]] = {
    "pypi": frozenset({"py"}),
    "python": frozenset({"py"}),
    "npm": frozenset({"js", "jsx", "ts", "tsx", "mjs", "cjs", "vue"}),
    "go": frozenset({"go"}),
    "golang": frozenset({"go"}),
    "maven": frozenset({"java", "kt"}),
    "crates.io": frozenset({"rs"}),
    "cargo": frozenset({"rs"}),
    "packagist": frozenset({"php"}),
    "rubygems": frozenset({"rb"}),
    "nuget": frozenset({"cs"}),
}


def _is_test_source_filename(name_low: str) -> bool:
    return name_low.startswith("test_") or name_low.endswith((
        "_test.py", "_test.go", ".spec.js", ".test.js",
        ".spec.ts", ".test.ts", ".spec.tsx", ".test.tsx",
    ))


def _collect_repo_source_samples(root: Path) -> list[tuple[str, str]]:
    samples: list[tuple[str, str]] = []
    skip_d = (
        ".git", "node_modules", "vendor", "cargo_vendor", "pnpm", ".pnpm", "__pycache__",
        ".venv", "venv", ".terraform", "tests", "test", "__tests__", "mocks",
    )
    for sf in walk_safe_repo_files(
        root,
        max_files=260,
        max_bytes=262144,
        skip_dirs=skip_d,
        match_fn=lambda pf: pf.suffix.lower() in _VEX_SOURCE_EXTS and not _is_test_source_filename(pf.name.lower()),
    ):
        ext = sf.suffix.lower()
        if ext not in _VEX_SOURCE_EXTS or _is_test_source_filename(sf.name.lower()):
            continue
        rel_s = str(sf.relative_to(root)).replace("\\", "/")
        if rel_s.startswith(("pnpm/", "node_modules/")):
            continue
        try:
            txt = sf.read_text(encoding="utf-8", errors="ignore")[:32768]
        except Exception:
            continue
        if txt.strip():
            samples.append((rel_s, txt))
        if len(samples) >= 80:
            break
    return samples


def _count_eco_sources(samples: list[tuple[str, str]], eco: str) -> int:
    allowed = _ECO_SOURCE_EXTS.get((eco or "").strip().lower())
    if not allowed:
        return 0
    cnt = 0
    for meta_s, _ in samples:
        ext_s = meta_s.rsplit(".", 1)[-1].lower() if "." in meta_s else meta_s.lower()
        if ext_s in allowed:
            cnt += 1
    return cnt


def _evaluate_manifest_vex(
    vuln_deps: list[dict[str, Any]],
    repo_sources: list[tuple[str, str]],
    max_ev_items: int = 12,
    allow_unimported_downgrade: bool = True,
) -> tuple[list[str], str, str]:
    vex_map: dict[tuple[str, str], dict[str, Any]] = {}
    if repo_sources and vuln_deps:
        for vr in fast_rust_verify_sca_reachability([(x["eco"], x["pkg"]) for x in vuln_deps], repo_sources):
            vk = (str(vr.get("ecosystem") or "").lower(), str(vr.get("package") or "").lower())
            vex_map[vk] = vr
    has_reachable = False
    all_not_affected = bool(vuln_deps)
    all_symbol_not_reachable = bool(vuln_deps)
    all_eco_have_3_sources = bool(vuln_deps)
    ordered_vdeps = sorted(
        vuln_deps,
        key=lambda d_it: (
            0 if (vex_map.get((str(d_it["eco"]).lower(), str(d_it["pkg"]).lower())) or {}).get("reachable") else 1,
            -float(d_it.get("cvss") or 0.0),
        ),
    )
    ev_items: list[str] = []
    for idx_v, x in enumerate(ordered_vdeps):
        eco_l = str(x["eco"]).lower()
        eco_cnt = _count_eco_sources(repo_sources, eco_l)
        vr_hit = vex_map.get((eco_l, str(x["pkg"]).lower())) if eco_cnt >= 1 else None
        is_r = bool(vr_hit and vr_hit.get("reachable"))
        just_s = str((vr_hit or {}).get("justification") or "code_not_in_execute_path")
        if is_r:
            has_reachable = True
            all_not_affected = False
            all_symbol_not_reachable = False
        elif vr_hit is None or str(vr_hit.get("vex_status") or "") != "not_affected":
            all_not_affected = False
            all_symbol_not_reachable = False
        elif just_s != "code_not_reachable":
            all_symbol_not_reachable = False
            if not allow_unimported_downgrade or eco_cnt < 3:
                all_eco_have_3_sources = False
        if idx_v >= max_ev_items:
            continue
        ep_tag = (
            f" [EPSS={float(x.get('epss') or 0.0):.4f} (P{float(x.get('epss_percentile') or 0.0) * 100.0:.1f}%)]"
            if float(x.get("epss") or 0.0) > 0.0
            else ""
        )
        kev_tag = " [CISA-KEV]" if (x.get("is_kev") or x.get("kev")) else ""
        base_ev = f"{build_purl(x['eco'], x['pkg'], x['ver'])} ({', '.join(x['cves'][:2])}) [{x['sev']} {x['cvss']:.1f}]{ep_tag}{kev_tag}"
        if vr_hit is not None:
            if is_r:
                base_ev += f" [REACHABLE IN CODE: import {vr_hit.get('matched_import', '')} | VEX: affected | QoD: 99%]"
            elif just_s == "code_not_reachable":
                base_ev += " [VEX: not_affected (code_not_reachable)]"
            elif allow_unimported_downgrade and eco_cnt >= 3:
                base_ev += " [VEX: not_affected (code_not_in_execute_path)]"
        ev_items.append(base_ev)
    if has_reachable:
        return ev_items, "Confirmed-PoC (QoD: 98% [VEX: Reachable])", " [REACHABLE IN CODE]"
    if all_not_affected and all_symbol_not_reachable:
        return ev_items, "Manual-Review (QoD: 62% [VEX: code_not_reachable])", ""
    if allow_unimported_downgrade and all_not_affected and all_eco_have_3_sources:
        return ev_items, "Manual-Review (QoD: 62% [VEX: code_not_in_execute_path])", ""
    from core.plugin_runner import QoD
    return ev_items, QoD.HEADER_CONFIG, ""


def _group_artifact_sca_target(art_path_str: str, art_kind: str) -> tuple[str, str]:
    pf = Path(art_path_str)
    if art_kind == "node_module":
        parts_low = [p.lower() for p in pf.parts]
        if "node_modules" in parts_low:
            idx = len(parts_low) - 1 - parts_low[::-1].index("node_modules")
            nm_pf = Path(*pf.parts[: idx + 1])
            return str(nm_pf), "node_modules"
        return str(pf.parent), "node_modules"
    if art_kind == "dist_info":
        parent = pf.parent
        if parent.name.lower().endswith((".dist-info", ".egg-info")):
            sp_pf = parent.parent
            return str(sp_pf), sp_pf.name or "site-packages"
        return str(parent), parent.name or "site-packages"
    if art_kind == "gemspec":
        return str(pf.parent), pf.parent.name or "specifications"
    return str(pf), pf.name or "artifact"


def _norm_sca_dep_key(eco: str, pkg: str, ver: str) -> tuple[str, str, str]:
    canon_eco, norm_pkg, _ = expand_sca_package_candidates_py(eco, pkg, ver)
    el = (canon_eco or eco or "").strip().lower()
    raw_p = (norm_pkg or pkg or "").strip().lower()
    if el == "pypi":
        pl = re.sub(r"[-_.]+", "-", raw_p).strip("-")
    elif el == "crates.io":
        pl = raw_p.replace("_", "-")
    else:
        pl = raw_p
    return (el, pl, (ver or "").strip())


def run_sca_dependency_audit(
    db: Any,
    project_id: int,
    code_paths: list[str],
    log_fn: Any,
    allow_online_osv: bool = True,
    proxies: dict[str, str] | None = None,
    include_site_packages: bool = False,
    only_rel_files: set[str] | None = None,
) -> int:
    manifest_names = SUPPORTED_MANIFEST_NAMES
    total_written = 0
    if isinstance(code_paths, (str, Path)):
        code_paths = [str(code_paths)]

    def _is_sca_manifest(pf: Path) -> bool:
        fl = pf.name.lower()
        return (
            fl in manifest_names
            or fl.endswith(".csproj")
            or fl.endswith(".deps.json")
            or (fl.startswith("requirements") and fl.endswith(".txt"))
        )

    for cp in code_paths:
        if not cp:
            continue
        try:
            root = Path(cp).resolve()
        except OSError:
            continue
        if not root.is_dir():
            continue

        def _is_safe_rel_target(rp: str) -> Path | None:
            clean_rp = str(rp or "").replace("\\", "/").removeprefix("./").lstrip("/")
            if not clean_rp or clean_rp.startswith("..") or "/../" in f"/{clean_rp}/":
                return None
            cur_p = root
            for part in clean_rp.split("/"):
                if not part or part in (".", ".."):
                    return None
                cur_p = cur_p / part
                if cur_p.is_symlink():
                    return None
            try:
                res_p = cur_p.resolve()
                if res_p.is_file() and res_p.is_relative_to(root):
                    return res_p
            except OSError:
                return None
            return None

        def _in_diff(pf: Path) -> bool:
            if only_rel_files is None:
                return True
            try:
                rel = str(pf.resolve().relative_to(root)).replace("\\", "/").removeprefix("./").lstrip("/")
            except ValueError:
                return False
            return rel in only_rel_files

        repo_sources = _collect_repo_source_samples(root)
        seen_lockfile_deps: set[tuple[str, str, str]] = set()
        for mf in walk_safe_repo_files(
            root,
            max_files=400,
            max_bytes=8_388_608,
            match_fn=lambda pf: _is_sca_manifest(pf) and _in_diff(pf),
        ):
            try:
                raw_txt = mf.read_text(encoding="utf-8", errors="ignore")[:8_388_608]
            except Exception:
                continue
            parsed_mf = fast_rust_parse_lockfiles(mf.name, raw_txt)
            for rk in parsed_mf.get("risks") or []:
                if not isinstance(rk, dict) or not rk.get("title"):
                    continue
                from core.plugin_runner import QoD
                db.upsert_finding(
                    project_id,
                    "DEADHAND-SCA",
                    str(rk.get("title") or ""),
                    "Software Supply-Chain Security",
                    str(rk.get("severity") or "Medium"),
                    float(rk.get("cvss") or 6.5),
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                    str(rk.get("cwe") or "CWE-1104"),
                    "A08:2021 - Software and Data Integrity Failures",
                    str(mf),
                    f"Manifest: {mf.name} | Supply-chain posture rule matched",
                    f"`{mf.name}` paket manifestida ta'minot zanjiri (Supply-Chain) xavfsizligi kamchiligi aniqlandi.",
                    str(rk.get("remediation") or ""),
                    confidence=QoD.HEADER_CONFIG,
                )
                total_written += 1
            deps = [
                (str(d["ecosystem"]), str(d["name"]), str(d["version"]))
                for d in (parsed_mf.get("dependencies") or [])
                if isinstance(d, dict) and d.get("ecosystem") and d.get("name") and d.get("version")
            ]
            for e_it, n_it, v_it in deps:
                seen_lockfile_deps.add(_norm_sca_dep_key(e_it, n_it, v_it))
            vuln_deps = match_dependencies_advisories(deps, allow_online_osv=allow_online_osv, proxies=proxies)
            if not vuln_deps:
                continue
            ev_items, conf_sca, reach_tag = _evaluate_manifest_vex(vuln_deps, repo_sources, max_ev_items=12)
            top_cvss = max(x["cvss"] for x in vuln_deps)
            top_sev = "Critical" if top_cvss >= 9.0 else ("High" if top_cvss >= 7.0 else "Medium")
            pkg_lbl = "1 package" if len(vuln_deps) == 1 else f"{len(vuln_deps)} packages"
            db.upsert_finding(
                project_id,
                "DEADHAND-SCA",
                f"Vulnerable Open-Source Dependencies in {mf.name} ({pkg_lbl}){reach_tag}",
                "Software Composition Analysis (SCA)",
                top_sev,
                top_cvss,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L",
                "CWE-1395",
                "A06:2021 - Vulnerable and Outdated Components",
                str(mf),
                f"Manifest: {mf.name} | Vulnerable Packages: {' | '.join(ev_items)}",
                f"`{mf.name}` faylida ma'lum CVE/GHSA zaifliklariga ega eskirgan kutubxona versiyalari aniqlandi.",
                "Kutubxona versiyalarini xavfsiz LTS relizlarga yangilang (`npm audit fix` / `pip install -U` / `composer update`).",
                confidence=conf_sca,
            )
            total_written += 1
            if log_fn:
                log_fn(f"  [SCA-ENGINE] {mf.name} -> {len(vuln_deps)} ta zaif kutubxona aniqlandi: {', '.join(ev_items[:4])}")
        if only_rel_files is not None:
            art_targets: list[str] = []
            for rp in sorted(only_rel_files):
                safe_art = _is_safe_rel_target(rp)
                if safe_art is not None:
                    art_targets.append(str(safe_art))
            art_rep = (
                fast_go_catalog_artifacts_sca(
                    art_targets,
                    include_node_modules=True,
                    include_site_packages=include_site_packages,
                )
                if art_targets
                else {"dependencies": []}
            )
        else:
            art_rep = fast_go_catalog_artifacts_sca(
                [str(root)],
                include_node_modules=True,
                include_site_packages=include_site_packages,
            )
        art_groups: dict[str, tuple[str, str, list[tuple[str, str, str]]]] = {}
        all_art_tuples: list[tuple[str, str, str]] = []
        seen_art_tuples: set[tuple[str, str, str]] = set()
        for raw_d in art_rep.get("dependencies") or []:
            if not isinstance(raw_d, dict):
                continue
            eco_a = str(raw_d.get("ecosystem") or "").strip()
            pkg_a = str(raw_d.get("package") or "").strip()
            ver_a = str(raw_d.get("version") or "").strip()
            art_p = str(raw_d.get("artifact_path") or str(root)).strip()
            art_k = str(raw_d.get("artifact_kind") or "artifact").strip()
            if not eco_a or not pkg_a or not ver_a:
                continue
            if _norm_sca_dep_key(eco_a, pkg_a, ver_a) in seen_lockfile_deps:
                continue
            grp_asset, grp_lbl = _group_artifact_sca_target(art_p, art_k)
            if grp_asset not in art_groups:
                art_groups[grp_asset] = (grp_lbl, art_k, [])
            art_groups[grp_asset][2].append((eco_a, pkg_a, ver_a))
            if (eco_a, pkg_a, ver_a) not in seen_art_tuples:
                seen_art_tuples.add((eco_a, pkg_a, ver_a))
                all_art_tuples.append((eco_a, pkg_a, ver_a))
        if all_art_tuples:
            art_vuln_list = match_dependencies_advisories(
                all_art_tuples, allow_online_osv=allow_online_osv, proxies=proxies
            )
            vuln_by_key = {
                _norm_sca_dep_key(str(v["eco"]), str(v["pkg"]), str(v["ver"])): v
                for v in art_vuln_list
            }
            for grp_asset, (grp_lbl, grp_kind, grp_deps) in art_groups.items():
                grp_vulns: list[dict[str, Any]] = []
                seen_gv: set[tuple[str, str, str]] = set()
                for ge, gp, gv in grp_deps:
                    gk = _norm_sca_dep_key(ge, gp, gv)
                    if gk in vuln_by_key and gk not in seen_gv:
                        seen_gv.add(gk)
                        grp_vulns.append(vuln_by_key[gk])
                if not grp_vulns:
                    continue
                grp_vulns.sort(key=lambda it: -float(it.get("cvss") or 0.0))
                ev_art = [
                    (
                        f"{build_purl(x['eco'], x['pkg'], x['ver'])} ({', '.join(x['cves'][:2])}) [{x['sev']} {x['cvss']:.1f}]"
                        + (
                            f" [EPSS={float(x.get('epss') or 0.0):.4f} (P{float(x.get('epss_percentile') or 0.0) * 100.0:.1f}%)]"
                            if float(x.get("epss") or 0.0) > 0.0
                            else ""
                        )
                        + (" [CISA-KEV]" if (x.get("is_kev") or x.get("kev")) else "")
                    )
                    for x in grp_vulns[:12]
                ]
                top_ac = max(float(x["cvss"]) for x in grp_vulns)
                top_as = "Critical" if top_ac >= 9.0 else ("High" if top_ac >= 7.0 else "Medium")
                art_pkg_lbl = "1 package" if len(grp_vulns) == 1 else f"{len(grp_vulns)} packages"
                db.upsert_finding(
                    project_id,
                    "DEADHAND-SCA",
                    f"Vulnerable Dependencies in Artifact {grp_lbl} ({art_pkg_lbl})",
                    "Software Composition Analysis (SCA)",
                    top_as,
                    top_ac,
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L",
                    "CWE-1395",
                    "A06:2021 - Vulnerable and Outdated Components",
                    grp_asset,
                    f"Artifact ({grp_kind}): {grp_lbl} | Vulnerable Packages: {' | '.join(ev_art)}",
                    f"`{grp_lbl}` kompilyatsiya qilingan binar/arxiv yoki joylashtirilgan paket metama'lumotlarida CVE zaifliklariga ega komponentlar aniqlandi.",
                    "Zaif kutubxonalarni xavfsiz LTS relizlarga yangilab artefakt yoki konteyner qatlamini qayta yig'ing.",
                    confidence="High (QoD: 95% [Binary/Artifact Metadata])",
                )
                total_written += 1
                if log_fn:
                    log_fn(f"  [ARTIFACT-SCA] {grp_lbl} ({grp_kind}) -> {len(grp_vulns)} ta zaif komponent: {', '.join(ev_art[:3])}")
        sm_deps = extract_sourcemap_tree_dependencies(root)
        if sm_deps:
            sm_vulns = match_dependencies_advisories(sm_deps, allow_online_osv=allow_online_osv, proxies=proxies)
            if sm_vulns:
                ev_sm, sm_conf, sm_reach_tag = _evaluate_manifest_vex(
                    sm_vulns, repo_sources, max_ev_items=8, allow_unimported_downgrade=False
                )
                top_c = max(x["cvss"] for x in sm_vulns)
                top_s = "Critical" if top_c >= 9.0 else ("High" if top_c >= 7.0 else "Medium")
                sm_pkg_lbl = "1 package" if len(sm_vulns) == 1 else f"{len(sm_vulns)} packages"
                db.upsert_finding(
                    project_id,
                    "DEADHAND-SCA",
                    f"Vulnerable Open-Source Dependencies in Unpacked SourceMaps ({sm_pkg_lbl}){sm_reach_tag}",
                    "Software Supply Chain (SCA)",
                    top_s,
                    top_c,
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L",
                    "CWE-1395",
                    "A06:2021 - Vulnerable and Outdated Components",
                    str(root),
                    f"SourceMap Tree ({len(sm_deps)} packages inspected) | Vulnerable: {' | '.join(ev_sm)}",
                    "SourceMap (.js.map) orqali tiklangan node_modules/.pnpm paketlarida ma'lum CVE zaifliklariga ega versiyalar aniqlandi.",
                    "Ushbu npm paketlarni xavfsiz relizlarga yangilang (`pnpm update` / `npm audit fix`).",
                    confidence=sm_conf,
                )
                total_written += 1
    return total_written


def extract_js_bundle_libraries(js_text: str) -> list[tuple[str, str, str]]:
    res = fast_rust_sast_polyglot("JS_BANNERS", "bundle.js", (js_text or "")[:4194304])
    if not isinstance(res, list):
        return []
    return [
        ("npm", str(it.get("pkg") or ""), str(it.get("ver") or ""))
        for it in res
        if isinstance(it, dict) and it.get("pkg") and it.get("ver")
    ]


_PNPM_SEG_PKG_RE = re.compile(
    r"(?:^|[_/])([a-zA-Z][a-zA-Z0-9\-]{1,45})[@_](\d+\.\d+\.\d+(?:-[a-zA-Z0-9.]+)?)(?=[_/]|$)"
)


def extract_sourcemap_tree_dependencies(sm_root: Path) -> list[tuple[str, str, str]]:
    if not sm_root.is_dir() or sm_root.is_symlink():
        return []
    found: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str]] = set()
    meta_f = sm_root / "_deadhand_sourcemap_deps.json"
    if meta_f.is_file() and not meta_f.is_symlink():
        try:
            items = json.loads(meta_f.read_text(encoding="utf-8", errors="ignore") or "[]")
            for it in items:
                if isinstance(it, dict):
                    p = str(it.get("pkg") or "").strip().lower()
                    v = str(it.get("ver") or "").strip()
                    if p and v and (p, v) not in seen:
                        seen.add((p, v))
                        found.append(("npm", p, v))
        except Exception:
            pass
    inspected = 0
    for cur_dir, dirs, files in os.walk(sm_root, followlinks=False):
        if inspected >= 400:
            break
        cur_pf = Path(cur_dir)
        dirs[:] = [d for d in sorted(dirs) if not (cur_pf / d).is_symlink()][:64]
        for fname in sorted(files):
            if inspected >= 400:
                break
            p_item = cur_pf / fname
            if p_item.is_symlink():
                continue
            inspected += 1
            try:
                rel_s = str(p_item.relative_to(sm_root)).replace("\\", "/")
            except ValueError:
                continue
            if "pnpm/" not in rel_s and "node_modules/" not in rel_s:
                continue
            for m in _PNPM_SEG_PKG_RE.finditer(rel_s):
                pkg_n, ver_n = m.group(1).lower(), m.group(2)
                if pkg_n not in ("node_modules", "pnpm") and (pkg_n, ver_n) not in seen:
                    seen.add((pkg_n, ver_n))
                    found.append(("npm", pkg_n, ver_n))
    return found


def run_web_and_js_sca_audit(
    db: Any,
    http_engine: Any,
    project_id: int,
    endpoints: list[dict[str, Any]],
    log_fn: Any,
    allow_online_osv: bool = True,
    active_fetch: bool = True,
) -> int:
    written = 0
    from core.http_engine import get_project_js_cache_dir
    from core.plugin_runner import QoD
    js_cache = get_project_js_cache_dir(project_id)
    js_deps: list[tuple[str, str, str]] = []
    if js_cache.is_dir() and not js_cache.is_symlink():
        js_files = sorted(list(js_cache.glob("*.js")) + list(js_cache.glob("*.cache")))
        for jf in js_files[:35]:
            if jf.is_symlink():
                continue
            try:
                js_deps.extend(extract_js_bundle_libraries(jf.read_text(encoding="utf-8", errors="ignore")[:4194304]))
            except Exception:
                pass
    sm_dir = RUNTIME_DIR / "workspaces" / "sourcemaps" / f"project_{project_id}"
    if sm_dir.is_dir() and not sm_dir.is_symlink():
        js_deps.extend(extract_sourcemap_tree_dependencies(sm_dir))
    sess_obj = getattr(http_engine, "session", None)
    sess_px = dict(sess_obj.proxies) if (sess_obj is not None and getattr(sess_obj, "proxies", None)) else None
    dedup_js_deps = list(dict.fromkeys(js_deps))
    if dedup_js_deps:
        js_vulns = match_dependencies_advisories(dedup_js_deps, allow_online_osv=allow_online_osv, proxies=sess_px)
        if js_vulns:
            top_c = max(x["cvss"] for x in js_vulns)
            top_s = "Critical" if top_c >= 9.0 else ("High" if top_c >= 7.0 else "Medium")
            ev_s = " | ".join(
                f"{build_purl(x['eco'], x['pkg'], x['ver'])} ({', '.join(x['cves'][:2])})"
                for x in js_vulns[:8]
            )
            lib_cnt_lbl = "1 library" if len(js_vulns) == 1 else f"{len(js_vulns)} libraries"
            db.upsert_finding(
                project_id,
                "DEADHAND-SCA",
                f"Outdated Client-Side JavaScript Libraries ({lib_cnt_lbl})",
                "Software Supply Chain (SCA)",
                top_s,
                top_c,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                "CWE-1395",
                "A06:2021 - Vulnerable and Outdated Components",
                f"Project #{project_id} JS Bundles",
                f"Detected Vulnerable JS Libraries: {ev_s}",
                "Veb-sahifada yuklangan mijoz JavaScript kutubxonalarida ma'lum CVE zaifliklariga ega eski versiyalar ishlatilgan.",
                "Frontend kutubxonalarni zamonaviy xavfsiz relizlariga yangilang.",
                confidence=QoD.HEADER_CONFIG,
            )
            written += 1

    if not active_fetch:
        return written

    _web_manifest_suffixes = (
        "/package.json", "/package-lock.json", "/composer.json", "/composer.lock",
        "/package.json.bak", "/package-lock.json.bak", "/composer.json.bak", "/composer.lock.bak",
        "/package.json.old", "/package-lock.json.old", "/yarn.lock", "/pnpm-lock.yaml",
        "/poetry.lock", "/uv.lock", "/cargo.lock", "/go.mod", "/pom.xml",
    )
    manifest_eps = [
        str(e.get("url") or "") for e in (endpoints or [])
        if str(e.get("url") or "").lower().split("?", 1)[0].endswith(_web_manifest_suffixes)
    ][:10]
    for mu in manifest_eps:
        if http_engine.is_host_dead(mu):
            continue
        try:
            rm = http_engine.request("GET", mu, timeout=(2.2, 3.0), allow_redirects=False, max_bytes=262144)
            body_trim = (rm.text or "").lstrip()
            low_head = body_trim[:512].lower()
            if rm.status_code == 200 and body_trim and not low_head.startswith(("<!doctype", "<html", "<head", "<body")):
                raw_mname = mu.split("?", 1)[0].rsplit("/", 1)[-1]
                clean_mname = re.sub(r"\.(?:bak|old|orig|save)$", "", raw_mname, flags=re.I)
                if clean_mname.endswith(".json") and not body_trim.startswith("{"):
                    continue
                m_deps = parse_manifest_dependencies(clean_mname, rm.text)
                m_vulns = match_dependencies_advisories(m_deps, allow_online_osv=allow_online_osv, proxies=sess_px)
                if m_vulns:
                    tc = max(x["cvss"] for x in m_vulns)
                    ts = "Critical" if tc >= 9.0 else ("High" if tc >= 7.0 else "Medium")
                    ev_m = " | ".join(f"{x['pkg']}@{x['ver']} ({', '.join(x['cves'][:2])})" for x in m_vulns[:8])
                    m_pkg_lbl = "1 package" if len(m_vulns) == 1 else f"{len(m_vulns)} packages"
                    db.upsert_finding(
                        project_id, "DEADHAND-SCA",
                        f"Vulnerable Dependencies in Exposed {raw_mname} ({m_pkg_lbl})",
                        "Software Composition Analysis (SCA)", ts, tc,
                        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L", "CWE-1395",
                        "A06:2021 - Vulnerable and Outdated Components", mu,
                        f"Exposed Manifest: {mu} | Vulnerable Packages: {ev_m}",
                        "Ochiq veb-manifest faylidan eskirgan va zaif paket versiyalari aniqlandi.",
                        "Manifest fayliga tashqi HTTP kirishni yoping va zaif kutubxonalarni yangilang.",
                        confidence=QoD.ACTIVE_VERIFIED,
                    )
                    written += 1
        except Exception:
            pass
    return written


