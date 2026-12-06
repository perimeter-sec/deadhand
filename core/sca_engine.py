"""SPECTRE Software Composition Analysis (SCA) & Offline/OSV Advisory Engine."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import requests

from core.advisory_kb import version_in_range
from core.http_engine import get_project_js_cache_dir
from core.models import resolve_writable_runtime_dir, walk_safe_repo_files
from core.native_bridge import (
    fast_rust_lookup_cve,
    fast_rust_sast_polyglot,
    fast_rust_verify_sca_reachability,
)
from core.plugin_runner import QoD
from core.threat_intel_pack import query_offline_sca_advisories

ROOT_DIR = Path(__file__).resolve().parent.parent
RUNTIME_DIR = resolve_writable_runtime_dir(ROOT_DIR)
OSV_CACHE_PATH = RUNTIME_DIR / "workspaces" / "osv_advisory_cache.json"
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"

OFFLINE_SCA_RULES: tuple[dict[str, Any], ...] = tuple(json.loads((ROOT_DIR / "config" / "sca_catalog.json").read_text(encoding="utf-8"))["offline_sca_rules"])

_CLEAN_VER_RE = re.compile(r"(\d+\.\d+(?:\.\d+)?)")


SUPPORTED_MANIFEST_NAMES = {
    "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "composer.json", "composer.lock",
    "requirements.txt", "pipfile.lock", "poetry.lock", "pyproject.toml",
    "go.mod", "cargo.lock", "gemfile.lock", "pom.xml",
    "build.gradle", "build.gradle.kts", "packages.lock.json",
    "pubspec.lock", "mix.lock", ".npmrc", "pip.conf",
}

CISA_KEV_CVES: frozenset[str] = frozenset({
    "CVE-2021-44228", "CVE-2022-22965", "CVE-2023-44487", "CVE-2021-44906",
    "CVE-2022-25845", "CVE-2022-42889", "CVE-2023-37466", "CVE-2023-48022",
    "CVE-2024-1597", "CVE-2024-27198", "CVE-2024-3400",
})

def audit_supply_chain_manifest_risks(filename: str, content: str) -> list[tuple[str, str, float, str, str]]:
    """Supply-Chain Risk Auditor (`CWE-506/427/1104`) delegated to Rust FFI."""
    res = fast_rust_sast_polyglot("SUPPLY_MANIFEST", filename or "", content or "")
    if not isinstance(res, list):
        return []
    return [
        (
            str(it.get("title") or ""),
            str(it.get("severity") or "Medium"),
            float(it.get("cvss") or 6.5),
            str(it.get("cwe") or "CWE-1104"),
            str(it.get("remediation") or ""),
        )
        for it in res
        if isinstance(it, dict) and it.get("title")
    ]


def build_purl(eco: str, pkg: str, ver: str) -> str:
    """Builds standardized Package URL (purl)."""
    eco_map = {
        "npm": "npm", "PyPI": "pypi", "Packagist": "composer",
        "Go": "golang", "Maven": "maven", "RubyGems": "gem",
        "crates.io": "cargo", "NuGet": "nuget", "Pub": "pub", "Hex": "hex",
    }
    p_type = eco_map.get(eco, eco.lower())
    clean_p = pkg.strip()
    if p_type == "maven" and ":" in clean_p:
        clean_p = clean_p.replace(":", "/", 1)
    elif p_type == "npm" and clean_p.startswith("@"):
        clean_p = "%40" + clean_p[1:]
    return f"pkg:{p_type}/{clean_p}@{ver}"


def _parse_extra_lockfiles(fname: str, content: str, _add: Any) -> None:
    if fname == "package-lock.json":
        obj = json.loads(content)
        for p_key, meta in (obj.get("packages") or {}).items():
            if p_key and isinstance(meta, dict):
                mv = _CLEAN_VER_RE.search(str(meta.get("version") or ""))
                if mv:
                    _add("npm", str(p_key).rsplit("node_modules/", 1)[-1], mv.group(1))
        for pkg_nm, meta in (obj.get("dependencies") or {}).items():
            if isinstance(meta, dict):
                mv = _CLEAN_VER_RE.search(str(meta.get("version") or ""))
                if mv:
                    _add("npm", str(pkg_nm), mv.group(1))
    elif fname == "yarn.lock":
        for m in re.finditer(r'(?m)^"?(@?[a-zA-Z0-9._\-/]+)@[^":\n]+"?:\s*\n\s+version[:\s]+"?(\d+\.\d+\.\d+)"?', content):
            _add("npm", m.group(1), m.group(2))
    elif fname == "pnpm-lock.yaml":
        for m in re.finditer(r"(?m)^\s*['\"]?/?(@?[a-zA-Z0-9._\-/]+)@(\d+\.\d+\.\d+)['\"(]?\s*:", content):
            _add("npm", m.group(1), m.group(2))
    elif fname == "composer.lock":
        obj = json.loads(content)
        for item in (obj.get("packages") or []):
            if isinstance(item, dict) and item.get("name"):
                mv = _CLEAN_VER_RE.search(str(item.get("version") or ""))
                if mv:
                    _add("Packagist", str(item["name"]), mv.group(1))
    elif fname == "pipfile.lock":
        obj = json.loads(content)
        for sec_k in ("default", "develop"):
            for pkg_nm, meta in (obj.get(sec_k) or {}).items():
                if isinstance(meta, dict):
                    mv = _CLEAN_VER_RE.search(str(meta.get("version") or ""))
                    if mv:
                        _add("PyPI", str(pkg_nm).lower(), mv.group(1))
    elif fname in ("poetry.lock", "cargo.lock"):
        eco = "PyPI" if fname == "poetry.lock" else "crates.io"
        for blk in content.split("[[package]]")[1:]:
            mn = re.search(r'(?m)^name\s*=\s*"([^"]+)"', blk)
            mv = re.search(r'(?m)^version\s*=\s*"(\d+\.\d+(?:\.\d+)?)"', blk)
            if mn and mv:
                _add(eco, mn.group(1).lower() if eco == "PyPI" else mn.group(1), mv.group(1))
    elif fname == "gemfile.lock":
        for m in re.finditer(r"(?m)^\s{4}([a-zA-Z0-9_\-]+)\s+\((\d+\.\d+(?:\.\d+)?)\)\s*$", content):
            _add("RubyGems", m.group(1), m.group(2))
    elif fname == "pom.xml":
        for dep_blk in re.findall(r"<dependency>(.*?)</dependency>", content, re.S | re.I):
            mg = re.search(r"<groupId>\s*([^<\s]+)\s*</groupId>", dep_blk, re.I)
            ma = re.search(r"<artifactId>\s*([^<\s]+)\s*</artifactId>", dep_blk, re.I)
            mv = re.search(r"<version>\s*(\d+\.\d+(?:\.\d+)?)\s*</version>", dep_blk, re.I)
            if mg and ma and mv:
                _add("Maven", f"{mg.group(1)}:{ma.group(1)}", mv.group(1))
    elif fname in ("build.gradle", "build.gradle.kts"):
        for m in re.finditer(r"""(?:implementation|api|compileOnly|runtimeOnly)\s*\(?\s*['"]([a-zA-Z0-9._\-]+:[a-zA-Z0-9._\-]+):(\d+\.\d+(?:\.\d+)?)['"]""", content):
            _add("Maven", m.group(1), m.group(2))
    elif fname.endswith(".csproj"):
        for m in re.finditer(r"""<PackageReference\s+[^>]*Include=["']([^"']+)["'][^>]*Version=["'](\d+\.\d+(?:\.\d+)?)["']""", content, re.I):
            _add("NuGet", m.group(1), m.group(2))
    elif fname == "packages.lock.json":
        obj = json.loads(content)
        for _fw, pkgs in (obj.get("dependencies") or {}).items():
            if isinstance(pkgs, dict):
                for p_nm, meta in pkgs.items():
                    mv = _CLEAN_VER_RE.search(str((meta or {}).get("resolved") or "")) if isinstance(meta, dict) else None
                    if mv:
                        _add("NuGet", str(p_nm), mv.group(1))
    elif fname == "pubspec.lock":
        for m in re.finditer(r'(?ms)^\s{2}([a-zA-Z0-9_]+):\s*\n(?:.*?\n)*?\s{4}version:\s*"(\d+\.\d+(?:\.\d+)?)"', content):
            _add("Pub", m.group(1), m.group(2))
    elif fname == "mix.lock":
        for m in re.finditer(r'"([a-zA-Z0-9_]+)"\s*:\s*\{:hex,\s*:[a-zA-Z0-9_]+,\s*"(\d+\.\d+(?:\.\d+)?)"', content):
            _add("Hex", m.group(1), m.group(2))


def parse_manifest_dependencies(filename: str, content: str) -> list[tuple[str, str, str]]:
    """Extracts `(ecosystem, package_name, clean_version)` tuples from 14 manifest & lockfile formats."""
    fname = filename.lower().split("/")[-1]
    deps: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str, str]] = set()

    def _add(eco: str, pkg: str, ver: str) -> None:
        pk = pkg.strip()
        pk_k = pk.lower() if eco in ("PyPI", "npm", "RubyGems", "crates.io", "NuGet", "Pub", "Hex") else pk
        v_clean = ver.strip()
        if pk and v_clean and (eco, pk_k, v_clean) not in seen:
            seen.add((eco, pk_k, v_clean))
            deps.append((eco, pk, v_clean))

    if fname in ("package.json", "composer.json"):
        eco = "npm" if fname == "package.json" else "Packagist"
        try:
            obj = json.loads(content)
        except Exception:
            return deps
        keys = ("dependencies", "devDependencies") if eco == "npm" else ("require",)
        for k in keys:
            sec = obj.get(k)
            if isinstance(sec, dict):
                for pkg, raw_v in sec.items():
                    if pkg == "php" or str(pkg).startswith("ext-"):
                        continue
                    mv = _CLEAN_VER_RE.search(str(raw_v))
                    if mv:
                        _add(eco, str(pkg), mv.group(1))
    elif fname in ("requirements.txt", "pyproject.toml"):
        for ln in content.splitlines():
            s = ln.split("#", 1)[0].strip().strip('"\',')
            if not s or s.lower().startswith(("python ", "python=")):
                continue
            m = re.match(r"^([a-zA-Z0-9._\-]+)(?:\[[a-zA-Z0-9,._\-\s]+\])?\s*(?:==|~=)\s*(\d+\.\d+(?:\.\d+)?)", s)
            if m:
                _add("PyPI", m.group(1).lower(), m.group(2))
                continue
            mp = re.match(
                r'^([a-zA-Z0-9._\-]+)\s*=\s*(?:["\'][\^~>=<]*(\d+\.\d+(?:\.\d+)?)|\{[^}]*version\s*=\s*["\'][\^~>=<]*(\d+\.\d+(?:\.\d+)?))',
                s,
            )
            if mp and mp.group(1).lower() not in ("python", "version", "target-version"):
                _add("PyPI", mp.group(1).lower(), mp.group(2) or mp.group(3))
    elif fname == "go.mod":
        for m in re.finditer(r"^\s*([a-zA-Z0-9./_\-]+\.[a-zA-Z0-9./_\-]+)\s+v(\d+\.\d+\.\d+)", content, re.M):
            _add("Go", m.group(1), m.group(2))
    else:
        try:
            _parse_extra_lockfiles(fname, content, _add)
        except Exception:
            pass
    return deps


def _load_osv_cache() -> dict[str, list[str]]:
    if OSV_CACHE_PATH.is_file():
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


def _is_private_or_scoped_pkg(pkg: str) -> bool:
    low = (pkg or "").strip().lower()
    if any(pk in low for pk in ("internal", "corp", "private", "local", "intranet")):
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
        for rl in OFFLINE_SCA_RULES:
            if rl["eco"] == eco and rl["pkg"] == pkg.lower() and version_in_range(ver, rl["min"], rl["max"]):
                cur = hits_map.get((eco, pkg, ver))
                if cur:
                    if rl["cve"] not in cur["cves"]:
                        cur["cves"].append(rl["cve"])
                    if float(rl["cvss"]) > cur["cvss"]:
                        cur["cvss"] = float(rl["cvss"])
                        cur["sev"] = rl["sev"]
                else:
                    hits_map[(eco, pkg, ver)] = {
                        "eco": eco, "pkg": pkg, "ver": ver, "cves": [rl["cve"]],
                        "sev": rl["sev"], "cvss": float(rl["cvss"]),
                    }

    if use_intel_db:
        db_hits = query_offline_sca_advisories(deps)
        for key_t, db_item in db_hits.items():
            cur = hits_map.get(key_t)
            if cur:
                for cid in db_item["cves"]:
                    if cid not in cur["cves"] and len(cur["cves"]) < 6:
                        cur["cves"].append(cid)
                if float(db_item["cvss"]) > cur["cvss"]:
                    cur["cvss"] = float(db_item["cvss"])
                    cur["sev"] = db_item["sev"]
                if db_item.get("kev"):
                    cur["kev"] = True
            else:
                hits_map[key_t] = dict(db_item)

    if allow_online_osv:
        px_ok, clean_px = _valid_requests_proxies(proxies)
        cache = _load_osv_cache()
        uncached = [
            (e, p, v) for e, p, v in deps[:250]
            if px_ok
            and (e, p, v) not in hits_map
            and f"{e}:{p}:{v}" not in cache
            and not _is_private_or_scoped_pkg(p)
        ]
        if uncached and px_ok:
            try:
                q_list = [{"package": {"name": p, "ecosystem": e}, "version": v} for e, p, v in uncached]
                r = requests.post(OSV_BATCH_URL, json={"queries": q_list}, timeout=4.0, proxies=clean_px)
                if r.status_code == 200:
                    res_arr = r.json().get("results", [])
                    for (e, p, v), r_item in zip(uncached, res_arr):
                        v_ids = [str(vo.get("id") or "") for vo in (r_item.get("vulns") or [])[:4] if vo.get("id")]
                        cache[f"{e}:{p}:{v}"] = v_ids
                    OSV_CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
                    OSV_CACHE_PATH.write_text(json.dumps(cache), encoding="utf-8")
            except Exception:
                pass
        for eco, pkg, ver in deps[:250]:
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
        is_k = bool(item.get("kev"))
        if not is_k:
            for c in item.get("cves", []):
                cu = str(c).upper()
                if cu in CISA_KEV_CVES or bool((fast_rust_lookup_cve(cu) or {}).get("is_kev")):
                    is_k = True
                    break
                try:
                    from core.threat_intel_pack import lookup_cve_offline
                    if bool((lookup_cve_offline(cu) or {}).get("is_kev")):
                        is_k = True
                        break
                except Exception:
                    pass
        item["kev"] = is_k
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
        ".git", "node_modules", "pnpm", ".pnpm", "__pycache__",
        ".venv", "venv", ".terraform", "tests", "test", "__tests__", "mocks",
    )
    for sf in walk_safe_repo_files(root, max_files=260, max_bytes=262144, skip_dirs=skip_d):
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
        base_ev = f"{build_purl(x['eco'], x['pkg'], x['ver'])} ({', '.join(x['cves'][:2])}) [{x['sev']} {x['cvss']:.1f}]"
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
    return ev_items, QoD.HEADER_CONFIG, ""


def run_sca_dependency_audit(
    db: Any,
    project_id: int,
    code_paths: list[str],
    log_fn: Any,
    allow_online_osv: bool = True,
    proxies: dict[str, str] | None = None,
) -> int:
    manifest_names = SUPPORTED_MANIFEST_NAMES
    total_written = 0

    for cp in code_paths:
        if not cp:
            continue
        root = Path(cp)
        if not root.is_dir() or root.is_symlink():
            continue
        repo_sources = _collect_repo_source_samples(root)
        for mf in walk_safe_repo_files(root, max_files=400, max_bytes=1048576):
            fn_low = mf.name.lower()
            if fn_low not in manifest_names and not fn_low.endswith(".csproj"):
                continue
            try:
                raw_txt = mf.read_text(encoding="utf-8", errors="ignore")[:300000]
            except Exception:
                continue
            for sc_title, sc_sev, sc_cvss, sc_cwe, sc_rem in audit_supply_chain_manifest_risks(mf.name, raw_txt):
                db.upsert_finding(
                    project_id,
                    "SPECTRE-SCA",
                    sc_title,
                    "Software Supply-Chain Security",
                    sc_sev,
                    sc_cvss,
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                    sc_cwe,
                    "A08:2021 - Software and Data Integrity Failures",
                    str(mf),
                    f"Manifest: {mf.name} | Supply-chain posture rule matched",
                    f"`{mf.name}` paket manifestida ta'minot zanjiri (Supply-Chain) xavfsizligi kamchiligi aniqlandi.",
                    sc_rem,
                    confidence=QoD.HEADER_CONFIG,
                )
                total_written += 1
            deps = parse_manifest_dependencies(mf.name, raw_txt)
            vuln_deps = match_dependencies_advisories(deps, allow_online_osv=allow_online_osv, proxies=proxies)
            if not vuln_deps:
                continue
            ev_items, conf_sca, reach_tag = _evaluate_manifest_vex(vuln_deps, repo_sources, max_ev_items=12)
            top_cvss = max(x["cvss"] for x in vuln_deps)
            top_sev = "Critical" if top_cvss >= 9.0 else ("High" if top_cvss >= 7.0 else "Medium")
            pkg_lbl = "1 package" if len(vuln_deps) == 1 else f"{len(vuln_deps)} packages"
            db.upsert_finding(
                project_id,
                "SPECTRE-SCA",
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
                    "SPECTRE-SCA",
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
    res = fast_rust_sast_polyglot("JS_BANNERS", "bundle.js", (js_text or "")[:16384])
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
    meta_f = sm_root / "_spectre_sourcemap_deps.json"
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
    for p_item in sm_root.rglob("*"):
        if inspected >= 400:
            break
        if p_item.is_symlink():
            continue
        inspected += 1
        rel_s = str(p_item.relative_to(sm_root)).replace("\\", "/")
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
    js_cache = get_project_js_cache_dir(project_id)
    js_deps: list[tuple[str, str, str]] = []
    if js_cache.is_dir() and not js_cache.is_symlink():
        js_files = sorted(list(js_cache.glob("*.js")) + list(js_cache.glob("*.cache")))
        for jf in js_files[:35]:
            if jf.is_symlink():
                continue
            try:
                js_deps.extend(extract_js_bundle_libraries(jf.read_text(encoding="utf-8", errors="ignore")[:16384]))
            except Exception:
                pass
    sm_dir = js_cache.parent.parent / "sourcemaps" / f"project_{project_id}"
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
                "SPECTRE-SCA",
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

    manifest_eps = [
        str(e.get("url") or "") for e in (endpoints or [])
        if str(e.get("url") or "").lower().endswith(
            ("/package.json", "/package-lock.json", "/composer.json", "/composer.lock")
        )
    ][:6]
    for mu in manifest_eps:
        if http_engine.is_host_dead(mu):
            continue
        try:
            rm = http_engine.request("GET", mu, timeout=(2.2, 3.0), allow_redirects=False, max_bytes=131072)
            if rm.status_code == 200 and rm.text.lstrip().startswith("{"):
                mname = mu.rsplit("/", 1)[-1]
                m_deps = parse_manifest_dependencies(mname, rm.text)
                m_vulns = match_dependencies_advisories(m_deps, allow_online_osv=allow_online_osv, proxies=sess_px)
                if m_vulns:
                    tc = max(x["cvss"] for x in m_vulns)
                    ts = "Critical" if tc >= 9.0 else ("High" if tc >= 7.0 else "Medium")
                    ev_m = " | ".join(f"{x['pkg']}@{x['ver']} ({', '.join(x['cves'][:2])})" for x in m_vulns[:8])
                    m_pkg_lbl = "1 package" if len(m_vulns) == 1 else f"{len(m_vulns)} packages"
                    db.upsert_finding(
                        project_id, "SPECTRE-SCA",
                        f"Vulnerable Dependencies in Exposed {mname} ({m_pkg_lbl})",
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


