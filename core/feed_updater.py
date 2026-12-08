"""
SPECTRE Autonomous CISA KEV & Advisory Feed Synchronizer
========================================================
Maintains a local offline cache of the official CISA Known Exploited
Vulnerabilities (KEV) catalog (`workspaces/cisa_kev_cache.json`) and enriches
discovered CVE findings with active exploitation metadata so SPECTRE continues
to receive threat-intelligence updates autonomously without external AI APIs.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from core.models import resolve_writable_runtime_dir

ROOT_DIR = Path(__file__).resolve().parent.parent
RUNTIME_DIR = resolve_writable_runtime_dir(ROOT_DIR)
KEV_CACHE_PATH = RUNTIME_DIR / "workspaces" / "cisa_kev_cache.json"
EPSS_CACHE_PATH = RUNTIME_DIR / "workspaces" / "epss_cache.json"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
FIRST_EPSS_URL = "https://api.first.org/data/v1/epss"

BUILTIN_EPSS_HIGH: dict[str, float] = {
    "CVE-2021-44228": 0.975,
    "CVE-2021-41773": 0.974,
    "CVE-2021-42013": 0.973,
    "CVE-2022-22965": 0.972,
    "CVE-2023-23752": 0.971,
    "CVE-2023-46604": 0.970,
    "CVE-2023-46747": 0.968,
    "CVE-2024-27198": 0.966,
    "CVE-2024-3400": 0.965,
    "CVE-2024-4577": 0.962,
    "CVE-2024-23897": 0.958,
    "CVE-2023-38646": 0.955,
    "CVE-2023-27524": 0.951,
    "CVE-2024-6387": 0.892,
    "CVE-2021-23017": 0.745,
}

BUILTIN_KEV_SET: dict[str, str] = {
    "CVE-2021-41773": "Apache HTTP Server 2.4.49 Path Traversal",
    "CVE-2021-42013": "Apache HTTP Server 2.4.49/2.4.50 Path Traversal",
    "CVE-2021-43798": "Grafana Directory Traversal",
    "CVE-2022-22965": "Spring Framework Spring4Shell",
    "CVE-2023-23752": "Joomla Improper Access Check",
    "CVE-2023-34362": "Progress MOVEit Transfer SQLi",
    "CVE-2023-44487": "HTTP/2 Rapid Reset Resource Exhaustion",
    "CVE-2023-46805": "Ivanti Connect Secure Auth Bypass",
    "CVE-2023-7028": "GitLab Account Takeover via Password Reset",
    "CVE-2024-23897": "Jenkins CLI Arbitrary File Read",
    "CVE-2024-27198": "JetBrains TeamCity Auth Bypass",
    "CVE-2024-3400": "Palo Alto PAN-OS GlobalProtect",
    "CVE-2024-4577": "PHP-CGI Argument Handling",
    "CVE-2024-4956": "Sonatype Nexus Repository 3 Path Traversal",
    "CVE-2024-6387": "OpenSSH regreSSHion Signal Handler Race Condition",
}


def verify_feed_manifest_sha256(target_path: str | Path) -> dict[str, Any]:
    """Verifies `<target_path>.sha256` cryptographic digest before trusting cached feeds."""
    pf = Path(target_path)
    if not pf.is_file():
        return {"verified": False, "manifest_present": False, "reason": "missing_file"}
    h = hashlib.sha256()
    size_b = 0
    try:
        with pf.open("rb") as fh:
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                h.update(chunk)
                size_b += len(chunk)
    except OSError:
        return {"verified": False, "manifest_present": False, "reason": "read_failed"}
    actual = h.hexdigest()
    man_pf = pf.with_name(pf.name + ".sha256")
    if not man_pf.is_file():
        return {"verified": True, "manifest_present": False, "sha256": actual, "bytes": size_b}
    try:
        parts = man_pf.read_text(encoding="utf-8", errors="ignore").strip().split()
        expected = parts[0].lower() if parts else ""
    except OSError:
        return {"verified": False, "manifest_present": True, "sha256": actual, "reason": "manifest_read_failed"}
    return {
        "verified": bool(expected and expected == actual),
        "manifest_present": True,
        "sha256": actual,
        "expected_sha256": expected,
        "bytes": size_b,
    }


def load_local_kev_map() -> dict[str, str]:
    kev_map = dict(BUILTIN_KEV_SET)
    try:
        import sqlite3
        from core.threat_intel_pack import INTEL_DB_PATH
        if INTEL_DB_PATH.is_file():
            conn = sqlite3.connect(f"file:{INTEL_DB_PATH}?mode=ro", uri=True)
            try:
                for cid, vend, prod, summ, ransom in conn.execute(
                    "SELECT cve_id, vendor, product, summary, ransomware_use FROM cve_advisories WHERE is_kev = 1"
                ):
                    r_tag = " [Ransomware-Linked]" if str(ransom).lower() == "known" else ""
                    kev_map[str(cid).upper()] = f"{vend} {prod}: {summ[:80]}{r_tag}"[:140]
            finally:
                conn.close()
    except Exception:
        pass
    if KEV_CACHE_PATH.exists():
        ver_st = verify_feed_manifest_sha256(KEV_CACHE_PATH)
        if ver_st.get("manifest_present") and not ver_st.get("verified"):
            return kev_map
        try:
            data = json.loads(KEV_CACHE_PATH.read_text(encoding="utf-8", errors="ignore"))
            for item in data.get("vulnerabilities", []):
                cid = str(item.get("cveID") or "").strip().upper()
                vend = str(item.get("vendorProject") or "").strip()
                prod = str(item.get("product") or "").strip()
                vname = str(item.get("vulnerabilityName") or item.get("shortDescription") or "CISA KEV").strip()
                ransom = str(item.get("knownRansomwareCampaignUse") or "").strip()
                if cid.startswith("CVE-"):
                    prefix = f"{vend} {prod}: ".strip(": ") if (vend or prod) else ""
                    r_tag = " [Ransomware-Linked]" if ransom.lower() == "known" else ""
                    kev_map[cid] = f"{prefix}{vname}{r_tag}"[:140]
        except Exception:
            pass
    return kev_map


def _normalize_feed_proxies(proxies: dict[str, str] | None) -> tuple[bool, dict[str, str] | None]:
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


def _extract_feed_proxy_url(proxies: dict[str, str] | None) -> tuple[bool, str]:
    px_ok, clean_px = _normalize_feed_proxies(proxies)
    if not px_ok:
        return False, ""
    if not clean_px:
        return True, ""
    px_u = str(clean_px.get("https") or clean_px.get("http") or next(iter(clean_px.values()), "")).strip()
    return True, px_u


def sync_cisa_kev_feed(timeout: float = 12.0, proxies: dict[str, str] | None = None) -> dict[str, Any]:
    """Downloads the latest official CISA KEV JSON catalog atomically with ETag/If-Modified-Since via Go native engine."""
    import os
    from core.native_bridge import fast_go_http_exchange

    px_ok, px_u = _extract_feed_proxy_url(proxies)
    if not px_ok:
        return {"ok": False, "count": len(load_local_kev_map()), "error": "Unsupported proxy scheme", "path": str(KEV_CACHE_PATH)}
    KEV_CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
    meta_pf = KEV_CACHE_PATH.with_suffix(".meta.json")
    req_hdrs: dict[str, str] = {}
    if KEV_CACHE_PATH.is_file() and meta_pf.is_file():
        try:
            meta = json.loads(meta_pf.read_text(encoding="utf-8"))
            if meta.get("etag"):
                req_hdrs["If-None-Match"] = str(meta["etag"])
            if meta.get("last_modified"):
                req_hdrs["If-Modified-Since"] = str(meta["last_modified"])
        except Exception:
            pass
    try:
        if not CISA_KEV_URL.lower().startswith("https://"):
            return {"ok": False, "count": len(load_local_kev_map()), "error": "HTTPS required", "path": str(KEV_CACHE_PATH)}
        rep = fast_go_http_exchange(
            "GET",
            CISA_KEV_URL,
            headers=req_hdrs or None,
            proxy_url=px_u,
            verify_tls=True,
            require_https=True,
            follow_redirects=True,
            strict_block_unscoped_loopback=True,
            max_bytes=8388608,
            timeout_ms=int(max(1.0, float(timeout)) * 1000),
        )
        if not rep.get("ok"):
            return {
                "ok": False,
                "count": len(load_local_kev_map()),
                "error": str(rep.get("error") or "Transport error"),
                "path": str(KEV_CACHE_PATH),
            }
        final_u = str(rep.get("final_url") or CISA_KEV_URL)
        if not final_u.lower().startswith("https://"):
            return {"ok": False, "count": len(load_local_kev_map()), "error": "HTTPS downgrade blocked", "path": str(KEV_CACHE_PATH)}
        sc = int(rep.get("status_code") or 0)
        if sc == 304 and KEV_CACHE_PATH.is_file():
            return {"ok": True, "count": len(load_local_kev_map()), "catalog_version": "cached-304", "path": str(KEV_CACHE_PATH)}
        raw_txt = bytes(rep.get("body_bytes") or b"").decode("utf-8", errors="ignore")
        if sc == 200 and '"vulnerabilities"' in raw_txt[:2000]:
            data = json.loads(raw_txt)
            vulns = data.get("vulnerabilities", [])
            payload_bytes = json.dumps(data, ensure_ascii=False).encode("utf-8")
            sha_hex = hashlib.sha256(payload_bytes).hexdigest()
            tmp_pf = KEV_CACHE_PATH.with_name(f".cisa_kev_cache.json.tmp.{os.getpid()}")
            tmp_pf.write_bytes(payload_bytes)
            os.replace(tmp_pf, KEV_CACHE_PATH)
            man_pf = KEV_CACHE_PATH.with_name(KEV_CACHE_PATH.name + ".sha256")
            man_tmp = KEV_CACHE_PATH.with_name(f".cisa_kev_cache.sha256.tmp.{os.getpid()}")
            man_tmp.write_text(f"{sha_hex}  {KEV_CACHE_PATH.name}\n", encoding="utf-8")
            os.replace(man_tmp, man_pf)
            resp_hdrs = rep.get("headers") or {}
            etag_v = str(resp_hdrs.get("ETag") or resp_hdrs.get("Etag") or "")
            lm_v = str(resp_hdrs.get("Last-Modified") or "")
            meta_obj = {"etag": etag_v, "last_modified": lm_v, "sha256": sha_hex}
            meta_pf.write_text(json.dumps(meta_obj), encoding="utf-8")
            return {
                "ok": True,
                "count": len(vulns),
                "catalog_version": str(data.get("catalogVersion") or ""),
                "date_released": str(data.get("dateReleased") or ""),
                "sha256": sha_hex,
                "manifest_path": str(man_pf),
                "path": str(KEV_CACHE_PATH),
            }
    except Exception as exc:
        return {"ok": False, "count": len(load_local_kev_map()), "error": str(exc), "path": str(KEV_CACHE_PATH)}
    return {"ok": False, "count": len(load_local_kev_map()), "error": "Invalid response", "path": str(KEV_CACHE_PATH)}


def get_epss_scores(
    cve_ids: list[str],
    allow_online: bool = False,
    proxies: dict[str, str] | None = None,
) -> dict[str, float]:
    scores = dict(BUILTIN_EPSS_HIGH)
    if EPSS_CACHE_PATH.is_file():
        try:
            cached = json.loads(EPSS_CACHE_PATH.read_text(encoding="utf-8"))
            for k, v in (cached or {}).items():
                scores[str(k).upper()] = float(v)
        except Exception:
            pass
    try:
        from core.threat_intel_pack import lookup_cve_offline
        for raw_cid in cve_ids:
            cid_u = str(raw_cid or "").strip().upper()
            if cid_u.startswith("CVE-") and cid_u not in scores:
                db_row = lookup_cve_offline(cid_u)
                if db_row and float(db_row.get("epss_score") or 0.0) > 0.0:
                    scores[cid_u] = float(db_row["epss_score"])
    except Exception:
        pass
    missing = [c.upper() for c in cve_ids if c.upper().startswith("CVE-") and c.upper() not in scores][:30]
    px_ok, px_u = _extract_feed_proxy_url(proxies)
    if allow_online and missing and px_ok:
        try:
            import urllib.parse as _up_ep
            from core.native_bridge import fast_go_http_exchange

            q_ep = _up_ep.urlencode({"cve": ",".join(missing)})
            rep_ep = fast_go_http_exchange(
                "GET",
                f"{FIRST_EPSS_URL}?{q_ep}",
                proxy_url=px_u,
                verify_tls=True,
                require_https=True,
                follow_redirects=True,
                strict_block_unscoped_loopback=True,
                max_bytes=524288,
                timeout_ms=3500,
            )
            if rep_ep.get("ok") and int(rep_ep.get("status_code") or 0) == 200:
                ep_obj = json.loads(bytes(rep_ep.get("body_bytes") or b"").decode("utf-8", errors="ignore"))
                for row in (ep_obj.get("data") or []):
                    cid = str(row.get("cve") or "").upper()
                    ep = float(row.get("epss") or 0.0)
                    if cid:
                        scores[cid] = ep
                EPSS_CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
                EPSS_CACHE_PATH.write_text(json.dumps(scores), encoding="utf-8")
        except Exception:
            pass
    return {c.upper(): scores[c.upper()] for c in cve_ids if c.upper() in scores}


def enrich_project_findings_with_kev(
    db: Any,
    project_id: int,
    log_fn: Any = None,
    allow_online_epss: bool = False,
    proxies: dict[str, str] | None = None,
) -> int:
    """Tags discovered project CVE findings with CISA KEV and FIRST.org EPSS probability metadata."""
    kev_map = load_local_kev_map()
    bundle = db.get_project_bundle(project_id)
    findings = bundle.get("findings", [])
    cve_re = re.compile(r"\b(CVE-\d{4}-\d{4,7})\b", re.I)
    all_cves = sorted({m.upper() for f in findings for m in cve_re.findall(f"{f.get('title', '')} {f.get('evidence', '')}")})
    epss_map = get_epss_scores(all_cves, allow_online=allow_online_epss, proxies=proxies) if all_cves else {}
    enriched = 0
    for f in findings:
        ev_cur = str(f.get("evidence") or "")
        blob = f"{f.get('title', '')} {ev_cur}"
        cves_here = list(dict.fromkeys(m.upper() for m in cve_re.findall(blob)))
        matched_kev = [c for c in cves_here if c in kev_map]
        top_epss = max((epss_map.get(c, 0.0) for c in cves_here), default=0.0)
        tags_to_add: list[str] = []
        if matched_kev and "[CISA-KEV" not in ev_cur:
            tags_to_add.append(f"[CISA-KEV Catalog Match: {', '.join(matched_kev[:4])}]")
        if top_epss >= 0.50 and "[EPSS:" not in ev_cur:
            tags_to_add.append(f"[EPSS: {top_epss * 100:.1f}%]")
        if tags_to_add:
            db.upsert_finding(
                project_id,
                f.get("agent", "SPECTRE-Web"),
                f["title"],
                f.get("category", "Vulnerable & Outdated Components"),
                f.get("severity", "High"),
                float(f.get("cvss_score") or 7.5),
                f.get("cvss_vector", ""),
                f.get("cwe", "CWE-1104"),
                f.get("owasp", "A06:2021 - Vulnerable and Outdated Components"),
                f.get("asset", ""),
                ev_cur + " | " + " ".join(tags_to_add),
                f.get("root_cause", ""),
                f.get("remediation", ""),
                confidence=f.get("confidence", "High"),
                triage_status=f.get("triage_status", "Verified"),
            )
            enriched += 1
    if enriched and log_fn:
        log_fn(f"  [KEV+EPSS] {enriched} ta CVE topilmasi CISA KEV va FIRST.org EPSS ehtimolligi bilan boyitildi.")
    return enriched


BUILTIN_FEED_ED25519_PUBLIC_KEY_PEM = (
    "-----BEGIN PUBLIC KEY-----\n"
    "MCowBQYDK2VwAyEAPiai774TlYz3UN5dnVO4Sd3B0ZT2zmWbQ6DjGRvAy+Y=\n"
    "-----END PUBLIC KEY-----\n"
)
_SIGNED_FEED_DOMAIN_PREFIX = b"spectre-signed-feed-v1\n"
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX128_RE = re.compile(r"^[0-9a-f]{128}$", re.I)


def _decode_ed25519_sig_bytes(raw_sig: str) -> bytes | None:
    s = (raw_sig or "").strip()
    if not s:
        return None
    if _HEX128_RE.match(s):
        return bytes.fromhex(s)
    try:
        dec = base64.b64decode(s, validate=True)
        return dec if len(dec) == 64 else None
    except Exception:
        return None


def _load_ed25519_public_key(public_key_pem: str | bytes | Path | None) -> Ed25519PublicKey | None:
    try:
        if public_key_pem is None:
            cfg_pub = ROOT_DIR / "config" / "feed_signing_ed25519.pub"
            pem_b = cfg_pub.read_bytes() if cfg_pub.is_file() else BUILTIN_FEED_ED25519_PUBLIC_KEY_PEM.encode("utf-8")
        elif isinstance(public_key_pem, Path):
            pem_b = public_key_pem.read_bytes()
        elif isinstance(public_key_pem, bytes):
            pem_b = public_key_pem
        else:
            s_val = str(public_key_pem).strip()
            if "BEGIN PUBLIC KEY" not in s_val and Path(s_val).is_file():
                pem_b = Path(s_val).read_bytes()
            else:
                pem_b = s_val.encode("utf-8")
        loaded = serialization.load_pem_public_key(pem_b)
        return loaded if isinstance(loaded, Ed25519PublicKey) else None
    except Exception:
        return None


def sign_feed_bundle_ed25519(
    payload_obj: dict[str, Any],
    private_key_pem: str | bytes,
    feed_id: str = "spectre-delta-v1",
    spdx_license: str = "CC-BY-4.0",
) -> dict[str, Any]:
    """Creates a canonical SHA-256 + Ed25519 signed delta-feed bundle envelope."""
    priv_b = private_key_pem.encode("utf-8") if isinstance(private_key_pem, str) else bytes(private_key_pem)
    priv_k = serialization.load_pem_private_key(priv_b, password=None)
    if not isinstance(priv_k, Ed25519PrivateKey):
        raise ValueError("Ed25519PrivateKey required for feed signing")
    canon_json = json.dumps(payload_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    payload_bytes = canon_json.encode("utf-8")
    sha_hex = hashlib.sha256(payload_bytes).hexdigest()
    msg = _SIGNED_FEED_DOMAIN_PREFIX + sha_hex.encode("ascii") + b"\n" + payload_bytes
    sig_hex = priv_k.sign(msg).hex()
    return {
        "schema": "spectre-signed-feed-v1",
        "feed_id": str(feed_id),
        "timestamp": int(time.time()),
        "spdx_license": str(spdx_license),
        "payload_sha256": sha_hex,
        "signature_ed25519": sig_hex,
        "payload": payload_obj,
    }


def verify_and_apply_signed_feed_bundle(
    bundle_path: str | Path,
    public_key_pem: str | bytes | Path | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """
    Verifies Ed25519 signature + SHA-256 manifest digest on a delta-feed bundle and atomically
    applies CVE / Distro LSC / CPE 2.3 records into `intel/spectre_intel.db` without compilers.
    """
    pf = Path(bundle_path)
    if not pf.is_file():
        return {"ok": False, "verified": False, "applied": 0, "reason": "missing_bundle_file"}
    try:
        f_size = pf.stat().st_size
    except OSError:
        return {"ok": False, "verified": False, "applied": 0, "reason": "stat_failed"}
    if f_size <= 0 or f_size > 67108864:
        return {"ok": False, "verified": False, "applied": 0, "reason": "bundle_size_out_of_bounds"}

    pub_key = _load_ed25519_public_key(public_key_pem)
    if pub_key is None:
        return {"ok": False, "verified": False, "applied": 0, "reason": "invalid_ed25519_public_key"}

    sidecar_man = verify_feed_manifest_sha256(pf)
    if sidecar_man.get("manifest_present") and not sidecar_man.get("verified"):
        return {"ok": False, "verified": False, "applied": 0, "reason": "sidecar_sha256_mismatch"}

    try:
        raw_bytes = pf.read_bytes()
        doc = json.loads(raw_bytes.decode("utf-8"))
    except Exception:
        return {"ok": False, "verified": False, "applied": 0, "reason": "invalid_json_bundle"}
    if not isinstance(doc, dict):
        return {"ok": False, "verified": False, "applied": 0, "reason": "bundle_root_not_object"}

    if "signature_ed25519" in doc or doc.get("schema") == "spectre-signed-feed-v1":
        exp_sha = str(doc.get("payload_sha256") or "").strip().lower()
        sig_b = _decode_ed25519_sig_bytes(str(doc.get("signature_ed25519") or ""))
        if not _HEX64_RE.match(exp_sha) or sig_b is None:
            return {"ok": False, "verified": False, "applied": 0, "reason": "malformed_digest_or_signature"}
        if isinstance(doc.get("payload_json"), str):
            try:
                payload_bytes = doc["payload_json"].encode("utf-8")
                payload_obj = json.loads(doc["payload_json"])
            except Exception:
                return {"ok": False, "verified": False, "applied": 0, "reason": "invalid_payload_json"}
        elif isinstance(doc.get("payload"), dict):
            payload_obj = dict(doc["payload"])
            payload_bytes = json.dumps(doc["payload"], sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        else:
            return {"ok": False, "verified": False, "applied": 0, "reason": "missing_payload"}
        actual_sha = hashlib.sha256(payload_bytes).hexdigest()
        if not hmac.compare_digest(actual_sha, exp_sha):
            return {"ok": False, "verified": False, "applied": 0, "reason": "payload_sha256_mismatch"}
        signed_msg = _SIGNED_FEED_DOMAIN_PREFIX + actual_sha.encode("ascii") + b"\n" + payload_bytes
        try:
            pub_key.verify(sig_b, signed_msg)
        except InvalidSignature:
            return {"ok": False, "verified": False, "applied": 0, "reason": "ed25519_signature_invalid"}
        if "spdx_license" in doc and "spdx_license" not in payload_obj:
            payload_obj["spdx_license"] = doc["spdx_license"]
    else:
        if not sidecar_man.get("manifest_present") or not sidecar_man.get("verified"):
            return {"ok": False, "verified": False, "applied": 0, "reason": "missing_sha256_manifest"}
        sig_pf = pf.with_name(pf.name + ".sig")
        if not sig_pf.is_file():
            sig_pf = pf.with_name(pf.name + ".ed25519")
        if not sig_pf.is_file():
            return {"ok": False, "verified": False, "applied": 0, "reason": "missing_ed25519_sidecar"}
        sig_b = _decode_ed25519_sig_bytes(sig_pf.read_text(encoding="utf-8", errors="ignore"))
        if sig_b is None:
            return {"ok": False, "verified": False, "applied": 0, "reason": "malformed_ed25519_sidecar"}
        actual_sha = str(sidecar_man.get("sha256") or "")
        try:
            pub_key.verify(sig_b, raw_bytes)
        except InvalidSignature:
            return {"ok": False, "verified": False, "applied": 0, "reason": "ed25519_signature_invalid"}
        payload_obj = doc

    from core.threat_intel_pack import apply_verified_intel_delta

    apply_res = apply_verified_intel_delta(payload_obj, db_path=Path(db_path) if db_path is not None else None)
    if not apply_res.get("ok"):
        return {
            "ok": False,
            "verified": False,
            "applied": 0,
            "reason": str(apply_res.get("reason") or "delta_apply_failed"),
        }
    return {
        "ok": True,
        "verified": True,
        "sha256": actual_sha,
        "applied": int(apply_res.get("applied") or 0),
        "cve_rows": int(apply_res.get("cve_rows") or 0),
        "tech_rows": int(apply_res.get("tech_rows") or 0),
        "favicon_rows": int(apply_res.get("favicon_rows") or 0),
        "db_path": str(apply_res.get("db_path") or ""),
    }
