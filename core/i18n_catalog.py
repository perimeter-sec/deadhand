"""
SPECTRE 9-Language Enterprise Localization Catalog (`core/i18n_catalog.py`)
===========================================================================
Provides SHA-256-verified translations across all 9 canonical languages in exact order:
  1. English (`en`, default)
  2. Russian (`ru` — Русский)
  3. French (`fr` — Français)
  4. German (`de` — Deutsch)
  5. Portuguese (`pt` — Português)
  6. Arabic (`ar` — العربية, RTL `dir="rtl"`)
  7. Chinese (`zh` — 简体中文)
  8. Korean (`ko` — 한국어)
  9. Uzbek (`uz` — O'zbek)
"""
from __future__ import annotations

import functools
import hashlib
import json
import os
from pathlib import Path
from typing import Any

SUPPORTED_LANGUAGE_CODES: tuple[str, ...] = ("en", "ru", "fr", "de", "pt", "ar", "zh", "ko", "uz")
DEFAULT_LANGUAGE: str = "en"
RTL_LANGUAGES: frozenset[str] = frozenset({"ar"})
CATALOG_PATH: Path = Path(__file__).resolve().parent.parent / "config" / "i18n_9lang_catalog.json"


def normalize_lang_code(raw: str | None) -> str:
    code = str(raw or os.environ.get("SPECTRE_LANG") or DEFAULT_LANGUAGE).strip().lower()
    if "-" in code:
        code = code.split("-", 1)[0]
    if "_" in code:
        code = code.split("_", 1)[0]
    return code if code in SUPPORTED_LANGUAGE_CODES else DEFAULT_LANGUAGE


def is_rtl_language(lang: str | None) -> bool:
    return normalize_lang_code(lang) in RTL_LANGUAGES


def text_direction(lang: str | None) -> str:
    return "rtl" if is_rtl_language(lang) else "ltr"


@functools.lru_cache(maxsize=1)
def load_i18n_catalog() -> dict[str, Any]:
    doc = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    translations = doc.get("translations") or {}
    canon = json.dumps(translations, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    got_sha = hashlib.sha256(canon).hexdigest()
    exp_sha = str(doc.get("catalog_sha256") or "").strip().lower()
    if exp_sha and got_sha != exp_sha:
        raise ValueError("i18n_9lang_catalog.json SHA-256 integrity mismatch")
    return doc


def get_ordered_languages() -> list[dict[str, str]]:
    return list(load_i18n_catalog().get("languages") or [])


def tr(key: str, lang: str | None = None, **kwargs: Any) -> str:
    code = normalize_lang_code(lang)
    translations = load_i18n_catalog().get("translations") or {}
    lang_map = translations.get(code) or translations.get(DEFAULT_LANGUAGE) or {}
    fallback_map = translations.get(DEFAULT_LANGUAGE) or {}
    template = str(lang_map.get(key) or fallback_map.get(key) or key)
    if kwargs:
        for k, v in kwargs.items():
            template = template.replace("{" + str(k) + "}", str(v))
    return template


def localize_severity(sev: str | None, lang: str | None = None) -> str:
    raw = str(sev or "").strip()
    key_map = {
        "critical": "sev_critical",
        "high": "sev_high",
        "medium": "sev_medium",
        "low": "sev_low",
    }
    k = key_map.get(raw.lower())
    return tr(k, lang) if k else raw


def localize_triage_status(status: str | None, lang: str | None = None) -> str:
    raw = str(status or "").strip()
    key_map = {
        "verified": "st_verified",
        "remediated": "st_remediated",
        "risk-accepted": "st_risk_accepted",
        "manual-review": "st_manual_review",
    }
    k = key_map.get(raw.lower())
    return tr(k, lang) if k else raw


def localize_finding_category(cat: str | None, lang: str | None = None) -> str:
    raw = str(cat or "").strip()
    code = normalize_lang_code(lang)
    if code == DEFAULT_LANGUAGE or not raw:
        return raw
    low = raw.lower()
    if "sast" in low or "static" in low or "taint" in low:
        return tr("cat_sast", code)
    if "sca" in low or "supply" in low or "dependen" in low or "sbom" in low:
        return tr("cat_sca", code)
    if "ci/cd" in low or "cicd" in low or "workflow" in low or "pipeline" in low:
        return tr("cat_cicd", code)
    if "iac" in low or "container" in low or "docker" in low or "k8s" in low or "kubernetes" in low:
        return tr("cat_iac", code)
    if "bola" in low or "auth" in low or "jwt" in low or "oidc" in low or "rbac" in low:
        return tr("cat_authz", code)
    if "socket" in low or "network" in low or "protocol" in low or "tls" in low or "dns" in low:
        return tr("cat_network", code)
    if "web" in low or "api" in low or "cors" in low or "csp" in low or "header" in low:
        return tr("cat_web_api", code)
    return raw
