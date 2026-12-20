"""DEADHAND CI/CD Workflow & Registry Credential Hygiene Auditor (Rust AST/Lexical Bridge)."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from core.models import safe_yaml_load_fallback, walk_safe_repo_files
from core.native_bridge import fast_rust_audit_iac_and_cicd
from core.plugin_runner import QoD

_UNQUOTED_GHA_EXPR_RE = re.compile(r"(:\s*)(\$\{\{[^\n]+)$", re.M)


def _rows_from_rust(raw_res: Any) -> list[tuple[str, str, float, str, str]]:
    if not isinstance(raw_res, list):
        return []
    out: list[tuple[str, str, float, str, str]] = []
    for it in raw_res:
        if isinstance(it, dict) and it.get("title"):
            out.append((
                str(it["title"]),
                str(it.get("severity") or "Medium"),
                float(it.get("cvss") or 5.0),
                str(it.get("cwe") or "CWE-200"),
                str(it.get("remediation") or ""),
            ))
    return out


def _norm_yaml_node(node: Any, _budget: list[int] | None = None, _depth: int = 0) -> Any:
    b = [25000] if _budget is None else _budget
    b[0] -= 1
    if b[0] < 0 or _depth > 48:
        raise ValueError("yaml_node_budget_exceeded")
    if isinstance(node, dict):
        return {("on" if k is True else str(k)): _norm_yaml_node(v, b, _depth + 1) for k, v in node.items()}
    if isinstance(node, list):
        return [_norm_yaml_node(x, b, _depth + 1) for x in node]
    if node is None or isinstance(node, (bool, int, float, str)):
        return node
    return str(node)


def _yaml_to_ast_json(content: str) -> str:
    raw = content or ""
    if not raw or len(raw) > 524288:
        return ""
    if len(re.findall(r"(?:^|\s)&[A-Za-z0-9_\-]+", raw)) > 16 and len(re.findall(r"\*[A-Za-z0-9_\-]+", raw)) > 64:
        return ""
    try:
        doc = safe_yaml_load_fallback(raw)
    except Exception:
        patched = _UNQUOTED_GHA_EXPR_RE.sub(lambda m: m.group(1) + json.dumps(m.group(2).strip()), raw)
        try:
            doc = safe_yaml_load_fallback(patched)
        except Exception:
            return ""
    if not isinstance(doc, dict) or not doc:
        return ""
    try:
        return json.dumps(_norm_yaml_node(doc), ensure_ascii=False, separators=(",", ":"))
    except ValueError:
        return ""


def audit_cicd_and_app_configs(filename: str, content: str) -> list[tuple[str, str, float, str, str]]:
    fn = (filename or "").lower()
    txt = content or ""
    if fn == ".gitlab-ci.yml":
        ast_json = _yaml_to_ast_json(txt)
        return _rows_from_rust(fast_rust_audit_iac_and_cicd("GITLAB_AST", filename, ast_json)) if ast_json else []
    if fn in ("jenkinsfile", "application.properties", "application.yml", "application.yaml", ".env.production"):
        return _rows_from_rust(fast_rust_audit_iac_and_cicd("APP_CFG", filename, txt))
    return []


def audit_github_workflow_yaml(content: str) -> list[tuple[str, str, float, str, str]]:
    ast_json = _yaml_to_ast_json(content or "")
    if not ast_json:
        return []
    return _rows_from_rust(fast_rust_audit_iac_and_cicd("GHA_AST", "workflow.yml", ast_json))


def audit_registry_config_text(filename: str, content: str) -> list[tuple[str, str, float, str, str]]:
    return _rows_from_rust(fast_rust_audit_iac_and_cicd("REGISTRY_CFG", filename, content or ""))


def run_cicd_and_registry_audit(
    db: Any,
    project_id: int,
    code_paths: list[str],
    log_fn: Any,
    only_rel_files: set[str] | None = None,
) -> int:
    written = 0
    if isinstance(code_paths, (str, Path)):
        code_paths = [str(code_paths)]
    for cp in code_paths:
        if not cp:
            continue
        try:
            root = Path(cp).resolve()
        except OSError:
            continue
        if not root.is_dir():
            continue
        root_res = root

        def _in_diff(pf: Path) -> bool:
            if only_rel_files is None:
                return True
            try:
                rel = str(pf.resolve().relative_to(root_res)).replace("\\", "/").removeprefix("./").lstrip("/")
            except ValueError:
                return False
            return rel in only_rel_files

        wf_dir = root / ".github" / "workflows"
        wf_files = (
            [
                f for f in sorted(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml")))
                if f.is_file() and not f.is_symlink() and f.resolve().is_relative_to(root_res) and f.stat().st_size <= 524288 and _in_diff(f)
            ]
            if wf_dir.is_dir() and not wf_dir.is_symlink()
            else []
        )
        for wf in wf_files[:30]:
            try:
                txt = wf.read_text(encoding="utf-8", errors="ignore")[:524288]
            except Exception:
                continue
            for title, sev, cvss, cwe, rem in audit_github_workflow_yaml(txt):
                db.upsert_finding(
                    project_id, "DEADHAND-CICD", title,
                    "CI/CD Pipeline Security", sev, cvss,
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N", cwe,
                    "A08:2021 - Software and Data Integrity Failures", str(wf),
                    f"Workflow: {wf.name}",
                    f"`.github/workflows/{wf.name}` CI/CD quvurida xavfli trigger yoki shell kontekst interpolyatsiyasi aniqlandi.",
                    rem, confidence=QoD.HEADER_CONFIG,
                )
                written += 1

        extra_cfg_names = {".npmrc", ".pypirc", ".gitlab-ci.yml", "jenkinsfile", "application.properties", "application.yml", "application.yaml", ".env.production"}
        for rc_file in walk_safe_repo_files(
            root,
            max_files=360,
            max_bytes=524288,
            match_fn=lambda pf: pf.name.lower() in extra_cfg_names and _in_diff(pf),
        ):
            fn_l = rc_file.name.lower()
            if fn_l in extra_cfg_names:
                try:
                    rtxt = rc_file.read_text(encoding="utf-8", errors="ignore")[:524288]
                except Exception:
                    continue
                combined = (
                    audit_registry_config_text(rc_file.name, rtxt)
                    if fn_l in (".npmrc", ".pypirc")
                    else audit_cicd_and_app_configs(rc_file.name, rtxt)
                )
                for title, sev, cvss, cwe, rem in combined:
                    db.upsert_finding(
                        project_id, "DEADHAND-CICD", title,
                        "Supply-Chain / Credential Exposure", sev, cvss,
                        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", cwe,
                        "A07:2021 - Identification and Authentication Failures", str(rc_file),
                        f"Config/Pipeline: {rc_file.name}",
                        f"`{rc_file.name}` faylida xavfli CI/CD konstruksiyasi yoki ochiq maxfiy kalit aniqlandi.",
                        rem, confidence=QoD.HEADER_CONFIG,
                    )
                    written += 1
    if written and log_fn:
        log_fn(f"  [CICD-AUDITOR] GitHub Actions va reestr konfiguratsiyasi: {written} ta muammo aniqlandi.")
    return written
