"""DEADHAND Cloud-Native Infrastructure-as-Code (IaC) & Container Security Auditor (Rust AST/Lexical Bridge)."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from core.models import safe_yaml_load_all_fallback, safe_yaml_load_fallback, walk_safe_repo_files
from core.native_bridge import (
    fast_rust_audit_iac_and_cicd,
    fast_rust_audit_k8s_posture,
)
from core.plugin_runner import QoD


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


def audit_dockerfile_text(content: str) -> list[tuple[str, str, float, str, str]]:
    return _rows_from_rust(fast_rust_audit_iac_and_cicd("DOCKERFILE", "Dockerfile", content or ""))


def _safe_yaml_load(content: str, multi: bool = False) -> Any:
    raw = content or ""
    if not raw or len(raw) > 524288:
        return [] if multi else {}
    if len(re.findall(r"(?:^|\s)&[A-Za-z0-9_\-]+", raw)) > 16 and len(re.findall(r"\*[A-Za-z0-9_\-]+", raw)) > 64:
        return [] if multi else {}
    return safe_yaml_load_all_fallback(raw) if multi else (safe_yaml_load_fallback(raw) or {})


def audit_compose_yaml(content: str) -> list[tuple[str, str, float, str, str]]:
    try:
        doc = _safe_yaml_load(content, multi=False)
        if not isinstance(doc, dict) or not isinstance(doc.get("services"), dict):
            return []
        ast_json = json.dumps(_norm_yaml_node(doc), ensure_ascii=False, separators=(",", ":"))
    except Exception:
        return []
    return _rows_from_rust(fast_rust_audit_iac_and_cicd("COMPOSE_AST", "docker-compose.yml", ast_json))


def audit_k8s_yaml(content: str) -> list[tuple[str, str, float, str, str]]:
    try:
        docs = [d for d in _safe_yaml_load(content, multi=True) if isinstance(d, dict)]
        if not docs:
            return []
        ast_json = json.dumps(_norm_yaml_node(docs), ensure_ascii=False, separators=(",", ":"))
    except Exception:
        return []
    issues = _rows_from_rust(fast_rust_audit_iac_and_cicd("K8S_AST", "k8s.yaml", ast_json))
    existing_rules = {it[0] for it in issues}
    for r_hit in fast_rust_audit_k8s_posture(content):
        rule_code = str(r_hit.get("rule") or "")
        w_name = str(r_hit.get("name") or "workload")
        if rule_code == "K8S_WEBHOOK_FAIL_OPEN":
            t_str = f"Kubernetes Admission Webhook Configured Fail-Open ({w_name}: failurePolicy=Ignore)"
            if t_str not in existing_rules:
                existing_rules.add(t_str)
                issues.append((
                    t_str, "High", 8.0, "CWE-636",
                    "Admission webhook konfiguratsiyasida `failurePolicy: Fail` o'rnating.",
                ))
        elif rule_code == "K8S_UNCONFINED_EBPF_CAPABILITY":
            t_str = f"Kubernetes Workload Grants Unconfined eBPF/Kernel Capability ({w_name})"
            if t_str not in existing_rules:
                existing_rules.add(t_str)
                issues.append((
                    t_str, "High", 8.3, "CWE-250",
                    "`seccompProfile.type: RuntimeDefault` yoqing yoki `CAP_BPF`/`CAP_PERFMON` imtiyozlarini olib tashlang.",
                ))
    return issues


def audit_terraform_hcl(content: str) -> list[tuple[str, str, float, str, str]]:
    rep = fast_rust_audit_iac_and_cicd("TERRAFORM", "main.tf", content or "")
    return _rows_from_rust(rep.get("findings") if isinstance(rep, dict) else [])


def audit_helm_or_ansible_yaml(filename: str, content: str) -> list[tuple[str, str, float, str, str]]:
    try:
        doc = _safe_yaml_load(content, multi=False)
        if not isinstance(doc, (dict, list)) or not doc:
            return []
        ast_json = json.dumps(_norm_yaml_node(doc), ensure_ascii=False, separators=(",", ":"))
    except Exception:
        return []
    return _rows_from_rust(fast_rust_audit_iac_and_cicd("HELM_ANSIBLE_AST", filename, ast_json))


def audit_nginx_conf_text(content: str) -> list[tuple[str, str, float, str, str]]:
    return _rows_from_rust(fast_rust_audit_iac_and_cicd("NGINX", "nginx.conf", content or ""))


def _is_iac_candidate(fp: Path) -> bool:
    fn = fp.name.lower()
    return (
        fn == "dockerfile"
        or fn.startswith("dockerfile.")
        or fn in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")
        or fn.endswith(".tf")
        or fn == "nginx.conf"
        or (fn.endswith(".conf") and "nginx" in str(fp).lower())
        or fn.endswith((".yml", ".yaml"))
    )


def run_iac_security_audit(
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

        def _match_iac(fp: Path) -> bool:
            if not _is_iac_candidate(fp):
                return False
            if only_rel_files is None:
                return True
            try:
                rel = str(fp.resolve().relative_to(root)).replace("\\", "/").removeprefix("./").lstrip("/")
            except ValueError:
                return False
            return rel in only_rel_files

        for fp in walk_safe_repo_files(root, max_files=360, max_bytes=524288, match_fn=_match_iac):
            fn = fp.name.lower()
            is_docker = fn == "dockerfile" or fn.startswith("dockerfile.")
            is_compose = fn in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")
            is_tf = fn.endswith(".tf")
            is_nginx = fn == "nginx.conf" or (fn.endswith(".conf") and "nginx" in str(fp).lower())
            is_yaml = fn.endswith((".yml", ".yaml")) and not is_compose
            if not (is_docker or is_compose or is_tf or is_nginx or is_yaml):
                continue
            try:
                txt = fp.read_text(encoding="utf-8", errors="ignore")[:524288]
            except Exception:
                continue
            found: list[tuple[str, str, float, str, str]] = []
            if is_docker:
                found = audit_dockerfile_text(txt)
            elif is_compose:
                found = audit_compose_yaml(txt)
            elif is_tf:
                found = audit_terraform_hcl(txt)
            elif is_nginx:
                found = audit_nginx_conf_text(txt)
            elif is_yaml and "apiVersion:" in txt and "kind:" in txt:
                found = audit_k8s_yaml(txt)
            elif is_yaml:
                found = audit_helm_or_ansible_yaml(fp.name, txt)
            for title, sev, cvss, cwe, rem in found:
                db.upsert_finding(
                    project_id, "DEADHAND-IaC", title,
                    "Cloud & Container IaC Security", sev, cvss,
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", cwe,
                    "A05:2021 - Security Misconfiguration", str(fp),
                    f"IaC File: {fp.name} | Rule verified deterministically",
                    f"`{fp.name}` infratuzilma konfiguratsiyasida konteyner yoki bulut xavfsizligi kamchiligi aniqlandi.",
                    rem, confidence=QoD.HEADER_CONFIG,
                )
                written += 1
    if written and log_fn:
        log_fn(f"  [IAC-AUDITOR] Konteyner/Kubernetes/Terraform tahlili: {written} ta IaC xavfsizlik muammosi aniqlandi.")
    return written

