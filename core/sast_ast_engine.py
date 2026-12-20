"""DEADHAND Intra-Procedural AST Taint-Flow & Sanitizer-Aware SAST Engine."""
from __future__ import annotations

import ast
import re
from typing import Any

from core.native_bridge import (
    SAST_MASK_ENTRY_POINT,
    SAST_MASK_SHARP_EDGES,
    SAST_MASK_TOCTOU,
    fast_rust_sast_polyglot,
    fast_rust_taint_flow_v2,
    fast_sast_prefilter_mask,
)

_SQL_KW_RE = re.compile(
    r"(?is)\b(?:SELECT\s+.+?\s+FROM|INSERT\s+INTO|UPDATE\s+[A-Za-z0-9_.`\"']+\s+SET|DELETE\s+FROM)\b"
)
_DOM_SANITIZER_RE = re.compile(r"(?i)(?:DOMPurify\.sanitize|sanitizeHtml|escapeHtml|xss)\s*\(")
_SAFE_INFRA_PARAMS = {"self", "cls", "db", "conn", "cursor", "cur", "session", "log", "logger"}


def _unpack_rust_taint(ext: str, src_text: str) -> tuple[list[dict[str, Any]], set[int]]:
    res = fast_rust_sast_polyglot("TAINT", ext, src_text or "")
    if not isinstance(res, dict):
        return [], set()
    findings = [f for f in (res.get("findings") or []) if isinstance(f, dict)]
    safe_lines = {int(x) for x in (res.get("safe_lines") or []) if isinstance(x, (int, float, str)) and str(x).isdigit()}
    return findings, safe_lines


_AST_TYPE_SANITIZERS = frozenset({
    "int", "float", "bool", "len", "ord", "hex", "oct", "bin",
    "UUID", "uuid.UUID", "Decimal", "decimal.Decimal",
})
_AST_CMD_SANITIZERS = frozenset({"shlex.quote", "pipes.quote"})


_AST_ATTR_SANITIZERS = frozenset({"quote_name", "Identifier"})


def _expr_uses_names(node: ast.AST, names: set[str], extra_sanitizers: frozenset[str] = frozenset()) -> bool:
    if isinstance(node, ast.Call):
        fn_name = ast.unparse(node.func) if hasattr(ast, "unparse") else ""
        attr_nm = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        if fn_name in _AST_TYPE_SANITIZERS or fn_name in extra_sanitizers or attr_nm in _AST_ATTR_SANITIZERS:
            return False
    if isinstance(node, ast.Name):
        return node.id in names
    return any(_expr_uses_names(ch, names, extra_sanitizers) for ch in ast.iter_child_nodes(node))


def _expr_is_external_source(node: ast.AST, extra_sanitizers: frozenset[str] = frozenset()) -> bool:
    if isinstance(node, ast.Call):
        fn_name = ast.unparse(node.func) if hasattr(ast, "unparse") else ""
        attr_nm = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        if fn_name in _AST_TYPE_SANITIZERS or fn_name in extra_sanitizers or attr_nm in _AST_ATTR_SANITIZERS:
            return False
    if isinstance(node, ast.JoinedStr):
        return any(
            isinstance(ch, ast.FormattedValue) and _expr_is_external_source(ch.value, extra_sanitizers)
            for ch in node.values
        )
    if isinstance(node, ast.BinOp):
        return _expr_is_external_source(node.left, extra_sanitizers) or _expr_is_external_source(node.right, extra_sanitizers)
    src = ast.unparse(node) if hasattr(ast, "unparse") else ""
    return any(tok in src for tok in ("request.", "req.", "sys.argv", "input("))


def _expr_is_formatted_sql(node: ast.AST, tainted: set[str]) -> bool:
    if isinstance(node, ast.JoinedStr):
        const_part = " ".join(c.value for c in node.values if isinstance(c, ast.Constant) and isinstance(c.value, str))
        has_fv = any(isinstance(c, ast.FormattedValue) and (_expr_uses_names(c.value, tainted) or _expr_is_external_source(c.value)) for c in node.values)
        return bool(_SQL_KW_RE.search(const_part)) and has_fv
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        raw_s = ast.unparse(node) if hasattr(ast, "unparse") else ""
        return bool(_SQL_KW_RE.search(raw_s)) and (_expr_uses_names(node, tainted) or _expr_is_external_source(node))
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        raw_s = ast.unparse(node.func.value) if hasattr(ast, "unparse") else ""
        return bool(_SQL_KW_RE.search(raw_s)) and any(_expr_uses_names(a, tainted) or _expr_is_external_source(a) for a in node.args + [kw.value for kw in node.keywords])
    return False


def is_sanitized_sast_line(line: str, rule_title: str) -> bool:
    if "DOM-Based XSS" in rule_title and _DOM_SANITIZER_RE.search(line):
        return True
    if "SQL Injection" in rule_title:
        if re.search(r"""(?i)(?:execute|query)\s*\(\s*['"`][^'"`{}+]*(?:%s|\?|\$\d+)[^'"`{}+]*['"`]\s*,\s*[\(\[]""", line):
            return True
    return False


def analyze_js_ts_taint_flow(src_text: str) -> tuple[list[dict[str, Any]], set[int]]:
    """Multi-line JS/TS taint tracker + safe literal/parameterized-query suppressor via Rust FFI."""
    findings, safe_lines = _unpack_rust_taint("js", src_text)
    seen: set[tuple[int, str]] = {(int(f.get("lineno") or 0), str(f.get("cwe") or "")) for f in findings}

    try:
        from core.native_bridge import fast_rust_taint_flow_v2
        for rf in fast_rust_taint_flow_v2(src_text, "js"):
            r_ln = int(rf.get("line") or 0)
            r_cwe = str(rf.get("cwe") or "")
            if r_ln > 0 and r_cwe and r_ln not in safe_lines and (r_ln, r_cwe) not in seen:
                seen.add((r_ln, r_cwe))
                findings.append({
                    "lineno": r_ln,
                    "title": str(rf.get("title") or f"Rust Taint-Flow v2 Sink ({r_cwe})"),
                    "category": "Injection / Data-Flow (SAST)",
                    "severity": str(rf.get("severity") or "High"),
                    "cvss": float(rf.get("cvss") or 8.2),
                    "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                    "cwe": r_cwe,
                    "owasp": "A03:2021 - Injection",
                    "remediation": "Kiruvchi o'zgaruvchilarni sinkka uzatishdan oldin qat'iy sanitizatsiya yoki parametrlash qo'llang.",
                })
    except Exception:
        pass

    return findings, safe_lines


def analyze_go_java_taint_flow(src_text: str, ext: str) -> tuple[list[dict[str, Any]], set[int]]:
    """Multi-line Go/Java taint tracker + PreparedStatement / parameterized SQL suppressor via Rust FFI."""
    return _unpack_rust_taint("go" if ext == ".go" else "java", src_text)


def analyze_php_csharp_taint_flow(src_text: str, ext: str) -> tuple[list[dict[str, Any]], set[int]]:
    """Multi-line PHP (*.php) & C# (*.cs) taint tracker with PDO / SqlParameter zero-FP suppression via Rust FFI."""
    return _unpack_rust_taint("php" if ext == ".php" else "cs", src_text)


def analyze_python_ast_taint(src_text: str) -> tuple[list[dict[str, Any]], set[int]]:
    """Returns `(multiline_ast_findings, safe_parameterized_sql_lines)`."""
    try:
        tree = ast.parse(src_text)
    except Exception:
        return [], set()

    fo_raw = fast_rust_sast_polyglot("FAIL_OPEN", ".py", src_text)
    findings: list[dict[str, Any]] = [f for f in fo_raw if isinstance(f, dict)] if isinstance(fo_raw, list) else []
    safe_sql_lines: set[int] = set()
    seen_lines: set[tuple[int, str]] = {(int(f.get("lineno") or 0), str(f.get("cwe") or "")) for f in findings}

    def _walk_non_scope_children(parent: ast.AST):
        for child in ast.iter_child_nodes(parent):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            yield child
            yield from _walk_non_scope_children(child)

    def _iter_ordered_nodes(stmts_in: list[ast.stmt]):
        for st in stmts_in:
            if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            yield st
            yield from _walk_non_scope_children(st)

    scopes: list[tuple[list[ast.stmt], set[str]]] = [(tree.body, set())]
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            is_priv_helper = node.name.startswith("_") and not node.decorator_list
            all_fn_args = list(node.args.args) + list(node.args.kwonlyargs)
            arg_names = set() if is_priv_helper else {a.arg for a in all_fn_args if a.arg not in _SAFE_INFRA_PARAMS}
            scopes.append((node.body, arg_names))

    for stmts, init_taint in scopes:
        tainted = set(init_taint)
        cmd_tainted = set(init_taint)
        sql_tainted: set[str] = set()

        for stmt in stmts:
            for sub in _iter_ordered_nodes([stmt]):
                is_unconditional_stmt = sub is stmt
                if isinstance(sub, ast.Assign):
                    val = sub.value
                    is_sql_t = _expr_is_formatted_sql(val, tainted)
                    is_gen_t = is_sql_t or _expr_uses_names(val, tainted) or _expr_is_external_source(val)
                    is_cmd_t = _expr_uses_names(val, cmd_tainted, _AST_CMD_SANITIZERS) or _expr_is_external_source(val, _AST_CMD_SANITIZERS)
                    for tgt in sub.targets:
                        if isinstance(tgt, ast.Name):
                            if is_sql_t:
                                sql_tainted.add(tgt.id)
                            elif is_unconditional_stmt:
                                sql_tainted.discard(tgt.id)
                            if is_gen_t:
                                tainted.add(tgt.id)
                            elif is_unconditional_stmt:
                                tainted.discard(tgt.id)
                            if is_cmd_t:
                                cmd_tainted.add(tgt.id)
                            elif is_unconditional_stmt:
                                cmd_tainted.discard(tgt.id)
                elif isinstance(sub, ast.AnnAssign) and sub.value is not None and isinstance(sub.target, ast.Name):
                    val = sub.value
                    is_sql_t = _expr_is_formatted_sql(val, tainted)
                    is_gen_t = is_sql_t or _expr_uses_names(val, tainted) or _expr_is_external_source(val)
                    is_cmd_t = _expr_uses_names(val, cmd_tainted, _AST_CMD_SANITIZERS) or _expr_is_external_source(val, _AST_CMD_SANITIZERS)
                    if is_sql_t:
                        sql_tainted.add(sub.target.id)
                    elif is_unconditional_stmt:
                        sql_tainted.discard(sub.target.id)
                    if is_gen_t:
                        tainted.add(sub.target.id)
                    elif is_unconditional_stmt:
                        tainted.discard(sub.target.id)
                    if is_cmd_t:
                        cmd_tainted.add(sub.target.id)
                    elif is_unconditional_stmt:
                        cmd_tainted.discard(sub.target.id)
                elif isinstance(sub, ast.AugAssign) and isinstance(sub.target, ast.Name):
                    val = sub.value
                    is_sql_t = _expr_is_formatted_sql(val, tainted) or (sub.target.id in sql_tainted and (_expr_uses_names(val, tainted) or _expr_is_external_source(val)))
                    is_gen_t = is_sql_t or _expr_uses_names(val, tainted) or _expr_is_external_source(val)
                    is_cmd_t = _expr_uses_names(val, cmd_tainted, _AST_CMD_SANITIZERS) or _expr_is_external_source(val, _AST_CMD_SANITIZERS)
                    if is_sql_t:
                        sql_tainted.add(sub.target.id)
                    if is_gen_t:
                        tainted.add(sub.target.id)
                    if is_cmd_t:
                        cmd_tainted.add(sub.target.id)

                elif isinstance(sub, ast.Call):
                    fn_s = ast.unparse(sub.func) if hasattr(ast, "unparse") else ""
                    attr_nm = sub.func.attr if isinstance(sub.func, ast.Attribute) else fn_s

                    if attr_nm in ("execute", "executemany") and len(sub.args) >= 2 and isinstance(sub.args[0], ast.Constant):
                        safe_sql_lines.add(sub.lineno)
                        continue

                    if attr_nm in ("execute", "raw") and sub.args:
                        arg0 = sub.args[0]
                        if (isinstance(arg0, ast.Name) and arg0.id in sql_tainted) or _expr_is_formatted_sql(arg0, tainted):
                            key = (sub.lineno, "CWE-89")
                            if key not in seen_lines:
                                seen_lines.add(key)
                                findings.append({
                                    "lineno": sub.lineno,
                                    "title": "Potential SQL Injection (AST Multi-Line Data-Flow)",
                                    "category": "Injection (SAST)", "severity": "High", "cvss": 8.6,
                                    "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L",
                                    "cwe": "CWE-89", "owasp": "A03:2021 - Injection",
                                    "remediation": "Parametrlangan so'rovlar (`cursor.execute(sql, (param,))`) ishlating.",
                                })

                    if (fn_s == "os.system" or (fn_s.startswith("subprocess.") and any(kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True for kw in sub.keywords))):
                        if sub.args:
                            arg0 = sub.args[0]
                            is_t_cmd = (isinstance(arg0, ast.Name) and arg0.id in cmd_tainted) or (
                                not isinstance(arg0, ast.Constant)
                                and (
                                    _expr_uses_names(arg0, cmd_tainted, _AST_CMD_SANITIZERS)
                                    or _expr_is_external_source(arg0, _AST_CMD_SANITIZERS)
                                )
                            )
                            if is_t_cmd:
                                key = (sub.lineno, "CWE-78")
                                if key not in seen_lines:
                                    seen_lines.add(key)
                                    findings.append({
                                        "lineno": sub.lineno,
                                        "title": "Potential OS Command Injection Sink (AST Multi-Line Data-Flow)",
                                        "category": "RCE / Command Injection (SAST)", "severity": "Critical", "cvss": 9.8,
                                        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                        "cwe": "CWE-78", "owasp": "A03:2021 - Injection",
                                        "remediation": "`shell=True` o'rniga argumentlar massivini ishlating.",
                                    })

                    if fn_s in ("requests.get", "requests.post", "requests.put", "requests.delete", "requests.request", "urllib.request.urlopen"):
                        url_node: ast.AST | None = None
                        if fn_s == "requests.request":
                            if len(sub.args) >= 2:
                                url_node = sub.args[1]
                        elif sub.args:
                            url_node = sub.args[0]
                        if url_node is None:
                            for kw in sub.keywords:
                                if kw.arg == "url":
                                    url_node = kw.value
                                    break
                        if url_node is not None:
                            is_t_url = (isinstance(url_node, ast.Name) and url_node.id in tainted) or (
                                not isinstance(url_node, ast.Constant) and (_expr_uses_names(url_node, tainted) or _expr_is_external_source(url_node))
                            )
                            if is_t_url:
                                key = (sub.lineno, "CWE-918")
                                if key not in seen_lines:
                                    seen_lines.add(key)
                                    findings.append({
                                        "lineno": sub.lineno,
                                        "title": "Potential Server-Side Request Forgery (SSRF) Sink",
                                        "category": "SSRF (SAST)", "severity": "High", "cvss": 8.2,
                                        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N",
                                        "cwe": "CWE-918", "owasp": "A10:2021 - Server-Side Request Forgery",
                                        "remediation": "Chiquvchi URL manzillarini allowlist bilan tekshiring.",
                                    })

    return findings, safe_sql_lines


def analyze_fail_open_defaults(src_text: str, ext: str) -> list[dict[str, Any]]:
    """Returns Fail-Open configuration / fallback-secret findings (`CWE-1188` / `CWE-636`) across 6 languages via Rust FFI."""
    sfx = (ext or "").lower()
    if sfx not in (".py", ".js", ".jsx", ".ts", ".tsx", ".go", ".java", ".php", ".cs") or not src_text:
        return []
    if sfx == ".py":
        try:
            ast.parse(src_text)
        except Exception:
            return []
    res = fast_rust_sast_polyglot("FAIL_OPEN", sfx, src_text)
    return [f for f in res if isinstance(f, dict) and f.get("cwe") in ("CWE-1188", "CWE-636")] if isinstance(res, list) else []


def analyze_sharp_edges_and_timing(
    filename: str,
    src_text: str,
    prefilter_mask: int | None = None,
) -> list[dict[str, Any]]:
    """6-Language Cryptographic Sharp-Edges & Timing Side-Channel Analyzer (`CWE-208/347/327/22`) via Rust FFI."""
    if not src_text:
        return []
    mask = fast_sast_prefilter_mask(src_text) if prefilter_mask is None else prefilter_mask
    if not (mask & SAST_MASK_SHARP_EDGES):
        return []
    res = fast_rust_sast_polyglot("SHARP", filename or "src.py", src_text)
    return [f for f in res if isinstance(f, dict)] if isinstance(res, list) else []


def analyze_unauthenticated_entry_points(
    filename: str,
    src_text: str,
    prefilter_mask: int | None = None,
) -> list[dict[str, Any]]:
    """6-Framework State-Changing Privileged Route Auth-Guard Verifier (`CWE-306`) via Rust FFI."""
    if not src_text:
        return []
    mask = fast_sast_prefilter_mask(src_text) if prefilter_mask is None else prefilter_mask
    if not (mask & SAST_MASK_ENTRY_POINT):
        return []
    res = fast_rust_sast_polyglot("ENTRYPOINT", filename or "routes.py", src_text)
    return [f for f in res if isinstance(f, dict)] if isinstance(res, list) else []


def analyze_toctou_race_patterns(
    filename: str,
    src_text: str,
    prefilter_mask: int | None = None,
) -> list[dict[str, Any]]:
    """Detects Non-Atomic Financial/Quota Check-Then-Deduct Race Windows (`CWE-362`) via Rust FFI."""
    if not src_text:
        return []
    mask = fast_sast_prefilter_mask(src_text) if prefilter_mask is None else prefilter_mask
    if not (mask & SAST_MASK_TOCTOU):
        return []
    res = fast_rust_sast_polyglot("TOCTOU", filename or "wallet.py", src_text)
    return [f for f in res if isinstance(f, dict)] if isinstance(res, list) else []




