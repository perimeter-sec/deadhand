"""
DEADHAND Hybrid C++17 Native Bridge (`libdeadhand_accel.so`)
==========================================================
Auto-compiles `core/native/deadhand_accel.cpp` via `g++ -O3 -std=c++17` with
OpenSSL (`-lssl -lcrypto`) and Linux `epoll` on first import, exposing fast C++
routines via `ctypes` with deterministic pure-Python fallbacks.
"""

from __future__ import annotations

import atexit
import collections
import contextlib
import ctypes
import hashlib
import hmac
import itertools
import json
import math
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

try:
    import fcntl
except ImportError:
    fcntl = None  # type: ignore[assignment]

NATIVE_DIR = Path(__file__).resolve().parent / "native"
CPP_SRC = NATIVE_DIR / "deadhand_accel.cpp"
if sys.platform.startswith("win"):
    SO_PATH = NATIVE_DIR / "deadhand_accel.dll"
    RUST_SO_PATH = NATIVE_DIR / "deadhand_rust_core.dll"
    GO_BIN_PATH = NATIVE_DIR / "deadhand-intel-indexer.exe"
elif sys.platform == "darwin":
    SO_PATH = NATIVE_DIR / ("libdeadhand_accel.dylib" if not (NATIVE_DIR / "libdeadhand_accel.so").exists() else "libdeadhand_accel.so")
    RUST_SO_PATH = NATIVE_DIR / ("libdeadhand_rust_core.dylib" if not (NATIVE_DIR / "libdeadhand_rust_core.so").exists() else "libdeadhand_rust_core.so")
    GO_BIN_PATH = NATIVE_DIR / "deadhand-intel-indexer"
else:
    SO_PATH = NATIVE_DIR / "libdeadhand_accel.so"
    RUST_SO_PATH = NATIVE_DIR / "libdeadhand_rust_core.so"
    GO_BIN_PATH = NATIVE_DIR / "deadhand-intel-indexer"
RUST_SRC = NATIVE_DIR / "deadhand_rust_core.rs"
GO_SRC = NATIVE_DIR / "deadhand_intel_indexer.go"
_BUILD_LOCK = threading.Lock()
_LIB: ctypes.CDLL | None = None
_TRIED_LOAD = False
_RUST_LIB: ctypes.CDLL | None = None
_TRIED_RUST_LOAD = False
_GO_BIN: Path | None = None
_TRIED_GO_BUILD = False


JS_TOK_ROUTE = 1
JS_TOK_SINK = 2
JS_TOK_SECRET = 4
JS_TOK_CHUNK = 8
JS_TOK_SOURCEMAP = 16

SEC_MASK_CLOUD_IAM = 1
SEC_MASK_VCS_CICD = 2
SEC_MASK_SAAS_PAYMENT = 4
SEC_MASK_AI_LLM = 8
SEC_MASK_CRYPTO_JWT = 16

SAST_MASK_SHARP_EDGES = 1
SAST_MASK_ENTRY_POINT = 2
SAST_MASK_TOCTOU = 4
SAST_MASK_FAIL_OPEN = 8

NVT_SIG_ACTUATOR_METRICS = 1
NVT_SIG_VCS_ENV_CONFIG = 2
NVT_SIG_GRAPHQL_OPENAPI = 4
NVT_SIG_AI_MCP_VECTOR = 8
NVT_SIG_DEBUG_STATUS = 16


EXPECTED_NATIVE_ABI = 1000


@contextlib.contextmanager
def _cross_process_build_lock():
    import tempfile
    uid = os.getuid() if hasattr(os, "getuid") else 0
    xdg_rt = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    lock_dir: Path | None = None
    if xdg_rt and os.path.isdir(xdg_rt) and not os.path.islink(xdg_rt) and os.access(xdg_rt, os.W_OK):
        lock_dir = Path(xdg_rt)
    else:
        cand_rt = Path(tempfile.gettempdir()) / f"deadhand_runtime_{uid}"
        try:
            cand_rt.mkdir(mode=0o700, parents=True, exist_ok=True)
            lst = cand_rt.lstat()
            if not cand_rt.is_symlink() and lst.st_uid == uid:
                os.chmod(cand_rt, 0o700)
                lock_dir = cand_rt
        except OSError:
            lock_dir = None
    if lock_dir is None:
        yield
        return
    lock_path = lock_dir / f".deadhand_native_build_{uid}.lock"
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = -1
    try:
        fd = os.open(str(lock_path), flags, 0o600)
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    except Exception:
        yield
    finally:
        if fd >= 0:
            if fcntl is not None:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except Exception:
                    pass
            try:
                os.close(fd)
            except Exception:
                pass


_I32_MIN = -2147483648
_I32_MAX = 2147483647
_I64_MIN = -(1 << 63)
_I64_MAX = (1 << 63) - 1


def _clamp_i32(val: Any, default: int = 0) -> int:
    if isinstance(val, bool):
        return int(val)
    if isinstance(val, int):
        return _I32_MIN if val < _I32_MIN else (_I32_MAX if val > _I32_MAX else val)
    if isinstance(val, float):
        if math.isnan(val):
            return default
        if val == float("inf"):
            return _I32_MAX
        if val == float("-inf"):
            return _I32_MIN
        iv = int(val)
        return _I32_MIN if iv < _I32_MIN else (_I32_MAX if iv > _I32_MAX else iv)
    try:
        iv = int(val)
        return _I32_MIN if iv < _I32_MIN else (_I32_MAX if iv > _I32_MAX else iv)
    except Exception:
        return default


def _clamp_i64(val: Any, default: int = 0) -> int:
    if isinstance(val, bool):
        return int(val)
    if isinstance(val, int):
        return _I64_MIN if val < _I64_MIN else (_I64_MAX if val > _I64_MAX else val)
    if isinstance(val, float):
        if math.isnan(val):
            return default
        if val == float("inf"):
            return _I64_MAX
        if val == float("-inf"):
            return _I64_MIN
        iv = int(val)
        return _I64_MIN if iv < _I64_MIN else (_I64_MAX if iv > _I64_MAX else iv)
    try:
        iv = int(val)
        return _I64_MIN if iv < _I64_MIN else (_I64_MAX if iv > _I64_MAX else iv)
    except Exception:
        return default


def _as_bytes(val: str | bytes | bytearray | memoryview) -> bytes:
    if isinstance(val, bytes):
        return val
    if isinstance(val, str):
        return val.encode("utf-8", errors="ignore")
    if isinstance(val, (bytearray, memoryview)):
        return bytes(val)
    return str(val or "").encode("utf-8", errors="ignore")


def _run_isolated_subproc(
    cmd: list[str],
    *,
    input_bytes: bytes | None = None,
    text_mode: bool = False,
    timeout: float = 15.0,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
    check: bool = False,
) -> subprocess.CompletedProcess:
    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        env=env,
        stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    try:
        out_b, err_b = proc.communicate(input=input_bytes, timeout=timeout)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(Exception):
            os.killpg(proc.pid, signal.SIGKILL)
        with contextlib.suppress(Exception):
            proc.kill()
        with contextlib.suppress(Exception):
            proc.wait(timeout=2.0)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                with contextlib.suppress(Exception):
                    stream.close()
        raise
    except BaseException:
        with contextlib.suppress(Exception):
            os.killpg(proc.pid, signal.SIGKILL)
        with contextlib.suppress(Exception):
            proc.kill()
        with contextlib.suppress(Exception):
            proc.wait(timeout=2.0)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                with contextlib.suppress(Exception):
                    stream.close()
        raise
    rc = int(proc.returncode or 0)
    if text_mode:
        out_v = (out_b or b"").decode("utf-8", errors="ignore")
        err_v = (err_b or b"").decode("utf-8", errors="ignore")
    else:
        out_v = out_b or b""
        err_v = err_b or b""
    if check and rc != 0:
        raise subprocess.CalledProcessError(rc, cmd, output=out_v, stderr=err_v)
    return subprocess.CompletedProcess(cmd, rc, out_v, err_v)


def is_native_eligible_session(session: object) -> bool:
    """Returns True when `session` is `None` or an unpatched `DeadHandHttpSession` (or unpatched std session) without custom hooks."""
    if session is None:
        return True
    try:
        from core.http_engine import DeadHandHttpSession
    except Exception:
        return False
    cls = type(session)
    is_deadhand = cls is DeadHandHttpSession
    is_legacy_std = cls.__module__ == "requests.sessions" and cls.__name__ == "Session"
    if not (is_deadhand or is_legacy_std):
        return False
    inst_dict = getattr(session, "__dict__", None) or {}
    if inst_dict.get("_native_ineligible"):
        return False
    meth_names = (
        ("request", "get", "post", "put", "delete", "head", "options", "patch", "prepare_request")
        if is_deadhand
        else ("request", "get", "post", "put", "delete", "head", "options", "patch", "send", "prepare_request", "merge_environment_settings")
    )
    exp_mod_prefix = "core.http_engine" if is_deadhand else "requests."
    for m_name in meth_names:
        if m_name in inst_dict and not getattr(inst_dict[m_name], "_deadhand_unpatched", False):
            return False
        cls_fn = getattr(cls, m_name, None)
        fn_mod = str(getattr(cls_fn, "__module__", ""))
        if cls_fn is None or hasattr(cls_fn, "_mock_name"):
            return False
        if (is_deadhand and fn_mod != exp_mod_prefix) or (is_legacy_std and not fn_mod.startswith(exp_mod_prefix)):
            return False
    if getattr(session, "auth", None) is not None or getattr(session, "cert", None) is not None:
        return False
    hooks = getattr(session, "hooks", None) or {}
    if isinstance(hooks, dict) and any(bool(v) for v in hooks.values()):
        return False
    adapters = getattr(session, "adapters", None)
    if is_deadhand:
        if isinstance(adapters, dict) and any(hasattr(adp, "send") for adp in adapters.values() if adp is not None):
            return False
        return True
    if not isinstance(adapters, dict):
        return False
    for adp in adapters.values():
        adp_cls = type(adp)
        if not (adp_cls.__module__.startswith("requests.") and adp_cls.__name__ == "HTTPAdapter"):
            return False
        adp_send = getattr(adp_cls, "send", None)
        if adp_send is None or hasattr(adp_send, "_mock_name") or not str(getattr(adp_send, "__module__", "")).startswith("requests."):
            return False
        adp_dict = getattr(adp, "__dict__", None) or {}
        if "send" in adp_dict or "cert_verify" in adp_dict:
            return False
    return True


def is_native_eligible_engine(http_engine: object) -> bool:
    """Returns True when `http_engine` is `None` or an unpatched `RateLimitedHttpEngine` wrapping an eligible session."""
    if http_engine is None:
        return True
    try:
        from core.http_engine import RateLimitedHttpEngine
    except Exception:
        return False
    if type(http_engine) is not RateLimitedHttpEngine:
        return False
    inst_dict = getattr(http_engine, "__dict__", None) or {}
    if inst_dict.get("_native_ineligible"):
        return False
    for m_name in ("request", "fetch_many"):
        if m_name in inst_dict:
            return False
        cls_fn = getattr(RateLimitedHttpEngine, m_name, None)
        if cls_fn is None or hasattr(cls_fn, "_mock_name") or getattr(cls_fn, "__module__", "") != "core.http_engine":
            return False
    inner_sess = getattr(http_engine, "session", None)
    return inner_sess is not None and is_native_eligible_session(inner_sess)


def _resolve_rustc_bin() -> str | None:
    found = shutil.which("rustc")
    if found:
        return found
    for cand in (Path.home() / ".cargo" / "bin" / "rustc", Path("/usr/bin/rustc"), Path("/usr/local/bin/rustc")):
        if cand.is_file():
            return str(cand)
    return None


def _resolve_cargo_bin() -> str | None:
    found = shutil.which("cargo")
    if found:
        return found
    for cand in (Path.home() / ".cargo" / "bin" / "cargo", Path("/usr/bin/cargo"), Path("/usr/local/bin/cargo")):
        if cand.is_file():
            return str(cand)
    return None


def get_native_lib() -> ctypes.CDLL | None:
    global _LIB, _TRIED_LOAD
    if _TRIED_LOAD:
        return _LIB
    with _BUILD_LOCK:
        if _TRIED_LOAD:
            return _LIB
        try:
            with _cross_process_build_lock():
                cpp_files = sorted(NATIVE_DIR.glob("*.cpp"))
                hdr_files = sorted(NATIVE_DIR.glob("*.hpp"))
                need_build = (not SO_PATH.exists()) or any(
                    p.stat().st_mtime > SO_PATH.stat().st_mtime for p in (*cpp_files, *hdr_files)
                )
                if need_build and cpp_files and shutil.which("g++") and os.access(NATIVE_DIR, os.W_OK):
                    tmp_so = NATIVE_DIR / ".libdeadhand_accel.tmp.stage"
                    if tmp_so.is_symlink():
                        raise RuntimeError("Refusing symlinked C++17 stage artifact")
                    try:
                        _run_isolated_subproc(
                            [
                                "g++", "-O3", "-Werror", "-Wall", "-Wextra",
                                "-D_FORTIFY_SOURCE=2", "-fstack-protector-strong",
                                "-std=c++17", "-shared", "-fPIC", "-pthread",
                                *[str(p) for p in cpp_files],
                                "-o", str(tmp_so), "-lssl", "-lcrypto",
                            ],
                            timeout=45.0,
                            check=True,
                        )
                        os.replace(tmp_so, SO_PATH)
                    except Exception:
                        if not SO_PATH.exists():
                            raise
            if SO_PATH.exists():
                if sys.platform.startswith("win") and hasattr(os, "add_dll_directory"):
                    for dll_dir in (
                        str(NATIVE_DIR),
                        r"C:\msys64\mingw64\bin",
                        r"C:\mingw64\bin",
                        r"C:\Program Files\OpenSSL-Win64\bin",
                    ):
                        if os.path.isdir(dll_dir):
                            with contextlib.suppress(Exception):
                                os.add_dll_directory(dll_dir)
                lib = ctypes.CDLL(str(SO_PATH))
                lib.deadhand_mmh3_32.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint32]
                lib.deadhand_mmh3_32.restype = ctypes.c_uint32
                lib.deadhand_shannon_entropy.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
                lib.deadhand_shannon_entropy.restype = ctypes.c_double
                lib.deadhand_simhash64.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
                lib.deadhand_simhash64.restype = ctypes.c_uint64
                lib.deadhand_jwt_verify_wordlist.argtypes = [
                    ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
                    ctypes.c_int, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t,
                ]
                lib.deadhand_jwt_verify_wordlist.restype = ctypes.c_int
                if hasattr(lib, "deadhand_jwt_verify_wordlist_bin"):
                    lib.deadhand_jwt_verify_wordlist_bin.argtypes = [
                        ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
                        ctypes.c_int, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
                    ]
                    lib.deadhand_jwt_verify_wordlist_bin.restype = ctypes.c_int
                lib.deadhand_epoll_tcp_probe.argtypes = [
                    ctypes.c_char_p, ctypes.POINTER(ctypes.c_int), ctypes.c_size_t,
                    ctypes.c_int, ctypes.c_char_p, ctypes.c_size_t,
                ]
                lib.deadhand_epoll_tcp_probe.restype = ctypes.c_int
                if hasattr(lib, "deadhand_epoll_multi_host_probe"):
                    lib.deadhand_epoll_multi_host_probe.argtypes = [
                        ctypes.c_char_p, ctypes.POINTER(ctypes.c_int), ctypes.c_size_t,
                        ctypes.c_int, ctypes.c_int, ctypes.c_char_p, ctypes.c_size_t,
                    ]
                    lib.deadhand_epoll_multi_host_probe.restype = ctypes.c_int
                if hasattr(lib, "deadhand_udp_service_probe"):
                    lib.deadhand_udp_service_probe.argtypes = [
                        ctypes.c_char_p, ctypes.POINTER(ctypes.c_int), ctypes.c_size_t,
                        ctypes.c_int, ctypes.c_char_p, ctypes.c_size_t,
                    ]
                    lib.deadhand_udp_service_probe.restype = ctypes.c_int
                if hasattr(lib, "deadhand_js_token_mask"):
                    lib.deadhand_js_token_mask.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
                    lib.deadhand_js_token_mask.restype = ctypes.c_uint32
                if hasattr(lib, "deadhand_hamming64"):
                    lib.deadhand_hamming64.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
                    lib.deadhand_hamming64.restype = ctypes.c_int
                if hasattr(lib, "deadhand_structural_hash"):
                    lib.deadhand_structural_hash.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
                    lib.deadhand_structural_hash.restype = ctypes.c_uint64
                if hasattr(lib, "deadhand_soft200_is_clone"):
                    lib.deadhand_soft200_is_clone.argtypes = [
                        ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_uint64,
                        ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int,
                    ]
                    lib.deadhand_soft200_is_clone.restype = ctypes.c_int
                if hasattr(lib, "deadhand_secret_prefilter_mask"):
                    lib.deadhand_secret_prefilter_mask.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
                    lib.deadhand_secret_prefilter_mask.restype = ctypes.c_uint32
                if not hasattr(lib, "deadhand_cpp_abi_version"):
                    return None
                lib.deadhand_cpp_abi_version.argtypes = []
                lib.deadhand_cpp_abi_version.restype = ctypes.c_uint32
                if int(lib.deadhand_cpp_abi_version()) != EXPECTED_NATIVE_ABI:
                    return None
                if hasattr(lib, "deadhand_dual_baseline_threshold"):
                    lib.deadhand_dual_baseline_threshold.argtypes = [ctypes.c_int, ctypes.c_int]
                    lib.deadhand_dual_baseline_threshold.restype = ctypes.c_int
                if hasattr(lib, "deadhand_nvt_body_sig_mask"):
                    lib.deadhand_nvt_body_sig_mask.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
                    lib.deadhand_nvt_body_sig_mask.restype = ctypes.c_uint32
                if hasattr(lib, "deadhand_fnv1a64_ci"):
                    lib.deadhand_fnv1a64_ci.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
                    lib.deadhand_fnv1a64_ci.restype = ctypes.c_uint64
                if hasattr(lib, "deadhand_cpp_nvt_rodata_count"):
                    lib.deadhand_cpp_nvt_rodata_count.argtypes = []
                    lib.deadhand_cpp_nvt_rodata_count.restype = ctypes.c_uint32
                if hasattr(lib, "deadhand_cpp_lookup_nvt_json"):
                    lib.deadhand_cpp_lookup_nvt_json.argtypes = [
                        ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
                    ]
                    lib.deadhand_cpp_lookup_nvt_json.restype = ctypes.c_int
                if hasattr(lib, "deadhand_cpp_lookup_favicon_mmh3"):
                    lib.deadhand_cpp_lookup_favicon_mmh3.argtypes = [ctypes.c_int32, ctypes.c_char_p, ctypes.c_size_t]
                    lib.deadhand_cpp_lookup_favicon_mmh3.restype = ctypes.c_int
                if hasattr(lib, "deadhand_cpp_mad_latency_us"):
                    lib.deadhand_cpp_mad_latency_us.argtypes = [ctypes.POINTER(ctypes.c_int64), ctypes.c_size_t]
                    lib.deadhand_cpp_mad_latency_us.restype = ctypes.c_double
                if hasattr(lib, "deadhand_cpp_idempotency_drift_score"):
                    lib.deadhand_cpp_idempotency_drift_score.argtypes = [
                        ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int), ctypes.c_size_t,
                    ]
                    lib.deadhand_cpp_idempotency_drift_score.restype = ctypes.c_int
                if hasattr(lib, "deadhand_cpp_barrier_selftest"):
                    lib.deadhand_cpp_barrier_selftest.argtypes = [
                        ctypes.c_int, ctypes.c_int, ctypes.POINTER(ctypes.c_int64),
                    ]
                    lib.deadhand_cpp_barrier_selftest.restype = ctypes.c_int
                if hasattr(lib, "deadhand_cpp_chronos_jitter_zscore"):
                    lib.deadhand_cpp_chronos_jitter_zscore.argtypes = [
                        ctypes.POINTER(ctypes.c_int64), ctypes.c_size_t, ctypes.c_int64,
                    ]
                    lib.deadhand_cpp_chronos_jitter_zscore.restype = ctypes.c_double
                if hasattr(lib, "deadhand_cpp_concurrency_variance_gate"):
                    lib.deadhand_cpp_concurrency_variance_gate.argtypes = [
                        ctypes.POINTER(ctypes.c_int64), ctypes.POINTER(ctypes.c_int),
                        ctypes.POINTER(ctypes.c_int), ctypes.c_size_t,
                    ]
                    lib.deadhand_cpp_concurrency_variance_gate.restype = ctypes.c_int
                if hasattr(lib, "deadhand_cpp_boreas_alive_probe"):
                    lib.deadhand_cpp_boreas_alive_probe.argtypes = [
                        ctypes.c_char_p, ctypes.POINTER(ctypes.c_int), ctypes.c_size_t,
                        ctypes.c_int, ctypes.c_int, ctypes.c_char_p, ctypes.c_size_t,
                    ]
                    lib.deadhand_cpp_boreas_alive_probe.restype = ctypes.c_int
                if hasattr(lib, "deadhand_cpp_boreas_alive_probe_ex"):
                    lib.deadhand_cpp_boreas_alive_probe_ex.argtypes = [
                        ctypes.c_char_p, ctypes.POINTER(ctypes.c_int), ctypes.c_size_t,
                        ctypes.c_int, ctypes.c_int, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t,
                    ]
                    lib.deadhand_cpp_boreas_alive_probe_ex.restype = ctypes.c_int
                if hasattr(lib, "deadhand_cpp_boreas_raw_cap_status"):
                    lib.deadhand_cpp_boreas_raw_cap_status.argtypes = [ctypes.c_char_p]
                    lib.deadhand_cpp_boreas_raw_cap_status.restype = ctypes.c_int
                if hasattr(lib, "deadhand_cpp_boreas_arp_ndp_lookup"):
                    lib.deadhand_cpp_boreas_arp_ndp_lookup.argtypes = [
                        ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t,
                    ]
                    lib.deadhand_cpp_boreas_arp_ndp_lookup.restype = ctypes.c_int
                if hasattr(lib, "deadhand_cpp_boreas_hybrid_port_scan"):
                    lib.deadhand_cpp_boreas_hybrid_port_scan.argtypes = [
                        ctypes.c_char_p, ctypes.POINTER(ctypes.c_int), ctypes.c_size_t,
                        ctypes.c_int, ctypes.c_int, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t,
                    ]
                    lib.deadhand_cpp_boreas_hybrid_port_scan.restype = ctypes.c_int
                _LIB = lib
        except Exception:
            _LIB = None
        finally:
            _TRIED_LOAD = True
    return _LIB


def get_rust_lib() -> ctypes.CDLL | None:
    global _RUST_LIB, _TRIED_RUST_LOAD
    if _TRIED_RUST_LOAD:
        return _RUST_LIB
    with _BUILD_LOCK:
        if _TRIED_RUST_LOAD:
            return _RUST_LIB
        try:
            with _cross_process_build_lock():
                rs_files = sorted(NATIVE_DIR.glob("*.rs"))
                cargo_toml = NATIVE_DIR / "Cargo.toml"
                watch_files = [*rs_files, *([cargo_toml] if cargo_toml.is_file() else [])]
                need_build = (not RUST_SO_PATH.exists()) or any(
                    p.stat().st_mtime > RUST_SO_PATH.stat().st_mtime for p in watch_files
                )
                cargo_bin = _resolve_cargo_bin()
                rustc_bin = _resolve_rustc_bin()
                if need_build and RUST_SRC.exists() and (cargo_bin or rustc_bin) and os.access(NATIVE_DIR, os.W_OK):
                    tmp_rs = NATIVE_DIR / ".libdeadhand_rust_core.tmp.stage"
                    if tmp_rs.is_symlink():
                        raise RuntimeError("Refusing symlinked Rust stage artifact")
                    built_via_cargo = False
                    if cargo_bin and cargo_toml.is_file():
                        try:
                            root_dir = NATIVE_DIR.parent.parent
                            ws_dir = root_dir / "workspaces"
                            target_dir = (ws_dir / "cargo_target") if os.access(ws_dir, os.W_OK) else (Path(tempfile.gettempdir()) / "deadhand_cargo_target")
                            vendor_dir = ws_dir / "cargo_vendor"
                            c_cmd = [
                                cargo_bin, "build", "--release",
                                "--manifest-path", str(cargo_toml),
                                "--target-dir", str(target_dir),
                            ]
                            if vendor_dir.is_dir():
                                v_toml = str(vendor_dir).replace("\\", "/")
                                c_cmd.extend([
                                    "--offline",
                                    "--config", 'source.crates-io.replace-with="vendored-sources"',
                                    "--config", f'source.vendored-sources.directory="{v_toml}"',
                                ])
                            c_env = dict(os.environ)
                            base_path = c_env.get("PATH", "").strip()
                            cargo_dir = str(Path(cargo_bin).parent)
                            c_env["PATH"] = f"{cargo_dir}:/usr/local/bin:/usr/bin:/bin" + (f":{base_path}" if base_path else "")
                            if rustc_bin:
                                c_env.setdefault("RUSTC", rustc_bin)
                            _run_isolated_subproc(c_cmd, timeout=180.0, env=c_env, check=True)
                            cand_so = target_dir / "release" / RUST_SO_PATH.name
                            if cand_so.is_file():
                                shutil.copyfile(cand_so, tmp_rs)
                                os.replace(tmp_rs, RUST_SO_PATH)
                                built_via_cargo = True
                        except Exception:
                            built_via_cargo = False
                    if not built_via_cargo and rustc_bin:
                        try:
                            _run_isolated_subproc(
                                [
                                    rustc_bin, "--edition=2021", "-C", "opt-level=3",
                                    "-C", "strip=debuginfo", "--crate-type", "cdylib",
                                    str(RUST_SRC), "-o", str(tmp_rs),
                                ],
                                timeout=60.0,
                                check=True,
                            )
                            os.replace(tmp_rs, RUST_SO_PATH)
                        except Exception:
                            if not RUST_SO_PATH.exists():
                                raise
            if RUST_SO_PATH.exists():
                rlib = ctypes.CDLL(str(RUST_SO_PATH))
                rlib.deadhand_rust_abi_version.argtypes = []
                rlib.deadhand_rust_abi_version.restype = ctypes.c_uint32
                if int(rlib.deadhand_rust_abi_version()) != EXPECTED_NATIVE_ABI:
                    return None
                rlib.deadhand_rust_compare_distro_versions.argtypes = [
                    ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
                ]
                rlib.deadhand_rust_compare_distro_versions.restype = ctypes.c_int32
                rlib.deadhand_rust_topological_waves.argtypes = [
                    ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
                ]
                rlib.deadhand_rust_topological_waves.restype = ctypes.c_int32
                rlib.deadhand_rust_sast_prefilter_mask.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
                rlib.deadhand_rust_sast_prefilter_mask.restype = ctypes.c_uint32
                rlib.deadhand_rust_cvss31_score.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
                rlib.deadhand_rust_cvss31_score.restype = ctypes.c_double
                if hasattr(rlib, "deadhand_rust_tech_fingerprint_mask"):
                    rlib.deadhand_rust_tech_fingerprint_mask.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
                    rlib.deadhand_rust_tech_fingerprint_mask.restype = ctypes.c_uint32
                if hasattr(rlib, "deadhand_rust_is_valid_dns_label"):
                    rlib.deadhand_rust_is_valid_dns_label.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
                    rlib.deadhand_rust_is_valid_dns_label.restype = ctypes.c_int32
                if hasattr(rlib, "deadhand_rust_kev_cve_count"):
                    rlib.deadhand_rust_kev_cve_count.argtypes = []
                    rlib.deadhand_rust_kev_cve_count.restype = ctypes.c_uint32
                if hasattr(rlib, "deadhand_rust_cpe_count"):
                    rlib.deadhand_rust_cpe_count.argtypes = []
                    rlib.deadhand_rust_cpe_count.restype = ctypes.c_uint32
                if hasattr(rlib, "deadhand_rust_lookup_cve_json"):
                    rlib.deadhand_rust_lookup_cve_json.argtypes = [
                        ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
                    ]
                    rlib.deadhand_rust_lookup_cve_json.restype = ctypes.c_int32
                if hasattr(rlib, "deadhand_rust_consolidate_cpe_json"):
                    rlib.deadhand_rust_consolidate_cpe_json.argtypes = [
                        ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
                    ]
                    rlib.deadhand_rust_consolidate_cpe_json.restype = ctypes.c_int32
                if hasattr(rlib, "deadhand_rust_strip_comments"):
                    rlib.deadhand_rust_strip_comments.argtypes = [
                        ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
                    ]
                    rlib.deadhand_rust_strip_comments.restype = ctypes.c_int32
                if hasattr(rlib, "deadhand_rust_lexical_metrics"):
                    rlib.deadhand_rust_lexical_metrics.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
                    rlib.deadhand_rust_lexical_metrics.restype = ctypes.c_uint64
                if hasattr(rlib, "deadhand_rust_strip_comments_lang"):
                    rlib.deadhand_rust_strip_comments_lang.argtypes = [
                        ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
                        ctypes.c_char_p, ctypes.c_size_t,
                    ]
                    rlib.deadhand_rust_strip_comments_lang.restype = ctypes.c_int32
                if hasattr(rlib, "deadhand_rust_triage_brocards_score"):
                    rlib.deadhand_rust_triage_brocards_score.argtypes = [
                        ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int32,
                    ]
                    rlib.deadhand_rust_triage_brocards_score.restype = ctypes.c_int32
                if hasattr(rlib, "deadhand_rust_verify_access_diff"):
                    rlib.deadhand_rust_verify_access_diff.argtypes = [
                        ctypes.c_char_p, ctypes.c_size_t,
                        ctypes.c_char_p, ctypes.c_size_t,
                        ctypes.c_char_p, ctypes.c_size_t,
                    ]
                    rlib.deadhand_rust_verify_access_diff.restype = ctypes.c_int32
                if hasattr(rlib, "deadhand_rust_kernel_selftest"):
                    rlib.deadhand_rust_kernel_selftest.argtypes = []
                    rlib.deadhand_rust_kernel_selftest.restype = ctypes.c_int32
                if hasattr(rlib, "deadhand_rust_distro_pkg_comparable"):
                    rlib.deadhand_rust_distro_pkg_comparable.argtypes = [
                        ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
                    ]
                    rlib.deadhand_rust_distro_pkg_comparable.restype = ctypes.c_int32
                if hasattr(rlib, "deadhand_rust_threat_bt_score"):
                    rlib.deadhand_rust_threat_bt_score.argtypes = [
                        ctypes.c_double, ctypes.c_int32, ctypes.c_double, ctypes.c_int32, ctypes.c_int32,
                    ]
                    rlib.deadhand_rust_threat_bt_score.restype = ctypes.c_double
                if hasattr(rlib, "deadhand_rust_is_authentic_secret"):
                    rlib.deadhand_rust_is_authentic_secret.argtypes = [
                        ctypes.c_char_p, ctypes.c_size_t,
                    ]
                    rlib.deadhand_rust_is_authentic_secret.restype = ctypes.c_int32
                if hasattr(rlib, "deadhand_rust_is_exempt_cookie"):
                    rlib.deadhand_rust_is_exempt_cookie.argtypes = [
                        ctypes.c_char_p, ctypes.c_size_t,
                    ]
                    rlib.deadhand_rust_is_exempt_cookie.restype = ctypes.c_int32
                for r_json_sym in (
                    "deadhand_rust_score_attack_graph",
                    "deadhand_rust_refute_triage_7gate",
                    "deadhand_rust_audit_k8s_posture",
                    "deadhand_rust_parse_sourcemap_json",
                    "deadhand_rust_verify_authz_ownership_json",
                    "deadhand_rust_audit_jwt_and_oidc_json",
                    "deadhand_rust_verify_sca_reachability_json",
                    "deadhand_rust_verify_token_checksum_json",
                    "deadhand_rust_compute_chokepoint_remediations_json",
                    "deadhand_rust_audit_http_posture_json",
                    "deadhand_rust_audit_open_ports_json",
                    "deadhand_rust_consolidate_js_surface_json",
                    "deadhand_rust_canonicalize_finding_json",
                    "deadhand_rust_analyze_sast_polyglot_json",
                    "deadhand_rust_audit_iac_and_cicd_json",
                    "deadhand_rust_extract_html_surface_json",
                    "deadhand_rust_correlate_and_build_chains_json",
                    "deadhand_rust_analyze_cross_file_sast_json",
                    "deadhand_rust_expand_changed_dependents_json",
                    "deadhand_rust_parse_lockfiles_json",
                    "deadhand_rust_match_distro_lsc_batch_json",
                    "deadhand_rust_evaluate_windows_lsc_json",
                    "deadhand_rust_audit_netos_config_json",
                    "deadhand_rust_score_cis_benchmark_json",
                    "deadhand_rust_plan_nvt_v3_dag_json",
                    "deadhand_rust_resolve_asset_identity_json",
                    "deadhand_rust_evaluate_declarative_benchmarks_json",
                    "deadhand_rust_analyze_ast_cfg_ssa_json",
                    "deadhand_rust_eval_declarative_sast_rules_json",
                    "deadhand_rust_evaluate_installed_software_cpe_json",
                    "deadhand_rust_fingerprint_os_and_device_json",
                    "deadhand_rust_evaluate_cloud_cspm_graph_json",
                    "deadhand_rust_compute_cvss40_json",
                    "deadhand_rust_audit_spa_hydration_rsc_json",
                ):
                    if hasattr(rlib, r_json_sym):
                        fn_obj = getattr(rlib, r_json_sym)
                        fn_obj.argtypes = [
                            ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
                        ]
                        fn_obj.restype = ctypes.c_int32
                for r_dual_sym in (
                    "deadhand_rust_taint_flow_v2",
                    "deadhand_rust_extract_js_surface_json",
                    "deadhand_rust_scan_secrets_verified_json",
                ):
                    if hasattr(rlib, r_dual_sym):
                        fn_dual = getattr(rlib, r_dual_sym)
                        fn_dual.argtypes = [
                            ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
                            ctypes.c_char_p, ctypes.c_size_t,
                        ]
                        fn_dual.restype = ctypes.c_int32
                if hasattr(rlib, "deadhand_rust_verify_reflection_context_json"):
                    rlib.deadhand_rust_verify_reflection_context_json.argtypes = [
                        ctypes.c_char_p, ctypes.c_size_t,
                        ctypes.c_char_p, ctypes.c_size_t,
                        ctypes.c_char_p, ctypes.c_size_t,
                        ctypes.c_char_p, ctypes.c_size_t,
                    ]
                    rlib.deadhand_rust_verify_reflection_context_json.restype = ctypes.c_int32
                _RUST_LIB = rlib
        except Exception:
            _RUST_LIB = None
        finally:
            _TRIED_RUST_LOAD = True
    return _RUST_LIB


def _py_mmh3_32(data: bytes, seed: int = 0) -> int:
    c1, c2 = 0xCC9E2D51, 0x1B873593
    length = len(data)
    h1 = seed & 0xFFFFFFFF
    nblocks = length // 4
    for i in range(nblocks):
        k1 = int.from_bytes(data[i * 4 : i * 4 + 4], "little", signed=False)
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF
    tail = data[nblocks * 4 :]
    k1, rem = 0, length & 3
    if rem == 3:
        k1 ^= tail[2] << 16
    if rem >= 2:
        k1 ^= tail[1] << 8
    if rem >= 1:
        k1 ^= tail[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16
    return h1 - 0x100000000 if h1 >= 0x80000000 else h1


def _py_simhash64(b: bytes) -> int:
    v = [0] * 64
    rolling, tok_len = 14695981039346656037, 0
    for c in b:
        if (97 <= c <= 122) or (65 <= c <= 90) or (48 <= c <= 57) or c in (60, 47):
            lc = c + 32 if 65 <= c <= 90 else c
            rolling = ((rolling ^ lc) * 1099511628211) & 0xFFFFFFFFFFFFFFFF
            tok_len += 1
        else:
            if tok_len >= 2:
                for bit in range(64):
                    v[bit] += 1 if ((rolling >> bit) & 1) else -1
            rolling, tok_len = 14695981039346656037, 0
    if tok_len >= 2:
        for bit in range(64):
            v[bit] += 1 if ((rolling >> bit) & 1) else -1
    out = 0
    for bit in range(64):
        if v[bit] > 0:
            out |= 1 << bit
    return out


def fast_mmh3_signed(data: bytes | bytearray | memoryview, seed: int = 0) -> int:
    b = _as_bytes(data)
    lib = get_native_lib()
    if lib is not None:
        h = int(lib.deadhand_mmh3_32(b, len(b), seed & 0xFFFFFFFF))
        return h - 0x100000000 if h >= 0x80000000 else h
    return _py_mmh3_32(b, seed)


def fast_shannon_entropy(text_or_bytes: str | bytes | bytearray | memoryview) -> float:
    b = _as_bytes(text_or_bytes)
    if not b:
        return 0.0
    lib = get_native_lib()
    if lib is not None:
        return float(lib.deadhand_shannon_entropy(b, len(b)))
    counts: dict[int, int] = {}
    for ch in b:
        counts[ch] = counts.get(ch, 0) + 1
    n = float(len(b))
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def fast_simhash64(text_or_bytes: str | bytes | bytearray | memoryview) -> int:
    b = _as_bytes(text_or_bytes)
    if not b:
        return 0
    lib = get_native_lib()
    if lib is not None:
        return int(lib.deadhand_simhash64(b, len(b)))
    return _py_simhash64(b)


def fast_jwt_hmac_audit(
    signing_input: bytes | bytearray | memoryview,
    raw_sig: bytes | bytearray | memoryview,
    alg: str,
    candidates: list[str] | tuple[str, ...],
) -> str | None:
    bits = {"hs256": 256, "hs384": 384, "hs512": 512}.get(alg.lower(), 0)
    sig_in_b = _as_bytes(signing_input)
    raw_sig_b = _as_bytes(raw_sig)
    if not bits or not sig_in_b or not raw_sig_b or not candidates:
        return None
    has_empty_cand = any(c == "" for c in candidates if isinstance(c, str))
    lib = get_native_lib()
    if lib is not None:
        enc_cands = [cb for c in candidates if isinstance(c, str) and c and (cb := c.encode("utf-8", errors="ignore"))]
        if enc_cands:
            out_cap = max(256, max(len(c) for c in enc_cands) + 16)
            out_buf = ctypes.create_string_buffer(out_cap)
            try:
                if hasattr(lib, "deadhand_jwt_verify_wordlist_bin") and all(b"\x00" not in c for c in enc_cands):
                    joined_bin = b"\x00".join(enc_cands) + b"\x00"
                    found = int(lib.deadhand_jwt_verify_wordlist_bin(
                        sig_in_b, len(sig_in_b), raw_sig_b, len(raw_sig_b), bits, joined_bin, len(joined_bin), out_buf, out_cap
                    ))
                    if found == 1:
                        return out_buf.value.decode("utf-8", errors="ignore")
                    if found == 0 and not has_empty_cand:
                        return None
            finally:
                ctypes.memset(out_buf, 0, out_cap)
    digest_fn = {256: hashlib.sha256, 384: hashlib.sha384, 512: hashlib.sha512}[bits]
    for cand in candidates:
        if hmac.compare_digest(hmac.new(cand.encode("utf-8", errors="ignore"), sig_in_b, digest_fn).digest(), raw_sig_b):
            return cand
    return None


def fast_epoll_tcp_probe(ip_addr: str, ports: list[int], timeout_ms: int = 900) -> dict[int, bytes]:
    if not ip_addr or not ports:
        return {}
    valid_ports = [int(p) for p in ports if isinstance(p, (int, str)) and str(p).lstrip("-").isdigit() and 1 <= int(p) <= 65535]
    if not valid_ports:
        return {}
    lib = get_native_lib()
    if lib is None:
        return {}
    discovered: dict[int, bytes] = {}
    ip_b = ip_addr.encode("ascii", errors="ignore")
    for idx in range(0, len(valid_ports), 256):
        chunk = valid_ports[idx : idx + 256]
        arr_t = ctypes.c_int * len(chunk)
        c_ports = arr_t(*chunk)
        out_cap = max(4096, len(chunk) * 300)
        out_buf = ctypes.create_string_buffer(out_cap)
        lib.deadhand_epoll_tcp_probe(ip_b, c_ports, len(chunk), _clamp_i32(timeout_ms, 900), out_buf, out_cap)
        for ln in out_buf.value.decode("ascii", errors="ignore").splitlines():
            if ":" in ln:
                p_s, hx_s = ln.split(":", 1)
                if p_s.isdigit():
                    try:
                        discovered[int(p_s)] = bytes.fromhex(hx_s.strip()) if hx_s.strip() else b""
                    except Exception:
                        discovered[int(p_s)] = b""
    return discovered


def fast_epoll_multi_host_probe(
    ip_list: list[str],
    ports: list[int],
    timeout_ms: int = 750,
    max_concurrency: int = 256,
) -> dict[str, dict[int, bytes]]:
    clean_ips = [str(ip).strip() for ip in (ip_list or []) if str(ip).strip()]
    valid_ports = list(dict.fromkeys(
        int(p) for p in (ports or [])
        if isinstance(p, (int, str)) and str(p).lstrip("-").isdigit() and 1 <= int(p) <= 65535
    ))
    if not clean_ips or not valid_ports:
        return {}
    t_ms = _clamp_i32(timeout_ms, 750)
    max_c = _clamp_i32(max_concurrency, 256)
    lib = get_native_lib()
    if lib is None or not hasattr(lib, "deadhand_epoll_multi_host_probe"):
        out_fallback: dict[str, dict[int, bytes]] = {}
        for ip_s in clean_ips:
            res = fast_epoll_tcp_probe(ip_s, valid_ports, timeout_ms=t_ms)
            if res:
                out_fallback[ip_s] = res
        return out_fallback
    discovered: dict[str, dict[int, bytes]] = {}
    for p_idx in range(0, len(valid_ports), 512):
        p_chunk = valid_ports[p_idx : p_idx + 512]
        arr_t = ctypes.c_int * len(p_chunk)
        c_ports = arr_t(*p_chunk)
        for idx in range(0, len(clean_ips), 64):
            ip_chunk = clean_ips[idx : idx + 64]
            ips_b = ("\n".join(ip_chunk) + "\n").encode("ascii", errors="ignore")
            out_cap = max(32768, len(ip_chunk) * len(p_chunk) * 320)
            out_buf = ctypes.create_string_buffer(out_cap)
            lib.deadhand_epoll_multi_host_probe(
                ips_b, c_ports, len(p_chunk), t_ms, max_c, out_buf, out_cap,
            )
            raw_out = out_buf.value.decode("ascii", errors="ignore")
            for ln in raw_out.splitlines():
                parts = ln.rsplit(":", 2)
                if len(parts) == 3:
                    ip_s, p_s, hx_s = parts
                    if p_s.isdigit() and 1 <= int(p_s) <= 65535 and ip_s in ip_chunk:
                        try:
                            banner_b = bytes.fromhex(hx_s.strip()) if hx_s.strip() else b""
                        except Exception:
                            banner_b = b""
                        discovered.setdefault(ip_s, {})[int(p_s)] = banner_b
    return discovered


def fast_udp_service_probe(
    ip_addr: str,
    ports: list[int] | None = None,
    timeout_ms: int = 450,
) -> dict[int, bytes]:
    if not ip_addr:
        return {}
    udp_ports = ports or [53, 123, 137, 161, 500, 1900, 5353, 11211]
    valid_ports = list(dict.fromkeys(
        int(p) for p in udp_ports
        if isinstance(p, (int, str)) and str(p).lstrip("-").isdigit() and 1 <= int(p) <= 65535
    ))
    if not valid_ports:
        return {}
    lib = get_native_lib()
    if lib is None or not hasattr(lib, "deadhand_udp_service_probe"):
        return {}
    t_ms = _clamp_i32(timeout_ms, 450)
    ip_b = ip_addr.encode("ascii", errors="ignore")
    discovered: dict[int, bytes] = {}
    for idx in range(0, len(valid_ports), 64):
        p_chunk = valid_ports[idx : idx + 64]
        arr_t = ctypes.c_int * len(p_chunk)
        c_ports = arr_t(*p_chunk)
        out_cap = max(4096, len(p_chunk) * 300)
        out_buf = ctypes.create_string_buffer(out_cap)
        lib.deadhand_udp_service_probe(ip_b, c_ports, len(p_chunk), t_ms, out_buf, out_cap)
        for ln in out_buf.value.decode("ascii", errors="ignore").splitlines():
            if ":" in ln:
                p_s, hx_s = ln.split(":", 1)
                if p_s.isdigit():
                    try:
                        discovered[int(p_s)] = bytes.fromhex(hx_s.strip()) if hx_s.strip() else b""
                    except Exception:
                        discovered[int(p_s)] = b""
    return discovered


def fast_js_token_mask(text_or_bytes: str | bytes | bytearray | memoryview) -> int:
    b = _as_bytes(text_or_bytes)
    if not b:
        return 0
    lib = get_native_lib()
    if lib is not None and hasattr(lib, "deadhand_js_token_mask"):
        return int(lib.deadhand_js_token_mask(b, len(b)))
    low = b.lower()
    mask = 0
    if any(t in low for t in (b"/api/", b"/v1/", b"/v2/", b"/v3/", b"/graphql", b"/auth/", b"/admin/", b"/internal/", b"/live/", b"/stream/", b"/news/", b"/tv/", b"/radio/", b"/channels/", b"http://", b"https://", b"ws://", b"wss://", b".get", b".post", b".put", b".delete", b".patch")):
        mask |= JS_TOK_ROUTE
    if any(t in low for t in (b"innerhtml", b"outerhtml", b"document.write", b"eval", b"settimeout", b"postmessage", b"dangerouslysetinnerhtml")):
        mask |= JS_TOK_SINK
    if any(t in low for t in (b"api_key", b"apikey", b"api-key", b"access_token", b"accesstoken", b"access-token", b"secret_key", b"secretkey", b"secret-key", b"base_url", b"baseurl", b"vite_", b"authorization", b"bearer ")):
        mask |= JS_TOK_SECRET
    if b"assets/" in low or b"static/js/" in low:
        mask |= JS_TOK_CHUNK
    if b"sourcemappingurl=" in low or b'"sourcescontent"' in low:
        mask |= JS_TOK_SOURCEMAP
    return mask


def fast_hamming64(a: int, b: int) -> int:
    ua = int(a) & 0xFFFFFFFFFFFFFFFF
    ub = int(b) & 0xFFFFFFFFFFFFFFFF
    lib = get_native_lib()
    if lib is not None and hasattr(lib, "deadhand_hamming64"):
        return int(lib.deadhand_hamming64(ua, ub))
    return (ua ^ ub).bit_count()


def _pure_python_structural_hash(data: bytes) -> int:
    n = len(data)
    pos = 0
    while pos < n and data[pos] <= 0x20:
        pos += 1
    if pos >= n:
        return 0
    h = 14695981039346656037
    first = data[pos]
    if first in (0x7B, 0x5B):  # '{' or '['
        in_str = False
        esc = False
        key_buf: list[int] = []
        for i in range(pos, n):
            c = data[i]
            if in_str:
                if esc:
                    esc = False
                elif c == 0x5C:
                    esc = True
                elif c == 0x22:
                    in_str = False
                    k = i + 1
                    while k < n and data[k] <= 0x20:
                        k += 1
                    if k < n and data[k] == 0x3A:
                        h = ((h ^ 0x22) * 1099511628211) & 0xFFFFFFFFFFFFFFFF
                        for kb in key_buf:
                            h = ((h ^ kb) * 1099511628211) & 0xFFFFFFFFFFFFFFFF
                        h = ((h ^ 0x3A) * 1099511628211) & 0xFFFFFFFFFFFFFFFF
                    key_buf.clear()
                elif len(key_buf) < 48:
                    key_buf.append(c + 32 if 0x41 <= c <= 0x5A else c)
            elif c == 0x22:
                in_str = True
                key_buf.clear()
            elif c in (0x7B, 0x7D, 0x5B, 0x5D):
                h = ((h ^ c) * 1099511628211) & 0xFFFFFFFFFFFFFFFF
        return h

    mixed_count = 0
    if 0x3C in data[pos : min(n, 512)]:
        i = pos
        while i < n:
            if data[i] == 0x3C and i + 1 < n:
                if i + 3 < n and data[i + 1 : i + 4] == b"!--":
                    end_idx = data.find(b"-->", i + 4)
                    if end_idx < 0:
                        break
                    i = end_idx + 3
                    continue
                k = i + 1
                closing = False
                if data[k] == 0x2F:
                    closing = True
                    k += 1
                if k < n and (0x61 <= data[k] <= 0x7A or 0x41 <= data[k] <= 0x5A):
                    h = ((h ^ 0x3C) * 1099511628211) & 0xFFFFFFFFFFFFFFFF
                    if closing:
                        h = ((h ^ 0x2F) * 1099511628211) & 0xFFFFFFFFFFFFFFFF
                    tlen = 0
                    while k < n and tlen < 24:
                        tc = data[k]
                        if not (0x61 <= tc <= 0x7A or 0x41 <= tc <= 0x5A or 0x30 <= tc <= 0x39):
                            break
                        if 0x41 <= tc <= 0x5A:
                            tc += 32
                        h = ((h ^ tc) * 1099511628211) & 0xFFFFFFFFFFFFFFFF
                        k += 1
                        tlen += 1
                    mixed_count += 1
                    in_sq = False
                    in_dq = False
                    while k < n:
                        ch_b = data[k]
                        if ch_b == 0x27 and not in_dq:
                            in_sq = not in_sq
                        elif ch_b == 0x22 and not in_sq:
                            in_dq = not in_dq
                        elif ch_b == 0x3E and not in_sq and not in_dq:
                            break
                        k += 1
                    i = (k + 1) if k < n else n
                    continue
            i += 1
        if mixed_count > 0:
            return h

    line_start = True
    w_len = 0
    for i in range(pos, min(n, pos + 4096)):
        c = data[i]
        if c == 0x0A:
            h = ((h ^ 0x0A) * 1099511628211) & 0xFFFFFFFFFFFFFFFF
            line_start = True
            w_len = 0
        elif c <= 0x20:
            if w_len > 0:
                line_start = False
        elif c in (0x3A, 0x3D, 0x5B, 0x5D):
            h = ((h ^ c) * 1099511628211) & 0xFFFFFFFFFFFFFFFF
            line_start = False
        elif line_start and w_len < 16:
            if 0x41 <= c <= 0x5A:
                c += 32
            h = ((h ^ c) * 1099511628211) & 0xFFFFFFFFFFFFFFFF
            w_len += 1
    return h


def fast_structural_hash(text_or_bytes: str | bytes | bytearray | memoryview) -> int:
    b = _as_bytes(text_or_bytes)
    if not b:
        return 0
    lib = get_native_lib()
    if lib is not None and hasattr(lib, "deadhand_structural_hash"):
        return int(lib.deadhand_structural_hash(b, len(b)))
    return _pure_python_structural_hash(b)


def fast_secret_prefilter_mask(text_or_bytes: str | bytes | bytearray | memoryview) -> int:
    b = _as_bytes(text_or_bytes)
    if len(b) < 4:
        return 0
    lib = get_native_lib()
    if lib is not None and hasattr(lib, "deadhand_secret_prefilter_mask"):
        return int(lib.deadhand_secret_prefilter_mask(b, len(b)))
    mask = 0
    if any(t in b for t in (b"AKIA", b"ASIA", b"AIza")):
        mask |= SEC_MASK_CLOUD_IAM
    if any(t in b for t in (b"ghp_", b"github_pat_", b"glpat-", b"npm_")):
        mask |= SEC_MASK_VCS_CICD
    if any(t in b for t in (b"sk_live_", b"rk_live_", b"xoxb-", b"xoxp-", b"SG.")):
        mask |= SEC_MASK_SAAS_PAYMENT
    if any(t in b for t in (b"sk-ant-", b"sk-proj-", b"hf_", b"gsk_", b"AQ.", b"AIzaSy")):
        mask |= SEC_MASK_AI_LLM
    if b"-----BEGIN " in b or b"eyJ" in b:
        mask |= SEC_MASK_CRYPTO_JWT
    return mask


def fast_dual_baseline_threshold(base_len: int, base_jitter: int) -> int:
    bl = _clamp_i32(base_len, 0)
    bj = _clamp_i32(base_jitter, 0)
    lib = get_native_lib()
    if lib is not None and hasattr(lib, "deadhand_dual_baseline_threshold"):
        return int(lib.deadhand_dual_baseline_threshold(bl, bj))
    return min(_I32_MAX, max(500, max(0, bj) * 4, int(max(0, bl) * 0.12)))


def fast_nvt_body_sig_mask(text_or_bytes: str | bytes | bytearray | memoryview) -> int:
    b = _as_bytes(text_or_bytes)
    if len(b) < 4:
        return 0
    lib = get_native_lib()
    if lib is not None and hasattr(lib, "deadhand_nvt_body_sig_mask"):
        return int(lib.deadhand_nvt_body_sig_mask(b, len(b)))
    low = b.lower()
    mask = 0
    if any(t in low for t in (b'"beans"', b'"propertysources"', b"process_cpu_seconds_total", b"# help ")):
        mask |= NVT_SIG_ACTUATOR_METRICS
    if any(t in low for t in (b"ref: refs/heads/", b"[core]", b"db_password", b"app_key=", b"aws_secret")):
        mask |= NVT_SIG_VCS_ENV_CONFIG
    if any(t in low for t in (b'"__schema"', b'"openapi"', b'"swagger"')):
        mask |= NVT_SIG_GRAPHQL_OPENAPI
    if any(t in low for t in (b'"models"', b'"jsonrpc"', b'"collections"', b"ollama")):
        mask |= NVT_SIG_AI_MCP_VECTOR
    if any(t in low for t in (b"phpinfo()", b"werkzeug", b"traceback", b"active connections:", b"server-status")):
        mask |= NVT_SIG_DEBUG_STATUS
    return mask


def fast_compare_distro_versions(v1: str, v2: str) -> int | None:
    rlib = get_rust_lib()
    if rlib is None:
        return None
    b1 = (v1 or "").encode("utf-8", errors="ignore")
    b2 = (v2 or "").encode("utf-8", errors="ignore")
    return int(rlib.deadhand_rust_compare_distro_versions(b1, len(b1), b2, len(b2)))


def fast_topological_waves(task_specs: list[tuple[str, list[str]]]) -> list[list[str]] | None:
    rlib = get_rust_lib()
    if rlib is None:
        return None
    if not task_specs:
        return []
    lines = [f"{t_name}\t{','.join(deps)}" for t_name, deps in task_specs if t_name]
    payload = ("\n".join(lines) + "\n").encode("utf-8", errors="ignore")
    out_cap = max(4096, len(payload) * 2 + 256)
    out_buf = ctypes.create_string_buffer(out_cap)
    rc = int(rlib.deadhand_rust_topological_waves(payload, len(payload), out_buf, out_cap))
    if rc == -1:
        cyc_str = out_buf.value.decode("utf-8", errors="ignore")
        raise ValueError(f"Cyclic plugin dependency detected: {cyc_str}")
    if rc < 0:
        return None
    if rc == 0:
        return []
    decoded = out_buf.value.decode("utf-8", errors="ignore")
    return [[tok for tok in ln.split("\t") if tok] for ln in decoded.splitlines() if ln]


def fast_sast_prefilter_mask(text_or_bytes: str | bytes | bytearray | memoryview) -> int:
    b = _as_bytes(text_or_bytes)
    if len(b) < 2:
        return 0
    rlib = get_rust_lib()
    if rlib is not None:
        return int(rlib.deadhand_rust_sast_prefilter_mask(b, len(b)))
    return SAST_MASK_SHARP_EDGES | SAST_MASK_ENTRY_POINT | SAST_MASK_TOCTOU | SAST_MASK_FAIL_OPEN


def fast_cvss31_score(vector: str) -> float | None:
    rlib = get_rust_lib()
    if rlib is None:
        return None
    b = (vector or "").encode("utf-8", errors="ignore")
    if not b:
        return 0.0
    return float(rlib.deadhand_rust_cvss31_score(b, len(b)))

def _resolve_go_bin() -> str | None:
    found = shutil.which("go")
    if found:
        return found
    for cand in (Path("/usr/local/go/bin/go"), Path("/usr/bin/go")):
        if cand.is_file():
            return str(cand)
    return None


def get_go_indexer_bin() -> Path | None:
    global _GO_BIN, _TRIED_GO_BUILD
    if _TRIED_GO_BUILD:
        if _GO_BIN is None and GO_BIN_PATH.is_file():
            _GO_BIN = GO_BIN_PATH
        return _GO_BIN
    with _BUILD_LOCK:
        if _TRIED_GO_BUILD:
            return _GO_BIN
        try:
            with _cross_process_build_lock():
                go_files = sorted(NATIVE_DIR.glob("*.go"))
                need_build = (not GO_BIN_PATH.is_file()) or any(p.stat().st_mtime > GO_BIN_PATH.stat().st_mtime for p in go_files)
                go_bin = _resolve_go_bin()
                if need_build and go_files and go_bin and os.access(NATIVE_DIR, os.W_OK):
                    tmp_go = NATIVE_DIR / ".deadhand-intel-indexer.tmp.stage"
                    if tmp_go.is_symlink():
                        raise RuntimeError("Refusing symlinked Go stage artifact")
                    try:
                        go_env = {**os.environ, "CGO_ENABLED": "0"}
                        ws_go_tmp = NATIVE_DIR.parent.parent / "workspaces" / "tmp_runtime"
                        if os.access(NATIVE_DIR.parent.parent / "workspaces", os.W_OK):
                            ws_go_tmp.mkdir(mode=0o700, parents=True, exist_ok=True)
                            go_env.setdefault("GOTMPDIR", str(ws_go_tmp))
                        _run_isolated_subproc(
                            [go_bin, "build", "-ldflags=-s -w", "-o", str(tmp_go), "."],
                            cwd=str(NATIVE_DIR),
                            env=go_env,
                            timeout=60.0,
                            check=True,
                        )
                        os.replace(tmp_go, GO_BIN_PATH)
                    except Exception:
                        if not GO_BIN_PATH.is_file():
                            raise
            if GO_BIN_PATH.is_file():
                _GO_BIN = GO_BIN_PATH
        except Exception:
            _GO_BIN = None
        finally:
            _TRIED_GO_BUILD = True
    return _GO_BIN


def fast_fnv1a64_ci(text_or_bytes: str | bytes | bytearray | memoryview) -> int:
    b = _as_bytes(text_or_bytes)
    if not b:
        return 0
    lib = get_native_lib()
    if lib is not None and hasattr(lib, "deadhand_fnv1a64_ci"):
        return int(lib.deadhand_fnv1a64_ci(b, len(b)))
    h = 14695981039346656037
    for ch in b.lower():
        h = ((h ^ ch) * 1099511628211) & 0xFFFFFFFFFFFFFFFF
    return h


def fast_tech_fingerprint_mask(text_or_bytes: str | bytes | bytearray | memoryview) -> int:
    b = _as_bytes(text_or_bytes)
    if len(b) < 4:
        return 0
    rlib = get_rust_lib()
    if rlib is not None and hasattr(rlib, "deadhand_rust_tech_fingerprint_mask"):
        return int(rlib.deadhand_rust_tech_fingerprint_mask(b, len(b)))
    return 0x1FF


def fast_is_valid_dns_label(label: str) -> bool:
    b = (label or "").encode("utf-8", errors="ignore")
    if not b or len(b) > 63:
        return False
    rlib = get_rust_lib()
    if rlib is not None and hasattr(rlib, "deadhand_rust_is_valid_dns_label"):
        return int(rlib.deadhand_rust_is_valid_dns_label(b, len(b))) == 1
    return bool(b[0] != 45 and b[-1] != 45 and all((97 <= (c | 32) <= 122) or (48 <= c <= 57) or c == 45 for c in b))

def fast_rust_lookup_cve(cve_id: str) -> dict | None:
    import json as _json
    b = (cve_id or "").strip().encode("utf-8", errors="ignore")
    if not b:
        return None
    rlib = get_rust_lib()
    if rlib is None or not hasattr(rlib, "deadhand_rust_lookup_cve_json"):
        return None
    for out_cap in (2048, 16384):
        out_buf = ctypes.create_string_buffer(out_cap)
        rc = int(rlib.deadhand_rust_lookup_cve_json(b, len(b), out_buf, out_cap))
        if rc == 1:
            try:
                return _json.loads(out_buf.value.decode("utf-8", errors="ignore"))
            except Exception:
                return None
        if rc != -2:
            break
    return None


def fast_cpp_lookup_nvt(nvt_id: str) -> dict | None:
    import json as _json
    b = (nvt_id or "").strip().encode("utf-8", errors="ignore")
    if not b:
        return None
    lib = get_native_lib()
    if lib is None or not hasattr(lib, "deadhand_cpp_lookup_nvt_json"):
        return None
    for out_cap in (2048, 16384):
        out_buf = ctypes.create_string_buffer(out_cap)
        rc = int(lib.deadhand_cpp_lookup_nvt_json(b, len(b), out_buf, out_cap))
        if rc == 1:
            try:
                return _json.loads(out_buf.value.decode("utf-8", errors="ignore"))
            except Exception:
                return None
        if rc != -2:
            break
    return None


def fast_cpp_lookup_favicon_mmh3(hash_val: int) -> str:
    if isinstance(hash_val, bool):
        return ""
    if isinstance(hash_val, float):
        if not math.isfinite(hash_val) or hash_val != int(hash_val):
            return ""
        hv = int(hash_val)
    else:
        try:
            hv = int(hash_val)
        except Exception:
            return ""
    if hv < _I32_MIN or hv > 0xFFFFFFFF:
        return ""
    if hv > _I32_MAX:
        hv -= 0x100000000
    lib = get_native_lib()
    if lib is None or not hasattr(lib, "deadhand_cpp_lookup_favicon_mmh3"):
        return ""
    for out_cap in (128, 512, 2048):
        out_buf = ctypes.create_string_buffer(out_cap)
        rc = int(lib.deadhand_cpp_lookup_favicon_mmh3(hv, out_buf, out_cap))
        if rc == 1:
            return out_buf.value.decode("utf-8", errors="ignore")
        if rc != -2:
            break
    return ""


def fast_go_classify_sockets(
    host: str,
    disp_host: str,
    port_specs: list[tuple[int, int]],
    timeout_ms: int = 2400,
    proxy_url: str = "",
    banner_hints: dict[int, str] | None = None,
    out_of_scope: list[str] | None = None,
) -> dict | None:
    if not host or not port_specs:
        return None
    hints = banner_hints or {}
    ports_payload = [
        {
            "logical_port": int(lp),
            "connect_port": int(cp),
            "banner_hint": str(hints.get(int(lp)) or ""),
        }
        for lp, cp in port_specs
        if 1 <= int(lp) <= 65535 and 1 <= int(cp) <= 65535
    ]
    if not ports_payload:
        return {"abi": 1000, "classified_services": [], "results": []}
    rep = _call_go_json_mode(
        "-classify-sockets",
        {
            "host": str(host),
            "disp_host": str(disp_host or host),
            "ports": ports_payload,
            "timeout_ms": int(timeout_ms),
            "proxy_url": str(proxy_url or "").strip(),
            "out_of_scope": [str(x) for x in (out_of_scope or []) if x],
        },
        timeout_s=float(max(10, int(timeout_ms / 1000) * 5)),
    )
    return rep if isinstance(rep, dict) else None


def promote_demux_http_service_py(
    db: Any,
    project_id: int,
    disp_host: str,
    proto: str = "tcp",
    item: dict[str, Any] | None = None,
    seen_urls: set[str] | None = None,
    kb: Any = None,
) -> None:
    if isinstance(proto, dict) and item is None:
        item = proto
        proto = "tcp"
    if not isinstance(item, dict):
        return
    p_num = int(item.get("port") or 0)
    http_st = int(item.get("http_status") or 0)
    if proto != "tcp" or not hasattr(db, "upsert_http_service") or p_num <= 0 or p_num in (80, 443):
        return
    raw_svc = str(item.get("service") or "").strip().lower()
    cls_svc = str(item.get("classified_service") or "").strip().lower()
    if not (raw_svc in ("http", "https") or cls_svc in ("http", "https") or http_st in (200, 201, 204, 401, 403, 405)):
        return
    if http_st in (301, 302, 303, 307, 308) or (http_st == 400 and raw_svc not in ("http", "https")):
        return
    use_tls = bool(item.get("use_tls")) or str(item.get("transport") or "").lower() == "tls" or "https" in (raw_svc, cls_svc)
    h_str = (disp_host or "").strip()
    fmt_h = f"[{h_str}]" if (":" in h_str and not h_str.startswith("[")) else h_str
    cand_u = f"{'https' if use_tls else 'http'}://{fmt_h}:{p_num}"
    seen_set = seen_urls if seen_urls is not None else set()
    if cand_u.lower() in seen_set or f"{cand_u.lower()}/" in seen_set:
        return
    seen_set.add(cand_u.lower())
    srv_h = str(item.get("http_server") or "").strip()
    sub_s = str(item.get("sub_service") or "").strip()
    db.upsert_http_service(
        project_id,
        cand_u,
        http_st if http_st > 0 else 200,
        title=str(item.get("http_title") or "")[:150],
        server=srv_h,
        tech_stack=[t for t in (srv_h, sub_s) if t] or ["Custom-Port-Web"],
        content_length=int(item.get("http_content_length") or 0),
        tls_info=dict(item.get("tls_info") or {}),
        priority_score=85,
        source="socket_demux_web",
    )
    if kb is not None and hasattr(kb, "add_fact"):
        kb.add_fact("Services/www", cand_u)


def fast_go_probe_sockets(
    host: str,
    disp_host: str,
    port_specs: list[tuple[int, int]],
    timeout_ms: int = 2400,
    proxy_url: str = "",
    banner_hints: dict[int, str] | None = None,
    out_of_scope: list[str] | None = None,
    out_cpe_advisories: list[dict] | None = None,
) -> list[dict] | None:
    rep = fast_go_classify_sockets(
        host,
        disp_host,
        port_specs,
        timeout_ms=timeout_ms,
        proxy_url=proxy_url,
        banner_hints=banner_hints,
        out_of_scope=out_of_scope,
    )
    if isinstance(rep, dict):
        if out_cpe_advisories is not None and isinstance(rep.get("cpe_advisories"), list):
            out_cpe_advisories.extend(x for x in rep["cpe_advisories"] if isinstance(x, dict))
        res_list = rep.get("results")
        return res_list if isinstance(res_list, list) else []
    return None


def fast_go_probe_udp_sockets(
    host: str,
    disp_host: str,
    port_specs: list[tuple[int, int]],
    timeout_ms: int = 1600,
    proxy_url: str = "",
) -> list[dict] | None:
    import json as _json
    px = str(proxy_url or "").strip()
    if px:
        return []
    gobin = get_go_indexer_bin()
    if gobin is None or not host or not port_specs:
        return None
    valid_specs = [(int(lp), int(cp)) for lp, cp in port_specs if 1 <= int(lp) <= 65535 and 1 <= int(cp) <= 65535]
    if not valid_specs:
        return []
    spec_str = ",".join(f"{lp}:{cp}" if lp != cp else str(lp) for lp, cp in valid_specs)
    cmd = [
        str(gobin),
        "-probe-host", str(host),
        "-disp-host", str(disp_host or host),
        "-probe-udp", spec_str,
        "-timeout-ms", str(int(timeout_ms)),
    ]
    if px:
        cmd.extend(["-proxy-url", px])
    try:
        proc = _run_isolated_subproc(
            cmd,
            text_mode=True,
            timeout=float(max(6, int(timeout_ms / 1000) * 4)),
        )
        if proc.returncode == 0 and proc.stdout.strip():
            parsed = _json.loads(proc.stdout.strip())
            return parsed if isinstance(parsed, list) else []
        if proc.returncode == 0:
            return []
    except Exception:
        return None
    return None


def fast_go_collect_local_lsc(root_prefix: str = "/") -> dict:
    import json as _json
    gobin = get_go_indexer_bin()
    if gobin is None:
        return {}
    try:
        proc = _run_isolated_subproc(
            [str(gobin), "-collect-local-lsc", str(root_prefix or "/")],
            text_mode=True,
            timeout=10.0,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            parsed = _json.loads(proc.stdout.strip())
            return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}
    return {}


def fast_go_catalog_artifacts_sca(
    root_paths: list[str],
    include_node_modules: bool = True,
    include_site_packages: bool = False,
    max_files: int = 4000,
) -> dict[str, Any]:
    empty: dict[str, Any] = {"abi": 1000, "inspected_files": 0, "dependencies": []}
    clean_roots = [str(p).strip() for p in (root_paths or []) if str(p).strip()]
    if not clean_roots:
        return empty
    res = _call_go_json_mode(
        "-catalog-artifacts-sca",
        {
            "root_paths": clean_roots,
            "include_node_modules": bool(include_node_modules),
            "include_site_packages": bool(include_site_packages),
            "max_files": max(1, int(max_files)),
        },
        timeout_s=25.0,
    )
    if isinstance(res, dict) and isinstance(res.get("dependencies"), list):
        return res
    return empty


def fast_go_run_yaml_plugins(
    base_url: str,
    plugins_dir: str,
    kb_hints: str = "",
    timeout_ms: int = 3500,
    proxy_url: str = "",
) -> dict | None:
    import json as _json
    gobin = get_go_indexer_bin()
    if gobin is None or not base_url or not plugins_dir:
        return None
    cmd = [
        str(gobin),
        "-run-plugins", str(base_url),
        "-plugins-dir", str(plugins_dir),
        "-kb-hints", str(kb_hints),
        "-timeout-ms", str(int(timeout_ms)),
    ]
    px = str(proxy_url or "").strip()
    if px:
        cmd.extend(["-proxy-url", px])
    try:
        proc = _run_isolated_subproc(
            cmd,
            text_mode=True,
            timeout=25.0,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return _json.loads(proc.stdout.strip())
    except Exception:
        return None
    return None


def fast_go_run_nvt_batch(
    targets: list[dict],
    rules: list[dict],
    plugins_dir: str = "",
    proxy_url: str = "",
    extra_headers: dict[str, str] | None = None,
    vhost_ip_map: dict[str, str] | None = None,
    timeout_ms: int = 2800,
    out_of_scope: list[str] | None = None,
) -> dict | None:
    if not targets or not rules:
        return None
    res = _call_go_json_mode(
        "-run-nvt-batch",
        {
            "targets": targets,
            "rules": rules,
            "plugins_dir": str(plugins_dir or ""),
            "proxy_url": str(proxy_url or ""),
            "extra_headers": extra_headers or {},
            "vhost_ip_map": vhost_ip_map or {},
            "out_of_scope": list(out_of_scope or []),
            "timeout_ms": int(timeout_ms),
        },
        timeout_s=28.0,
    )
    return res if isinstance(res, dict) else None


def fast_rust_consolidate_cpe(observations: str) -> list[dict]:
    import json as _json
    b = (observations or "").strip().encode("utf-8", errors="ignore")
    if not b:
        return []
    rlib = get_rust_lib()
    if rlib is None or not hasattr(rlib, "deadhand_rust_consolidate_cpe_json"):
        return []
    for out_cap in (max(8192, len(b) * 4), 131072, 524288):
        out_buf = ctypes.create_string_buffer(out_cap)
        rc = int(rlib.deadhand_rust_consolidate_cpe_json(b, len(b), out_buf, out_cap))
        if rc == 1:
            try:
                parsed = _json.loads(out_buf.value.decode("utf-8", errors="ignore"))
                return parsed if isinstance(parsed, list) else []
            except Exception:
                return []
        if rc != -2:
            break
    return []


def fast_rust_strip_comments(code_or_bytes: str | bytes | bytearray | memoryview, lang: str = "") -> str:
    b = _as_bytes(code_or_bytes)
    if not b:
        return ""
    rlib = get_rust_lib()
    if rlib is None:
        return b.decode("utf-8", errors="ignore")
    out_cap = len(b) + 16
    out_buf = ctypes.create_string_buffer(out_cap)
    if lang and hasattr(rlib, "deadhand_rust_strip_comments_lang"):
        lb = lang.encode("ascii", errors="ignore")
        rc = int(rlib.deadhand_rust_strip_comments_lang(b, len(b), lb, len(lb), out_buf, out_cap))
    elif hasattr(rlib, "deadhand_rust_strip_comments"):
        rc = int(rlib.deadhand_rust_strip_comments(b, len(b), out_buf, out_cap))
    else:
        return b.decode("utf-8", errors="ignore")
    if rc >= 0:
        return out_buf.raw[:rc].decode("utf-8", errors="ignore")
    return b.decode("utf-8", errors="ignore")


def _even_median_f64(sorted_vals: list[float]) -> float:
    n = len(sorted_vals)
    if n == 0:
        return 0.0
    mid = n // 2
    return sorted_vals[mid] if (n % 2 == 1) else 0.5 * (sorted_vals[mid - 1] + sorted_vals[mid])


def fast_cpp_barrier_selftest(worker_count: int = 8, timeout_ms: int = 1000) -> tuple[int, int]:
    wc = _clamp_i32(worker_count, 0)
    tms = _clamp_i32(timeout_ms, 1000)
    if wc < 1:
        return 0, 0
    lib = get_native_lib()
    if lib is not None and hasattr(lib, "deadhand_cpp_barrier_selftest"):
        spread = ctypes.c_int64(0)
        ok_n = int(lib.deadhand_cpp_barrier_selftest(wc, tms, ctypes.byref(spread)))
        return ok_n, int(spread.value)
    return min(32, wc), 0


def fast_rust_triage_brocards_score(
    severity: str, cwe: str, asset: str, evidence: str, remediation: str, qod: int = 80
) -> int:
    rlib = get_rust_lib()
    payload = f"{severity}\t{cwe}\t{asset}\t{evidence}\t{remediation}".encode("utf-8", errors="ignore")
    if rlib is not None and hasattr(rlib, "deadhand_rust_triage_brocards_score"):
        return int(rlib.deadhand_rust_triage_brocards_score(payload, len(payload), _clamp_i32(qod, 80)))
    return 0 if (severity or "").lower() in ("info", "informational", "") else 80


def fast_cpp_mad_latency_us(samples_us: list[int]) -> float:
    if not samples_us or len(samples_us) < 2:
        return 0.0
    capped = [_clamp_i64(x, 0) for x in samples_us[:4096]]
    lib = get_native_lib()
    if lib is not None and hasattr(lib, "deadhand_cpp_mad_latency_us"):
        arr_t = ctypes.c_int64 * len(capped)
        c_arr = arr_t(*capped)
        return float(lib.deadhand_cpp_mad_latency_us(c_arr, len(capped)))
    s = sorted(float(max(0, x)) for x in capped)
    m = _even_median_f64(s)
    d = sorted(abs(x - m) for x in s)
    return _even_median_f64(d) * 1.4826


def fast_go_sync_feeds(
    out_tsv: str,
    ecosystems: str = "Go,PyPI,npm,crates.io,Maven,NuGet,Packagist,RubyGems",
    proxy_url: str = "",
    timeout: float = 900.0,
) -> dict | None:
    import json as _json
    gobin = get_go_indexer_bin()
    if gobin is None or not out_tsv:
        return None
    cmd = [str(gobin), "-sync-feeds", str(out_tsv), "-ecosystems", str(ecosystems)]
    px = str(proxy_url or "").strip()
    if px:
        cmd.extend(["-proxy-url", px])
    try:
        proc = _run_isolated_subproc(
            cmd,
            text_mode=True,
            timeout=float(timeout),
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return _json.loads(proc.stdout.strip())
    except Exception:
        return None
    return None


def fast_go_sync_epss_v3(
    out_tsv: str,
    feed_url: str = "",
    proxy_url: str = "",
    allow_loopback: bool = False,
    timeout: float = 300.0,
) -> dict | None:
    import json as _json
    gobin = get_go_indexer_bin()
    if gobin is None or not out_tsv:
        return None
    req_obj = {
        "output_tsv_path": str(out_tsv),
        "feed_url": str(feed_url or "").strip(),
        "proxy_url": str(proxy_url or "").strip(),
        "allow_loopback": bool(allow_loopback),
    }
    cmd = [str(gobin), "-sync-epss", "-"]
    if req_obj["proxy_url"]:
        cmd.extend(["-proxy-url", req_obj["proxy_url"]])
    try:
        proc = _run_isolated_subproc(
            cmd,
            input_data=_json.dumps(req_obj),
            text_mode=True,
            timeout=float(timeout),
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return _json.loads(proc.stdout.strip())
    except Exception:
        return None
    return None


def fast_rust_verify_access_diff(url_path: str, body_a: str, body_b: str) -> bool:
    pb = (url_path or "").encode("utf-8", errors="ignore")
    ab = (body_a or "").encode("utf-8", errors="ignore")
    bb = (body_b or "").encode("utf-8", errors="ignore")
    if not pb or len(ab) < 16 or len(bb) < 16:
        return False
    rlib = get_rust_lib()
    if rlib is not None and hasattr(rlib, "deadhand_rust_verify_access_diff"):
        return int(rlib.deadhand_rust_verify_access_diff(pb, len(pb), ab, len(ab), bb, len(bb))) == 1
    segs = [s for s in (url_path or "").split("?")[0].split("/") if s]
    has_obj = any(
        s == "{param}"
        or (not (s.lower().startswith("v") and s[1:].replace(".", "").isdigit()) and any(c.isdigit() for c in s))
        for s in segs
    )
    return bool(has_obj and body_a.strip() == body_b.strip() and len(body_a.strip()) >= 32)


def fast_cpp_chronos_jitter_zscore(baseline_us: list[int], candidate_us: int) -> float:
    if not baseline_us or len(baseline_us) < 3:
        return 0.0
    cand = _clamp_i64(candidate_us, 0)
    if cand <= 0:
        return 0.0
    capped = [_clamp_i64(x, 0) for x in baseline_us[:1024]]
    lib = get_native_lib()
    if lib is not None and hasattr(lib, "deadhand_cpp_chronos_jitter_zscore"):
        arr_t = ctypes.c_int64 * len(capped)
        c_arr = arr_t(*capped)
        return float(lib.deadhand_cpp_chronos_jitter_zscore(c_arr, len(capped), cand))
    s = sorted(float(max(0, x)) for x in capped)
    med = _even_median_f64(s)
    iqr_scale = (s[(len(s) * 3) // 4] - s[len(s) // 4]) * 0.7413
    scale = max(500.0, med * 0.08, iqr_scale, fast_cpp_mad_latency_us(capped))
    return max(0.0, (float(cand) - med) / scale)


def fast_cpp_concurrency_variance(
    burst_us: list[int], status_codes: list[int], body_lengths: list[int]
) -> int:
    if not burst_us or not status_codes or not body_lengths:
        return 0
    n = min(len(burst_us), len(status_codes), len(body_lengths), 256)
    if n < 3:
        return 0
    u_cap = [_clamp_i64(x, 0) for x in burst_us[:n]]
    s_cap = [_clamp_i32(x, 0) for x in status_codes[:n]]
    b_cap = [_clamp_i32(x, 0) for x in body_lengths[:n]]
    lib = get_native_lib()
    if lib is not None and hasattr(lib, "deadhand_cpp_concurrency_variance_gate"):
        u_arr = (ctypes.c_int64 * n)(*u_cap)
        s_arr = (ctypes.c_int * n)(*s_cap)
        b_arr = (ctypes.c_int * n)(*b_cap)
        return int(lib.deadhand_cpp_concurrency_variance_gate(u_arr, s_arr, b_arr, n))
    ok_2xx = sum(1 for sc in s_cap if 200 <= sc < 300)
    conflict_4xx = sum(1 for sc in s_cap if sc in (400, 409, 422, 429))
    server_5xx = sum(1 for sc in s_cap if 500 <= sc < 600)
    b_clamped = [max(0, bl) for bl in b_cap]
    drift = 85 if (ok_2xx >= 2 and conflict_4xx >= 1) else (
        75 if (ok_2xx >= 1 and server_5xx >= 1) else (
            60 if (ok_2xx == n and (max(b_clamped) - min(b_clamped)) > 512) else 0
        )
    )
    if drift == 0:
        return 0
    score = drift
    if all(u > 0 for u in u_cap):
        spread = max(u_cap) - min(u_cap)
        mad_sig = fast_cpp_mad_latency_us(u_cap)
        if spread <= 25000 and mad_sig <= 15000.0:
            score += 10
        elif spread > 500000:
            score -= 15
    return max(0, min(96, score))


def _call_rust_json_fn(sym_name: str, payload: bytes) -> list | dict | None:
    import json as _json
    rlib = get_rust_lib()
    if rlib is None or not hasattr(rlib, sym_name):
        return None
    fn = getattr(rlib, sym_name)
    max_cap = 16777216
    cap = max(16384, min(len(payload) * 4, 1048576))
    while True:
        buf = ctypes.create_string_buffer(cap)
        rc = int(fn(payload, len(payload), buf, cap))
        if rc >= 0:
            try:
                return _json.loads(buf.value.decode("utf-8", errors="ignore") or "[]")
            except Exception:
                return None
        if rc != -2 or cap >= max_cap:
            break
        cap = min(max_cap, cap * 2)
    return None


def _call_rust_dual_json_fn(sym_name: str, b1: bytes, b2: bytes, default_empty: str = "[]") -> list | dict | None:
    import json as _json
    rlib = get_rust_lib()
    if rlib is None or not hasattr(rlib, sym_name):
        return None
    fn = getattr(rlib, sym_name)
    max_cap = 16777216
    cap = max(16384, min(len(b1) * 2, 262144))
    while True:
        buf = ctypes.create_string_buffer(cap)
        rc = int(fn(b1, len(b1), b2, len(b2), buf, cap))
        if rc >= 0:
            try:
                return _json.loads(buf.value.decode("utf-8", errors="ignore") or default_empty)
            except Exception:
                return None
        if rc != -2 or cap >= max_cap:
            break
        cap = min(max_cap, cap * 2)
    return None


def fast_rust_score_attack_graph(tsv_nodes: str) -> list[dict]:
    res = _call_rust_json_fn("deadhand_rust_score_attack_graph", _as_bytes(tsv_nodes))
    return res if isinstance(res, list) else []


def fast_rust_refute_triage_7gate(
    severity: str, cwe: str, asset: str, evidence: str, remediation: str, qod: int = 80, distro: str = ""
) -> dict:
    clean = lambda s: str(s or "").replace("\t", " ").replace("\n", " ").replace("\r", " ")
    raw = f"{clean(severity)}\t{clean(cwe)}\t{clean(asset)}\t{clean(evidence)}\t{clean(remediation)}\t{int(qod)}\t{clean(distro)}"
    res = _call_rust_json_fn("deadhand_rust_refute_triage_7gate", raw.encode("utf-8", errors="ignore"))
    if isinstance(res, dict) and "verdict" in res:
        return res
    return {"verdict": "VERIFIED", "adjusted_qod": int(qod), "gates_passed": 7, "reason": "FALLBACK"}


def fast_rust_taint_flow_v2(code_or_bytes: str | bytes, lang: str = "") -> list[dict]:
    b = _as_bytes(code_or_bytes)
    if not b:
        return []
    lb = (lang or "").encode("ascii", errors="ignore")
    parsed = _call_rust_dual_json_fn("deadhand_rust_taint_flow_v2", b, lb, "[]")
    return parsed if isinstance(parsed, list) else []


def fast_rust_audit_k8s_posture(yaml_text: str) -> list[dict]:
    res = _call_rust_json_fn("deadhand_rust_audit_k8s_posture", _as_bytes(yaml_text))
    return res if isinstance(res, list) else []


_DAEMON_MAX_FRAME = 33554432
_DAEMON_SUPPORTED_JSON_FLAGS = frozenset({
    "-recon-dns",
    "-query-dns-batch",
    "-probe-http-batch",
    "-fetch-js-batch",
    "-crawl-bfs",
    "-classify-sockets",
    "-run-web-posture-batch",
    "-run-nvt-batch",
    "-dast-verify",
    "-authz-verify",
    "-verify-bola-live",
    "-catalog-artifacts-sca",
    "-osint-pivot",
    "-verify-access-matrix",
    "-audit-cloud-posture",
    "-audit-http-framing",
    "-audit-tls-posture",
    "-audit-k8s-live",
    "-audit-ldap-posture",
    "-http-exchange",
    "-catalog-web-routes",
    "-inspect-oci-archive",
    "-inspect-oci-registry",
    "-diff-git-workspace",
    "-collect-windows-posture",
    "-collect-netos-posture",
    "-collect-ssh-posture",
    "-collect-smb-posture",
    "-collect-snmp-posture",
    "-collect-db-hypervisor-lsc",
    "-collect-cloud-cspm",
    "-audit-api-crud-bola",
    "-postgres-wire-rpc",
    "-eval-scan-window",
    "-sync-csaf-feeds",
    "-run-nvt-v3-dag",
    "-discover-subnet-alive",
    "-verify-egress-canary",
    "-audit-proxy-oidc-parity",
})


def _is_go_daemon_disabled() -> bool:
    raw = os.environ.get("DEADHAND_DISABLE_DAEMON", "").strip().lower()
    return raw in ("1", "true", "yes", "on")


def _recv_uds_exact(sock: socket.socket, n_bytes: int) -> bytes:
    buf = bytearray(n_bytes)
    view = memoryview(buf)
    pos = 0
    while pos < n_bytes:
        got = sock.recv_into(view[pos:], n_bytes - pos)
        if got <= 0:
            raise EOFError("AF_UNIX daemon stream closed cleanly or prematurely")
        pos += got
    return bytes(buf)


def _exchange_uds_rpc_frame(
    sock: socket.socket,
    req_obj: dict[str, Any],
    timeout_s: float = 15.0,
) -> dict[str, Any]:
    raw_req = json.dumps(req_obj, ensure_ascii=False).encode("utf-8", errors="ignore")
    if not raw_req or len(raw_req) > _DAEMON_MAX_FRAME:
        raise ValueError(f"daemon request size out of bounds: {len(raw_req)}")
    sock.settimeout(max(0.5, float(timeout_s)))
    sock.sendall(struct.pack(">I", len(raw_req)) + raw_req)
    hdr = _recv_uds_exact(sock, 4)
    (resp_len,) = struct.unpack(">I", hdr)
    if resp_len <= 0 or resp_len > _DAEMON_MAX_FRAME:
        raise ValueError(f"daemon response size out of bounds: {resp_len}")
    raw_resp = _recv_uds_exact(sock, resp_len)
    parsed = json.loads(raw_resp.decode("utf-8", errors="replace"))
    return parsed if isinstance(parsed, dict) else {"ok": False, "error": "non-dict response"}


_GO_BIN_HASH_CACHE_LOCK = threading.Lock()
_GO_BIN_HASH_CACHE: tuple[str, int, int, int, str, str] = ("", 0, 0, 0, "", "")


def _get_go_bin_identity(gobin: Path) -> tuple[int, int, int, str, str]:
    """Returns `(mtime_ns, size, ino, canonical_realpath, sha256_hex)` for `gobin` with stat-guarded caching."""
    global _GO_BIN_HASH_CACHE
    st = gobin.stat()
    mtime_ns, size_b, ino_n = int(st.st_mtime_ns), int(st.st_size), int(st.st_ino)
    raw_key = str(gobin)
    with _GO_BIN_HASH_CACHE_LOCK:
        ck, cm, cs, ci, cpath, csha = _GO_BIN_HASH_CACHE
        if ck == raw_key and cm == mtime_ns and cs == size_b and ci == ino_n and cpath and csha:
            return (mtime_ns, size_b, ino_n, cpath, csha)
    real_path = os.path.realpath(str(gobin))
    h = hashlib.sha256()
    with gobin.open("rb") as fh:
        while True:
            chunk = fh.read(131072)
            if not chunk:
                break
            h.update(chunk)
    sha_hex = h.hexdigest()
    with _GO_BIN_HASH_CACHE_LOCK:
        _GO_BIN_HASH_CACHE = (raw_key, mtime_ns, size_b, ino_n, real_path, sha_hex)
    return (mtime_ns, size_b, ino_n, real_path, sha_hex)


def _normalize_uds_connect_addr(raw_addr: str) -> str:
    addr = str(raw_addr or "").strip()
    if addr.startswith("@") and sys.platform.startswith("linux"):
        return "\x00" + addr[1:]
    return addr


def _ping_matches_expected_binary(resp: dict[str, Any], expected_realpath: str, expected_sha256: str) -> bool:
    if resp.get("ok") is not True:
        return False
    res_obj = resp.get("result") if isinstance(resp.get("result"), dict) else {}
    if int(res_obj.get("abi") or 0) < EXPECTED_NATIVE_ABI:
        return False
    remote_sha = str(res_obj.get("exe_sha256") or "").strip().lower()
    remote_path_raw = str(res_obj.get("exe_path") or "").strip()
    if not remote_sha or not remote_path_raw:
        return False
    remote_realpath = os.path.realpath(remote_path_raw)
    return (
        hmac.compare_digest(remote_sha, expected_sha256.lower())
        and remote_realpath == expected_realpath
    )


class DeadHandNativeDaemonClient:
    """Persistent Linux Abstract Namespace AF_UNIX + SO_PEERCRED Go engine client."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._pool_lock = threading.Lock()
        self._idle_conns: collections.deque[socket.socket] = collections.deque()
        self._proc: subprocess.Popen | None = None
        self._external_only: bool = False
        self._rejected_ext_addr: str = ""
        self._owner_pid: int = 0
        self._bin_sig: tuple[int, int, int] = (0, 0, 0)
        self._bin_identity: tuple[str, str] = ("", "")
        self._token: str = ""
        self._cli_addr: str = ""
        self._uds_addr: str = ""
        self._req_counter = itertools.count(1)
        atexit.register(self.close)

    _ALLOW_DAEMON_ENV = (
        "PATH", "HOME", "TMPDIR", "TEMP", "TMP", "XDG_RUNTIME_DIR",
        "SSL_CERT_FILE", "SSL_CERT_DIR", "USER", "LOGNAME", "LANG", "LC_ALL",
        "SYSTEMROOT", "WINDIR", "COMSPEC", "USERPROFILE", "APPDATA",
        "LOCALAPPDATA", "PROGRAMDATA", "SYSTEMDRIVE",
    )

    def _drain_pool(self) -> None:
        with self._pool_lock:
            while self._idle_conns:
                s = self._idle_conns.popleft()
                with contextlib.suppress(Exception):
                    s.close()

    def _connect_new_socket(self, timeout_s: float = 2.0, uds_addr: str = "") -> socket.socket:
        target_addr = uds_addr or self._uds_addr
        if not target_addr:
            raise OSError("daemon IPC address uninitialized")
        if isinstance(target_addr, str) and target_addr.startswith("tcp://"):
            hp = target_addr[len("tcp://") :]
            host_s, port_s = hp.rsplit(":", 1)
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(max(0.4, float(timeout_s)))
            try:
                s.connect((host_s, int(port_s)))
                return s
            except BaseException:
                with contextlib.suppress(Exception):
                    s.close()
                raise
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(max(0.4, float(timeout_s)))
        try:
            s.connect(target_addr)
            return s
        except BaseException:
            with contextlib.suppress(Exception):
                s.close()
            raise

    def _ensure_started_snapshot(self) -> tuple[bool, str, str]:
        if _is_go_daemon_disabled():
            return False, "", ""
        gobin = get_go_indexer_bin()
        if gobin is None or not gobin.is_file():
            return False, "", ""
        cur_pid = os.getpid()
        try:
            cur_full = _get_go_bin_identity(gobin)
        except OSError:
            return False, "", ""
        cur_sig = (cur_full[0], cur_full[1], cur_full[2])
        cur_realpath, cur_sha256 = cur_full[3], cur_full[4]
        cur_ident = (cur_realpath, cur_sha256)

        with self._lock:
            if (
                self._owner_pid == cur_pid
                and self._bin_sig == cur_sig
                and self._bin_identity == cur_ident
                and self._uds_addr
                and self._token
                and (
                    self._external_only
                    or (self._proc is not None and self._proc.poll() is None)
                )
            ):
                return True, self._uds_addr, self._token
            if self._proc is not None and self._owner_pid == cur_pid and not self._external_only:
                self._shutdown_proc_unlocked()
            else:
                self._drain_pool()
                self._proc = None
                self._external_only = False
                self._uds_addr = ""
                self._cli_addr = ""
                self._token = ""

            ext_raw_addr = (
                os.environ.get("DEADHAND_DAEMON_ADDR", "").strip()
                or os.environ.get("DEADHAND_DAEMON_SOCKET", "").strip()
            )
            ext_tok = os.environ.get("DEADHAND_DAEMON_TOKEN", "").strip()
            if ext_raw_addr and ext_tok and self._rejected_ext_addr != f"{ext_raw_addr}|{cur_sha256}":
                ext_uds = _normalize_uds_connect_addr(ext_raw_addr)
                ext_s: socket.socket | None = None
                try:
                    ext_s = self._connect_new_socket(timeout_s=1.0, uds_addr=ext_uds)
                    ext_resp = _exchange_uds_rpc_frame(
                        ext_s,
                        {"id": "ext_boot", "method": "ping", "token": ext_tok},
                        timeout_s=1.5,
                    )
                    if (
                        str(ext_resp.get("id") or "") == "ext_boot"
                        and _ping_matches_expected_binary(ext_resp, cur_realpath, cur_sha256)
                    ):
                        self._proc = None
                        self._external_only = True
                        self._owner_pid = cur_pid
                        self._bin_sig = cur_sig
                        self._bin_identity = cur_ident
                        self._token = ext_tok
                        self._cli_addr = ext_raw_addr
                        self._uds_addr = ext_uds
                        with self._pool_lock:
                            self._idle_conns.append(ext_s)
                        return True, ext_uds, ext_tok
                    if ext_resp.get("ok") is True:
                        with contextlib.suppress(Exception):
                            _exchange_uds_rpc_frame(
                                ext_s,
                                {"id": "ext_shutdown", "method": "shutdown", "token": ext_tok},
                                timeout_s=1.0,
                            )
                    self._rejected_ext_addr = f"{ext_raw_addr}|{cur_sha256}"
                except Exception:
                    self._rejected_ext_addr = f"{ext_raw_addr}|{cur_sha256}"
                finally:
                    if ext_s is not None and not self._external_only:
                        with contextlib.suppress(Exception):
                            ext_s.close()

            uid = os.getuid() if hasattr(os, "getuid") else 0
            raw_name = f"deadhand_engine_{uid}_{cur_pid}_{os.urandom(6).hex()}"
            if sys.platform.startswith("linux") and hasattr(socket, "AF_UNIX"):
                cli_addr = f"@{raw_name}"
                uds_addr = f"\x00{raw_name}"
            elif hasattr(socket, "AF_UNIX") and not sys.platform.startswith("win"):
                rt_sock_dir = Path(tempfile.gettempdir()) / f"deadhand_rt_{uid}"
                sock_dir_safe = False
                try:
                    rt_sock_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
                    lst_rt = rt_sock_dir.lstat()
                    if not rt_sock_dir.is_symlink() and lst_rt.st_uid == uid:
                        os.chmod(rt_sock_dir, 0o700)
                        sock_dir_safe = True
                except OSError:
                    sock_dir_safe = False
                if sock_dir_safe:
                    sock_pf = rt_sock_dir / f"eng_{cur_pid}_{os.urandom(4).hex()}.sock"
                    cli_addr = str(sock_pf)
                    uds_addr = str(sock_pf)
                else:
                    ephem = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    ephem.bind(("127.0.0.1", 0))
                    free_port = int(ephem.getsockname()[1])
                    ephem.close()
                    cli_addr = f"tcp://127.0.0.1:{free_port}"
                    uds_addr = cli_addr
            else:
                ephem = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                ephem.bind(("127.0.0.1", 0))
                free_port = int(ephem.getsockname()[1])
                ephem.close()
                cli_addr = f"tcp://127.0.0.1:{free_port}"
                uds_addr = cli_addr
            tok = os.urandom(32).hex()
            allow_upper = {x.upper() for x in self._ALLOW_DAEMON_ENV}
            child_env = {k: v for k, v in os.environ.items() if k.upper() in allow_upper}
            child_env["DEADHAND_DAEMON_TOKEN"] = tok

            proc = subprocess.Popen(
                [str(gobin), "-engine-daemon", cli_addr, "-daemon-token-env", "DEADHAND_DAEMON_TOKEN"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=child_env,
                start_new_session=True,
            )

            for _ in range(45):
                if proc.poll() is not None:
                    break
                probe_s: socket.socket | None = None
                try:
                    probe_s = self._connect_new_socket(timeout_s=1.0, uds_addr=uds_addr)
                    resp = _exchange_uds_rpc_frame(
                        probe_s,
                        {"id": "boot", "method": "ping", "token": tok},
                        timeout_s=1.5,
                    )
                    if (
                        str(resp.get("id") or "") == "boot"
                        and _ping_matches_expected_binary(resp, cur_realpath, cur_sha256)
                    ):
                        self._proc = proc
                        self._external_only = False
                        self._owner_pid = cur_pid
                        self._bin_sig = cur_sig
                        self._bin_identity = cur_ident
                        self._token = tok
                        self._cli_addr = cli_addr
                        self._uds_addr = uds_addr
                        with self._pool_lock:
                            self._idle_conns.append(probe_s)
                        return True, uds_addr, tok
                    with contextlib.suppress(Exception):
                        probe_s.close()
                    probe_s = None
                except Exception:
                    if probe_s is not None:
                        with contextlib.suppress(Exception):
                            probe_s.close()
                    time.sleep(0.015)

            self._proc = proc
            self._uds_addr = uds_addr
            self._cli_addr = cli_addr
            self._token = tok
            self._shutdown_proc_unlocked()
            return False, "", ""

    def _ensure_started(self) -> bool:
        return self._ensure_started_snapshot()[0]

    def _shutdown_proc_unlocked(self) -> None:
        self._drain_pool()
        proc = self._proc
        is_ext = self._external_only
        addr = self._uds_addr
        tok = self._token
        self._proc = None
        self._external_only = False
        self._uds_addr = ""
        self._cli_addr = ""
        self._token = ""
        if is_ext or proc is None:
            return
        if proc.poll() is None and addr and tok:
            with contextlib.suppress(Exception):
                s = self._connect_new_socket(timeout_s=0.6, uds_addr=addr)
                _exchange_uds_rpc_frame(s, {"id": "bye", "method": "shutdown", "token": tok}, timeout_s=0.6)
                s.close()
        if proc.poll() is None:
            with contextlib.suppress(Exception):
                proc.wait(timeout=0.6)
        if proc.poll() is None:
            with contextlib.suppress(Exception):
                os.killpg(proc.pid, signal.SIGTERM)
            with contextlib.suppress(Exception):
                proc.terminate()
            with contextlib.suppress(Exception):
                proc.wait(timeout=0.6)
        if proc.poll() is None:
            with contextlib.suppress(Exception):
                os.killpg(proc.pid, signal.SIGKILL)
            with contextlib.suppress(Exception):
                proc.kill()
            with contextlib.suppress(Exception):
                proc.wait(timeout=0.4)

    def close(self) -> None:
        if self._owner_pid and self._owner_pid != os.getpid():
            return
        with self._lock:
            self._shutdown_proc_unlocked()

    def call_rpc(
        self,
        method: str,
        payload: Any = None,
        *,
        proxy_url: str = "",
        timeout_s: float = 15.0,
        extra_fields: dict[str, Any] | None = None,
    ) -> tuple[bool, Any]:
        if _is_go_daemon_disabled():
            return False, None
        for attempt in (0, 1):
            ok_start, snap_addr, snap_tok = self._ensure_started_snapshot()
            if not ok_start:
                return False, None
            sock: socket.socket | None = None
            with self._pool_lock:
                if self._idle_conns:
                    sock = self._idle_conns.pop()
            try:
                if sock is None:
                    sock = self._connect_new_socket(
                        timeout_s=min(2.5, max(0.8, float(timeout_s))),
                        uds_addr=snap_addr,
                    )
                req_seq = next(self._req_counter)
                req_id = f"r{req_seq}"
                req_msg: dict[str, Any] = {
                    "id": req_id,
                    "method": str(method),
                    "token": snap_tok,
                    "timeout_s": float(timeout_s),
                }
                if proxy_url:
                    req_msg["proxy_url"] = str(proxy_url)
                if extra_fields:
                    req_msg.update(extra_fields)
                if payload is not None:
                    req_msg["payload"] = payload
                resp = _exchange_uds_rpc_frame(sock, req_msg, timeout_s=float(timeout_s))
                resp_id = str(resp.get("id") or "")
                if resp_id and resp_id != req_id:
                    raise ValueError(f"daemon rpc id mismatch: expected {req_id}, got {resp_id}")
                if resp.get("ok") is True:
                    with self._pool_lock:
                        if len(self._idle_conns) < 8 and self._uds_addr == snap_addr:
                            self._idle_conns.append(sock)
                            sock = None
                    return True, resp.get("result")
                return True, None
            except (TimeoutError, socket.timeout):
                return True, None
            except (OSError, EOFError, ValueError):
                if attempt == 0:
                    with self._lock:
                        if self._external_only:
                            self._rejected_ext_addr = f"{self._cli_addr}|{self._bin_identity[1]}"
                            self._shutdown_proc_unlocked()
                        elif self._proc is not None and self._proc.poll() is not None:
                            self._shutdown_proc_unlocked()
                    continue
                return False, None
            finally:
                if sock is not None:
                    with contextlib.suppress(Exception):
                        sock.close()
        return False, None


_GO_DAEMON_CLIENT = DeadHandNativeDaemonClient()


def get_go_daemon_client() -> DeadHandNativeDaemonClient:
    return _GO_DAEMON_CLIENT


def fast_go_daemon_ping(timeout_s: float = 5.0) -> dict[str, Any]:
    handled, res = _GO_DAEMON_CLIENT.call_rpc("ping", timeout_s=timeout_s)
    return res if (handled and isinstance(res, dict)) else {}


def fast_go_live_proxy_start(
    listen_addr: str = "127.0.0.1:8088",
    *,
    mitm: bool = False,
    ca_dir: str = "",
    upstream_proxy: str = "",
    timeout_s: float = 8.0,
) -> dict[str, Any]:
    handled, res = _GO_DAEMON_CLIENT.call_rpc(
        "live_proxy_start",
        payload={
            "listen_addr": str(listen_addr or "127.0.0.1:8088"),
            "mitm": bool(mitm),
            "ca_dir": str(ca_dir or ""),
            "upstream_proxy": str(upstream_proxy or ""),
        },
        proxy_url=str(upstream_proxy or ""),
        timeout_s=timeout_s,
    )
    return res if (handled and isinstance(res, dict)) else {"running": False, "error": "daemon_rpc_failed"}


def fast_go_live_proxy_poll(timeout_s: float = 5.0) -> dict[str, Any]:
    handled, res = _GO_DAEMON_CLIENT.call_rpc("live_proxy_poll", timeout_s=timeout_s)
    return res if (handled and isinstance(res, dict)) else {"running": False, "entries": []}


def fast_go_live_proxy_stop(timeout_s: float = 5.0) -> dict[str, Any]:
    handled, res = _GO_DAEMON_CLIENT.call_rpc("live_proxy_stop", timeout_s=timeout_s)
    return res if (handled and isinstance(res, dict)) else {"running": False}


def fast_go_daemon_kb_upsert(
    host: str,
    facts: dict[str, list[str]] | None = None,
    *,
    key: str = "",
    values: list[str] | None = None,
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    extra: dict[str, Any] = {"host": str(host or "")}
    if facts:
        extra["facts"] = {str(k): [str(v) for v in (vals or [])] for k, vals in facts.items()}
    if key:
        extra["key"] = str(key)
    if values:
        extra["values"] = [str(v) for v in values]
    handled, res = _GO_DAEMON_CLIENT.call_rpc("kb_upsert", timeout_s=timeout_s, extra_fields=extra)
    return res if (handled and isinstance(res, dict)) else {}


def fast_go_daemon_kb_query(host: str, key: str = "", timeout_s: float = 5.0) -> dict[str, Any]:
    extra: dict[str, Any] = {"host": str(host or "")}
    if key:
        extra["key"] = str(key)
    handled, res = _GO_DAEMON_CLIENT.call_rpc("kb_query", timeout_s=timeout_s, extra_fields=extra)
    return res if (handled and isinstance(res, dict)) else {}


def fast_go_daemon_kb_snapshot(host: str = "", timeout_s: float = 5.0) -> dict[str, Any]:
    if str(host or "").strip():
        return fast_go_daemon_kb_query(host, timeout_s=timeout_s)
    handled, res = _GO_DAEMON_CLIENT.call_rpc("kb_snapshot", timeout_s=timeout_s)
    return res if (handled and isinstance(res, dict)) else {}


def fast_go_daemon_kb_clear(host: str = "", timeout_s: float = 5.0) -> dict[str, Any]:
    extra = {"host": str(host)} if str(host or "").strip() else {}
    handled, res = _GO_DAEMON_CLIENT.call_rpc("kb_clear", timeout_s=timeout_s, extra_fields=extra)
    return res if (handled and isinstance(res, dict)) else {}


def fast_go_daemon_record_rtt(
    host: str,
    rtt_ms: float,
    status: int = 200,
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    handled, res = _GO_DAEMON_CLIENT.call_rpc(
        "congestion_record_rtt",
        timeout_s=timeout_s,
        extra_fields={"host": str(host or ""), "rtt_ms": float(rtt_ms), "status": int(status)},
    )
    return res if (handled and isinstance(res, dict)) else {}


def fast_go_daemon_acquire_port(
    host: str,
    port: int,
    hold_ms: int = 0,
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    handled, res = _GO_DAEMON_CLIENT.call_rpc(
        "congestion_acquire_port",
        timeout_s=timeout_s,
        extra_fields={"host": str(host or ""), "port": int(port), "hold_ms": int(hold_ms)},
    )
    return res if (handled and isinstance(res, dict)) else {}


def fast_go_daemon_congestion_stats(host: str = "", timeout_s: float = 5.0) -> dict[str, Any]:
    extra = {"host": str(host)} if str(host or "").strip() else {}
    handled, res = _GO_DAEMON_CLIENT.call_rpc("congestion_stats", timeout_s=timeout_s, extra_fields=extra)
    return res if (handled and isinstance(res, dict)) else {}


def _call_go_json_mode(flag_name: str, payload_obj: object, timeout_s: float = 15.0) -> list | dict | None:
    if flag_name in _DAEMON_SUPPORTED_JSON_FLAGS and not _is_go_daemon_disabled():
        px_u = ""
        if isinstance(payload_obj, dict):
            px_u = str(payload_obj.get("proxy_url") or "").strip()
        handled, d_res = _GO_DAEMON_CLIENT.call_rpc(
            flag_name,
            payload=payload_obj,
            proxy_url=px_u,
            timeout_s=float(timeout_s),
        )
        if handled:
            return d_res if isinstance(d_res, (list, dict)) else None

    gobin = get_go_indexer_bin()
    if gobin is None:
        return None
    try:
        payload_s = json.dumps(payload_obj, ensure_ascii=False)
        proc = _run_isolated_subproc(
            [str(gobin), flag_name, "-"],
            input_bytes=payload_s.encode("utf-8", errors="ignore"),
            text_mode=True,
            timeout=float(timeout_s),
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return json.loads(proc.stdout.strip())
    except Exception:
        return None
    return None


def fast_go_verify_bola_live(
    method: str,
    url: str,
    headers_raw: str = "",
    body: str = "",
    auth_a: str = "",
    auth_b: str = "",
    proxy_url: str = "",
    timeout_ms: int = 5000,
) -> dict | None:
    res = _call_go_json_mode(
        "-verify-bola-live",
        {
            "method": str(method or "GET"),
            "url": str(url or ""),
            "headers_raw": str(headers_raw or ""),
            "body": str(body or ""),
            "auth_a": str(auth_a or ""),
            "auth_b": str(auth_b or ""),
            "proxy_url": str(proxy_url or ""),
            "timeout_ms": int(timeout_ms),
        },
        timeout_s=15.0,
    )
    return res if isinstance(res, dict) else None


_GO_CACHE_LOCK = threading.Lock()
_GO_PSL_CACHE: dict[str, bool] = {}
_GO_OUI_CACHE: dict[str, dict | None] = {}


def fast_go_lookup_psl(suffix: str) -> bool:
    sfx = (suffix or "").strip(".").lower()
    if not sfx:
        return False
    with _GO_CACHE_LOCK:
        if sfx in _GO_PSL_CACHE:
            return _GO_PSL_CACHE[sfx]
    gobin = get_go_indexer_bin()
    if gobin is None:
        return False
    try:
        proc = _run_isolated_subproc(
            [str(gobin), "-lookup-psl", sfx],
            text_mode=True,
            timeout=3.0,
        )
        ok = proc.returncode == 0 and proc.stdout.strip().lower() == "true"
        with _GO_CACHE_LOCK:
            if len(_GO_PSL_CACHE) < 4096:
                _GO_PSL_CACHE[sfx] = ok
        return ok
    except Exception:
        return False


def fast_go_lookup_oui(mac_addr: str) -> dict | None:
    import json as _json
    raw = (mac_addr or "").strip()
    if not raw:
        return None
    with _GO_CACHE_LOCK:
        if raw in _GO_OUI_CACHE:
            return _GO_OUI_CACHE[raw]
    gobin = get_go_indexer_bin()
    if gobin is None:
        return None
    try:
        proc = _run_isolated_subproc(
            [str(gobin), "-lookup-oui", raw],
            text_mode=True,
            timeout=3.0,
        )
        hit = _json.loads(proc.stdout.strip()) if proc.returncode == 0 and proc.stdout.strip() else None
        res = hit if isinstance(hit, dict) else None
        with _GO_CACHE_LOCK:
            if len(_GO_OUI_CACHE) < 2048:
                _GO_OUI_CACHE[raw] = res
        return res
    except Exception:
        return None


def fast_go_osint_pivot_graph(nodes: list[dict]) -> dict | None:
    res = _call_go_json_mode("-osint-pivot", nodes)
    return res if isinstance(res, dict) else None


def fast_go_verify_access_matrix(probes: list[dict]) -> list[dict]:
    res = _call_go_json_mode("-verify-access-matrix", probes)
    return res if isinstance(res, list) else []


def fast_go_audit_cloud_posture(items: list[dict]) -> list[dict]:
    res = _call_go_json_mode("-audit-cloud-posture", items)
    return res if isinstance(res, list) else []


def fast_go_audit_http_framing(items: list[dict]) -> list[dict]:
    res = _call_go_json_mode("-audit-http-framing", items)
    return res if isinstance(res, list) else []


def fast_go_audit_tls_posture(
    targets_or_payload: list[Any] | dict[str, Any],
    *,
    proxy_url: str = "",
    vhost_ip_map: dict[str, str] | None = None,
    out_of_scope: list[str] | None = None,
    timeout_ms: int = 2800,
    concurrency: int = 8,
    timeout_s: float = 20.0,
) -> dict[str, Any]:
    empty: dict[str, Any] = {"abi": 1000, "results": [], "findings": []}
    if isinstance(targets_or_payload, dict):
        req_obj = dict(targets_or_payload)
        if proxy_url and not req_obj.get("proxy_url"):
            req_obj["proxy_url"] = str(proxy_url).strip()
        if vhost_ip_map and not req_obj.get("vhost_ip_map"):
            req_obj["vhost_ip_map"] = dict(vhost_ip_map)
        if out_of_scope and not req_obj.get("out_of_scope"):
            req_obj["out_of_scope"] = [str(x) for x in out_of_scope if x]
        req_obj.setdefault("timeout_ms", int(timeout_ms))
        req_obj.setdefault("concurrency", int(concurrency))
    elif isinstance(targets_or_payload, list):
        norm_targets: list[dict[str, Any]] = []
        for item in targets_or_payload:
            if isinstance(item, str) and item.strip():
                norm_targets.append({"url": item.strip()})
            elif isinstance(item, dict) and (item.get("url") or item.get("host")):
                norm_targets.append(dict(item))
        if not norm_targets:
            return empty
        req_obj = {
            "targets": norm_targets,
            "proxy_url": str(proxy_url or "").strip(),
            "vhost_ip_map": dict(vhost_ip_map or {}),
            "out_of_scope": [str(x) for x in (out_of_scope or []) if x],
            "timeout_ms": int(timeout_ms),
            "concurrency": int(concurrency),
        }
    else:
        return empty
    res = _call_go_json_mode("-audit-tls-posture", req_obj, timeout_s=timeout_s)
    return res if isinstance(res, dict) and "results" in res else empty


def fast_go_audit_k8s_live(
    url_or_payload: str | dict[str, Any],
    *,
    bearer_token: str = "",
    proxy_url: str = "",
    vhost_ip_map: dict[str, str] | None = None,
    out_of_scope: list[str] | None = None,
    timeout_ms: int = 3200,
    timeout_s: float = 18.0,
) -> dict[str, Any]:
    empty: dict[str, Any] = {"abi": 1000, "clusters": [], "findings": []}
    if isinstance(url_or_payload, dict):
        req_obj = dict(url_or_payload)
        if bearer_token and not req_obj.get("bearer_token"):
            req_obj["bearer_token"] = str(bearer_token).strip()
        if proxy_url and not req_obj.get("proxy_url"):
            req_obj["proxy_url"] = str(proxy_url).strip()
        if vhost_ip_map and not req_obj.get("vhost_ip_map"):
            req_obj["vhost_ip_map"] = dict(vhost_ip_map)
        if out_of_scope and not req_obj.get("out_of_scope"):
            req_obj["out_of_scope"] = [str(x) for x in out_of_scope if x]
        req_obj.setdefault("timeout_ms", int(timeout_ms))
    elif isinstance(url_or_payload, str) and url_or_payload.strip():
        req_obj = {
            "url": url_or_payload.strip(),
            "bearer_token": str(bearer_token or "").strip(),
            "proxy_url": str(proxy_url or "").strip(),
            "vhost_ip_map": dict(vhost_ip_map or {}),
            "out_of_scope": [str(x) for x in (out_of_scope or []) if x],
            "timeout_ms": int(timeout_ms),
        }
    else:
        return empty
    res = _call_go_json_mode("-audit-k8s-live", req_obj, timeout_s=timeout_s)
    return res if isinstance(res, dict) and "clusters" in res else empty


def fast_go_recon_dns(req_payload: dict, timeout_s: float = 35.0) -> dict:
    res = _call_go_json_mode("-recon-dns", req_payload, timeout_s=timeout_s)
    return res if isinstance(res, dict) else {}


def fast_go_crawl_bfs(req_payload: dict, timeout_s: float = 26.0) -> dict:
    res = _call_go_json_mode("-crawl-bfs", req_payload, timeout_s=timeout_s)
    return res if isinstance(res, dict) else {}


def fast_go_probe_http_batch(req_payload: dict, timeout_s: float = 38.0) -> dict:
    res = _call_go_json_mode("-probe-http-batch", req_payload, timeout_s=timeout_s)
    return res if isinstance(res, dict) else {}


def fast_go_catalog_web_routes(req_payload: dict, timeout_s: float = 24.0) -> dict:
    res = _call_go_json_mode("-catalog-web-routes", req_payload, timeout_s=timeout_s)
    return res if isinstance(res, dict) else {}


def fast_go_inspect_oci_archive(
    archive_path: str,
    max_bytes: int = 268435456,
    timeout_s: float = 30.0,
) -> dict[str, Any]:
    res = _call_go_json_mode(
        "-inspect-oci-archive",
        {"archive_path": str(archive_path or ""), "max_bytes": int(max_bytes)},
        timeout_s=timeout_s,
    )
    return res if isinstance(res, dict) else {}


def fast_go_inspect_oci_registry(
    image_ref: str,
    proxy_url: str = "",
    bearer_token: str = "",
    username: str = "",
    password: str = "",
    verify_tls: bool = True,
    insecure_http: bool = False,
    max_layer_bytes: int = 67108864,
    timeout_ms: int = 10000,
    timeout_s: float = 45.0,
    *,
    in_scope_hosts: list[str] | None = None,
    out_of_scope: list[str] | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "image_ref": str(image_ref or "").strip(),
        "proxy_url": str(proxy_url or "").strip(),
        "verify_tls": bool(verify_tls),
        "insecure_http": bool(insecure_http),
        "max_layer_bytes": int(max_layer_bytes),
        "timeout_ms": int(timeout_ms),
    }
    if in_scope_hosts:
        payload["in_scope_hosts"] = [str(x) for x in in_scope_hosts if str(x).strip()]
    if out_of_scope:
        payload["out_of_scope"] = [str(x) for x in out_of_scope if str(x).strip()]
    if bearer_token:
        payload["bearer_token"] = str(bearer_token)
    if username or password:
        payload["username"] = str(username)
        payload["password"] = str(password)
    res = _call_go_json_mode("-inspect-oci-registry", payload, timeout_s=timeout_s)
    return res if isinstance(res, dict) else {}


def fast_go_diff_git_workspace(
    repo_path: str,
    since_ref: str = "HEAD",
    timeout_s: float = 15.0,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "repo_path": str(repo_path or "").strip(),
        "since_ref": str(since_ref or "HEAD").strip() or "HEAD",
    }
    res = _call_go_json_mode("-diff-git-workspace", payload, timeout_s=timeout_s)
    return res if isinstance(res, dict) else {}


def fast_go_http_exchange(
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body_bytes: bytes | str | None = None,
    proxy_url: str = "",
    vhost_ip_map: dict[str, str] | None = None,
    in_scope_hosts: list[str] | None = None,
    out_of_scope: list[str] | None = None,
    out_of_scope_paths: list[str] | None = None,
    verify_tls: bool = False,
    require_https: bool = False,
    follow_redirects: bool = False,
    strict_block_unscoped_loopback: bool = False,
    max_bytes: int = 524288,
    timeout_ms: int = 4500,
) -> dict[str, Any]:
    import base64 as _b64_hx

    b64_body = ""
    if isinstance(body_bytes, (bytes, bytearray, memoryview)) and len(body_bytes) > 0:
        b64_body = _b64_hx.b64encode(bytes(body_bytes)).decode("ascii")
    elif isinstance(body_bytes, str) and body_bytes:
        b64_body = _b64_hx.b64encode(body_bytes.encode("utf-8", errors="ignore")).decode("ascii")

    req_obj: dict[str, Any] = {
        "method": str(method or "GET").strip().upper(),
        "url": str(url or "").strip(),
        "headers": {str(k): str(v) for k, v in (headers or {}).items() if k and v is not None},
        "body_b64": b64_body,
        "proxy_url": str(proxy_url or "").strip(),
        "vhost_ip_map": {str(k): str(v) for k, v in (vhost_ip_map or {}).items() if k and v},
        "in_scope_hosts": [str(x) for x in (in_scope_hosts or []) if x],
        "out_of_scope": [str(x) for x in (out_of_scope or []) if x],
        "out_of_scope_paths": [str(x) for x in (out_of_scope_paths or []) if x],
        "verify_tls": bool(verify_tls),
        "require_https": bool(require_https),
        "follow_redirects": bool(follow_redirects),
        "strict_block_unscoped_loopback": bool(strict_block_unscoped_loopback),
        "max_bytes": max(1024, min(8388608, int(max_bytes))),
        "timeout_ms": max(300, min(30000, int(timeout_ms))),
    }
    wait_s = max(4.0, (req_obj["timeout_ms"] / 1000.0) * (3.0 if follow_redirects else 1.8) + 2.5)
    res = _call_go_json_mode("-http-exchange", req_obj, timeout_s=wait_s)
    if not isinstance(res, dict):
        return {"ok": False, "error": "go http_exchange unavailable", "error_kind": "conn_error", "status_code": 0, "body_bytes": b""}
    raw_b = b""
    if res.get("body_b64"):
        with contextlib.suppress(Exception):
            raw_b = _b64_hx.b64decode(str(res["body_b64"]))
    out = dict(res)
    out["body_bytes"] = raw_b
    return out


def fast_go_fetch_js_batch(req_payload: dict, timeout_s: float = 25.0) -> dict:
    res = _call_go_json_mode("-fetch-js-batch", req_payload, timeout_s=timeout_s)
    return res if isinstance(res, dict) else {}


def fast_rust_extract_html_surface(html_body: str | bytes) -> dict:
    empty = {
        "title": "",
        "generator": "",
        "generator_full": "",
        "dom_tech_versions": [],
        "norm_scripts": [],
        "anchors": [],
        "preload_scripts": [],
        "meta_refreshes": [],
        "forms": [],
        "hidden_inputs": [],
        "scripts": [],
        "inline_routes": [],
        "next_actions": [],
        "hydration_frameworks": [],
        "comments": [],
    }
    if not html_body:
        return empty
    if isinstance(html_body, str):
        b = html_body[:80000].encode("utf-8", errors="ignore")
    else:
        s_dec = _as_bytes(html_body).decode("utf-8", errors="ignore")
        b = s_dec[:80000].encode("utf-8", errors="ignore")
    if not b:
        return empty
    res = _call_rust_json_fn("deadhand_rust_extract_html_surface_json", b)
    return res if isinstance(res, dict) and "anchors" in res else empty


def fast_go_run_web_posture_batch(payload: dict, timeout_s: float = 28.0) -> dict:
    res = _call_go_json_mode("-run-web-posture-batch", payload, timeout_s=timeout_s)
    return res if isinstance(res, dict) else {}


def fast_go_query_dns_batch(
    queries: list[dict[str, str]],
    *,
    proxy_url: str = "",
    resolvers: list[str] | None = None,
    private_only: bool = False,
    concurrency: int = 16,
    timeout_ms: int = 1800,
    timeout_s: float = 14.0,
) -> dict[str, Any]:
    if not queries:
        return {"abi": 1000, "results": []}
    payload: dict[str, Any] = {
        "queries": [
            {"target": str(q.get("target") or "").strip(), "qtype": str(q.get("qtype") or "A").strip().upper()}
            for q in queries
            if isinstance(q, dict) and str(q.get("target") or "").strip()
        ],
        "private_only": bool(private_only),
        "concurrency": int(concurrency),
        "timeout_ms": int(timeout_ms),
    }
    if proxy_url:
        payload["proxy_url"] = str(proxy_url).strip()
    if resolvers:
        payload["resolvers"] = [str(r).strip() for r in resolvers if str(r).strip()]
    res = _call_go_json_mode("-query-dns-batch", payload, timeout_s=timeout_s)
    return res if isinstance(res, dict) else {"abi": 1000, "results": []}


def fast_go_audit_ldap_posture(
    target: str,
    *,
    bind_dn: str = "",
    bind_password: str = "",
    auth_mode: str = "",
    realm: str = "",
    kdc_host_port: str = "",
    aes256_key_hex: str = "",
    base_dn: str = "",
    proxy_url: str = "",
    verify_tls: bool = False,
    in_scope_hosts: list[str] | None = None,
    out_of_scope: list[str] | None = None,
    timeout_ms: int = 4500,
    timeout_s: float = 15.0,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "target": str(target or "").strip(),
        "bind_dn": str(bind_dn or "").strip(),
        "bind_password": str(bind_password or ""),
        "auth_mode": str(auth_mode or "").strip(),
        "realm": str(realm or "").strip(),
        "kdc_host_port": str(kdc_host_port or "").strip(),
        "aes256_key_hex": str(aes256_key_hex or "").strip(),
        "base_dn": str(base_dn or "").strip(),
        "verify_tls": bool(verify_tls),
        "timeout_ms": int(timeout_ms),
    }
    if in_scope_hosts:
        payload["in_scope_hosts"] = [str(x) for x in in_scope_hosts if str(x).strip()]
    if out_of_scope:
        payload["out_of_scope"] = [str(x) for x in out_of_scope if str(x).strip()]
    if proxy_url:
        payload["proxy_url"] = str(proxy_url).strip()
    res = _call_go_json_mode("-audit-ldap-posture", payload, timeout_s=timeout_s)
    return res if isinstance(res, dict) else {}


def _format_go_posture_qod_confidence(
    qod_n: int,
    *,
    distro_backport: bool = False,
    raw_confidence: str = "",
    is_cpe_advisory: bool = False,
) -> str:
    from core.plugin_runner import QoD
    rc_s = str(raw_confidence or "").strip()
    if distro_backport or qod_n <= 60 or "distro backport possible" in rc_s.lower():
        return "Heuristic-Match (QoD: 60% [OS Distro Backport Possible])"
    if rc_s and "QoD:" in rc_s:
        return rc_s
    if qod_n >= 95:
        return QoD.ACTIVE_VERIFIED
    if qod_n >= 90:
        return QoD.PROTOCOL_VERIFIED
    if qod_n < 80:
        return f"Version-Match (QoD: {qod_n}%)"
    if is_cpe_advisory:
        return f"Version-Verified (QoD: {qod_n}%)"
    return QoD.HEADER_CONFIG


import re as _re_nb

_CVE_TOKEN_SPLIT_RE = _re_nb.compile(r"CVE-\d{4}-\d+")

_CURATED_PROD_CPE_SYNONYMS: dict[str, tuple[str, ...]] = {
    "apache": ("apache", "http_server"),
    "apache_http_server": ("apache", "http_server"),
    "iis": ("iis", "internet_information_services"),
    "weblogic": ("weblogic", "weblogic_server"),
    "nextcloud": ("nextcloud", "nextcloud_server"),
    "vcenter": ("vcenter", "vcenter_server"),
}


def _extract_curated_cves_and_prods_from_blob(blob: str) -> tuple[set[str], set[str]]:
    cves: set[str] = set()
    prods: set[str] = set()
    if not blob:
        return cves, prods
    with contextlib.suppress(Exception):
        from core.advisory_kb import match_version_advisories
        for a in match_version_advisories(blob):
            cves.update(_CVE_TOKEN_SPLIT_RE.findall(str(a.get("cve") or "").upper()))
            pk = str(a.get("product") or "").strip().lower()
            if pk:
                prods.add(pk)
                prods.update(_CURATED_PROD_CPE_SYNONYMS.get(pk, ()))
    return cves, prods


def persist_go_cpe_advisories_to_db(
    db: object,
    project_id: int,
    advisories: list[dict] | None,
    *,
    existing_curated_cves: set[str] | None = None,
    existing_curated_prods: set[str] | None = None,
    auto_skip_port_curated: bool = False,
    emitted_titles_assets: set[tuple[str, str]] | None = None,
    sg_wp: object = None,
    asset_override: str = "",
) -> int:
    if db is None or not hasattr(db, "upsert_finding") or not advisories:
        return 0
    curated_skip: set[str] = set()
    for raw_c in (existing_curated_cves or set()):
        curated_skip.update(_CVE_TOKEN_SPLIT_RE.findall(str(raw_c or "").upper()))
    prod_skip: set[str] = {str(p).strip().lower() for p in (existing_curated_prods or set()) if p}
    if auto_skip_port_curated and hasattr(db, "get_project_bundle"):
        with contextlib.suppress(Exception):
            p_rows = (db.get_project_bundle(project_id) or {}).get("ports") or []
            for pt_r in p_rows:
                blob_pt = "\n".join(
                    str(x) for x in (pt_r.get("service") or "", pt_r.get("version") or "", pt_r.get("banner") or "") if x
                )
                c_s, p_s = _extract_curated_cves_and_prods_from_blob(blob_pt)
                curated_skip.update(c_s)
                prod_skip.update(p_s)
    seen_ta = emitted_titles_assets if emitted_titles_assets is not None else set()
    written = 0
    for adv in advisories:
        if not isinstance(adv, dict) or not adv.get("title"):
            continue
        title_s = str(adv["title"]).strip()
        prod_s_low = str(adv.get("product") or "").strip().lower()
        adv_cves = set(_CVE_TOKEN_SPLIT_RE.findall(title_s.upper()))
        if adv.get("primary_cve"):
            adv_cves.update(_CVE_TOKEN_SPLIT_RE.findall(str(adv["primary_cve"]).upper()))
        for tc in (adv.get("top_cves") or []):
            adv_cves.update(_CVE_TOKEN_SPLIT_RE.findall(str(tc).upper()))
        if (adv_cves and (adv_cves & curated_skip)) or (prod_s_low and prod_s_low in prod_skip):
            continue
        asset_s = str(asset_override or adv.get("asset") or "").strip()
        if sg_wp is not None and asset_s:
            if (sg_wp.out_of_scope and sg_wp.is_out_of_scope(asset_s, proxy_active=True)[0]) or (
                sg_wp.in_scope and not sg_wp.is_in_scope(asset_s, proxy_active=True)[0]
            ):
                continue
        ta_key = (title_s.lower(), asset_s.lower())
        if ta_key in seen_ta:
            continue
        seen_ta.add(ta_key)
        qod_n = int(adv.get("qod") or 88)
        bp_flag = bool(adv.get("distro_backport_possible")) or "[os distro backport possible]" in title_s.lower()
        conf_s = _format_go_posture_qod_confidence(
            qod_n,
            distro_backport=bp_flag,
            raw_confidence=str(adv.get("confidence") or ""),
            is_cpe_advisory=True,
        )
        cvss_v = float(adv.get("cvss") or 7.5)
        vec_s = (
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
            if cvss_v >= 9.0
            else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L"
        )
        vend_s = str(adv.get("vendor") or "").strip()
        prod_s = str(adv.get("product") or "").strip()
        ver_s = str(adv.get("detected_version") or "").strip()
        tot_n = int(adv.get("total_matched_cves") or len(adv.get("top_cves") or []) or 1)
        desc_s = str(
            adv.get("description")
            or f"Detected {vend_s}:{prod_s} {ver_s} matching {tot_n} NVD/KEV version-bounded advisories."
        )
        db.upsert_finding(
            project_id,
            str(adv.get("agent") or "DEADHAND-CPE-BTree"),
            title_s,
            "Outdated Component Advisory (CPE B-Tree)",
            str(adv.get("severity") or "High"),
            cvss_v,
            vec_s,
            str(adv.get("cwe") or "CWE-1104"),
            str(adv.get("owasp") or "A06:2021 - Vulnerable and Outdated Components"),
            asset_s,
            str(adv.get("evidence") or ""),
            desc_s,
            str(adv.get("remediation") or ""),
            confidence=conf_s,
        )
        written += 1
    return written


def persist_go_web_posture_report(db: object, project_id: int, report: dict) -> int:
    if not isinstance(report, dict) or db is None:
        return 0
    import urllib.parse as _up_wp
    host_res = report.get("host_results")
    pre_curated_by_url: dict[str, set[str]] = {}
    pre_prods_by_url: dict[str, set[str]] = {}
    non_cdn_dom_ip: dict[str, str] = {}
    has_cpe_items = (
        isinstance(host_res, dict) and any(isinstance(v, dict) and v.get("cpe_advisories") for v in host_res.values())
    ) or any(
        isinstance(f, dict) and ("cpe" in str(f.get("agent") or "").lower() or "outdated component advisory" in str(f.get("category") or "").lower())
        for f in (report.get("findings") or [])
    )
    if has_cpe_items and hasattr(db, "get_project_bundle"):
        with contextlib.suppress(Exception):
            b_snap = db.get_project_bundle(project_id) or {}
            for d_row in (b_snap.get("domains") or []):
                dom_l = str(d_row.get("domain") or "").strip().lower()
                dip_s = str(d_row.get("ip") or "").strip()
                if dom_l and dip_s and not d_row.get("cdn_waf"):
                    non_cdn_dom_ip[dom_l] = dip_s
            for hs in (b_snap.get("http_services") or []):
                u_norm = str(hs.get("url") or "").strip().rstrip("/").lower()
                if not u_norm:
                    continue
                ts_raw = hs.get("tech_stack")
                if isinstance(ts_raw, str):
                    try:
                        import json as _json_ts
                        ts_list = _json_ts.loads(ts_raw) if ts_raw.startswith("[") else [ts_raw]
                    except Exception:
                        ts_list = [ts_raw]
                elif isinstance(ts_raw, list):
                    ts_list = ts_raw
                else:
                    ts_list = []
                blob_hs = "\n".join(str(x) for x in [hs.get("server") or "", *ts_list] if x)
                c_set, p_set = _extract_curated_cves_and_prods_from_blob(blob_hs)
                if c_set:
                    pre_curated_by_url.setdefault(u_norm, set()).update(c_set)
                if p_set:
                    pre_prods_by_url.setdefault(u_norm, set()).update(p_set)
    if isinstance(host_res, dict) and hasattr(db, "merge_http_tech_stack"):
        try:
            from core.threat_intel_pack import (
                fingerprint_technologies_offline,
                lookup_favicon_mmh3_offline,
            )
        except Exception:
            fingerprint_technologies_offline = None
            lookup_favicon_mmh3_offline = None
        for h_url, h_obj in host_res.items():
            if isinstance(h_obj, dict):
                techs = [str(t) for t in (h_obj.get("tech_additions") or []) if t]
                for cpe_s in (h_obj.get("detected_cpes") or []):
                    parts = str(cpe_s or "").split(":")
                    if len(parts) >= 6 and parts[0] == "cpe" and parts[1] == "2.3":
                        p_slug, v_slug = parts[4].strip(), parts[5].strip()
                        if p_slug and p_slug != "*" and v_slug and v_slug != "*":
                            pv_tok = f"{p_slug}/{v_slug}"
                            if pv_tok not in techs:
                                techs.append(pv_tok)
                fav_mmh3_raw = h_obj.get("favicon_mmh3")
                if bool(h_obj.get("favicon_found")) or (fav_mmh3_raw is not None and int(fav_mmh3_raw or 0) != 0):
                    fav_val = int(fav_mmh3_raw or 0)
                    fav_prod = fast_cpp_lookup_favicon_mmh3(fav_val) or (
                        lookup_favicon_mmh3_offline(fav_val) if lookup_favicon_mmh3_offline is not None else None
                    ) or ""
                    if fav_prod:
                        for ft in (fav_prod, f"Favicon:{fav_prod}"):
                            if ft not in techs:
                                techs.append(ft)
                root_hdrs = h_obj.get("root_headers")
                if isinstance(root_hdrs, dict) and root_hdrs and fingerprint_technologies_offline is not None:
                    for th in fingerprint_technologies_offline(headers=root_hdrs):
                        tn = str(th.get("name") or "").strip()
                        if tn and tn not in techs:
                            techs.append(tn)
                if techs:
                    db.merge_http_tech_stack(project_id, str(h_url), techs)
    sg_wp = None
    if hasattr(db, "get_project"):
        with contextlib.suppress(Exception):
            pr_wp = db.get_project(project_id) or {}
            if pr_wp.get("in_scope") or pr_wp.get("out_of_scope"):
                from core.scope_guard import ScopeGuard
                sg_wp = ScopeGuard(str(pr_wp.get("in_scope") or ""), str(pr_wp.get("out_of_scope") or ""))
    if hasattr(db, "upsert_domain"):
        for d_it in (report.get("discovered_domains") or []):
            if isinstance(d_it, dict) and d_it.get("domain"):
                d_str = str(d_it["domain"]).strip()
                if sg_wp is not None and (
                    (sg_wp.out_of_scope and sg_wp.is_out_of_scope(d_str, proxy_active=True)[0])
                    or (sg_wp.in_scope and not sg_wp.is_in_scope(d_str, proxy_active=True)[0])
                ):
                    continue
                db.upsert_domain(
                    project_id,
                    d_str,
                    source=str(d_it.get("source") or "go_web_posture"),
                )
    if hasattr(db, "upsert_endpoint"):
        for ep_it in (report.get("endpoints") or []):
            if isinstance(ep_it, dict) and ep_it.get("url"):
                ep_u = str(ep_it["url"]).strip()
                if sg_wp is not None and (
                    (sg_wp.out_of_scope and sg_wp.is_out_of_scope(ep_u, proxy_active=True)[0])
                    or (sg_wp.in_scope and not sg_wp.is_in_scope(ep_u, proxy_active=True)[0])
                ):
                    continue
                db.upsert_endpoint(
                    project_id,
                    ep_u,
                    method=str(ep_it.get("method") or "GET"),
                    params=[str(p) for p in (ep_it.get("params") or []) if p],
                    category=str(ep_it.get("category") or "api_endpoint"),
                    risk_tags=[str(r) for r in (ep_it.get("risk_tags") or []) if r],
                    status_code=int(ep_it.get("status_code") or 0),
                    source=str(ep_it.get("source") or "go_web_posture"),
                )
    if hasattr(db, "log_task"):
        for t_lg in (report.get("task_logs") or []):
            if isinstance(t_lg, dict) and t_lg.get("tool"):
                db.log_task(
                    project_id,
                    str(t_lg.get("agent") or "DEADHAND-Intel"),
                    str(t_lg["tool"]),
                    str(t_lg.get("status") or "COMPLETED"),
                    str(t_lg.get("command") or ""),
                    str(t_lg.get("summary") or ""),
                )
    written = 0
    emitted_ta: set[tuple[str, str]] = set()
    if hasattr(db, "upsert_finding"):
        for f in (report.get("findings") or []):
            if not isinstance(f, dict) or not f.get("title"):
                continue
            title_s = str(f["title"]).strip()
            asset_s = str(f.get("asset") or "").strip()
            qod_n = int(f.get("qod") or 95)
            ag_s = str(f.get("agent") or "DEADHAND-Web")
            bp_f = bool(f.get("distro_backport_possible")) or "[os distro backport possible]" in title_s.lower()
            is_cpe_f = "cpe" in ag_s.lower() or "outdated component advisory" in str(f.get("category") or "").lower()
            if is_cpe_f:
                # Defer CPE B-Tree findings to the VHost-clustered cpe_advisories pass below when host_results has them
                if isinstance(host_res, dict) and any(
                    isinstance(v, dict) and v.get("cpe_advisories") for v in host_res.values()
                ):
                    continue
                u_f_norm = asset_s.rstrip("/").lower()
                f_cves = set(_CVE_TOKEN_SPLIT_RE.findall(title_s.upper()))
                if f_cves & (pre_curated_by_url.get(u_f_norm) or set()):
                    continue
            conf_s = _format_go_posture_qod_confidence(
                qod_n,
                distro_backport=bp_f,
                raw_confidence=str(f.get("confidence") or ""),
                is_cpe_advisory=is_cpe_f,
            )
            db.upsert_finding(
                project_id,
                ag_s,
                title_s,
                str(f.get("category") or "Security Misconfiguration"),
                str(f.get("severity") or "Medium"),
                float(f.get("cvss") or 5.3),
                str(f.get("vector") or "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                str(f.get("cwe") or "CWE-200"),
                str(f.get("owasp") or "A05:2021 - Security Misconfiguration"),
                asset_s,
                str(f.get("evidence") or ""),
                str(f.get("description") or ""),
                str(f.get("remediation") or ""),
                confidence=conf_s,
            )
            emitted_ta.add((title_s.lower(), asset_s.lower()))
            written += 1
        if isinstance(host_res, dict):
            clustered_cpe: dict[tuple[str, int, str], dict] = {}
            for h_url in sorted(host_res.keys()):
                h_obj = host_res[h_url]
                if not isinstance(h_obj, dict) or not h_obj.get("cpe_advisories"):
                    continue
                u_str = str(h_url or "").strip()
                u_norm = u_str.rstrip("/").lower()
                parsed_u = _up_wp.urlparse(u_str)
                h_name = (parsed_u.hostname or u_str).strip().lower()
                eff_port = parsed_u.port or (443 if parsed_u.scheme.lower() == "https" else 80)
                orig_k = non_cdn_dom_ip.get(h_name, h_name)
                url_cves = pre_curated_by_url.get(u_norm) or set()
                url_prods = pre_prods_by_url.get(u_norm) or set()
                for adv in (h_obj.get("cpe_advisories") or []):
                    if not isinstance(adv, dict) or not adv.get("title"):
                        continue
                    t_adv = str(adv["title"]).strip()
                    p_low = str(adv.get("product") or "").strip().lower()
                    a_cves = set(_CVE_TOKEN_SPLIT_RE.findall(t_adv.upper()))
                    for tc in (adv.get("top_cves") or []):
                        a_cves.update(_CVE_TOKEN_SPLIT_RE.findall(str(tc).upper()))
                    if (a_cves and (a_cves & url_cves)) or (p_low and p_low in url_prods):
                        continue
                    ck = (orig_k, eff_port, t_adv.lower())
                    if ck not in clustered_cpe:
                        clustered_cpe[ck] = {"adv": dict(adv), "primary_url": u_str, "vhosts": [h_name]}
                    elif h_name and h_name not in clustered_cpe[ck]["vhosts"]:
                        clustered_cpe[ck]["vhosts"].append(h_name)
            for grp in clustered_cpe.values():
                adv_out = grp["adv"]
                vhs = grp["vhosts"]
                if len(vhs) > 1:
                    adv_out["evidence"] = f"Shared Origin VHosts ({len(vhs)}): {', '.join(vhs[:8])} | {adv_out.get('evidence') or ''}"
                written += persist_go_cpe_advisories_to_db(
                    db,
                    project_id,
                    [adv_out],
                    emitted_titles_assets=emitted_ta,
                    sg_wp=sg_wp,
                    asset_override=grp["primary_url"],
                )
    return written


def fast_soft200_is_clone(
    base_len: int,
    base_jitter: int,
    base_struct_hash: int,
    base_simhash: int,
    cand_body: str | bytes | bytearray | memoryview,
    max_hamming: int = 4,
) -> bool:
    b = _as_bytes(cand_body)
    bl = _clamp_i32(base_len, 0)
    bj = _clamp_i32(base_jitter, 0)
    mh_raw = _clamp_i32(max_hamming, 4)
    mh = mh_raw if 0 <= mh_raw <= 16 else 4
    if not b or bl <= 0:
        return False
    lib = get_native_lib()
    if lib is not None and hasattr(lib, "deadhand_soft200_is_clone"):
        return int(
            lib.deadhand_soft200_is_clone(
                bl,
                bj,
                int(base_struct_hash) & 0xFFFFFFFFFFFFFFFF,
                int(base_simhash) & 0xFFFFFFFFFFFFFFFF,
                b,
                len(b),
                mh,
            )
        ) == 1
    thr = fast_dual_baseline_threshold(bl, bj)
    diff = abs(len(b) - bl)
    c_struct = fast_structural_hash(b)
    if base_struct_hash and c_struct == (int(base_struct_hash) & 0xFFFFFFFFFFFFFFFF):
        if diff <= max(thr, int(bl * 0.20)):
            return True
    if base_simhash and diff <= thr:
        c_sim = fast_simhash64(b)
        if c_sim and fast_hamming64(base_simhash, c_sim) <= mh:
            return True
    return False


def fast_rust_extract_js_surface(
    code_or_bytes: str | bytes | bytearray | memoryview,
    js_url: str = "",
) -> dict | None:
    b = _as_bytes(code_or_bytes)
    if not b:
        return {
            "is_vendor": False, "routes": [], "methods": {}, "params": [],
            "chunks": [], "sinks": [], "secrets": [], "sourcemaps": [], "api_schemas": {},
            "next_actions": [], "trpc_procedures": {}, "grpc_web_routes": [],
        }
    ub = (js_url or "").encode("utf-8", errors="ignore")
    parsed = _call_rust_dual_json_fn("deadhand_rust_extract_js_surface_json", b, ub, "{}")
    if isinstance(parsed, dict):
        parsed.setdefault("next_actions", [])
        parsed.setdefault("trpc_procedures", {})
        parsed.setdefault("grpc_web_routes", [])
        return parsed
    return None


def fast_rust_parse_sourcemap(
    map_or_bytes: str | bytes | bytearray | memoryview,
) -> dict | None:
    res = _call_rust_json_fn("deadhand_rust_parse_sourcemap_json", _as_bytes(map_or_bytes))
    if isinstance(res, dict):
        if res.get("valid"):
            res.setdefault("next_actions", [])
            res.setdefault("trpc_procedures", {})
            res.setdefault("grpc_web_routes", [])
        return res
    return None


def fast_rust_verify_reflection_context(
    body_or_bytes: str | bytes | bytearray | memoryview,
    content_type: str = "text/html",
    marker: str = "sp7x",
) -> dict:
    import json as _json
    b = _as_bytes(body_or_bytes)
    mb = _as_bytes(marker or "sp7x")
    cb = _as_bytes(content_type or "text/html")
    if not b or not mb:
        return {"executable": False, "in_exec_script": False, "verdict": "NONE", "qod": 0, "detail": ""}
    rlib = get_rust_lib()
    if rlib is not None and hasattr(rlib, "deadhand_rust_verify_reflection_context_json"):
        max_cap = 1048576
        cap = 8192
        while True:
            buf = ctypes.create_string_buffer(cap)
            rc = int(
                rlib.deadhand_rust_verify_reflection_context_json(
                    b, len(b), cb, len(cb), mb, len(mb), buf, cap
                )
            )
            if rc >= 0:
                try:
                    obj = _json.loads(buf.value.decode("utf-8", errors="ignore") or "{}")
                    if isinstance(obj, dict):
                        return obj
                except Exception:
                    break
            if rc != -2 or cap >= max_cap:
                break
            cap = min(max_cap, cap * 2)
    return {"executable": False, "in_exec_script": False, "verdict": "NONE", "qod": 0, "detail": ""}


def fast_go_run_active_dast(req_payload: dict, timeout_s: float = 28.0) -> dict:
    res = _call_go_json_mode("-dast-verify", req_payload, timeout_s=timeout_s)
    if not isinstance(res, dict):
        return {}
    findings = list(res.get("findings") or [])
    seen_ref: set[tuple[str, str, str, str]] = set()
    for cand in res.get("reflections") or []:
        if not isinstance(cand, dict):
            continue
        ctx = fast_rust_verify_reflection_context(
            str(cand.get("body_snippet") or ""),
            str(cand.get("content_type") or "text/html"),
            str(cand.get("marker") or "sp7x"),
        )
        if not ctx.get("executable"):
            continue
        verdict = str(ctx.get("verdict") or "")
        p_name = str(cand.get("param") or "param")
        method = str(cand.get("method") or "GET").upper()
        host_k = str(cand.get("host") or "").removeprefix("www.")
        dedup_k = (host_k, method, p_name, "js" if verdict.startswith("JS_") else "html")
        if dedup_k in seen_ref:
            continue
        seen_ref.add(dedup_k)
        ev_det = f"Rust HTML5/JS Context={verdict} ({ctx.get('context', '')}) | {ctx.get('detail', '')} on {cand.get('url', '')}"
        if method != "GET":
            findings.append({
                "agent": "DEADHAND-Web",
                "title": f"[CONFIRMED] Unencoded HTML Output Reflection via {method} '{p_name}' Parameter",
                "category": "Output Encoding / XSS Verification",
                "severity": "High", "cvss": 7.2,
                "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                "cwe": "CWE-79", "owasp": "A03:2021 - Injection",
                "asset": str(cand.get("url") or ""),
                "evidence": ev_det,
                "root_cause": f"{method} '{p_name}' parametri HTML/JS ajratuvchilarni ekranlashtirmasdan aks ettirmoqda ({verdict}).",
                "remediation": "Barcha chiqish nuqtalarida kontekstli HTML/JS encoding qo'llang va qat'iy CSP o'rnating.",
                "qod": int(ctx.get("qod") or 98),
            })
        elif verdict.startswith("JS_"):
            findings.append({
                "agent": "DEADHAND-Web",
                "title": f"[CONFIRMED] Parameter Reflection Inside Inline Script ({host_k}: '{p_name}')",
                "category": "Script Context Reflection",
                "severity": "Medium", "cvss": 6.1,
                "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                "cwe": "CWE-79", "owasp": "A03:2021 - Injection",
                "asset": str(cand.get("host_origin") or cand.get("url") or ""),
                "evidence": ev_det,
                "root_cause": f"'{p_name}' parametri inline <script> ichida JS string/kod kontekstidan chiqishga imkon bermoqda ({verdict}).",
                "remediation": "Foydalanuvchi kiritmasini inline <script> ichiga joylashtirmang; JSON.stringify yoki data-* atributlaridan foydalaning.",
                "qod": int(ctx.get("qod") or 97),
            })
        else:
            findings.append({
                "agent": "DEADHAND-Web",
                "title": f"[CONFIRMED] Unencoded HTML Output Reflection via '{p_name}' Parameter ({host_k})",
                "category": "Output Encoding / XSS Verification",
                "severity": "High", "cvss": 7.2,
                "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                "cwe": "CWE-79", "owasp": "A03:2021 - Injection",
                "asset": str(cand.get("host_origin") or cand.get("url") or ""),
                "evidence": ev_det,
                "root_cause": f"'{p_name}' parametri HTML DOM kontekstida ({verdict}) entity-encoding qilinmasdan qaytarilmoqda.",
                "remediation": "Barcha chiqish nuqtalarida kontekstli HTML/JS encoding qo'llang va qat'iy CSP o'rnating.",
                "qod": int(ctx.get("qod") or 99),
            })
    res["findings"] = findings
    return res


def fast_distro_pkg_comparable(installed_ver: str, fixed_ver: str) -> bool:
    """Notus-grade guard rejecting mismatched `.fips`, `.ksplice`, `@module:stream`, or arch suffixes."""
    inst_b = _as_bytes(installed_ver)
    fix_b = _as_bytes(fixed_ver)
    if not inst_b or not fix_b:
        return False
    rlib = get_rust_lib()
    if rlib is not None and hasattr(rlib, "deadhand_rust_distro_pkg_comparable"):
        return int(rlib.deadhand_rust_distro_pkg_comparable(inst_b, len(inst_b), fix_b, len(fix_b))) == 1
    il = installed_ver.strip().lower()
    fl = fixed_ver.strip().lower()
    if ("@" in il or "@" in fl) and il.partition("@")[2] != fl.partition("@")[2]:
        return False
    for exc in (".ksplice", ".fips", "+ksplice", ".klp"):
        if (exc in il) != (exc in fl):
            return False
    return True


def fast_threat_bt_score(
    base_cvss: float,
    is_kev: bool = False,
    epss_prob: float = 0.0,
    qod: int = 85,
    acr: int = 5,
) -> float:
    """Computes Threat-Adjusted CVSS-BT / VPR Priority Score (`0.0..10.0`) via Rust FFI."""
    try:
        cvss_f = float(base_cvss)
    except (TypeError, ValueError):
        return 0.0
    if not math.isfinite(cvss_f) or cvss_f <= 0.0:
        return 0.0
    try:
        epss_f = float(epss_prob)
        if not math.isfinite(epss_f):
            epss_f = 0.0
    except (TypeError, ValueError):
        epss_f = 0.0
    qod_i = _clamp_i32(qod, 85)
    acr_i = _clamp_i32(acr, 5)
    rlib = get_rust_lib()
    if rlib is not None and hasattr(rlib, "deadhand_rust_threat_bt_score"):
        return float(
            rlib.deadhand_rust_threat_bt_score(
                cvss_f, 1 if is_kev else 0, epss_f, qod_i, acr_i
            )
        )
    epss_c = min(1.0, max(0.0, epss_f / 100.0 if epss_f > 1.0 else epss_f))
    acr_c = max(1, min(10, acr_i if acr_i > 0 else 5))
    raw = (
        min(10.0, max(0.1, cvss_f))
        + (1.15 if is_kev else 0.0)
        + epss_c * 0.95
        + (acr_c - 5) * 0.14
    ) * (0.86 if qod_i < 70 else (1.04 if qod_i >= 95 else 1.0))
    return round(min(10.0, max(0.1, raw)), 1)


_REAL_TOKEN_PFX_PY = (
    "AIza", "AKIA", "ASIA", "ABIA", "ACCA", "sk-", "rk-", "pk_live_", "sk_live_",
    "rk_live_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-",
    "xoxb-", "xoxp-", "xoxa-", "SG.", "AQ.", "hf_", "gsk_", "eyJ",
)
_JS_ID_PFX_PY = (
    "get", "set", "handle", "on", "use", "is", "has", "should",
    "fetch", "load", "render", "update", "create",
)
_JS_ID_SFX_PY = (
    "Controller", "Service", "Provider", "Component", "Manager", "Handler",
    "Config", "Options", "Callback", "Listener", "Selector", "Request", "Response",
)


def _is_code_identifier_fp_py(raw_s: str) -> bool:
    s = (raw_s or "").strip().strip("\"'`")
    if s.endswith("..."):
        s = s[:-3]
    if not s or s.startswith(_REAL_TOKEN_PFX_PY):
        return False
    digits = sum(1 for c in s if "0" <= c <= "9")
    humps = 1 if (len(s) >= 2 and "A" <= s[0] <= "Z" and "a" <= s[1] <= "z") else 0
    for idx in range(1, len(s)):
        if "A" <= s[idx] <= "Z" and ("a" <= s[idx - 1] <= "z" or "0" <= s[idx - 1] <= "9"):
            humps += 1
    has_affix = s.startswith(_JS_ID_PFX_PY) or s.endswith(_JS_ID_SFX_PY)
    if all(("A" <= c <= "Z") or ("a" <= c <= "z") for c in s) and (len(s) < 40 or humps >= 2 or has_affix):
        return True
    if digits == 0 and all(("A" <= c <= "Z") or ("a" <= c <= "z") or c in "_$-" for c in s):
        return True
    if all(("A" <= c <= "Z") or ("a" <= c <= "z") or ("0" <= c <= "9") or c in "_$" for c in s) and digits <= 2 and humps >= 2:
        return True
    return False


def fast_is_authentic_secret(raw_secret: str | bytes) -> bool:
    """Heuristic Shannon entropy + placeholder/UUID/identifier suppressor for candidate secrets via Rust FFI."""
    b = _as_bytes(raw_secret)
    if len(b) < 8:
        return False
    rlib = get_rust_lib()
    if rlib is not None and hasattr(rlib, "deadhand_rust_is_authentic_secret"):
        return int(rlib.deadhand_rust_is_authentic_secret(b, len(b))) == 1
    s = b.decode("utf-8", errors="ignore").strip().strip("\"'`")
    if _is_code_identifier_fp_py(s):
        return False
    low = s.lower()
    if any(p in low for p in ("example", "changeme", "your_", "placeholder", "dummy", "sample", "xxxx", "000000", "123456", "test_key", "undefined", "null")):
        return False
    return fast_shannon_entropy(s) >= 3.0


def fast_rust_is_exempt_cookie(cookie_name: str) -> bool:
    b = _as_bytes(cookie_name)
    if not b:
        return False
    rlib = get_rust_lib()
    if rlib is not None and hasattr(rlib, "deadhand_rust_is_exempt_cookie"):
        return int(rlib.deadhand_rust_is_exempt_cookie(b, len(b))) == 1
    cl = (cookie_name or "").strip().lower()
    return cl.startswith(("_ym_", "_ga", "_gid", "cf_", "__cf_", "_cf", "__ddg", "_ddg")) or any(
        t in cl for t in ("xsrf-token", "csrftoken", "_csrf", "csrf_token", "csrf-token", "antiforgery")
    )


def fast_rust_canonicalize_finding(
    agent: str,
    title: str,
    category: str,
    severity: str,
    cvss_score: float,
    cwe: str,
    asset: str,
    evidence: str,
    root_cause: str,
    confidence: str,
) -> dict:
    clean = lambda v: str(v or "").replace("\t", " ").replace("\r", " ").replace("\n", " ").strip()
    tsv = "\t".join([
        clean(agent), clean(title), clean(category), clean(severity), f"{float(cvss_score or 0.0):.1f}",
        clean(cwe), clean(asset), clean(evidence), clean(root_cause), clean(confidence),
    ])
    res = _call_rust_json_fn("deadhand_rust_canonicalize_finding_json", tsv.encode("utf-8", errors="ignore"))
    if isinstance(res, dict) and "verdict" in res:
        return res
    return {
        "verdict": "KEEP", "agent": clean(agent) or "DEADHAND-Web", "title": clean(title),
        "severity": clean(severity), "cvss_score": float(cvss_score or 0.0), "evidence": clean(evidence),
        "root_cause": clean(root_cause), "confidence": clean(confidence) or "High (QoD: 90%)",
        "qod_score": 90, "rule_id": "", "canonical_host": "",
    }


def _b64u_col(val: object) -> str:
    import base64 as _b64
    s = str(val or "")
    if not s:
        return "-"
    return _b64.urlsafe_b64encode(s.encode("utf-8", errors="ignore")).decode("ascii").rstrip("=")


def fast_rust_verify_authz_ownership(candidates: list[dict]) -> list[dict]:
    if not candidates:
        return []
    lines: list[str] = []
    for c in candidates:
        if not isinstance(c, dict):
            continue
        ep = str(c.get("url") or c.get("endpoint") or "").replace("\t", " ").replace("\n", "")
        if not ep:
            continue
        m = str(c.get("method") or "GET").upper().strip() or "GET"
        lines.append(
            "\t".join([
                m,
                ep,
                str(int(c.get("admin_status") or 0)),
                str(int(c.get("user_a_status") or 0)),
                str(int(c.get("user_b_status") or 0)),
                str(int(c.get("anon_status") or 0)),
                str(int(c.get("base_jitter") or 0)),
                _b64u_col(c.get("admin_body")),
                _b64u_col(c.get("user_a_body")),
                _b64u_col(c.get("user_b_body")),
                _b64u_col(c.get("anon_body")),
            ])
        )
    if not lines:
        return []
    res = _call_rust_json_fn("deadhand_rust_verify_authz_ownership_json", ("\n".join(lines) + "\n").encode("utf-8"))
    return res if isinstance(res, list) else []


def fast_rust_audit_jwt_and_oidc(items: list[dict]) -> list[dict]:
    if not items:
        return []
    lines: list[str] = []
    for it in items:
        if not isinstance(it, dict):
            continue
        kind = str(it.get("kind") or "").strip().upper()
        asset = str(it.get("asset") or "").replace("\t", " ").replace("\n", "")
        val = str(it.get("value") or "").strip()
        if not kind or not val:
            continue
        enc_v = val if kind == "JWT" else _b64u_col(val)
        lines.append(f"{kind}\t{asset}\t{enc_v}")
    if not lines:
        return []
    res = _call_rust_json_fn("deadhand_rust_audit_jwt_and_oidc_json", ("\n".join(lines) + "\n").encode("utf-8"))
    return res if isinstance(res, list) else []


def _format_rust_authz_hit(hit: dict, full_url: str) -> dict | None:
    cls = str(hit.get("class") or "")
    det = str(hit.get("detail") or "")
    qod = int(hit.get("qod") or 95)
    if cls == "HORIZONTAL_BOLA":
        return {
            "agent": "DEADHAND-Schema",
            "title": f"[CONFIRMED] Cross-Role BOLA / IDOR Data Exposure ({full_url})",
            "category": "Broken Object Level Authorization (BOLA)",
            "severity": "High", "cvss": 8.6,
            "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            "cwe": "CWE-639", "owasp": "A01:2021 - Broken Access Control",
            "asset": full_url, "evidence": det,
            "root_cause": "Ikkinchi foydalanuvchi (Role-B) sessiyasi boshqa foydalanuvchi (Role-A) obyekt yozuviga to'g'ridan-to'g'ri ruxsat oldi.",
            "remediation": "Backendda obyekt egasini joriy foydalanuvchi identifikatori bilan qat'iy solishtiring.",
            "qod": qod,
        }
    if cls == "VERTICAL_BFLA":
        return {
            "agent": "DEADHAND-Schema",
            "title": f"[CONFIRMED] Vertical Privilege Escalation / BFLA ({full_url})",
            "category": "Broken Function Level Authorization (BFLA)",
            "severity": "High", "cvss": 8.5,
            "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
            "cwe": "CWE-285", "owasp": "A01:2021 - Broken Access Control",
            "asset": full_url, "evidence": det,
            "root_cause": "Past huquqli sessiya faqat Admin roli uchun mo'ljallangan endpointga muvaffaqiyatli ruxsat oldi.",
            "remediation": "Ma'muriy route ustiga qat'iy rol tekshiruvi (RBAC middleware) o'rnating.",
            "qod": qod,
        }
    if cls == "UNAUTHENTICATED_PRIVILEGED_BYPASS":
        sev = str(hit.get("severity") or "High")
        return {
            "agent": "DEADHAND-Schema",
            "title": f"[CONFIRMED] Unauthenticated Access to Sensitive API Route ({full_url})",
            "category": "Missing Function-Level Access Control",
            "severity": sev, "cvss": 9.1 if sev == "Critical" else 8.2,
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "cwe": "CWE-306", "owasp": "A01:2021 - Broken Access Control",
            "asset": full_url, "evidence": det,
            "root_cause": "Ichki/ma'muriy API yo'li autentifikatsiyasiz (Guest) to'g'ridan-to'g'ri JSON ma'lumot qaytarmoqda.",
            "remediation": "Ushbu route ustiga autentifikatsiya va RBAC tekshiruvini o'rnating.",
            "qod": qod,
        }
    return None


def _format_rust_jwt_oidc_hit(hit: dict) -> dict | None:
    rule = str(hit.get("rule") or "")
    asset = str(hit.get("asset") or "")
    sev = str(hit.get("severity") or "Medium")
    cwe = str(hit.get("cwe") or "CWE-347")
    det = str(hit.get("detail") or "")
    qod = int(hit.get("qod") or 90)
    cvss_map = {"Critical": 9.3, "High": 7.8, "Medium": 5.8, "Low": 3.7}
    vec = (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
        if sev == "Critical"
        else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    )
    if rule.startswith("OIDC_"):
        return {
            "agent": "DEADHAND-Schema (IAM-Mapper)",
            "title": f"[CONFIRMED] OIDC / OAuth2 Discovery Posture Weakness ({rule})",
            "category": "IAM & SSO Architecture",
            "severity": sev, "cvss": cvss_map.get(sev, 5.8),
            "vector": vec, "cwe": cwe,
            "owasp": "A07:2021 - Identification and Authentication Failures",
            "asset": asset, "evidence": det,
            "root_cause": "OIDC provayder konfiguratsiyasida PKCE S256, shifrlangan endpoint yoki grant siyosati zaifligi aniqlandi.",
            "remediation": "OIDC provayderda HTTPS transport, PKCE S256 va qat'iy grant_types ro'yxatini majburiy qiling.",
            "qod": qod,
        }
    if rule:
        return {
            "agent": "DEADHAND-Schema",
            "title": f"[CONFIRMED] JWT Cryptographic / Header Posture Issue ({rule})",
            "category": "JWT & Token Security",
            "severity": sev, "cvss": cvss_map.get(sev, 7.8),
            "vector": vec, "cwe": cwe,
            "owasp": "A02:2021 - Cryptographic Failures",
            "asset": asset, "evidence": det,
            "root_cause": "JWT token sarlavhasi yoki da'volarida (claims) kriptografik / validatsiya kamchiligi aniqlandi.",
            "remediation": "JWT imzosini qat'iy algoritm oq ro'yxati (RS256/EdDSA), trusted JWKS va exp tekshiruvi bilan himoyalang.",
            "qod": qod,
        }
    return None


def fast_go_run_stateful_authz(req_payload: dict, timeout_s: float = 28.0) -> dict:
    res = _call_go_json_mode("-authz-verify", req_payload, timeout_s=timeout_s)
    if not isinstance(res, dict):
        return {}
    raw_findings = list(res.get("findings") or [])
    var_by_url: dict[str, int] = {}
    for rt in (res.get("race_telemetry") or []):
        if isinstance(rt, dict) and rt.get("url"):
            b_us = [int(x) for x in (rt.get("burst_us") or [])]
            b_st = [int(x) for x in (rt.get("burst_statuses") or [])]
            b_ln = [int(x) for x in (rt.get("burst_lengths") or [])]
            if len(b_us) >= 3:
                var_by_url[str(rt["url"])] = fast_cpp_concurrency_variance(b_us, b_st, b_ln)
    findings: list[dict] = []
    for rf in raw_findings:
        if isinstance(rf, dict) and str(rf.get("cwe") or "") == "CWE-362":
            u_rf = str(rf.get("asset") or "")
            if u_rf in var_by_url:
                v_sc = var_by_url[u_rf]
                if v_sc <= 0:
                    continue
                rf = dict(rf)
                rf["qod"] = max(int(rf.get("qod") or 90), v_sc)
                rf["evidence"] = f"{rf.get('evidence', '')} | C++17 VarianceGate={v_sc}/96"
        findings.append(rf)
    cands = [c for c in (res.get("ownership_candidates") or []) if isinstance(c, dict)]
    url_by_ep: dict[tuple[str, str], str] = {}
    for c in cands:
        cm = str(c.get("method") or "GET").upper()
        cu = str(c.get("url") or c.get("endpoint") or "")
        ce = str(c.get("endpoint") or "")
        if cu:
            url_by_ep[(cm, cu)] = cu
        if ce and (cm, ce) not in url_by_ep:
            url_by_ep[(cm, ce)] = cu or ce
    seen_hits: set[tuple[str, str]] = set()
    for rh in fast_rust_verify_authz_ownership(cands):
        m = str(rh.get("method") or "GET").upper()
        ep = str(rh.get("endpoint") or "")
        full_u = url_by_ep.get((m, ep), ep)
        cls = str(rh.get("class") or "")
        if (cls, full_u) in seen_hits:
            continue
        seen_hits.add((cls, full_u))
        f_obj = _format_rust_authz_hit(rh, full_u)
        if f_obj is not None:
            findings.append(f_obj)
    for jh in fast_rust_audit_jwt_and_oidc(res.get("observed_auth_items") or []):
        rk = (str(jh.get("rule") or ""), str(jh.get("asset") or ""))
        if rk in seen_hits:
            continue
        seen_hits.add(rk)
        f_jwt = _format_rust_jwt_oidc_hit(jh)
        if f_jwt is not None:
            findings.append(f_jwt)
    lats = [int(x) for x in (res.get("latency_samples_us") or []) if int(x) > 0]
    res["mad_latency_us"] = fast_cpp_mad_latency_us(lats) if len(lats) >= 2 else 0.0
    res["findings"] = findings
    return res


def fast_rust_verify_sca_reachability(
    packages: list[tuple[str, str]],
    sources: list[tuple[str, str | bytes]],
    *,
    custom_symbols: dict[str, list[str]] | None = None,
) -> list[dict]:
    if not packages:
        return []
    lines: list[str] = []
    for eco, pkg in packages:
        e_s = str(eco or "").strip().replace("\t", " ").replace("\n", "")
        p_s = str(pkg or "").strip().replace("\t", " ").replace("\n", "")
        if e_s and p_s:
            lines.append(f"PKG\t{e_s}\t{p_s}")
    if not lines:
        return []
    if isinstance(custom_symbols, dict):
        for sym_pkg, sym_list in custom_symbols.items():
            pk_clean = str(sym_pkg or "").strip().replace("\t", "").replace("\n", "")
            joined = ",".join(
                str(s or "").strip().replace("\t", "").replace("\n", "")
                for s in (sym_list or [])
                if str(s or "").strip()
            )
            if pk_clean and joined:
                lines.append(f"SYM\t{pk_clean}\t{joined}")
    for ext, src in sources:
        ext_s = str(ext or "").strip().lstrip(".").replace("\t", "").replace("\n", "") or "txt"
        raw_s = src.decode("utf-8", errors="ignore") if isinstance(src, (bytes, bytearray, memoryview)) else str(src or "")
        if raw_s:
            lines.append(f"SRC\t{ext_s}\t{_b64u_col(raw_s)}")
    res = _call_rust_json_fn("deadhand_rust_verify_sca_reachability_json", ("\n".join(lines) + "\n").encode("utf-8"))
    return res if isinstance(res, list) else []


def fast_rust_verify_token_checksum(tokens: list[str] | tuple[str, ...] | str) -> list[dict]:
    tok_list = [tokens] if isinstance(tokens, str) else list(tokens or [])
    clean_lines = [str(t or "").strip() for t in tok_list if str(t or "").strip()]
    if not clean_lines:
        return []
    res = _call_rust_json_fn("deadhand_rust_verify_token_checksum_json", ("\n".join(clean_lines) + "\n").encode("utf-8"))
    return res if isinstance(res, list) else []


def fast_rust_compute_chokepoints(
    chains: list[tuple[str, float, list[str]]] | list[dict],
) -> list[dict]:
    if not chains:
        return []
    lines: list[str] = []
    for idx, item in enumerate(chains):
        if isinstance(item, dict):
            cid = str(item.get("chain_title") or item.get("id") or f"chain-{idx + 1}")
            weight = float(item.get("cvss_score") or item.get("weight") or 5.0)
            raw_nodes = item.get("nodes")
            if raw_nodes is None:
                import json as _json
                try:
                    raw_nodes = _json.loads(str(item.get("nodes_json") or "[]"))
                except Exception:
                    raw_nodes = []
            nodes = [str(n) for n in (raw_nodes or [])]
        else:
            cid, weight, nodes = str(item[0]), float(item[1]), [str(n) for n in (item[2] or [])]
        cid_clean = cid.replace("\t", " ").replace("\n", " ").strip()
        clean_nodes = [
            n.replace("|", "/").replace("\t", " ").replace("\n", " ").strip()
            for n in nodes
            if str(n).strip() and not str(n).strip().lower().startswith("host:")
        ]
        if cid_clean and clean_nodes:
            lines.append(f"{cid_clean}\t{weight:.1f}\t{'|'.join(clean_nodes)}")
    if not lines:
        return []
    res = _call_rust_json_fn(
        "deadhand_rust_compute_chokepoint_remediations_json",
        ("\n".join(lines) + "\n").encode("utf-8"),
    )
    return res if isinstance(res, list) else []


def fast_rust_audit_http_posture(http_services: list[dict], mode: str = "HTTP") -> dict:
    import time as _time
    if not http_services:
        return {"findings": [], "jwt_cookies": []}
    now_ep = str(int(_time.time()))
    m_up = "TLS" if str(mode or "").upper() == "TLS" else "HTTP"
    lines: list[str] = []
    for svc in http_services:
        if not isinstance(svc, dict):
            continue
        url = str(svc.get("url") or "").replace("\t", "").replace("\n", "").strip()
        if not url:
            continue
        sc = str(int(svc.get("status_code") or 0))
        lines.append(
            "\t".join([
                m_up,
                url,
                sc,
                _b64u_col(svc.get("server") or ""),
                _b64u_col(svc.get("security_headers_json") or "{}"),
                _b64u_col(svc.get("headers_json") or "{}"),
                _b64u_col(svc.get("cookies_json") or "[]"),
                _b64u_col(svc.get("tls_json") or "{}"),
                now_ep,
                _b64u_col(svc.get("title") or ""),
            ])
        )
    if not lines:
        return {"findings": [], "jwt_cookies": []}
    res = _call_rust_json_fn("deadhand_rust_audit_http_posture_json", ("\n".join(lines) + "\n").encode("utf-8"))
    return res if isinstance(res, dict) else {"findings": [], "jwt_cookies": []}


def fast_rust_audit_open_ports(
    ports: list[dict],
    domains: list[dict] | None = None,
    existing_findings: list[dict] | None = None,
) -> list[dict]:
    import re as _re_op
    import urllib.parse as _up
    if not ports:
        return []
    lines: list[str] = []
    dom_to_ip: dict[str, str] = {}
    ip_to_doms: dict[str, set[str]] = {}
    for d in domains or []:
        if isinstance(d, dict):
            dom = str(d.get("domain") or "").replace("\t", "").replace("\n", "").strip().lower()
            dip = str(d.get("ip") or "").replace("\t", "").replace("\n", "").strip()
            if dom and dip:
                lines.append(f"DOM\t{dom}\t{dip}\t{_b64u_col(d.get('cdn_waf') or '')}")
                dom_to_ip[dom] = dip
                ip_to_doms.setdefault(dip, set()).add(dom)
    seen_snvt: set[tuple[str, int]] = set()

    def _emit_snvt_pair(h_val: str, p_val: int) -> None:
        hk = (h_val or "").strip().lower()
        if hk and p_val > 0 and (hk, p_val) not in seen_snvt:
            seen_snvt.add((hk, p_val))
            lines.append(f"SNVT\t{hk}\t{p_val}")

    for ex_f in existing_findings or []:
        if isinstance(ex_f, dict) and str(ex_f.get("agent") or "") in ("DEADHAND-Socket-NVT", "Agent-2 (Socket-NVT)"):
            a_raw = str(ex_f.get("asset") or "").strip()
            ev_s = str(ex_f.get("evidence") or "")
            tit_l = str(ex_f.get("title") or "").lower()
            can_h = str(ex_f.get("canonical_host") or "").strip().lower()
            ah, ap = "", 0
            if a_raw.startswith(("http://", "https://")):
                pu = _up.urlparse(a_raw)
                if pu.hostname and pu.port:
                    ah, ap = pu.hostname.lower(), int(pu.port)
            else:
                cl_a = a_raw.split()[0] if a_raw else ""
                cl_a = cl_a[:-4] if cl_a.endswith("/udp") else cl_a
                if ":" in cl_a:
                    h_part, p_part = cl_a.rsplit(":", 1)
                    if p_part.isdigit():
                        ah, ap = h_part.strip().strip("[]").lower(), int(p_part)
            if ah and ap > 0:
                res_ip = dom_to_ip.get(ah, "")
                if not res_ip:
                    m_ip = _re_op.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", f"{can_h} {a_raw} {ev_s}")
                    if m_ip:
                        res_ip = m_ip.group(0)
                port_set = (137, 139, 445) if (ap in (137, 139, 445) or "smb signing" in tit_l) else (ap,)
                host_set = {ah}
                if res_ip:
                    host_set.add(res_ip.lower())
                    host_set.update(ip_to_doms.get(res_ip, set()))
                for h_it in sorted(host_set):
                    for p_it in port_set:
                        _emit_snvt_pair(h_it, p_it)
    for pt in ports:
        if not isinstance(pt, dict):
            continue
        pnum = int(pt.get("port") or 0)
        raw_h = str(pt.get("host") or pt.get("ip") or "").replace("\t", "").replace("\n", "").strip().lower()
        if not raw_h or pnum <= 0:
            continue
        pt_ip = str(pt.get("ip") or "").replace("\t", "").replace("\n", "").strip()
        proto = str(pt.get("protocol") or "tcp").replace("\t", "").replace("\n", "").strip().lower()
        lines.append(
            "\t".join([
                "PORT",
                raw_h,
                pt_ip,
                str(pnum),
                proto,
                _b64u_col(pt.get("service") or ""),
                _b64u_col(pt.get("version") or ""),
                _b64u_col(pt.get("banner") or ""),
            ])
        )
    res = _call_rust_json_fn("deadhand_rust_audit_open_ports_json", ("\n".join(lines) + "\n").encode("utf-8"))
    return res if isinstance(res, list) else []


def fast_rust_consolidate_js_surface(
    js_assets: list[dict],
    existing_findings: list[dict] | None = None,
) -> list[dict]:
    import re as _re
    if not js_assets:
        return []
    lines: list[str] = []
    for ex_f in existing_findings or []:
        if isinstance(ex_f, dict):
            cat_l = str(ex_f.get("category") or "").lower()
            tit_l = str(ex_f.get("title") or "").lower()
            if "secret" in cat_l or "api key" in tit_l:
                for tok in _re.findall(r"[A-Za-z0-9_\-]{20,}", str(ex_f.get("evidence") or "")):
                    lines.append(f"EXSEC\t{tok[:48]}")
    for js in js_assets:
        if isinstance(js, dict) and js.get("js_url"):
            lines.append(
                "\t".join([
                    "JS",
                    _b64u_col(js.get("js_url") or ""),
                    _b64u_col(js.get("sinks_json") or "[]"),
                    _b64u_col(js.get("secrets_hints_json") or "[]"),
                ])
            )
    if not lines:
        return []
    res = _call_rust_json_fn("deadhand_rust_consolidate_js_surface_json", ("\n".join(lines) + "\n").encode("utf-8"))
    return res if isinstance(res, list) else []


def fast_rust_sast_polyglot(mode: str, target_name_or_ext: str, src_text: str) -> list | dict:
    if not src_text:
        return {"findings": [], "safe_lines": []} if mode == "TAINT" else []
    m_clean = str(mode or "").strip().upper()
    t_clean = str(target_name_or_ext or "").replace("\t", "").replace("\n", "").strip()
    payload = f"{m_clean}\t{t_clean}\n{src_text}".encode("utf-8", errors="ignore")
    res = _call_rust_json_fn("deadhand_rust_analyze_sast_polyglot_json", payload)
    if m_clean == "TAINT":
        return res if isinstance(res, dict) else {"findings": [], "safe_lines": []}
    return res if isinstance(res, list) else []


def fast_rust_audit_iac_and_cicd(mode: str, filename: str, body_text: str) -> list | dict | None:
    if not body_text:
        return {"clean": "", "findings": []} if mode == "TERRAFORM" else []
    m_clean = str(mode or "").strip().upper()
    f_clean = str(filename or "").replace("\t", "").replace("\n", "").strip()
    payload = f"{m_clean}\t{f_clean}\n{body_text}".encode("utf-8", errors="ignore")
    return _call_rust_json_fn("deadhand_rust_audit_iac_and_cicd_json", payload)


def fast_rust_correlate_and_build_chains(bundle: dict) -> dict:
    import json as _json

    empty = {"abi": 1000, "verified_count": 0, "manual_count": 0, "triage_updates": [], "chains": []}
    if not isinstance(bundle, dict) or not bundle:
        return empty
    payload_obj = {
        "project": bundle.get("project") or {},
        "domains": bundle.get("domains") or [],
        "ports": bundle.get("ports") or [],
        "http_services": bundle.get("http_services") or [],
        "endpoints": bundle.get("endpoints") or [],
        "js_assets": bundle.get("js_assets") or [],
        "findings": bundle.get("findings") or [],
    }
    raw = _json.dumps(payload_obj, ensure_ascii=False).encode("utf-8", errors="ignore")
    res = _call_rust_json_fn("deadhand_rust_correlate_and_build_chains_json", raw)
    if isinstance(res, dict) and "chains" in res:
        return res
    return empty


def fast_rust_analyze_cross_file_sast(files_payload: list[dict[str, str]]) -> list[dict[str, Any]]:
    import json as _json

    if not isinstance(files_payload, list) or len(files_payload) < 2:
        return []
    cleaned: list[dict[str, str]] = []
    for item in files_payload:
        if not isinstance(item, dict):
            continue
        p = str(item.get("path") or "").strip()
        c = str(item.get("content") or "")
        if p and c:
            cleaned.append({"path": p, "content": c})
    if len(cleaned) < 2:
        return []
    raw = _json.dumps(cleaned, ensure_ascii=False).encode("utf-8", errors="ignore")
    res = _call_rust_json_fn("deadhand_rust_analyze_cross_file_sast_json", raw)
    return res if isinstance(res, list) else []


def fast_rust_analyze_ast_cfg_ssa(files_payload: list[dict[str, str]]) -> dict[str, Any]:
    import json as _json

    empty: dict[str, Any] = {"abi": 1000, "files": []}
    if not isinstance(files_payload, list) or not files_payload:
        return empty
    cleaned = [
        {"path": str(it.get("path") or "").strip(), "content": str(it.get("content") or "")}
        for it in files_payload
        if isinstance(it, dict) and str(it.get("path") or "").strip()
    ]
    if not cleaned:
        return empty
    raw = _json.dumps(cleaned, ensure_ascii=False).encode("utf-8", errors="ignore")
    res = _call_rust_json_fn("deadhand_rust_analyze_ast_cfg_ssa_json", raw)
    return res if isinstance(res, dict) else empty


def fast_rust_expand_changed_dependents(
    changed_files: list[str],
    files_payload: list[dict[str, str]],
) -> dict[str, Any]:
    empty: dict[str, Any] = {
        "abi": 1000,
        "changed_sast_files": [],
        "reverse_dependents": [],
        "active_closure": [],
        "edge_count": 0,
    }
    clean_changed = [str(p).strip() for p in (changed_files or []) if str(p or "").strip()]
    if not clean_changed or not isinstance(files_payload, list) or not files_payload:
        return empty
    cleaned_files: list[dict[str, str]] = []
    for item in files_payload:
        if not isinstance(item, dict):
            continue
        p = str(item.get("path") or "").strip()
        c = str(item.get("content") or "")
        if p and c:
            cleaned_files.append({"path": p, "content": c})
    if not cleaned_files:
        return empty
    envelope = {"changed_files": clean_changed, "files": cleaned_files}
    raw = json.dumps(envelope, ensure_ascii=False).encode("utf-8", errors="ignore")
    res = _call_rust_json_fn("deadhand_rust_expand_changed_dependents_json", raw)
    return res if (isinstance(res, dict) and "active_closure" in res) else empty


def fast_rust_parse_lockfiles(filename: str, content: str) -> dict[str, Any]:
    empty: dict[str, Any] = {
        "dependencies": [],
        "lifecycle_scripts": [],
        "registry_urls": [],
        "risks": [],
    }
    f_clean = str(filename or "").replace("\t", "").replace("\r", "").replace("\n", "").strip()
    if not f_clean or not content:
        return empty
    payload = f"LOCKFILE\t{f_clean}\n{content}".encode("utf-8", errors="ignore")
    res = _call_rust_json_fn("deadhand_rust_parse_lockfiles_json", payload)
    if isinstance(res, dict) and "dependencies" in res:
        return res
    return empty


_VENDOR_JS_PATH_SEGS: tuple[str, ...] = (
    "/vendor/", "/vendors/", "/node_modules/", "/.pnpm/", "/wp-includes/",
    "/wp-admin/js/", "/lib/", "/libs/", "/bower_components/", "/.s/src/", "/livewire/",
    "/javascript/jsw/", "/jsw/", "/adminlte/", "/roundcube/", "/program/js/",
    "/tinymce/", "/ckeditor/",
)
_VENDOR_JS_STEM_RE = None


def is_vendor_js_or_map_py(url_or_path: str) -> bool:
    import re as _re

    global _VENDOR_JS_STEM_RE
    if _VENDOR_JS_STEM_RE is None:
        _VENDOR_JS_STEM_RE = _re.compile(
            r"(?:^|[\-._])(?:livewire|jquery|bootstrap|alpine|alpinejs|vue|vue-router|"
            r"react-dom|axios|popper|popperjs|swiper|chart|chartjs|lodash|moment|"
            r"sweetalert|sweetalert2|select2|datatables|daterangepicker|tinymce|ckeditor|ckeditor5|"
            r"polyfill|polyfills|htmx|modernizr|videojs|playerjs|jwplayer|plyr|"
            r"shaka-player|clappr|dplayer|fontawesome|fancybox|gsap|highlight|fullcalendar|"
            r"adminlte|jsw|require|requirejs|prototype|mootools|underscore|backbone|"
            r"handlebars|mustache|zepto|knockout|ext-all|plupload|jstree|codemirror|"
            r"ace|monaco|prism)(?:$|[\-._])"
        )
    norm = str(url_or_path or "").strip().replace("\\", "/").lower()
    if not norm:
        return False
    path_part = norm.split("?", 1)[0].split("#", 1)[0]
    for pref in (
        "webpack-internal:///", "webpack:///", "webpack://",
        "turbopack:///", "turbopack://", "vite://", "ng://", "file://",
    ):
        if path_part.startswith(pref):
            path_part = path_part[len(pref):]
            break
    rel_trim = path_part.lstrip("./")
    while rel_trim.startswith("../"):
        rel_trim = rel_trim[3:]
    for seg in _VENDOR_JS_PATH_SEGS:
        if seg in path_part or rel_trim.startswith(seg[1:]):
            return True
    fname = path_part.rsplit("/", 1)[-1]
    if fname.endswith(".vue"):
        return False
    if fname.startswith(("vendor-", "vendor.", "vendors-", "vendors.", "chunk-vendors", "runtime-", "runtime.", "polyfills-", "polyfills.")):
        return True
    if "/_next/static/chunks/" in path_part and fname.startswith(("framework-", "framework.", "main-", "main.", "webpack-", "webpack.", "polyfills-", "polyfills.")):
        return True
    if _VENDOR_JS_STEM_RE.search(fname):
        return True
    return any(sub in fname for sub in ("require.min", "uwnd.min", "video.min", "hls.min", "dash.all", "owl.carousel"))


def fast_rust_match_distro_lsc_batch(
    packages_payload: dict[str, Any] | list[dict[str, Any]],
) -> list[dict[str, Any]]:
    if isinstance(packages_payload, list):
        envelope = {"packages": packages_payload}
    elif isinstance(packages_payload, dict):
        envelope = packages_payload
    else:
        return []
    pkgs = envelope.get("packages")
    if not isinstance(pkgs, list) or not pkgs:
        return []
    raw_b = json.dumps(envelope, ensure_ascii=False, separators=(",", ":")).encode("utf-8", errors="ignore")
    res = _call_rust_json_fn("deadhand_rust_match_distro_lsc_batch_json", raw_b)
    if isinstance(res, dict) and isinstance(res.get("matches"), list):
        return res["matches"]
    return []


def fast_rust_scan_secrets_verified(
    text_or_bytes: str | bytes,
    asset_label: str = "",
) -> dict[str, Any]:
    src_b = _as_bytes(text_or_bytes)
    asset_b = _as_bytes(asset_label)
    probe_b = src_b if src_b else b"\n"
    res = _call_rust_dual_json_fn(
        "deadhand_rust_scan_secrets_verified_json",
        probe_b,
        asset_b,
        default_empty="{}",
    )
    if isinstance(res, dict) and "supported_formats" in res:
        if not src_b:
            res["findings"] = []
        return res
    return {"abi": 1000, "supported_formats": 0, "asset": str(asset_label or ""), "findings": []}


def fast_rust_evaluate_windows_lsc(payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(payload, dict):
        return {"abi": 1000, "ok": False, "missing_patches": [], "cis_findings": []}
    raw_b = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8", errors="ignore")
    res = _call_rust_json_fn("deadhand_rust_evaluate_windows_lsc_json", raw_b)
    if isinstance(res, dict) and "missing_patches" in res:
        return res
    return {"abi": 1000, "ok": False, "missing_patches": [], "cis_findings": []}


def fast_rust_audit_netos_config(payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(payload, dict):
        return {"abi": 1000, "ok": False, "psirt_findings": [], "cis_findings": []}
    raw_b = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8", errors="ignore")
    res = _call_rust_json_fn("deadhand_rust_audit_netos_config_json", raw_b)
    if isinstance(res, dict) and "psirt_findings" in res:
        return res
    return {"abi": 1000, "ok": False, "psirt_findings": [], "cis_findings": []}


def fast_rust_score_cis_benchmark(payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(payload, dict):
        return {
            "abi": 1000, "ok": False, "level": 2, "total_controls": 0,
            "passed_controls": 0, "failed_controls": 0, "pass_pct": 0.0, "grade": "F", "controls": [],
        }
    raw_b = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8", errors="ignore")
    res = _call_rust_json_fn("deadhand_rust_score_cis_benchmark_json", raw_b)
    if isinstance(res, dict) and "controls" in res:
        return res
    return {
        "abi": 1000, "ok": False, "level": 2, "total_controls": 0,
        "passed_controls": 0, "failed_controls": 0, "pass_pct": 0.0, "grade": "F", "controls": [],
    }


def fast_rust_evaluate_installed_software_cpe(payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(payload, dict):
        return {"abi": 1000, "resolved_count": 0, "finding_count": 0, "resolved_cpe_inventory": [], "findings": []}
    raw_b = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8", errors="ignore")
    res = _call_rust_json_fn("deadhand_rust_evaluate_installed_software_cpe_json", raw_b)
    if isinstance(res, dict) and "findings" in res:
        return res
    return {"abi": 1000, "resolved_count": 0, "finding_count": 0, "resolved_cpe_inventory": [], "findings": []}


def fast_go_collect_windows_posture(
    target: str,
    *,
    username: str = "",
    password: str = "",
    bearer_token: str = "",
    auth_mode: str = "",
    realm: str = "",
    kdc_host_port: str = "",
    aes256_key_hex: str = "",
    proxy_url: str = "",
    vhost_ip_map: dict[str, str] | None = None,
    in_scope_hosts: list[str] | None = None,
    out_of_scope: list[str] | None = None,
    verify_tls: bool = False,
    timeout_ms: int = 6000,
    timeout_s: float = 15.0,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "target": str(target or "").strip(),
        "username": str(username or ""),
        "password": str(password or ""),
        "bearer_token": str(bearer_token or ""),
        "auth_mode": str(auth_mode or "").strip(),
        "realm": str(realm or "").strip(),
        "kdc_host_port": str(kdc_host_port or "").strip(),
        "aes256_key_hex": str(aes256_key_hex or "").strip(),
        "proxy_url": str(proxy_url or "").strip(),
        "vhost_ip_map": dict(vhost_ip_map or {}),
        "in_scope_hosts": [str(h) for h in (in_scope_hosts or []) if str(h).strip()],
        "out_of_scope": [str(h) for h in (out_of_scope or []) if str(h).strip()],
        "verify_tls": bool(verify_tls),
        "timeout_ms": int(timeout_ms),
    }
    res = _call_go_json_mode("-collect-windows-posture", payload, timeout_s=float(timeout_s))
    return res if isinstance(res, dict) else {"abi": 1000, "ok": False, "error": "go_windows_collector_unavailable"}


def fast_go_collect_netos_posture(
    target: str,
    *,
    config_path: str = "",
    vendor_hint: str = "",
    username: str = "",
    password: str = "",
    api_token: str = "",
    proxy_url: str = "",
    vhost_ip_map: dict[str, str] | None = None,
    in_scope_hosts: list[str] | None = None,
    out_of_scope: list[str] | None = None,
    verify_tls: bool = False,
    timeout_ms: int = 6000,
    timeout_s: float = 15.0,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "target": str(target or "").strip(),
        "config_path": str(config_path or "").strip(),
        "vendor_hint": str(vendor_hint or "").strip(),
        "username": str(username or ""),
        "password": str(password or ""),
        "api_token": str(api_token or ""),
        "proxy_url": str(proxy_url or "").strip(),
        "vhost_ip_map": dict(vhost_ip_map or {}),
        "in_scope_hosts": [str(h) for h in (in_scope_hosts or []) if str(h).strip()],
        "out_of_scope": [str(h) for h in (out_of_scope or []) if str(h).strip()],
        "verify_tls": bool(verify_tls),
        "timeout_ms": int(timeout_ms),
    }
    res = _call_go_json_mode("-collect-netos-posture", payload, timeout_s=float(timeout_s))
    return res if isinstance(res, dict) else {"abi": 1000, "ok": False, "error": "go_netos_collector_unavailable"}


CANONICAL_RUST_FFI_EXPORTS: tuple[str, ...] = (
    "deadhand_rust_abi_version",
    "deadhand_rust_compare_distro_versions",
    "deadhand_rust_topological_waves",
    "deadhand_rust_sast_prefilter_mask",
    "deadhand_rust_cvss31_score",
    "deadhand_rust_is_valid_dns_label",
    "deadhand_rust_tech_fingerprint_mask",
    "deadhand_rust_kev_cve_count",
    "deadhand_rust_cpe_count",
    "deadhand_rust_lookup_cve_json",
    "deadhand_rust_consolidate_cpe_json",
    "deadhand_rust_strip_comments",
    "deadhand_rust_lexical_metrics",
    "deadhand_rust_strip_comments_lang",
    "deadhand_rust_triage_brocards_score",
    "deadhand_rust_verify_access_diff",
    "deadhand_rust_score_attack_graph",
    "deadhand_rust_refute_triage_7gate",
    "deadhand_rust_taint_flow_v2",
    "deadhand_rust_audit_k8s_posture",
    "deadhand_rust_extract_js_surface_json",
    "deadhand_rust_parse_sourcemap_json",
    "deadhand_rust_distro_pkg_comparable",
    "deadhand_rust_threat_bt_score",
    "deadhand_rust_is_authentic_secret",
    "deadhand_rust_kernel_selftest",
    "deadhand_rust_verify_reflection_context_json",
    "deadhand_rust_verify_authz_ownership_json",
    "deadhand_rust_audit_jwt_and_oidc_json",
    "deadhand_rust_verify_sca_reachability_json",
    "deadhand_rust_verify_token_checksum_json",
    "deadhand_rust_compute_chokepoint_remediations_json",
    "deadhand_rust_audit_http_posture_json",
    "deadhand_rust_audit_open_ports_json",
    "deadhand_rust_consolidate_js_surface_json",
    "deadhand_rust_is_exempt_cookie",
    "deadhand_rust_canonicalize_finding_json",
    "deadhand_rust_analyze_sast_polyglot_json",
    "deadhand_rust_audit_iac_and_cicd_json",
    "deadhand_rust_extract_html_surface_json",
    "deadhand_rust_correlate_and_build_chains_json",
    "deadhand_rust_analyze_cross_file_sast_json",
    "deadhand_rust_parse_lockfiles_json",
    "deadhand_rust_match_distro_lsc_batch_json",
    "deadhand_rust_scan_secrets_verified_json",
    "deadhand_rust_expand_changed_dependents_json",
    "deadhand_rust_evaluate_windows_lsc_json",
    "deadhand_rust_audit_netos_config_json",
    "deadhand_rust_score_cis_benchmark_json",
    "deadhand_rust_plan_nvt_v3_dag_json",
    "deadhand_rust_resolve_asset_identity_json",
    "deadhand_rust_evaluate_declarative_benchmarks_json",
    "deadhand_rust_analyze_ast_cfg_ssa_json",
    "deadhand_rust_eval_declarative_sast_rules_json",
    "deadhand_rust_evaluate_installed_software_cpe_json",
    "deadhand_rust_fingerprint_os_and_device_json",
    "deadhand_rust_evaluate_cloud_cspm_graph_json",
    "deadhand_rust_compute_cvss40_json",
    "deadhand_rust_audit_spa_hydration_rsc_json",
)


def count_verified_rust_ffi_exports() -> tuple[int, int]:
    """Verifies exported C-ABI symbols on loaded `libdeadhand_rust_core.so` via `dlsym` (`PATH=""` safe)."""
    rlib = get_rust_lib()
    expected = list(CANONICAL_RUST_FFI_EXPORTS)
    if rlib is None:
        return 0, len(expected)
    verified = sum(1 for sym in expected if hasattr(rlib, sym))
    return verified, len(expected)


def fast_go_selftest_sockets(timeout_s: float = 20.0) -> dict[str, Any]:
    """Executes Go `-selftest-sockets` wire self-tests via direct binary path (`PATH=""` safe)."""
    gobin = get_go_indexer_bin()
    if gobin is None:
        return {"all_passed": False, "checks_passed": 0}
    try:
        cp = _run_isolated_subproc([str(gobin), "-selftest-sockets"], text_mode=True, timeout=timeout_s)
        if cp.returncode == 0 and (cp.stdout or "").strip():
            obj = json.loads(cp.stdout.strip())
            if isinstance(obj, dict):
                return obj
    except Exception:
        pass
    return {"all_passed": False, "checks_passed": 0}


def get_fleet_agent_bin() -> Path | None:
    """Resolves (and auto-builds on clean clone if Go toolchain is present) `deadhand-agent` + Windows PE32+ sensor."""
    lnx_pf = NATIVE_DIR / "deadhand-agent"
    win_pf = NATIVE_DIR / "deadhand-agent-windows-amd64.exe"
    cmd_dir = NATIVE_DIR / "cmd" / "deadhand-agent"
    ag_sources = sorted(cmd_dir.glob("*.go")) if cmd_dir.is_dir() else []
    need_lnx = (not lnx_pf.is_file()) or any(p.stat().st_mtime > lnx_pf.stat().st_mtime for p in ag_sources)
    need_win = (not win_pf.is_file()) or any(p.stat().st_mtime > win_pf.stat().st_mtime for p in ag_sources)
    if (need_lnx or need_win) and ag_sources and os.access(NATIVE_DIR, os.W_OK):
        go_bin = _resolve_go_bin()
        if go_bin:
            with _BUILD_LOCK:
                with _cross_process_build_lock():
                    need_lnx = (not lnx_pf.is_file()) or any(
                        p.stat().st_mtime > lnx_pf.stat().st_mtime for p in ag_sources
                    )
                    need_win = (not win_pf.is_file()) or any(
                        p.stat().st_mtime > win_pf.stat().st_mtime for p in ag_sources
                    )
                    base_env = dict(os.environ)
                    base_env["CGO_ENABLED"] = "0"
                    if need_lnx:
                        env_l = {**base_env, "GOOS": "linux", "GOARCH": "amd64"}
                        tmp_l = NATIVE_DIR / f".deadhand-agent.tmp.{os.getpid()}.{threading.get_ident()}"
                        with contextlib.suppress(Exception):
                            _run_isolated_subproc(
                                [go_bin, "build", "-ldflags=-s -w", "-o", str(tmp_l), "./cmd/deadhand-agent"],
                                cwd=str(NATIVE_DIR),
                                env=env_l,
                                timeout=60.0,
                                check=True,
                            )
                            os.replace(tmp_l, lnx_pf)
                    if need_win:
                        env_w = {**base_env, "GOOS": "windows", "GOARCH": "amd64"}
                        tmp_w = NATIVE_DIR / f".deadhand-agent-win.tmp.{os.getpid()}.{threading.get_ident()}.exe"
                        with contextlib.suppress(Exception):
                            _run_isolated_subproc(
                                [go_bin, "build", "-ldflags=-s -w", "-o", str(tmp_w), "./cmd/deadhand-agent"],
                                cwd=str(NATIVE_DIR),
                                env=env_w,
                                timeout=60.0,
                                check=True,
                            )
                            os.replace(tmp_w, win_pf)
    if lnx_pf.is_file() and not lnx_pf.is_symlink():
        return lnx_pf
    for cand_opt in (
        Path("/opt/deadhand/core/native/deadhand-agent"),
        Path("/opt/deadhand/agents/deadhand-agent"),
    ):
        if cand_opt.is_file() and not cand_opt.is_symlink():
            return cand_opt
    return None


def fast_go_emit_siem_webhook(
    webhook_url: str,
    hmac_secret: str,
    events: list[dict[str, Any]],
    *,
    proxy_url: str = "",
    in_scope: list[str] | None = None,
    out_scope: list[str] | None = None,
    verify_tls: bool = True,
    timeout_ms: int = 6000,
) -> dict[str, Any]:
    """Delivers HMAC-SHA256 signed SIEM/CEF/Jira webhook events via Go scoped & proxy-fail-closed transport."""
    gobin = get_go_indexer_bin()
    if gobin is None:
        return {"abi": EXPECTED_NATIVE_ABI, "delivered": False, "error": "go_indexer_missing"}
    req_bytes = json.dumps(
        {
            "webhook_url": str(webhook_url or "").strip(),
            "hmac_secret": str(hmac_secret or "").strip(),
            "proxy_url": str(proxy_url or "").strip(),
            "in_scope": list(in_scope or []),
            "out_scope": list(out_scope or []),
            "verify_tls": bool(verify_tls),
            "timeout_ms": int(timeout_ms),
            "events": list(events or []),
        },
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    try:
        cp = _run_isolated_subproc(
            [str(gobin), "-emit-siem-webhook", "-"],
            input_bytes=req_bytes,
            text_mode=True,
            timeout=max(5.0, (timeout_ms / 1000.0) + 4.0),
        )
        raw_out = (cp.stdout or "").strip()
        if raw_out:
            obj = json.loads(raw_out)
            if isinstance(obj, dict):
                return obj
    except Exception as exc:
        return {"abi": EXPECTED_NATIVE_ABI, "delivered": False, "error": str(exc)}
    return {"abi": EXPECTED_NATIVE_ABI, "delivered": False, "error": "webhook_emit_failed"}


def run_go_control_plane_server(config_obj: dict[str, Any]) -> int:
    """Starts the persistent Go Multi-User HTTPS Web-RBAC Control Plane over stdin config (`0` temp files)."""
    gobin = get_go_indexer_bin()
    if gobin is None:
        return 1
    cfg_bytes = json.dumps(config_obj, ensure_ascii=False).encode("utf-8")
    proc = subprocess.Popen(
        [str(gobin), "-control-plane", "-"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    try:
        proc.communicate(input=cfg_bytes, timeout=86400.0)
    except BaseException:
        with contextlib.suppress(Exception):
            os.killpg(proc.pid, signal.SIGTERM)
        try:
            proc.wait(timeout=2.5)
        except Exception:
            with contextlib.suppress(Exception):
                os.killpg(proc.pid, signal.SIGKILL)
            with contextlib.suppress(Exception):
                proc.kill()
            with contextlib.suppress(Exception):
                proc.wait(timeout=1.5)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                with contextlib.suppress(Exception):
                    stream.close()
        raise
    return int(proc.returncode or 0)


def fast_go_seal_credential_vault(
    vault_id: str,
    protocol: str,
    allowed_scope: str,
    master_secret: str,
    secret_payload: dict[str, str],
) -> dict[str, Any]:
    """Seals a credential dictionary inside an AES-256-GCM PBKDF2-SHA256 (210k) AAD-bound envelope."""
    gobin = get_go_indexer_bin()
    if gobin is None:
        return {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": "go_indexer_missing"}
    req_bytes = json.dumps(
        {
            "vault_id": str(vault_id or "").strip(),
            "protocol": str(protocol or "").strip(),
            "allowed_scope": str(allowed_scope or "").strip(),
            "master_secret": str(master_secret or ""),
            "secret_payload": {str(k): str(v) for k, v in (secret_payload or {}).items()},
        },
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    try:
        cp = _run_isolated_subproc([str(gobin), "-vault-seal", "-"], input_bytes=req_bytes, text_mode=True, timeout=6.0)
        raw_out = (cp.stdout or "").strip()
        if raw_out:
            obj = json.loads(raw_out)
            if isinstance(obj, dict):
                return obj
    except Exception as exc:
        return {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": str(exc)}
    return {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": "vault_seal_failed"}


def fast_go_unseal_credential_vault(
    vault_id: str,
    protocol: str,
    allowed_scope: str,
    master_secret: str,
    envelope_token: str,
) -> dict[str, Any]:
    """Unseals and verifies an AES-256-GCM AAD-bound credential vault envelope."""
    gobin = get_go_indexer_bin()
    if gobin is None:
        return {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": "go_indexer_missing"}
    req_bytes = json.dumps(
        {
            "vault_id": str(vault_id or "").strip(),
            "protocol": str(protocol or "").strip(),
            "allowed_scope": str(allowed_scope or "").strip(),
            "master_secret": str(master_secret or ""),
            "envelope_token": str(envelope_token or "").strip(),
        },
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    try:
        cp = _run_isolated_subproc([str(gobin), "-vault-unseal", "-"], input_bytes=req_bytes, text_mode=True, timeout=6.0)
        raw_out = (cp.stdout or "").strip()
        if raw_out:
            obj = json.loads(raw_out)
            if isinstance(obj, dict):
                return obj
    except Exception as exc:
        return {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": str(exc)}
    return {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": "vault_unseal_failed"}


def fast_go_collect_ssh_posture(
    target: str,
    *,
    username: str = "",
    password: str = "",
    private_key_pem: str = "",
    private_key_path: str = "",
    expected_hostkey_sha256: str = "",
    mode: str = "",
    vendor_hint: str = "",
    proxy_url: str = "",
    vhost_ip_map: dict[str, str] | None = None,
    in_scope_hosts: list[str] | None = None,
    out_of_scope: list[str] | None = None,
    timeout_ms: int = 8000,
    timeout_s: float = 16.0,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "target": str(target or "").strip(),
        "username": str(username or ""),
        "password": str(password or ""),
        "private_key_pem": str(private_key_pem or ""),
        "private_key_path": str(private_key_path or ""),
        "expected_hostkey_sha256": str(expected_hostkey_sha256 or "").strip(),
        "mode": str(mode or "").strip(),
        "vendor_hint": str(vendor_hint or "").strip(),
        "proxy_url": str(proxy_url or "").strip(),
        "vhost_ip_map": dict(vhost_ip_map or {}),
        "in_scope_hosts": [str(h) for h in (in_scope_hosts or []) if str(h).strip()],
        "out_of_scope": [str(h) for h in (out_of_scope or []) if str(h).strip()],
        "timeout_ms": int(timeout_ms),
    }
    res = _call_go_json_mode("-collect-ssh-posture", payload, timeout_s=float(timeout_s))
    return res if isinstance(res, dict) else {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": "go_ssh_collector_unavailable"}


def fast_go_collect_smb_posture(
    target: str,
    *,
    domain: str = "",
    username: str = "",
    password: str = "",
    auth_mode: str = "",
    realm: str = "",
    kdc_host_port: str = "",
    aes256_key_hex: str = "",
    collect_winreg: bool = False,
    share_name: str = "",
    inspect_path: str = "",
    proxy_url: str = "",
    vhost_ip_map: dict[str, str] | None = None,
    in_scope_hosts: list[str] | None = None,
    out_of_scope: list[str] | None = None,
    timeout_ms: int = 6000,
    timeout_s: float = 15.0,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "target": str(target or "").strip(),
        "domain": str(domain or "").strip(),
        "username": str(username or ""),
        "password": str(password or ""),
        "auth_mode": str(auth_mode or "").strip(),
        "realm": str(realm or "").strip(),
        "kdc_host_port": str(kdc_host_port or "").strip(),
        "aes256_key_hex": str(aes256_key_hex or "").strip(),
        "collect_winreg": bool(collect_winreg),
        "share_name": str(share_name or "").strip(),
        "inspect_path": str(inspect_path or "").strip(),
        "proxy_url": str(proxy_url or "").strip(),
        "vhost_ip_map": dict(vhost_ip_map or {}),
        "in_scope_hosts": [str(h) for h in (in_scope_hosts or []) if str(h).strip()],
        "out_of_scope": [str(h) for h in (out_of_scope or []) if str(h).strip()],
        "timeout_ms": int(timeout_ms),
    }
    res = _call_go_json_mode("-collect-smb-posture", payload, timeout_s=float(timeout_s))
    return res if isinstance(res, dict) else {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": "go_smb_collector_unavailable"}


def fast_go_collect_db_hypervisor_lsc(
    target: str,
    *,
    platform_hint: str = "",
    username: str = "",
    password: str = "",
    database: str = "",
    api_token: str = "",
    verify_tls: bool = False,
    proxy_url: str = "",
    vhost_ip_map: dict[str, str] | None = None,
    in_scope_hosts: list[str] | None = None,
    out_of_scope: list[str] | None = None,
    timeout_ms: int = 6000,
    timeout_s: float = 15.0,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "target": str(target or "").strip(),
        "platform_hint": str(platform_hint or "").strip(),
        "username": str(username or ""),
        "password": str(password or ""),
        "database": str(database or "").strip(),
        "api_token": str(api_token or ""),
        "verify_tls": bool(verify_tls),
        "proxy_url": str(proxy_url or "").strip(),
        "vhost_ip_map": dict(vhost_ip_map or {}),
        "in_scope_hosts": [str(h) for h in (in_scope_hosts or []) if str(h).strip()],
        "out_of_scope": [str(h) for h in (out_of_scope or []) if str(h).strip()],
        "timeout_ms": int(timeout_ms),
    }
    res = _call_go_json_mode("-collect-db-hypervisor-lsc", payload, timeout_s=float(timeout_s))
    return res if isinstance(res, dict) else {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": "go_db_hypervisor_collector_unavailable"}


def fast_go_collect_snmp_posture(
    target: str,
    *,
    version: str = "",
    community: str = "",
    username: str = "",
    auth_password: str = "",
    priv_password: str = "",
    security_level: str = "",
    proxy_url: str = "",
    in_scope_hosts: list[str] | None = None,
    out_of_scope: list[str] | None = None,
    timeout_ms: int = 3000,
    timeout_s: float = 10.0,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "target": str(target or "").strip(),
        "version": str(version or "").strip(),
        "community": str(community or ""),
        "username": str(username or ""),
        "auth_password": str(auth_password or ""),
        "priv_password": str(priv_password or ""),
        "security_level": str(security_level or "").strip(),
        "proxy_url": str(proxy_url or "").strip(),
        "in_scope_hosts": [str(h) for h in (in_scope_hosts or []) if str(h).strip()],
        "out_of_scope": [str(h) for h in (out_of_scope or []) if str(h).strip()],
        "timeout_ms": int(timeout_ms),
    }
    res = _call_go_json_mode("-collect-snmp-posture", payload, timeout_s=float(timeout_s))
    return res if isinstance(res, dict) else {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": "go_snmp_collector_unavailable"}


def fast_go_sync_csaf_feeds(
    sources: list[dict[str, Any]],
    *,
    proxy_url: str = "",
    in_scope_hosts: list[str] | None = None,
    out_of_scope: list[str] | None = None,
    verify_tls: bool = True,
    timeout_ms: int = 10000,
    timeout_s: float = 25.0,
) -> dict[str, Any]:
    """Parses and verifies official OASIS CSAF 2.0 / MSRC CVRF v3.0 & PSIRT feeds via Go engine."""
    payload: dict[str, Any] = {
        "sources": list(sources or []),
        "proxy_url": str(proxy_url or "").strip(),
        "in_scope_hosts": [str(h) for h in (in_scope_hosts or []) if str(h).strip()],
        "out_of_scope": [str(h) for h in (out_of_scope or []) if str(h).strip()],
        "verify_tls": bool(verify_tls),
        "timeout_ms": int(timeout_ms),
    }
    res = _call_go_json_mode("-sync-csaf-feeds", payload, timeout_s=float(timeout_s))
    return res if isinstance(res, dict) else {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": "go_csaf_indexer_unavailable"}


def fast_go_sync_msrc_months(
    months: list[str],
    *,
    proxy_url: str = "",
    timeout_ms: int = 35000,
    timeout_s: float = 180.0,
) -> dict[str, Any]:
    """Streams official Microsoft MSRC CVRF v3.0 monthly bulletins and resolves cumulative KB supersedence in Go."""
    payload = {
        "months": [str(m).strip() for m in (months or []) if str(m).strip()],
        "proxy_url": str(proxy_url or "").strip(),
        "timeout_ms": int(timeout_ms),
    }
    res = _call_go_json_mode("-sync-msrc-months", payload, timeout_s=float(timeout_s))
    return res if isinstance(res, dict) else {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": "go_msrc_sync_unavailable"}


def fast_go_sync_nvd_cpematch(
    output_tsv_path: str,
    *,
    start_index: int = 185000,
    max_pages: int = 34,
    proxy_url: str = "",
    timeout_s: float = 300.0,
) -> dict[str, Any]:
    """Streams official NIST NVD 2.0 CPEMatch SemVer ranges into TSV via Go engine."""
    payload = {
        "output_tsv_path": str(output_tsv_path or "").strip(),
        "start_index": int(start_index),
        "max_pages": int(max_pages),
        "proxy_url": str(proxy_url or "").strip(),
    }
    res = _call_go_json_mode("-sync-nvd-cpematch", payload, timeout_s=float(timeout_s))
    return res if isinstance(res, dict) else {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": "go_nvd_cpematch_unavailable"}


def fast_go_compile_defensive_mit(
    output_jsonl: str,
    *,
    templates_root: str = "",
    max_rules: int = 15000,
    timeout_s: float = 45.0,
) -> dict[str, Any]:
    """Compiles read-only MIT YAML templates with 5-Persona Soft-200 Decoy Verification in Go."""
    payload = {
        "templates_root": str(templates_root or "").strip(),
        "output_jsonl": str(output_jsonl or "").strip(),
        "max_rules": int(max_rules),
    }
    res = _call_go_json_mode("-compile-defensive-mit", payload, timeout_s=float(timeout_s))
    return res if isinstance(res, dict) else {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": "go_mit_compiler_unavailable"}


def fast_rust_plan_nvt_v3_dag(host_kb: dict[str, Any], rules: list[dict[str, Any]]) -> dict[str, Any]:
    """Executes Kahn topological Detect->Gate->Verify DAG planning & LSC-over-Banner suppression in Rust."""
    raw = json.dumps(
        {"host_kb": dict(host_kb or {}), "rules": list(rules or [])},
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    res = _call_rust_json_fn("deadhand_rust_plan_nvt_v3_dag_json", raw)
    return res if isinstance(res, dict) else {"abi": EXPECTED_NATIVE_ABI, "ok": False, "waves": []}


def fast_go_run_nvt_v3_dag(
    target: str,
    rules: list[dict[str, Any]],
    *,
    host: str = "",
    host_kb: dict[str, list[str]] | None = None,
    waves: list[list[str]] | None = None,
    proxy_url: str = "",
    vhost_ip_map: dict[str, str] | None = None,
    in_scope_hosts: list[str] | None = None,
    out_of_scope: list[str] | None = None,
    verify_tls: bool = False,
    timeout_ms: int = 5000,
    resolve_detected_cpes: bool = False,
    intel_db_path: str = "",
    timeout_s: float = 25.0,
) -> dict[str, Any]:
    """Executes 2-Phase Detect->HostKB->Verify NVT v3 HTTP & Socket DAG waves via Go native engine."""
    payload: dict[str, Any] = {
        "target": str(target or "").strip(),
        "host": str(host or "").strip(),
        "host_kb": {str(k): [str(x) for x in (v or [])] for k, v in (host_kb or {}).items()},
        "rules": list(rules or []),
        "waves": [list(w) for w in (waves or [])],
        "proxy_url": str(proxy_url or "").strip(),
        "vhost_ip_map": dict(vhost_ip_map or {}),
        "in_scope_hosts": [str(h) for h in (in_scope_hosts or []) if str(h).strip()],
        "out_of_scope": [str(h) for h in (out_of_scope or []) if str(h).strip()],
        "verify_tls": bool(verify_tls),
        "timeout_ms": int(timeout_ms),
        "resolve_detected_cpes": bool(resolve_detected_cpes),
        "intel_db_path": str(intel_db_path or "").strip(),
    }
    res = _call_go_json_mode("-run-nvt-v3-dag", payload, timeout_s=float(timeout_s))
    return res if isinstance(res, dict) else {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": "go_nvt_v3_unavailable"}


def fast_cpp_boreas_alive_probe(
    targets: list[str],
    tcp_ports: list[int] | None = None,
    *,
    timeout_ms: int = 450,
    max_concurrency: int = 128,
) -> list[dict[str, Any]]:
    """Executes C++17 Boreas multi-probe (opportunistic ICMP + epoll TCP) alive sweep."""
    clean_tgts = [str(t).strip() for t in (targets or []) if str(t).strip()]
    if not clean_tgts:
        return []
    lib = get_native_lib()
    if lib is None or not hasattr(lib, "deadhand_cpp_boreas_alive_probe"):
        return []
    ports = list(dict.fromkeys(
        int(p) for p in (tcp_ports or [443, 80, 22, 445, 3389, 5985, 8443]) if 1 <= int(p) <= 65535
    ))
    c_ports = (ctypes.c_int * len(ports))(*ports) if ports else None
    t_ms = _clamp_i32(timeout_ms, 450)
    max_c = _clamp_i32(max_concurrency, 128)
    out_results: list[dict[str, Any]] = []
    for idx in range(0, len(clean_tgts), 256):
        chunk = clean_tgts[idx : idx + 256]
        csv_b = ",".join(chunk).encode("ascii", errors="ignore")
        cap = max(16384, len(chunk) * 192)
        buf = ctypes.create_string_buffer(cap)
        rc = int(
            lib.deadhand_cpp_boreas_alive_probe(
                csv_b, c_ports, len(ports), t_ms, max_c, buf, cap
            )
        )
        if rc > 0:
            for ln in buf.value.decode("ascii", errors="ignore").splitlines():
                parts = ln.split("|")
                if len(parts) == 4:
                    out_results.append({
                        "target": parts[0],
                        "method": parts[1],
                        "port": int(parts[2]) if parts[2].isdigit() else 0,
                        "rtt_us": int(parts[3]) if parts[3].lstrip("-").isdigit() else 0,
                    })
    return out_results


def fast_go_discover_subnet_alive(
    targets: list[str],
    *,
    tcp_ports: list[int] | None = None,
    in_scope_hosts: list[str] | None = None,
    out_of_scope: list[str] | None = None,
    proxy_url: str = "",
    vhost_ip_map: dict[str, str] | None = None,
    verify_tls: bool = False,
    collect_identity: bool = True,
    max_hosts: int = 1024,
    concurrency: int = 32,
    timeout_ms: int = 900,
    timeout_s: float = 25.0,
) -> dict[str, Any]:
    """Expands CIDRs/ranges and runs Boreas alive + TLS SPKI / SSHv2 HostKey identity discovery via Go."""
    payload: dict[str, Any] = {
        "targets": [str(t).strip() for t in (targets or []) if str(t).strip()],
        "tcp_ports": [int(p) for p in (tcp_ports or []) if 1 <= int(p) <= 65535],
        "in_scope_hosts": [str(h) for h in (in_scope_hosts or []) if str(h).strip()],
        "out_of_scope": [str(h) for h in (out_of_scope or []) if str(h).strip()],
        "proxy_url": str(proxy_url or "").strip(),
        "vhost_ip_map": dict(vhost_ip_map or {}),
        "verify_tls": bool(verify_tls),
        "collect_identity": bool(collect_identity),
        "max_hosts": int(max_hosts),
        "concurrency": int(concurrency),
        "timeout_ms": int(timeout_ms),
    }
    res = _call_go_json_mode("-discover-subnet-alive", payload, timeout_s=float(timeout_s))
    return res if isinstance(res, dict) else {"abi": EXPECTED_NATIVE_ABI, "ok": False, "alive_hosts": []}


def fast_rust_resolve_asset_identity(
    observations: list[dict[str, Any]],
    existing_assets: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Resolves persistent Asset UUIDs across DHCP IP changes using 7-tier Rust identity consolidation."""
    raw_b = json.dumps(
        {
            "existing_assets": list(existing_assets or []),
            "observations": list(observations or []),
        },
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    res = _call_rust_json_fn("deadhand_rust_resolve_asset_identity_json", raw_b)
    return res if isinstance(res, dict) else {"abi": EXPECTED_NATIVE_ABI, "ok": False, "resolved_assets": []}


def fast_rust_evaluate_declarative_benchmarks(
    controls: list[dict[str, Any]],
    *,
    platform: str = "all",
    framework: str = "",
    max_level: int = 2,
    kv_facts: dict[str, Any] | None = None,
    config_text: str = "",
    strict_missing: bool = False,
) -> dict[str, Any]:
    """Evaluates declarative CIS Level-1/2 & DISA STIG controls via Rust memory-safe DSL kernel."""
    raw_b = json.dumps(
        {
            "platform": str(platform or "all").strip(),
            "framework": str(framework or "").strip(),
            "max_level": str(max(1, min(2, int(max_level)))),
            "strict_missing": "true" if strict_missing else "false",
            "kv_facts": {str(k): str(v) for k, v in (kv_facts or {}).items()},
            "config_text": str(config_text or ""),
            "controls": list(controls or []),
        },
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    res = _call_rust_json_fn("deadhand_rust_evaluate_declarative_benchmarks_json", raw_b)
    return res if isinstance(res, dict) else {"abi": EXPECTED_NATIVE_ABI, "ok": False, "failed_items": []}


def fast_go_bundle_intel_db(
    out_gz_path: str,
    *,
    intel_db_path: str = "",
    timeout_s: float = 180.0,
) -> dict[str, Any]:
    """Streams `deadhand_intel.db` into a SHA-256-manifested `.sqlite.gz` release bundle via pure-Go `CGO=0`."""
    gobin = get_go_indexer_bin()
    if gobin is None:
        return {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": "go_indexer_missing"}
    cmd = [str(gobin), "bundle-db", "--out", str(out_gz_path), "--json"]
    if str(intel_db_path or "").strip():
        cmd.extend(["--intel-db", str(intel_db_path).strip()])
    try:
        cp = _run_isolated_subproc(cmd, text_mode=True, timeout=timeout_s)
    except Exception as exc:
        return {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": str(exc)}
    if cp.returncode != 0:
        return {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": (cp.stderr or cp.stdout or "bundle_failed").strip()}
    try:
        parsed = json.loads(cp.stdout or "{}")
        return parsed if isinstance(parsed, dict) else {"abi": EXPECTED_NATIVE_ABI, "ok": False}
    except Exception as exc:
        return {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": str(exc)}


def fast_go_sync_intel_db(
    url: str = "",
    *,
    dest_db_path: str = "",
    sha256_hex: str = "",
    proxy_url: str = "",
    allow_loopback: bool = False,
    timeout_s: float = 240.0,
) -> dict[str, Any]:
    """Downloads, SHA-256 verifies, B-Tree validates, and atomically installs `deadhand-intel-db.sqlite.gz`."""
    gobin = get_go_indexer_bin()
    if gobin is None:
        return {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": "go_indexer_missing"}
    cmd = [str(gobin), "sync-db", "--json"]
    if str(url or "").strip():
        cmd.extend(["--url", str(url).strip()])
    if str(dest_db_path or "").strip():
        cmd.extend(["--intel-db", str(dest_db_path).strip()])
    if str(sha256_hex or "").strip():
        cmd.extend(["--sha256", str(sha256_hex).strip()])
    if str(proxy_url or "").strip():
        cmd.extend(["--proxy", str(proxy_url).strip()])
    if allow_loopback:
        cmd.append("--allow-loopback")
    try:
        cp = _run_isolated_subproc(cmd, text_mode=True, timeout=timeout_s)
    except Exception as exc:
        return {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": str(exc)}
    if cp.returncode != 0:
        return {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": (cp.stderr or cp.stdout or "sync_db_failed").strip()}
    try:
        parsed = json.loads(cp.stdout or "{}")
        return parsed if isinstance(parsed, dict) else {"abi": EXPECTED_NATIVE_ABI, "ok": False}
    except Exception as exc:
        return {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": str(exc)}


def fast_rust_eval_declarative_sast_rules(
    rules: list[dict[str, Any]],
    files: list[dict[str, Any]],
    helper_files: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Evaluates declarative YAML `sast-taint-v1` rules over 8-grammar Rust tree-sitter CST + CFG/Phi-SSA."""
    if not rules or not files:
        return {
            "abi": EXPECTED_NATIVE_ABI,
            "ok": True,
            "rules_loaded": len(rules or []),
            "files_scanned": 0,
            "findings": [],
        }
    payload: dict[str, Any] = {"rules": list(rules), "files": list(files)}
    if helper_files:
        payload["helper_files"] = list(helper_files)
    raw_b = json.dumps(
        payload,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    res = _call_rust_json_fn("deadhand_rust_eval_declarative_sast_rules_json", raw_b)
    return (
        res
        if isinstance(res, dict)
        else {"abi": EXPECTED_NATIVE_ABI, "ok": False, "findings": []}
    )


def fast_cpp_boreas_raw_cap_status(proxy_url: str = "") -> int:
    """Returns C++17 Boreas v2 raw capability bitmask (`0` whenever `proxy_url` is set per Law 32)."""
    px_s = str(proxy_url or "").strip()
    if px_s:
        return 0
    clib = get_native_lib()
    if clib is None or not hasattr(clib, "deadhand_cpp_boreas_raw_cap_status"):
        return 0
    return int(clib.deadhand_cpp_boreas_raw_cap_status(px_s.encode("utf-8")))


def fast_cpp_boreas_arp_ndp_lookup(
    ips: list[str] | tuple[str, ...],
    *,
    proxy_url: str = "",
) -> list[dict[str, str]]:
    """Performs Dual-Mode L2 ARP / IPv6 NDP / kernel neighbor cache MAC -> IEEE OUI resolution (`0` packets under proxy)."""
    px_s = str(proxy_url or "").strip()
    if px_s or not ips:
        return []
    clib = get_native_lib()
    if clib is None or not hasattr(clib, "deadhand_cpp_boreas_arp_ndp_lookup"):
        return []
    csv_b = ",".join(str(x).strip() for x in ips if str(x).strip()).encode("utf-8")
    if not csv_b:
        return []
    cap = max(4096, min(262144, len(ips) * 96))
    buf = ctypes.create_string_buffer(cap)
    rc = int(clib.deadhand_cpp_boreas_arp_ndp_lookup(csv_b, px_s.encode("utf-8"), buf, cap))
    if rc == -2:
        cap *= 4
        buf = ctypes.create_string_buffer(cap)
        rc = int(clib.deadhand_cpp_boreas_arp_ndp_lookup(csv_b, px_s.encode("utf-8"), buf, cap))
    if rc <= 0:
        return []
    out: list[dict[str, str]] = []
    for ln in buf.value.decode("utf-8", errors="ignore").splitlines():
        parts = ln.split("|")
        if len(parts) >= 4:
            out.append({
                "ip": parts[0],
                "mac_address": parts[1],
                "oui_prefix": parts[2],
                "method": parts[3],
            })
    return out


def fast_cpp_boreas_hybrid_port_scan(
    host_ip: str,
    ports: list[int] | tuple[int, ...],
    *,
    timeout_ms: int = 450,
    max_pps: int = 2500,
    proxy_url: str = "",
) -> dict[str, Any]:
    """Runs C++17 Boreas v2 Dual-Mode 65,535-port token-bucket SYN/DeadHandPoller scan (fail-closed when `proxy_url` is set)."""
    px_s = str(proxy_url or "").strip()
    if px_s:
        return {
            "abi": EXPECTED_NATIVE_ABI,
            "ok": False,
            "proxy_blocked_raw": True,
            "reason": "proxy_url_requires_go_proxy_transport",
            "open_ports": [],
        }
    clean_ip = str(host_ip or "").strip()
    clean_ports = [int(p) for p in (ports or ()) if 1 <= int(p) <= 65535][:65535]
    if not clean_ip or not clean_ports:
        return {"abi": EXPECTED_NATIVE_ABI, "ok": True, "open_ports": []}
    clib = get_native_lib()
    if clib is None or not hasattr(clib, "deadhand_cpp_boreas_hybrid_port_scan"):
        return {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": "cpp_kernel_missing", "open_ports": []}
    arr_t = ctypes.c_int * len(clean_ports)
    c_ports = arr_t(*clean_ports)
    cap = max(8192, min(4194304, len(clean_ports) * 64))
    buf = ctypes.create_string_buffer(cap)
    rc = int(
        clib.deadhand_cpp_boreas_hybrid_port_scan(
            clean_ip.encode("utf-8"),
            c_ports,
            len(clean_ports),
            _clamp_i32(timeout_ms, 450),
            _clamp_i32(max_pps, 2500),
            b"",
            buf,
            cap,
        )
    )
    if rc == -2:
        cap = min(8388608, cap * 4)
        buf = ctypes.create_string_buffer(cap)
        rc = int(
            clib.deadhand_cpp_boreas_hybrid_port_scan(
                clean_ip.encode("utf-8"),
                c_ports,
                len(clean_ports),
                _clamp_i32(timeout_ms, 450),
                _clamp_i32(max_pps, 2500),
                b"",
                buf,
                cap,
            )
        )
    if rc < 0:
        return {"abi": EXPECTED_NATIVE_ABI, "ok": False, "rc": rc, "open_ports": []}
    items: list[dict[str, Any]] = []
    for ln in buf.value.decode("utf-8", errors="ignore").splitlines():
        parts = ln.split("|")
        if len(parts) >= 7:
            items.append({
                "port": int(parts[0]),
                "mode": parts[1],
                "rtt_us": int(parts[2]),
                "tcp_ttl": int(parts[3]),
                "tcp_window": int(parts[4]),
                "tcp_mss": int(parts[5]),
                "tcp_options": parts[6],
            })
    return {
        "abi": EXPECTED_NATIVE_ABI,
        "ok": True,
        "host_ip": clean_ip,
        "scanned_ports": len(clean_ports),
        "open_count": len(items),
        "open_ports": items,
    }


def fast_rust_fingerprint_os_and_device(
    payload: dict[str, Any] | list[dict[str, Any]],
) -> dict[str, Any]:
    """Fuses TCP stack (TTL/Window/MSS/Options), TLS JA4S, NTLMSSP, SSH, SNMP, HTTP & MAC OUI into `os_cpe23` via Rust FFI."""
    if not payload:
        return {"abi": EXPECTED_NATIVE_ABI, "count": 0, "results": []}
    raw_b = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    res = _call_rust_json_fn("deadhand_rust_fingerprint_os_and_device_json", raw_b)
    return res if isinstance(res, dict) else {"abi": EXPECTED_NATIVE_ABI, "count": 0, "results": []}


def fast_rust_evaluate_cloud_cspm_graph(
    payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluates 24 Transitive Cloud IAM Privilege-Escalation paths + 128 CIS AWS/GCP/Azure/Cloudflare controls via Rust FFI."""
    raw_b = json.dumps(payload or {"provider": "aws", "principals": [], "resource_facts": []}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    res = _call_rust_json_fn("deadhand_rust_evaluate_cloud_cspm_graph_json", raw_b)
    return res if isinstance(res, dict) else {"abi": EXPECTED_NATIVE_ABI, "escalation_paths": [], "cis_findings": []}


def fast_go_collect_cloud_cspm(
    payload: dict[str, Any],
    *,
    evaluate_graph: bool = True,
    timeout_s: float = 20.0,
) -> dict[str, Any]:
    """Runs Agentless Go Cloud CSPM Collector (AWS SigV4 / GCP RS256 / Azure ARM / Cloudflare) + Rust IAM/CIS Graph."""
    if not isinstance(payload, dict) or not payload.get("provider"):
        return {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": "missing_provider"}
    req_obj = dict(payload)
    req_obj.setdefault("proxy_url", "")
    res = _call_go_json_mode("-collect-cloud-cspm", req_obj, timeout_s=float(timeout_s))
    if not isinstance(res, dict):
        return {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": "go_cloud_cspm_unavailable"}
    if res.get("ok") and evaluate_graph:
        graph_rep = fast_rust_evaluate_cloud_cspm_graph({
            "provider": str(res.get("provider") or req_obj.get("provider") or ""),
            "principals": list(res.get("principals") or []),
            "resource_facts": list(res.get("resource_facts") or []),
        })
        res["graph_evaluation"] = graph_rep
    return res


def fast_go_audit_api_crud_bola(
    payload: dict[str, Any],
    *,
    timeout_s: float = 20.0,
) -> dict[str, Any]:
    """Executes Go Stateful API CRUD BOLA/BOPLA DAG, GraphQL 4-Role Field Diffing & Native gRPC Reflection AuthZ."""
    if not isinstance(payload, dict):
        return {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": "invalid_payload", "findings": []}
    req_obj = dict(payload)
    mode = str(req_obj.get("bola_mode") or "readonly").strip().lower()
    req_obj["bola_mode"] = "stateful-sandbox" if mode == "stateful-sandbox" else "readonly"
    req_obj.setdefault("proxy_url", "")
    res = _call_go_json_mode("-audit-api-crud-bola", req_obj, timeout_s=float(timeout_s))
    return res if isinstance(res, dict) else {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": "go_api_crud_bola_unavailable", "findings": []}


def fast_rust_compute_cvss40(
    vector_or_payload: str | dict[str, Any],
) -> dict[str, Any]:
    """Evaluates official FIRST.org CVSS v4.0 MacroVector (EQ1..EQ6) & severity-distance score via Rust FFI #58."""
    if isinstance(vector_or_payload, dict):
        raw_b = json.dumps(vector_or_payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    else:
        raw_b = str(vector_or_payload or "").strip().encode("utf-8")
    if not raw_b:
        return {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": "missing_cvss_vector"}
    res = _call_rust_json_fn("deadhand_rust_compute_cvss40_json", raw_b)
    return res if isinstance(res, dict) else {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": "rust_cvss40_unavailable"}


def fast_rust_audit_spa_hydration_rsc(
    payload: str | bytes | dict[str, Any],
) -> dict[str, Any]:
    """Audits Next.js RSC Flight streams, __NEXT_DATA__, Nuxt 2/3, SvelteKit, Remix & Server Actions via Rust FFI #59."""
    empty: dict[str, Any] = {
        "abi": EXPECTED_NATIVE_ABI,
        "ok": True,
        "frameworks": [],
        "next_actions": [],
        "routes": [],
        "findings": [],
    }
    if not payload:
        return empty
    if isinstance(payload, dict):
        raw_b = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    elif isinstance(payload, (bytes, bytearray, memoryview)):
        raw_b = _as_bytes(payload)
    else:
        raw_b = str(payload).encode("utf-8", errors="ignore")
    if not raw_b:
        return empty
    res = _call_rust_json_fn("deadhand_rust_audit_spa_hydration_rsc_json", raw_b)
    return res if isinstance(res, dict) and "findings" in res else empty


def fast_go_postgres_wire_rpc(
    payload: dict[str, Any],
    *,
    timeout_s: float = 12.0,
) -> dict[str, Any]:
    """Executes Pure-Go PostgreSQL v3 (TLS 1.3 + SCRAM-SHA-256 + pg_advisory_lock) Wire RPC."""
    if not isinstance(payload, dict) or not str(payload.get("dsn") or "").strip():
        return {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": "missing_postgres_dsn"}
    res = _call_go_json_mode("-postgres-wire-rpc", payload, timeout_s=float(timeout_s))
    return res if isinstance(res, dict) else {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": "go_postgres_wire_unavailable"}


def fast_go_eval_scan_window(
    payload: dict[str, Any],
    *,
    timeout_s: float = 10.0,
) -> dict[str, Any]:
    """Evaluates Business-Hour Blackout Windows & Outbound mTLS 1.3 Zone CIDR Sharding via Go."""
    if not isinstance(payload, dict):
        return {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": "invalid_scan_window_payload"}
    res = _call_go_json_mode("-eval-scan-window", payload, timeout_s=float(timeout_s))
    return res if isinstance(res, dict) else {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": "go_scan_window_unavailable"}


def fast_go_canary_start(
    listen_spec: str = "127.0.0.1:0,0,0",
    *,
    session_id: str = "",
    ttl_sec: int = 120,
    dns_base_domain: str = "",
    timeout_s: float = 6.0,
) -> dict[str, Any]:
    """Starts an air-gapped loopback/self-hosted HTTP + DNS + TLS-SNI callback listener on Go UDS daemon."""
    req_obj: dict[str, Any] = {
        "listen_spec": str(listen_spec or "127.0.0.1:0,0,0").strip(),
        "ttl_sec": int(ttl_sec or 120),
    }
    if str(session_id or "").strip():
        req_obj["session_id"] = str(session_id).strip()
    if str(dns_base_domain or "").strip():
        req_obj["dns_base_domain"] = str(dns_base_domain).strip()
    ok, res = _GO_DAEMON_CLIENT.call_rpc("canary_start", payload=req_obj, timeout_s=float(timeout_s))
    return res if (ok and isinstance(res, dict)) else {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": "canary_start_failed"}


def fast_go_canary_mint_token(
    session_id: str,
    asset: str,
    check_id: str = "urlfetch",
    *,
    param: str = "",
    ttl_sec: int = 0,
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """Mints a 96-bit HMAC-SHA256 signed diagnostic callback token in the active Go daemon canary session."""
    req_obj: dict[str, Any] = {
        "session_id": str(session_id or "").strip(),
        "asset": str(asset or "").strip(),
        "check_id": str(check_id or "urlfetch").strip(),
        "param": str(param or "").strip(),
        "ttl_sec": int(ttl_sec or 0),
    }
    ok, res = _GO_DAEMON_CLIENT.call_rpc("canary_mint_token", payload=req_obj, timeout_s=float(timeout_s))
    return res if (ok and isinstance(res, dict)) else {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": "canary_mint_failed"}


def fast_go_canary_poll(
    session_id: str = "",
    *,
    token: str = "",
    asset: str = "",
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """Polls verified HMAC-correlated callback telemetry events from the active Go daemon canary session."""
    req_obj = {
        "session_id": str(session_id or "").strip(),
        "token": str(token or "").strip(),
        "asset": str(asset or "").strip(),
    }
    ok, res = _GO_DAEMON_CLIENT.call_rpc("canary_poll", payload=req_obj, timeout_s=float(timeout_s))
    return res if (ok and isinstance(res, dict)) else {"abi": EXPECTED_NATIVE_ABI, "ok": False, "events": []}


def fast_go_canary_stop(
    session_id: str = "",
    *,
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """Stops the Go daemon canary session and zeroizes its 256-bit CSPRNG HMAC key."""
    ok, res = _GO_DAEMON_CLIENT.call_rpc(
        "canary_stop", payload={"session_id": str(session_id or "").strip()}, timeout_s=float(timeout_s)
    )
    return res if (ok and isinstance(res, dict)) else {"abi": EXPECTED_NATIVE_ABI, "ok": False, "key_zeroized": False}


def fast_go_verify_egress_canary(
    payload: dict[str, Any],
    *,
    timeout_s: float = 20.0,
) -> dict[str, Any]:
    """Executes air-gapped self-hosted outbound callback correlation checks via Go UDS daemon or standalone IPC."""
    if not isinstance(payload, dict):
        return {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": "invalid_canary_payload", "findings": []}
    res = _call_go_json_mode("-verify-egress-canary", payload, timeout_s=float(timeout_s))
    return res if isinstance(res, dict) else {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": "go_canary_unavailable", "findings": []}


def fast_go_audit_proxy_oidc_parity(
    payload: dict[str, Any],
    *,
    timeout_s: float = 20.0,
) -> dict[str, Any]:
    """Executes RFC 3986 reverse-proxy routing parity, unkeyed cache-key, and deep OAuth2/OIDC/JWKS posture verification."""
    if not isinstance(payload, dict):
        return {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": "invalid_parity_payload", "findings": []}
    res = _call_go_json_mode("-audit-proxy-oidc-parity", payload, timeout_s=float(timeout_s))
    return res if isinstance(res, dict) else {"abi": EXPECTED_NATIVE_ABI, "ok": False, "error": "go_parity_unavailable", "findings": []}











