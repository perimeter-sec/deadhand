#!/usr/bin/env bash
set -euo pipefail

resolve_script_dir() {
    local src="${BASH_SOURCE[0]}"
    local dir
    while [[ -L "${src}" ]]; do
        dir="$(cd -P "$(dirname "${src}")" && pwd)"
        src="$(readlink "${src}")"
        [[ "${src}" != /* ]] && src="${dir}/${src}"
    done
    cd -P "$(dirname "${src}")" && pwd
}

SCRIPT_DIR="$(resolve_script_dir)"

if [[ -n "${SNAP:-}" || "${GIO_MODULE_DIR:-}" == *"/snap/"* || "${GTK_PATH:-}" == *"/snap/"* || "${GSETTINGS_SCHEMA_DIR:-}" == *"/snap/"* || "${XDG_DATA_DIRS:-}" == *"/snap/"* ]]; then
    unset GSETTINGS_SCHEMA_DIR GTK_PATH GIO_MODULE_DIR LD_LIBRARY_PATH GTK_EXE_PREFIX GTK_DATA_PREFIX
    export XDG_DATA_DIRS="/usr/local/share:/usr/share:/var/lib/snapd/desktop"
fi

export WEBKIT_DISABLE_DMABUF_RENDERER=1
export WEBKIT_DISABLE_COMPOSITING_MODE=1

ulimit -n 65536 2>/dev/null || true

GO_CORE_BIN="${SCRIPT_DIR}/core/native/deadhand-intel-indexer"
if [[ $# -gt 0 ]]; then
    case "$1" in
        oci|scan|bola|doctor|version|sync-db|bundle-db|ad-audit|snmp-lsc|passive|diff|import-rules)
            if [[ -x "${GO_CORE_BIN}" ]]; then
                exec "${GO_CORE_BIN}" "$@"
            fi
            ;;
        audit|projects|list-projects|benchmark|intel-status)
            if command -v python3 >/dev/null 2>&1 && [[ -f "${SCRIPT_DIR}/deadhand_cli.py" ]]; then
                exec python3 "${SCRIPT_DIR}/deadhand_cli.py" "$@"
            elif [[ -x "${GO_CORE_BIN}" ]]; then
                exec "${GO_CORE_BIN}" "$@"
            fi
            ;;
        ui)
            shift
            if command -v python3 >/dev/null 2>&1 && [[ -f "${SCRIPT_DIR}/deadhand_cli.py" ]]; then
                exec python3 "${SCRIPT_DIR}/deadhand_cli.py" --ui "$@"
            fi
            ;;
    esac
fi
if ! command -v python3 >/dev/null 2>&1 && [[ -x "${GO_CORE_BIN}" ]]; then
    if [[ "${1:-}" == "--doctor" ]]; then
        shift
        exec "${GO_CORE_BIN}" doctor "$@"
    fi
    exec "${GO_CORE_BIN}" "$@"
fi

if [[ $# -gt 0 && "$1" == -* && "$1" != "--ui" && "$1" != "--browser" && "$1" != "--browser-ui" ]]; then
    exec python3 "${SCRIPT_DIR}/deadhand_cli.py" "$@"
fi
cd "${SCRIPT_DIR}"
exec python3 "${SCRIPT_DIR}/deadhand_studio.py" "$@"
