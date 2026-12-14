#!/usr/bin/env bash
set -euo pipefail

resolve_script_dir() {
    local src="${BASH_SOURCE[0]}"
    if command -v python3 >/dev/null 2>&1; then
        python3 -c 'import os, sys; print(os.path.dirname(os.path.realpath(sys.argv[1])))' "${src}"
    else
        local dir
        dir="$(cd "$(dirname "${src}")" && pwd)"
        printf '%s\n' "${dir}"
    fi
}

SCRIPT_DIR="$(resolve_script_dir)"

if [[ -n "${SNAP:-}" || "${GIO_MODULE_DIR:-}" == *"/snap/"* || "${GTK_PATH:-}" == *"/snap/"* || "${GSETTINGS_SCHEMA_DIR:-}" == *"/snap/"* || "${XDG_DATA_DIRS:-}" == *"/snap/"* ]]; then
    unset GSETTINGS_SCHEMA_DIR GTK_PATH GIO_MODULE_DIR LD_LIBRARY_PATH GTK_EXE_PREFIX GTK_DATA_PREFIX
    export XDG_DATA_DIRS="/usr/local/share:/usr/share:/var/lib/snapd/desktop"
fi

export WEBKIT_DISABLE_DMABUF_RENDERER=1
export WEBKIT_DISABLE_COMPOSITING_MODE=1

ulimit -n 65536 2>/dev/null || true

if [[ $# -gt 0 && "$1" == -* && "$1" != "--ui" && "$1" != "--browser" && "$1" != "--browser-ui" ]]; then
    exec python3 "${SCRIPT_DIR}/spectre_cli.py" "$@"
fi
cd "${SCRIPT_DIR}"
exec python3 "${SCRIPT_DIR}/spectre_studio.py" "$@"
