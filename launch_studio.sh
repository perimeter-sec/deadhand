#!/usr/bin/env bash
set -euo pipefail

_S="${BASH_SOURCE[0]}"; while [[ -L "${_S}" ]]; do _D="$(cd -P "$(dirname "${_S}")" && pwd)"; _S="$(readlink "${_S}")"; [[ "${_S}" != /* ]] && _S="${_D}/${_S}"; done
SCRIPT_DIR="$(cd -P "$(dirname "${_S}")" && pwd)"

if [[ -n "${SNAP:-}" || "${GIO_MODULE_DIR:-}" == *"/snap/"* || "${GTK_PATH:-}" == *"/snap/"* || "${GSETTINGS_SCHEMA_DIR:-}" == *"/snap/"* || "${XDG_DATA_DIRS:-}" == *"/snap/"* ]]; then
    unset GSETTINGS_SCHEMA_DIR GTK_PATH GIO_MODULE_DIR LD_LIBRARY_PATH GTK_EXE_PREFIX GTK_DATA_PREFIX
    export XDG_DATA_DIRS="/usr/local/share:/usr/share:/var/lib/snapd/desktop"
fi

export WEBKIT_DISABLE_DMABUF_RENDERER=1
export WEBKIT_DISABLE_COMPOSITING_MODE=1

ulimit -n 65536 2>/dev/null || true

if [[ $# -gt 0 && ( "$1" == -* || "$1" == "audit" ) ]]; then
    exec python3 "${SCRIPT_DIR}/deadhand_cli.py" "$@"
fi
cd "${SCRIPT_DIR}"
exec python3 "${SCRIPT_DIR}/deadhand_gtk_app.py" "$@"


