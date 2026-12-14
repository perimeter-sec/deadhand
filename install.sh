#!/usr/bin/env bash
# SPECTRE Rootless User-Space Installer (Zero sudo / Zero system mutation)
# SPDX-License-Identifier: MIT
# Usage:
#   ./install.sh                    # Install from current checked-out or extracted directory
#   SPECTRE_VERSION=24.3.0 ./install.sh --from-release
set -euo pipefail

PREFIX_DIR="${SPECTRE_INSTALL_DIR:-${HOME}/.local/share/spectre}"
BIN_DIR="${SPECTRE_BIN_DIR:-${HOME}/.local/bin}"
REPO_SLUG="AmaQi701/spectre-recon"
VERSION="${SPECTRE_VERSION:-24.3.0}"

detect_target() {
    local os arch
    os="$(uname -s | tr '[:upper:]' '[:lower:]')"
    arch="$(uname -m)"
    case "${os}" in
        linux) os="linux" ;;
        darwin) os="darwin" ;;
        *) echo "[ERR] Unsupported OS: ${os}" >&2; exit 1 ;;
    esac
    case "${arch}" in
        x86_64|amd64) arch="amd64" ;;
        aarch64|arm64) arch="arm64" ;;
        *) echo "[ERR] Unsupported architecture: ${arch}" >&2; exit 1 ;;
    esac
    printf '%s-%s\n' "${os}" "${arch}"
}

verify_sha256() {
    local archive="$1"
    local sumfile="$2"
    if command -v sha256sum >/dev/null 2>&1; then
        (cd "$(dirname "${archive}")" && sha256sum -c "$(basename "${sumfile}")")
    elif command -v shasum >/dev/null 2>&1; then
        (cd "$(dirname "${archive}")" && shasum -a 256 -c "$(basename "${sumfile}")")
    else
        echo "[ERR] Neither sha256sum nor shasum found; refusing unverified install." >&2
        exit 1
    fi
}

mkdir -p -m 0700 "${PREFIX_DIR}"
mkdir -p -m 0755 "${BIN_DIR}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ "${1:-}" == "--from-release" ]]; then
    TARGET_ID="$(detect_target)"
    STAGE_DIR="$(mktemp -d -t spectre_user_install.XXXXXX)"
    ARCHIVE="spectre-${TARGET_ID}.tar.gz"
    BASE_URL="https://github.com/${REPO_SLUG}/releases/download/v${VERSION}"
    curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${STAGE_DIR}/${ARCHIVE}"
    curl -fsSL "${BASE_URL}/${ARCHIVE}.sha256" -o "${STAGE_DIR}/${ARCHIVE}.sha256"
    verify_sha256 "${STAGE_DIR}/${ARCHIVE}" "${STAGE_DIR}/${ARCHIVE}.sha256"
    tar -C "${STAGE_DIR}" -xzf "${STAGE_DIR}/${ARCHIVE}"
    cp -R "${STAGE_DIR}/spectre/." "${PREFIX_DIR}/"
else
    if [[ ! -f "${SCRIPT_DIR}/spectre_cli.py" ]]; then
        echo "[ERR] Run ./install.sh inside a SPECTRE checkout or pass --from-release" >&2
        exit 1
    fi
    cp -R "${SCRIPT_DIR}/agents" "${SCRIPT_DIR}/config" "${SCRIPT_DIR}/core" \
          "${SCRIPT_DIR}/plugins" "${SCRIPT_DIR}/ui" \
          "${SCRIPT_DIR}/CHANGELOG.md" "${SCRIPT_DIR}/LICENSE" \
          "${SCRIPT_DIR}/README.md" "${SCRIPT_DIR}/THIRD_PARTY_LICENSES.md" \
          "${SCRIPT_DIR}/apex_gtk_app.py" "${SCRIPT_DIR}/launch_apex.sh" \
          "${SCRIPT_DIR}/launch_spectre.sh" "${SCRIPT_DIR}/spectre_cli.py" \
          "${SCRIPT_DIR}/spectre_studio.py" "${PREFIX_DIR}/"
    if [[ -d "${SCRIPT_DIR}/intel" ]]; then
        cp -R "${SCRIPT_DIR}/intel" "${PREFIX_DIR}/"
    fi
fi

chmod 0755 "${PREFIX_DIR}/launch_spectre.sh" "${PREFIX_DIR}/spectre_cli.py" "${PREFIX_DIR}/spectre_studio.py"
ln -sfn "${PREFIX_DIR}/launch_spectre.sh" "${BIN_DIR}/spectre"
ln -sfn "${PREFIX_DIR}/spectre_cli.py" "${BIN_DIR}/spectre-cli"

echo "[OK] Installed SPECTRE to ${PREFIX_DIR}"
echo "[OK] Linked ${BIN_DIR}/spectre and ${BIN_DIR}/spectre-cli"
python3 "${PREFIX_DIR}/spectre_cli.py" --doctor
