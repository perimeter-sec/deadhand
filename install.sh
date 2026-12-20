#!/usr/bin/env bash
# DEADHAND Rootless User-Space Installer (Zero sudo / Zero system mutation)
# SPDX-License-Identifier: MIT
# Usage:
#   ./install.sh                              # Install into ~/.local/share/deadhand & ~/.local/bin
#   ./install.sh --prefix "$HOME/.local"      # Install into <prefix>/share/deadhand & <prefix>/bin
#   DEADHAND_VERSION=0.1.0 ./install.sh --from-release [--prefix "$HOME/.local"]
#   ./install.sh --go-only [--prefix "$HOME/.local"]
set -euo pipefail

USER_PREFIX=""
FROM_RELEASE=0
GO_ONLY=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --prefix)
            if [[ $# -lt 2 || -z "${2:-}" ]]; then
                echo "[ERR] --prefix requires a target directory argument" >&2
                exit 2
            fi
            USER_PREFIX="$2"
            shift 2
            ;;
        --prefix=*)
            USER_PREFIX="${1#*=}"
            shift
            ;;
        --from-release)
            FROM_RELEASE=1
            shift
            ;;
        --go-only)
            GO_ONLY=1
            shift
            ;;
        -h|--help)
            echo "Usage: ./install.sh [--prefix DIR] [--from-release] [--go-only]"
            exit 0
            ;;
        *)
            echo "[ERR] Unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

if [[ -n "${USER_PREFIX}" ]]; then
    PREFIX_DIR="${USER_PREFIX}/share/deadhand"
    BIN_DIR="${USER_PREFIX}/bin"
else
    PREFIX_DIR="${DEADHAND_INSTALL_DIR:-${HOME}/.local/share/deadhand}"
    BIN_DIR="${DEADHAND_BIN_DIR:-${HOME}/.local/bin}"
fi

REPO_SLUG="perimeter-sec/deadhand"
VERSION="${DEADHAND_VERSION:-0.1.0}"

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
chmod 0700 "${PREFIX_DIR}" 2>/dev/null || true
mkdir -p -m 0755 "${BIN_DIR}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ "${FROM_RELEASE}" -eq 1 ]]; then
    TARGET_ID="$(detect_target)"
    STAGE_DIR="$(mktemp -d -t deadhand_user_install.XXXXXX)"
    ARCHIVE="deadhand-${TARGET_ID}.tar.gz"
    BASE_URL="${DEADHAND_RELEASE_BASE_URL:-https://github.com/${REPO_SLUG}/releases/download/v${VERSION}}"
    curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${STAGE_DIR}/${ARCHIVE}"
    curl -fsSL "${BASE_URL}/${ARCHIVE}.sha256" -o "${STAGE_DIR}/${ARCHIVE}.sha256"
    verify_sha256 "${STAGE_DIR}/${ARCHIVE}" "${STAGE_DIR}/${ARCHIVE}.sha256"
    tar -C "${STAGE_DIR}" -xzf "${STAGE_DIR}/${ARCHIVE}"
    cp -R "${STAGE_DIR}/deadhand/." "${PREFIX_DIR}/"
    mkdir -p "${PREFIX_DIR}/intel" "${PREFIX_DIR}/workspaces" "${PREFIX_DIR}/reports"
    if [[ ! -f "${PREFIX_DIR}/intel/deadhand_intel.db" ]]; then
        DB_GZ="deadhand-intel-db.sqlite.gz"
        if curl -fsSL "${BASE_URL}/${DB_GZ}" -o "${STAGE_DIR}/${DB_GZ}" 2>/dev/null && \
           curl -fsSL "${BASE_URL}/${DB_GZ}.sha256" -o "${STAGE_DIR}/${DB_GZ}.sha256" 2>/dev/null; then
            verify_sha256 "${STAGE_DIR}/${DB_GZ}" "${STAGE_DIR}/${DB_GZ}.sha256"
            gzip -dc "${STAGE_DIR}/${DB_GZ}" > "${PREFIX_DIR}/intel/deadhand_intel.db"
            if command -v python3 >/dev/null 2>&1; then
                python3 -c 'import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute("PRAGMA wal_checkpoint(TRUNCATE);"); c.execute("PRAGMA journal_mode=DELETE;"); c.close()' "${PREFIX_DIR}/intel/deadhand_intel.db" 2>/dev/null || true
            fi
        elif command -v python3 >/dev/null 2>&1 && python3 -c "import yaml, cryptography" >/dev/null 2>&1; then
            python3 "${PREFIX_DIR}/deadhand_cli.py" --rebuild-intel >/dev/null
        fi
    fi
else
    if [[ ! -f "${SCRIPT_DIR}/deadhand_cli.py" ]]; then
        echo "[ERR] Run ./install.sh inside a DEADHAND checkout or pass --from-release" >&2
        exit 1
    fi
    for d in agents config core plugins schemas ui; do
        if [[ -d "${SCRIPT_DIR}/${d}" ]]; then
            cp -R "${SCRIPT_DIR}/${d}" "${PREFIX_DIR}/"
        fi
    done
    for f in CHANGELOG.md LICENSE README.md THIRD_PARTY_LICENSES.md \
             deadhand_gtk_app.py launch_studio.sh launch_deadhand.sh \
             deadhand_cli.py deadhand_studio.py; do
        if [[ -f "${SCRIPT_DIR}/${f}" ]]; then
            cp "${SCRIPT_DIR}/${f}" "${PREFIX_DIR}/${f}"
        fi
    done
    mkdir -p "${PREFIX_DIR}/intel" "${PREFIX_DIR}/workspaces" "${PREFIX_DIR}/reports"
    if [[ -f "${SCRIPT_DIR}/intel/deadhand_intel.db" ]]; then
        cp "${SCRIPT_DIR}/intel/deadhand_intel.db" "${PREFIX_DIR}/intel/deadhand_intel.db"
    fi
    if [[ -f "${SCRIPT_DIR}/intel/cleanroom_kev_nvt_pack.json" ]]; then
        cp "${SCRIPT_DIR}/intel/cleanroom_kev_nvt_pack.json" "${PREFIX_DIR}/intel/cleanroom_kev_nvt_pack.json"
    fi
    if [[ -d "${SCRIPT_DIR}/intel/wordlists" ]]; then
        cp -R "${SCRIPT_DIR}/intel/wordlists" "${PREFIX_DIR}/intel/"
    fi

    OS_NAME="$(uname -s | tr '[:upper:]' '[:lower:]')"
    SHLIB_EXT="so"
    SHLIB_FLAG="-shared"
    if [[ "${OS_NAME}" == "darwin" ]]; then
        SHLIB_EXT="dylib"
        SHLIB_FLAG="-dynamiclib"
    fi

    GO_OUT="${PREFIX_DIR}/core/native/deadhand-intel-indexer"
    if [[ ! -x "${GO_OUT}" ]] && command -v go >/dev/null 2>&1; then
        (cd "${PREFIX_DIR}/core/native" && CGO_ENABLED=0 go build -ldflags="-s -w" -o "${GO_OUT}" .)
        (cd "${PREFIX_DIR}/core/native" && CGO_ENABLED=0 go build -ldflags="-s -w" -o "${PREFIX_DIR}/core/native/deadhand-agent" ./cmd/deadhand-agent)
    fi

    if [[ "${GO_ONLY}" -eq 0 ]]; then
        CPP_OUT="${PREFIX_DIR}/core/native/libdeadhand_accel.${SHLIB_EXT}"
        if [[ ! -f "${CPP_OUT}" && ! -f "${PREFIX_DIR}/core/native/libdeadhand_accel.so" ]] && command -v c++ >/dev/null 2>&1; then
            CPP_EXTRA_FLAGS=(-Werror -Wall -Wextra)
            if [[ "${OS_NAME}" == "darwin" ]]; then
                if command -v brew >/dev/null 2>&1 && brew --prefix openssl@3 >/dev/null 2>&1; then
                    OSSL_PFX="$(brew --prefix openssl@3)"
                    CPP_EXTRA_FLAGS+=("-I${OSSL_PFX}/include" "-L${OSSL_PFX}/lib")
                fi
            else
                CPP_EXTRA_FLAGS+=(-D_FORTIFY_SOURCE=2 -fstack-protector-strong)
            fi
            c++ -O3 "${CPP_EXTRA_FLAGS[@]}" -std=c++17 ${SHLIB_FLAG} -fPIC -pthread \
                "${PREFIX_DIR}"/core/native/*.cpp -lssl -lcrypto -o "${CPP_OUT}"
        fi

        RUST_OUT="${PREFIX_DIR}/core/native/libdeadhand_rust_core.${SHLIB_EXT}"
        if [[ ! -f "${RUST_OUT}" && ! -f "${PREFIX_DIR}/core/native/libdeadhand_rust_core.so" ]]; then
            CARGO_BIN="$(command -v cargo || true)"
            if [[ -z "${CARGO_BIN}" && -x "${HOME}/.cargo/bin/cargo" ]]; then
                CARGO_BIN="${HOME}/.cargo/bin/cargo"
            fi
            RUSTC_BIN="$(command -v rustc || true)"
            if [[ -z "${RUSTC_BIN}" && -x "${HOME}/.cargo/bin/rustc" ]]; then
                RUSTC_BIN="${HOME}/.cargo/bin/rustc"
            fi
            if [[ -n "${CARGO_BIN}" && -f "${PREFIX_DIR}/core/native/Cargo.toml" ]]; then
                BUILD_TDIR="${PREFIX_DIR}/workspaces/cargo_target"
                CARGO_ARGS=(build --release --locked --manifest-path "${PREFIX_DIR}/core/native/Cargo.toml" --target-dir "${BUILD_TDIR}")
                if [[ -d "${SCRIPT_DIR}/workspaces/cargo_vendor" ]]; then
                    CARGO_ARGS+=(--offline --config 'source.crates-io.replace-with="v"' --config "source.v.directory=\"${SCRIPT_DIR}/workspaces/cargo_vendor\"")
                fi
                if "${CARGO_BIN}" "${CARGO_ARGS[@]}"; then
                    cp "${BUILD_TDIR}/release/libdeadhand_rust_core.${SHLIB_EXT}" "${RUST_OUT}"
                fi
            fi
            if [[ ! -f "${RUST_OUT}" && -n "${RUSTC_BIN}" ]]; then
                "${RUSTC_BIN}" --edition=2021 -C opt-level=3 -C strip=debuginfo \
                    --crate-type cdylib "${PREFIX_DIR}/core/native/deadhand_rust_core.rs" -o "${RUST_OUT}"
            fi
        fi
    fi

    if [[ ! -f "${PREFIX_DIR}/intel/deadhand_intel.db" ]] && command -v python3 >/dev/null 2>&1; then
        python3 "${PREFIX_DIR}/deadhand_cli.py" --rebuild-intel >/dev/null
    fi
fi

chmod 0755 "${PREFIX_DIR}/launch_deadhand.sh" "${PREFIX_DIR}/deadhand_cli.py" "${PREFIX_DIR}/deadhand_studio.py"
if [[ -f "${PREFIX_DIR}/core/native/deadhand-intel-indexer" ]]; then
    chmod 0755 "${PREFIX_DIR}/core/native/deadhand-intel-indexer"
    ln -sfn "${PREFIX_DIR}/core/native/deadhand-intel-indexer" "${BIN_DIR}/deadhand-core"
fi
if [[ -f "${PREFIX_DIR}/core/native/deadhand-agent" ]]; then
    chmod 0755 "${PREFIX_DIR}/core/native/deadhand-agent"
    ln -sfn "${PREFIX_DIR}/core/native/deadhand-agent" "${BIN_DIR}/deadhand-agent"
fi
ln -sfn "${PREFIX_DIR}/launch_deadhand.sh" "${BIN_DIR}/deadhand"
ln -sfn "${PREFIX_DIR}/deadhand_cli.py" "${BIN_DIR}/deadhand-cli"

echo "[OK] Installed DEADHAND v${VERSION} to ${PREFIX_DIR}"
echo "[OK] Linked ${BIN_DIR}/deadhand, ${BIN_DIR}/deadhand-cli, ${BIN_DIR}/deadhand-core${PREFIX_DIR:+$( [[ -L "${BIN_DIR}/deadhand-agent" ]] && printf ', and %s/deadhand-agent' "${BIN_DIR}" || true )}"
if [[ "${GO_ONLY}" -eq 1 ]] || ! command -v python3 >/dev/null 2>&1 || ! python3 -c "import yaml, cryptography" >/dev/null 2>&1; then
    "${BIN_DIR}/deadhand-core" doctor
else
    python3 "${PREFIX_DIR}/deadhand_cli.py" --doctor
fi
