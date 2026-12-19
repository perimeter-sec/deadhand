#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PKG_DIR="$(mktemp -d -t spectre_deb_build.XXXXXX)"
DIST_DIR="${ROOT_DIR}/dist"

mkdir -p "${PKG_DIR}/DEBIAN"
mkdir -p "${PKG_DIR}/opt/spectre"
ln -sfn /opt/spectre "${PKG_DIR}/opt/apex-asm-studio"
mkdir -p "${PKG_DIR}/usr/local/bin"
mkdir -p "${PKG_DIR}/usr/share/applications"
mkdir -p "${DIST_DIR}"

cat << 'EOF' > "${PKG_DIR}/DEBIAN/control"
Package: spectre
Version: 0.1.0
Section: security
Priority: optional
Architecture: amd64
Provides: spectre-recon
Replaces: spectre-recon (<= 25.0.0)
Conflicts: spectre-recon (<= 25.0.0)
Depends: python3, python3-gi, python3-gi-cairo, gir1.2-gtk-3.0, gir1.2-gdkpixbuf-2.0, gir1.2-webkit2-4.1 | gir1.2-webkit2-4.0, python3-yaml, python3-cryptography, python3-urllib3, libssl3t64 | libssl3 | libssl1.1
Recommends: ca-certificates, openssh-client
Suggests: g++, rustc, golang-go, libssl-dev
Maintainer: AmaQi701 <67887617+AmaQi701@users.noreply.github.com>
Homepage: https://github.com/AmaQi701/spectre-recon
Description: SPECTRE Sovereign Polyglot C++17/Rust/Go/Python AppSec, EASM & Compliance Studio
 Native Linux 9-Language WebKit2/GTK3 (EN/RU/FR/DE/PT/AR/ZH/KO/UZ), Multi-User HTTPS Web-RBAC Control Plane & CLI with C++17, Rust FFI (58 exports) & Go UDS Daemon (ABI 1000, 63/63 wire self-tests),
 5,858 authentic declarative, HostKB NVT v3 DAG, Defensive MIT & YAML NVTs, 641k+ Offline Threat Intel, CSAF 2.0 + 12-OS Notus + 126-App Software + Windows MSRC + NetOS LSC & 360-control CIS/STIG DSL,
 Boreas v2 discovery, Cloud CSPM, 127 TCP/UDP/OT/ICS/Medical socket verifiers, Kerberos v5/SSHv2/SMB2 winreg/SNMPv3 vault, PostgreSQL v3 HA, CVSS v4.0, 2-hop VEX SCA, and 12-language Hybrid SAST (260 YAML rules).
EOF

g++ -O3 -Werror -Wall -Wextra -D_FORTIFY_SOURCE=2 -fstack-protector-strong -std=c++17 \
    -shared -fPIC -pthread "${ROOT_DIR}"/core/native/*.cpp \
    -o "${ROOT_DIR}/core/native/libspectre_accel.so" -lssl -lcrypto

CARGO_BIN="$(command -v cargo || true)"
if [ -z "${CARGO_BIN}" ] && [ -x "${HOME}/.cargo/bin/cargo" ]; then
    CARGO_BIN="${HOME}/.cargo/bin/cargo"
fi
RUSTC_BIN="$(command -v rustc || true)"
if [ -z "${RUSTC_BIN}" ] && [ -x "${HOME}/.cargo/bin/rustc" ]; then
    RUSTC_BIN="${HOME}/.cargo/bin/rustc"
fi
if [ -n "${CARGO_BIN}" ] && [ -f "${ROOT_DIR}/core/native/Cargo.toml" ]; then
    CARGO_ARGS=(build --release --locked --manifest-path "${ROOT_DIR}/core/native/Cargo.toml" --target-dir "${ROOT_DIR}/workspaces/cargo_target")
    if [ -d "${ROOT_DIR}/workspaces/cargo_vendor" ]; then
        CARGO_ARGS+=(--offline --config 'source.crates-io.replace-with="v"' --config "source.v.directory=\"${ROOT_DIR}/workspaces/cargo_vendor\"")
    fi
    "${CARGO_BIN}" "${CARGO_ARGS[@]}"
    cp "${ROOT_DIR}/workspaces/cargo_target/release/libspectre_rust_core.so" "${ROOT_DIR}/core/native/libspectre_rust_core.so"
else
    [ -n "${RUSTC_BIN}" ]
    "${RUSTC_BIN}" --edition=2021 -C opt-level=3 -C strip=debuginfo --crate-type cdylib "${ROOT_DIR}/core/native/spectre_rust_core.rs" -o "${ROOT_DIR}/core/native/libspectre_rust_core.so"
fi

GO_BIN="$(command -v go || true)"
[ -n "${GO_BIN}" ]
(cd "${ROOT_DIR}/core/native" && CGO_ENABLED=0 "${GO_BIN}" build -ldflags="-s -w" -o "${ROOT_DIR}/core/native/spectre-intel-indexer" .)
(cd "${ROOT_DIR}/core/native" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 "${GO_BIN}" build -ldflags="-s -w" -o "${ROOT_DIR}/core/native/spectre-agent" ./cmd/spectre-agent)
(cd "${ROOT_DIR}/core/native" && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 "${GO_BIN}" build -ldflags="-s -w" -o "${ROOT_DIR}/core/native/spectre-agent-windows-amd64.exe" ./cmd/spectre-agent)

if [ -f "${ROOT_DIR}/intel/cleanroom_osv_nvd_stream.tsv" ]; then
    python3 "${ROOT_DIR}/spectre_cli.py" --rebuild-intel >/dev/null
else
    python3 "${ROOT_DIR}/spectre_cli.py" --intel-status >/dev/null
fi

python3 - "${ROOT_DIR}" "${PKG_DIR}/opt/spectre" << 'PYEOF'
import pathlib, shutil, sqlite3, sys
src, dst = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
def _no_symlink_ignore(cur_dir: str, names: list[str]) -> set[str]:
    cur_p = pathlib.Path(cur_dir)
    for nm in names:
        if (cur_p / nm).is_symlink():
            raise RuntimeError(f"Refusing to dereference symlink into .deb: {cur_p / nm}")
    return set(shutil.ignore_patterns(
        "__pycache__", "*.pyc", "*.pyo", ".libspectre*", ".spectre_native_build*.lock", ".spectre-*.tmp.*", ".*.tmp.*", "*.db-shm", "*.db-wal", "spectre_intel.db", "cmd", "target", "*.tsv", "*.tsv.sha256", "*.jsonl", "*.jsonl.sha256", "msrc_cvrf_v3_synced.json", "nvd_netos_psirt.json"
    )(cur_dir, names))
for sub in ("agents", "config", "core", "intel", "plugins", "schemas", "ui"):
    shutil.copytree(src / sub, dst / sub, ignore=_no_symlink_ignore, dirs_exist_ok=True)
src_db, dst_db = src / "intel" / "spectre_intel.db", dst / "intel" / "spectre_intel.db"
if src_db.is_file():
    s_conn = sqlite3.connect(f"file:{src_db}?mode=ro", uri=True)
    d_conn = sqlite3.connect(str(dst_db))
    try:
        s_conn.backup(d_conn)
        d_conn.execute("PRAGMA journal_mode=DELETE;")
        d_conn.commit()
    finally:
        d_conn.close()
        s_conn.close()
for fn in ("LICENSE", "THIRD_PARTY_LICENSES.md", "CHANGELOG.md", "apex_gtk_app.py", "spectre_studio.py", "spectre_cli.py", "launch_apex.sh", "launch_spectre.sh"):
    fp = src / fn
    if fp.is_symlink():
        raise RuntimeError(f"Refusing to package root symlink: {fp}")
    shutil.copy2(fp, dst / fn)
PYEOF

mkdir -p "${PKG_DIR}/opt/spectre/workspaces" "${PKG_DIR}/opt/spectre/reports" "${PKG_DIR}/usr/bin"
ln -sf /opt/spectre/launch_spectre.sh "${PKG_DIR}/usr/bin/spectre"
ln -sf /opt/spectre/launch_spectre.sh "${PKG_DIR}/usr/bin/spectre-recon"
ln -sf /opt/spectre/spectre_cli.py "${PKG_DIR}/usr/bin/spectre-cli"
ln -sf /opt/spectre/spectre_studio.py "${PKG_DIR}/usr/bin/spectre-studio"
ln -sf /opt/spectre/core/native/spectre-intel-indexer "${PKG_DIR}/usr/bin/spectre-core"
ln -sf /opt/spectre/core/native/spectre-agent "${PKG_DIR}/usr/bin/spectre-agent"
ln -sf /opt/spectre/launch_spectre.sh "${PKG_DIR}/usr/local/bin/spectre"
ln -sf /opt/spectre/launch_spectre.sh "${PKG_DIR}/usr/local/bin/spectre-recon"
ln -sf /opt/spectre/spectre_cli.py "${PKG_DIR}/usr/local/bin/spectre-cli"
ln -sf /opt/spectre/spectre_studio.py "${PKG_DIR}/usr/local/bin/spectre-studio"
ln -sf /opt/spectre/core/native/spectre-intel-indexer "${PKG_DIR}/usr/local/bin/spectre-core"
ln -sf /opt/spectre/core/native/spectre-agent "${PKG_DIR}/usr/local/bin/spectre-agent"

cat << 'EOF' > "${PKG_DIR}/usr/share/applications/spectre-recon.desktop"
[Desktop Entry]
Version=1.0
Type=Application
Name=SPECTRE Recon Studio
GenericName=Enterprise AppSec, EASM & SAST/SCA Studio
Comment=SPECTRE v0.1.0 Sovereign Polyglot Rust/Go/C++17/Python AppSec, UDS Daemon, Live Proxy (:8088), 641k+ Threat Intel & 330k+ 12-OS Notus LSC, 5,858-NVT, 127-Protocol & 12-Language SAST Studio
Exec=/bin/bash /opt/spectre/launch_spectre.sh
Path=/opt/spectre
Icon=/opt/spectre/ui/spectre-icon.svg
Terminal=false
Categories=Utility;Security;Development;System;
Keywords=spectre;appsec;easm;security;audit;sast;sca;compliance;
StartupNotify=true
StartupWMClass=spectre-recon
EOF

find "${PKG_DIR}" -type d -exec chmod 0755 {} +
find "${PKG_DIR}" -type f -exec chmod 0644 {} +
chmod 0755 \
    "${PKG_DIR}/opt/spectre/launch_apex.sh" \
    "${PKG_DIR}/opt/spectre/launch_spectre.sh" \
    "${PKG_DIR}/opt/spectre/apex_gtk_app.py" \
    "${PKG_DIR}/opt/spectre/spectre_studio.py" \
    "${PKG_DIR}/opt/spectre/spectre_cli.py" \
    "${PKG_DIR}/opt/spectre/core/native/spectre-intel-indexer" \
    "${PKG_DIR}/opt/spectre/core/native/spectre-agent" \
    "${PKG_DIR}/opt/spectre/core/native/libspectre_accel.so" \
    "${PKG_DIR}/opt/spectre/core/native/libspectre_rust_core.so"

dpkg-deb --root-owner-group --build "${PKG_DIR}" "${DIST_DIR}/spectre_0.1.0_amd64.deb"
cp -f "${DIST_DIR}/spectre_0.1.0_amd64.deb" "${DIST_DIR}/spectre-recon_0.1.0_amd64.deb"
(cd "${DIST_DIR}" && sha256sum "spectre_0.1.0_amd64.deb" "spectre-recon_0.1.0_amd64.deb" > "${DIST_DIR}/SHA256SUMS.txt")
echo "[+] Built package: ${DIST_DIR}/spectre_0.1.0_amd64.deb"
