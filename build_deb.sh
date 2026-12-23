#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PKG_DIR="$(mktemp -d -t deadhand_deb_build.XXXXXX)"
DIST_DIR="${ROOT_DIR}/dist"

mkdir -p "${PKG_DIR}/DEBIAN"
mkdir -p "${PKG_DIR}/opt/deadhand"
ln -sfn /opt/deadhand "${PKG_DIR}/opt/deadhand-studio"
mkdir -p "${PKG_DIR}/usr/local/bin"
mkdir -p "${PKG_DIR}/usr/share/applications"
mkdir -p "${DIST_DIR}"

cat << 'EOF' > "${PKG_DIR}/DEBIAN/control"
Package: deadhand
Version: 0.1.0
Section: security
Priority: optional
Architecture: amd64
Provides: deadhand-recon
Replaces: deadhand-recon (<= 25.0.0)
Conflicts: deadhand-recon (<= 25.0.0)
Depends: python3, python3-gi, python3-gi-cairo, gir1.2-gtk-3.0, gir1.2-gdkpixbuf-2.0, gir1.2-webkit2-4.1 | gir1.2-webkit2-4.0, python3-yaml, python3-cryptography, python3-urllib3, libssl3t64 | libssl3 | libssl1.1
Recommends: ca-certificates, openssh-client
Suggests: g++, rustc, golang-go, libssl-dev
Maintainer: Perimeter Security <perimeter-sec@users.noreply.github.com>
Homepage: https://github.com/perimeter-sec/deadhand
Description: DEADHAND Sovereign Polyglot C++17/Rust/Go/Python AppSec, EASM & Compliance Studio
 Native Linux 9-Language WebKit2/GTK3 (EN/RU/FR/DE/PT/AR/ZH/KO/UZ), Multi-User HTTPS Web-RBAC Control Plane & CLI with C++17, Rust FFI (58 exports) & Go UDS Daemon (ABI 1000, 70/70+ wire self-tests),
 5,858 authentic declarative, HostKB NVT v3 DAG, Defensive MIT & YAML NVTs, 2.49M+ Offline Threat Intel (527k+ NVD CPE 2.3, 1.72M+ 12-OS Notus & 8-Lang OSV LSC, 431k+ FIRST EPSS v3, 2,626-App Software CPE, 44k+ Windows MSRC DAG) & 360-control CIS/STIG DSL,
 Boreas v2 discovery, Cloud CSPM, 127 TCP/UDP/OT/ICS/Medical socket verifiers, Kerberos v5/SSHv2/SMB2 winreg/SNMPv3 vault, PostgreSQL v3 HA, CVSS v4.0, 2-hop VEX SCA, and 12-language Hybrid SAST (260 YAML rules).
EOF

g++ -O3 -Werror -Wall -Wextra -D_FORTIFY_SOURCE=2 -fstack-protector-strong -std=c++17 \
    -shared -fPIC -pthread "${ROOT_DIR}"/core/native/*.cpp \
    -o "${ROOT_DIR}/core/native/libdeadhand_accel.so" -lssl -lcrypto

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
    cp "${ROOT_DIR}/workspaces/cargo_target/release/libdeadhand_rust_core.so" "${ROOT_DIR}/core/native/libdeadhand_rust_core.so"
else
    [ -n "${RUSTC_BIN}" ]
    "${RUSTC_BIN}" --edition=2021 -C opt-level=3 -C strip=debuginfo --crate-type cdylib "${ROOT_DIR}/core/native/deadhand_rust_core.rs" -o "${ROOT_DIR}/core/native/libdeadhand_rust_core.so"
fi

GO_BIN="$(command -v go || true)"
[ -n "${GO_BIN}" ]
(cd "${ROOT_DIR}/core/native" && CGO_ENABLED=0 "${GO_BIN}" build -ldflags="-s -w" -o "${ROOT_DIR}/core/native/deadhand-intel-indexer" .)
(cd "${ROOT_DIR}/core/native" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 "${GO_BIN}" build -ldflags="-s -w" -o "${ROOT_DIR}/core/native/deadhand-agent" ./cmd/deadhand-agent)
(cd "${ROOT_DIR}/core/native" && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 "${GO_BIN}" build -ldflags="-s -w" -o "${ROOT_DIR}/core/native/deadhand-agent-windows-amd64.exe" ./cmd/deadhand-agent)

if [ -s "${ROOT_DIR}/intel/deadhand_intel.db" ] && python3 "${ROOT_DIR}/deadhand_cli.py" --intel-status >/dev/null 2>&1; then
    true
elif [ -f "${ROOT_DIR}/intel/cleanroom_osv_nvd_stream.tsv" ]; then
    python3 "${ROOT_DIR}/deadhand_cli.py" --rebuild-intel >/dev/null
else
    python3 "${ROOT_DIR}/deadhand_cli.py" --intel-status >/dev/null
fi

python3 - "${ROOT_DIR}" "${PKG_DIR}/opt/deadhand" << 'PYEOF'
import pathlib, shutil, sqlite3, sys
src, dst = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
def _no_symlink_ignore(cur_dir: str, names: list[str]) -> set[str]:
    cur_p = pathlib.Path(cur_dir)
    for nm in names:
        if (cur_p / nm).is_symlink():
            raise RuntimeError(f"Refusing to dereference symlink into .deb: {cur_p / nm}")
    return set(shutil.ignore_patterns(
        "__pycache__", "*.pyc", "*.pyo", ".libdeadhand*", ".deadhand_native_build*.lock", ".deadhand-*.tmp.*", ".*.tmp.*", "*.db-shm", "*.db-wal", "deadhand_intel.db", "cmd", "target", "*.tsv", "*.tsv.sha256", "*.jsonl", "*.jsonl.sha256", "msrc_cvrf_v3_synced.json", "nvd_netos_psirt.json"
    )(cur_dir, names))
for sub in ("agents", "config", "core", "intel", "plugins", "schemas", "ui"):
    shutil.copytree(src / sub, dst / sub, ignore=_no_symlink_ignore, dirs_exist_ok=True)
src_db, dst_db = src / "intel" / "deadhand_intel.db", dst / "intel" / "deadhand_intel.db"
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
for fn in ("LICENSE", "THIRD_PARTY_LICENSES.md", "CHANGELOG.md", "deadhand_gtk_app.py", "deadhand_studio.py", "deadhand_cli.py", "launch_studio.sh", "launch_deadhand.sh"):
    fp = src / fn
    if fp.is_symlink():
        raise RuntimeError(f"Refusing to package root symlink: {fp}")
    shutil.copy2(fp, dst / fn)
PYEOF

mkdir -p "${PKG_DIR}/opt/deadhand/workspaces" "${PKG_DIR}/opt/deadhand/reports" "${PKG_DIR}/usr/bin"
ln -sf /opt/deadhand/launch_deadhand.sh "${PKG_DIR}/usr/bin/deadhand"
ln -sf /opt/deadhand/launch_deadhand.sh "${PKG_DIR}/usr/bin/deadhand-recon"
ln -sf /opt/deadhand/deadhand_cli.py "${PKG_DIR}/usr/bin/deadhand-cli"
ln -sf /opt/deadhand/deadhand_studio.py "${PKG_DIR}/usr/bin/deadhand-studio"
ln -sf /opt/deadhand/core/native/deadhand-intel-indexer "${PKG_DIR}/usr/bin/deadhand-core"
ln -sf /opt/deadhand/core/native/deadhand-agent "${PKG_DIR}/usr/bin/deadhand-agent"
ln -sf /opt/deadhand/launch_deadhand.sh "${PKG_DIR}/usr/local/bin/deadhand"
ln -sf /opt/deadhand/launch_deadhand.sh "${PKG_DIR}/usr/local/bin/deadhand-recon"
ln -sf /opt/deadhand/deadhand_cli.py "${PKG_DIR}/usr/local/bin/deadhand-cli"
ln -sf /opt/deadhand/deadhand_studio.py "${PKG_DIR}/usr/local/bin/deadhand-studio"
ln -sf /opt/deadhand/core/native/deadhand-intel-indexer "${PKG_DIR}/usr/local/bin/deadhand-core"
ln -sf /opt/deadhand/core/native/deadhand-agent "${PKG_DIR}/usr/local/bin/deadhand-agent"

cat << 'EOF' > "${PKG_DIR}/usr/share/applications/deadhand.desktop"
[Desktop Entry]
Version=1.0
Type=Application
Name=DEADHAND Recon Studio
GenericName=Enterprise AppSec, EASM & SAST/SCA Studio
Comment=DEADHAND v0.1.0 Sovereign Polyglot Rust/Go/C++17/Python AppSec, UDS Daemon, Live Proxy (:8088), 2.49M+ Threat Intel (527k+ CPE 2.3, 1.72M+ Notus/OSV LSC, 431k+ EPSS v3), 5,858-NVT, 127-Protocol & 12-Language SAST Studio
Exec=/bin/bash /opt/deadhand/launch_deadhand.sh
Path=/opt/deadhand
Icon=/opt/deadhand/ui/deadhand-icon.svg
Terminal=false
Categories=Utility;Security;Development;System;
Keywords=deadhand;appsec;easm;security;audit;sast;sca;compliance;
StartupNotify=true
StartupWMClass=deadhand
EOF

find "${PKG_DIR}" -type d -exec chmod 0755 {} +
find "${PKG_DIR}" -type f -exec chmod 0644 {} +
chmod 0755 \
    "${PKG_DIR}/opt/deadhand/launch_studio.sh" \
    "${PKG_DIR}/opt/deadhand/launch_deadhand.sh" \
    "${PKG_DIR}/opt/deadhand/deadhand_gtk_app.py" \
    "${PKG_DIR}/opt/deadhand/deadhand_studio.py" \
    "${PKG_DIR}/opt/deadhand/deadhand_cli.py" \
    "${PKG_DIR}/opt/deadhand/core/native/deadhand-intel-indexer" \
    "${PKG_DIR}/opt/deadhand/core/native/deadhand-agent" \
    "${PKG_DIR}/opt/deadhand/core/native/libdeadhand_accel.so" \
    "${PKG_DIR}/opt/deadhand/core/native/libdeadhand_rust_core.so"

dpkg-deb --root-owner-group --build "${PKG_DIR}" "${DIST_DIR}/deadhand_0.1.0_amd64.deb"
cp -f "${DIST_DIR}/deadhand_0.1.0_amd64.deb" "${DIST_DIR}/deadhand-recon_0.1.0_amd64.deb"
(cd "${DIST_DIR}" && sha256sum "deadhand_0.1.0_amd64.deb" "deadhand-recon_0.1.0_amd64.deb" > "${DIST_DIR}/SHA256SUMS.txt")
echo "[+] Built package: ${DIST_DIR}/deadhand_0.1.0_amd64.deb"
