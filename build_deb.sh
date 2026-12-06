#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PKG_DIR="$(mktemp -d -t spectre_deb_build.XXXXXX)"
DIST_DIR="${ROOT_DIR}/dist"

mkdir -p "${PKG_DIR}/DEBIAN"
mkdir -p "${PKG_DIR}/opt/apex-asm-studio"
mkdir -p "${PKG_DIR}/usr/local/bin"
mkdir -p "${PKG_DIR}/usr/share/applications"
mkdir -p "${DIST_DIR}"

cat << 'EOF' > "${PKG_DIR}/DEBIAN/control"
Package: spectre
Version: 11.0.0
Section: security
Priority: optional
Architecture: amd64
Provides: spectre-recon
Replaces: spectre-recon (<= 11.0.0)
Conflicts: spectre-recon (<= 11.0.0)
Depends: python3, python3-gi, python3-gi-cairo, gir1.2-gtk-3.0, gir1.2-gdkpixbuf-2.0, gir1.2-webkit2-4.1 | gir1.2-webkit2-4.0, python3-requests, python3-yaml, python3-dnspython, python3-bs4, python3-cryptography, libssl3t64 | libssl3 | libssl1.1
Recommends: nmap, whois, bind9-dnsutils | dnsutils, curl, ca-certificates
Suggests: g++, rustc, golang-go, libssl-dev
Maintainer: AmaQi701 <67887617+AmaQi701@users.noreply.github.com>
Homepage: https://github.com/AmaQi701/spectre-recon
Description: SPECTRE Polyglot C++17/Rust/Go/Python AppSec, EASM & Offline Threat Intelligence Studio
 Native Linux WebKit2/GTK3 & Headless CLI platform with C++17, Rust FFI & Go Goroutine kernels (ABI 1000),
 2,014 declarative & stateful YAML v2 NVTs, 314k+ Offline Threat Intel DB (CISA KEV, EPSS, OSV, IEEE OUI, PSL),
 402k+ MIT SecLists wordlists, 64 socket verifiers, 25-format + binary/container SCA, and 6-lang cross-file SAST.
EOF

g++ -O3 -Wall -Wextra -D_FORTIFY_SOURCE=2 -fstack-protector-strong -std=c++17 -shared -fPIC -pthread "${ROOT_DIR}"/core/native/*.cpp -o "${ROOT_DIR}/core/native/libspectre_accel.so" -lssl -lcrypto

RUSTC_BIN="$(command -v rustc || true)"
if [ -z "${RUSTC_BIN}" ] && [ -x "${HOME}/.cargo/bin/rustc" ]; then
    RUSTC_BIN="${HOME}/.cargo/bin/rustc"
fi
[ -n "${RUSTC_BIN}" ]
"${RUSTC_BIN}" --edition=2021 -C opt-level=3 -C strip=debuginfo --crate-type cdylib "${ROOT_DIR}/core/native/spectre_rust_core.rs" -o "${ROOT_DIR}/core/native/libspectre_rust_core.so"

GO_BIN="$(command -v go || true)"
[ -n "${GO_BIN}" ]
(cd "${ROOT_DIR}/core/native" && "${GO_BIN}" build -ldflags="-s -w" -o "${ROOT_DIR}/core/native/spectre-intel-indexer" *.go)

python3 "${ROOT_DIR}/spectre_cli.py" --rebuild-intel >/dev/null

python3 - "${ROOT_DIR}" "${PKG_DIR}/opt/apex-asm-studio" << 'PYEOF'
import pathlib, shutil, sys
src, dst = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
ign = shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo", ".libspectre*")
for sub in ("agents", "config", "core", "intel", "plugins", "ui"):
    shutil.copytree(src / sub, dst / sub, ignore=ign, dirs_exist_ok=True)
for fn in ("LICENSE", "THIRD_PARTY_LICENSES.md", "apex_gtk_app.py", "spectre_cli.py", "launch_apex.sh"):
    shutil.copy2(src / fn, dst / fn)
PYEOF

find "${PKG_DIR}/opt/apex-asm-studio" -type d -exec chmod 755 {} +
find "${PKG_DIR}/opt/apex-asm-studio" -type f -exec chmod 644 {} +
mkdir -p "${PKG_DIR}/opt/apex-asm-studio/workspaces" "${PKG_DIR}/opt/apex-asm-studio/reports"
chmod 755 "${PKG_DIR}/opt/apex-asm-studio/launch_apex.sh" "${PKG_DIR}/opt/apex-asm-studio/apex_gtk_app.py" "${PKG_DIR}/opt/apex-asm-studio/spectre_cli.py" "${PKG_DIR}/opt/apex-asm-studio/core/native/spectre-intel-indexer" "${PKG_DIR}/opt/apex-asm-studio/core/native/libspectre_accel.so" "${PKG_DIR}/opt/apex-asm-studio/core/native/libspectre_rust_core.so"

mkdir -p "${PKG_DIR}/usr/bin"
ln -sf /opt/apex-asm-studio/launch_apex.sh "${PKG_DIR}/usr/bin/spectre"
ln -sf /opt/apex-asm-studio/launch_apex.sh "${PKG_DIR}/usr/bin/spectre-recon"
ln -sf /opt/apex-asm-studio/spectre_cli.py "${PKG_DIR}/usr/bin/spectre-cli"
ln -sf /opt/apex-asm-studio/launch_apex.sh "${PKG_DIR}/usr/local/bin/spectre"
ln -sf /opt/apex-asm-studio/launch_apex.sh "${PKG_DIR}/usr/local/bin/spectre-recon"
ln -sf /opt/apex-asm-studio/spectre_cli.py "${PKG_DIR}/usr/local/bin/spectre-cli"

cat << 'EOF' > "${PKG_DIR}/usr/share/applications/spectre-recon.desktop"
[Desktop Entry]
Version=1.0
Type=Application
Name=SPECTRE Recon Studio
GenericName=Enterprise AppSec, EASM & SAST/SCA Studio
Comment=SPECTRE v11.0.0 Polyglot Rust/Go/C++17/Python AppSec, Live Proxy (:8088), 314k+ Offline Threat Intel Pack, 2,014-NVT & 7-Framework Studio
Exec=/bin/bash /opt/apex-asm-studio/launch_apex.sh
Path=/opt/apex-asm-studio
Icon=/opt/apex-asm-studio/ui/apex-icon.svg
Terminal=false
Categories=Utility;Security;Development;System;
Keywords=spectre;appsec;easm;security;audit;sast;sca;compliance;
StartupNotify=true
StartupWMClass=spectre-recon
EOF

dpkg-deb --root-owner-group --build "${PKG_DIR}" "${DIST_DIR}/spectre_11.0.0_amd64.deb"
cp -f "${DIST_DIR}/spectre_11.0.0_amd64.deb" "${DIST_DIR}/spectre-recon_11.0.0_amd64.deb"
echo "[+] Built package: ${DIST_DIR}/spectre_11.0.0_amd64.deb"
