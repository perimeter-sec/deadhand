#!/usr/bin/env bash
set -euo pipefail

REPO_BASE="https://raw.githubusercontent.com/perimeter-sec/deadhand/apt-repo"
KEYRING_PATH="/usr/share/keyrings/deadhand-archive-keyring.gpg"
LIST_PATH="/etc/apt/sources.list.d/deadhand.list"

if [ "$(id -u)" -ne 0 ]; then
    SUDO="sudo"
else
    SUDO=""
fi

EXPECTED_FPR="A33E0C7992D0F2D74DCA84E09D5A0299B24DC542"
if ! command -v gpg >/dev/null 2>&1; then
    echo "[!] gpg is required to verify the APT archive keyring." >&2
    exit 1
fi
HOST_ARCH="$(dpkg --print-architecture 2>/dev/null || echo amd64)"
if [ "${HOST_ARCH}" != "amd64" ]; then
    echo "[!] Unsupported APT architecture '${HOST_ARCH}': DEADHAND APT repository publishes binary-amd64 packages only." >&2
    exit 1
fi
echo "[*] Installing DEADHAND RSA-4096 APT Archive Keyring..."
${SUDO} mkdir -p /usr/share/keyrings /etc/apt/sources.list.d
TMP_KEY="$(mktemp /tmp/deadhand_keyring.XXXXXX)"
if command -v curl >/dev/null 2>&1; then
    curl -fsSL "${REPO_BASE}/deadhand-archive-keyring.gpg" -o "${TMP_KEY}"
elif command -v wget >/dev/null 2>&1; then
    wget -qO "${TMP_KEY}" "${REPO_BASE}/deadhand-archive-keyring.gpg"
else
    echo "[!] curl or wget is required." >&2
    exit 1
fi
KEY_COLONS="$(gpg --batch --with-colons --import-options show-only --import "${TMP_KEY}" 2>/dev/null || true)"
PUB_COUNT="$(printf '%s\n' "${KEY_COLONS}" | awk -F: '/^pub:/ {c++} END {print c+0}')"
ACTUAL_FPR="$(printf '%s\n' "${KEY_COLONS}" | awk -F: '/^pub:/ {want=1; next} want && /^fpr:/ {print $10; exit}')"
if [ "${PUB_COUNT}" -ne 1 ] || [ "${ACTUAL_FPR}" != "${EXPECTED_FPR}" ]; then
    echo "[!] GPG keyring verification failed! Expected single key ${EXPECTED_FPR} (pub_count=${PUB_COUNT}, got=${ACTUAL_FPR})" >&2
    exit 1
fi
${SUDO} cp "${TMP_KEY}" "${KEYRING_PATH}"
${SUDO} chmod 0644 "${KEYRING_PATH}"

echo "[*] Configuring APT repository for Ubuntu / Kali Linux / Parrot OS / Debian..."
echo "deb [arch=${HOST_ARCH} signed-by=${KEYRING_PATH}] ${REPO_BASE} stable main" | ${SUDO} tee "${LIST_PATH}" >/dev/null

echo "[*] Updating APT index and installing deadhand..."
${SUDO} apt-get update -o Dir::Etc::sourcelist="sources.list.d/deadhand.list" -o Dir::Etc::sourceparts="-" -o APT::Get::List-Cleanup="0" || ${SUDO} apt-get update
${SUDO} apt-get install -y deadhand
echo "[+] DEADHAND installed! Launch GUI with: deadhand   |   CLI with: deadhand-cli --help"
