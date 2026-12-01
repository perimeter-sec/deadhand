#!/usr/bin/env bash
set -euo pipefail

REPO_BASE="https://raw.githubusercontent.com/AmaQi701/spectre-recon/apt-repo"
KEYRING_PATH="/usr/share/keyrings/spectre-archive-keyring.gpg"
LIST_PATH="/etc/apt/sources.list.d/spectre.list"

if [ "$(id -u)" -ne 0 ]; then
    SUDO="sudo"
else
    SUDO=""
fi

echo "[*] Installing SPECTRE RSA-4096 APT Archive Keyring..."
${SUDO} mkdir -p /usr/share/keyrings /etc/apt/sources.list.d
if command -v curl >/dev/null 2>&1; then
    ${SUDO} curl -fsSL "${REPO_BASE}/spectre-archive-keyring.gpg" -o "${KEYRING_PATH}"
elif command -v wget >/dev/null 2>&1; then
    ${SUDO} wget -qO "${KEYRING_PATH}" "${REPO_BASE}/spectre-archive-keyring.gpg"
else
    echo "[!] curl or wget is required." >&2
    exit 1
fi
${SUDO} chmod 0644 "${KEYRING_PATH}"

echo "[*] Configuring APT repository for Ubuntu / Kali Linux / Parrot OS / Debian..."
echo "deb [arch=amd64 signed-by=${KEYRING_PATH}] ${REPO_BASE} stable main" | ${SUDO} tee "${LIST_PATH}" >/dev/null

echo "[*] Updating APT index and installing spectre..."
${SUDO} apt-get update -o Dir::Etc::sourcelist="sources.list.d/spectre.list" -o Dir::Etc::sourceparts="-" -o APT::Get::List-Cleanup="0" || ${SUDO} apt-get update
${SUDO} apt-get install -y spectre
echo "[+] SPECTRE installed! Launch GUI with: spectre   |   CLI with: spectre-cli --help"
