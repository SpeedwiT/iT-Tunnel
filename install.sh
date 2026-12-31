#!/usr/bin/env bash
set -euo pipefail

REPO="SpeedwiT/iT-Tunnel"
INSTALL_DIR="/usr/local/bin"
BIN="ittunnel"

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) GOARCH="amd64" ;;
  aarch64|arm64) GOARCH="arm64" ;;
  *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
if [[ "$OS" != "linux" ]]; then
  echo "Currently only Linux prebuilt binaries are supported (detected: $OS)." >&2
  exit 1
fi

ASSET="ittunnel-linux-${GOARCH}"
URL="https://github.com/${REPO}/releases/latest/download/${ASSET}"

echo "[iT Tunnel] Downloading ${ASSET} from ${REPO}..."
curl -fL --progress-bar "$URL" -o "/tmp/${BIN}"
chmod +x "/tmp/${BIN}"
sudo mv "/tmp/${BIN}" "${INSTALL_DIR}/${BIN}"

echo "[iT Tunnel] Installed to ${INSTALL_DIR}/${BIN}"
"${INSTALL_DIR}/${BIN}" version
echo "Run 'sudo ittunnel menu' to start the interactive wizard."
