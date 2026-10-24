#!/usr/bin/env bash
# Install Docker Engine + Compose plugin from Docker's official apt repository (Ubuntu).
# Usage: sudo bash scripts/install-docker-ubuntu.sh
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Run with sudo: sudo bash $0" >&2
  exit 1
fi

. /etc/os-release
CODENAME="${UBUNTU_CODENAME:-$VERSION_CODENAME}"
TARGET_USER="${SUDO_USER:-}"
EXPECTED_FPR="9DC858229FC7DD38854AE2D88D81803C0EBFCD88"

echo "==> Installing prerequisites"
apt-get update
apt-get install -y ca-certificates curl gnupg

echo "==> Adding Docker's GPG key"
install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
chmod a+r /etc/apt/keyrings/docker.asc
FPR=$(gpg --show-keys --with-colons /etc/apt/keyrings/docker.asc | awk -F: '/^fpr/{print $10; exit}')
if [[ "$FPR" != "$EXPECTED_FPR" ]]; then
  echo "Docker GPG key fingerprint mismatch: got $FPR, expected $EXPECTED_FPR" >&2
  rm -f /etc/apt/keyrings/docker.asc
  exit 1
fi
echo "    fingerprint verified: $FPR"

echo "==> Adding the Docker apt repository ($CODENAME)"
cat > /etc/apt/sources.list.d/docker.sources <<EOF
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: $CODENAME
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
EOF

echo "==> Installing Docker Engine, CLI, containerd, Buildx and Compose"
apt-get update
apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

echo "==> Enabling and starting the Docker service"
systemctl enable --now docker.service containerd.service

if [[ -n "$TARGET_USER" && "$TARGET_USER" != "root" ]]; then
  echo "==> Adding $TARGET_USER to the docker group (run docker without sudo)"
  usermod -aG docker "$TARGET_USER"
fi

echo "==> Verifying"
docker --version
docker compose version
docker run --rm hello-world

echo
echo "Docker is installed."
if [[ -n "$TARGET_USER" && "$TARGET_USER" != "root" ]]; then
  echo "Log out and back in (or run 'newgrp docker') before using docker without sudo."
fi
