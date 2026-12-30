#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Запустите от root (или через sudo)." >&2
  exit 1
fi

REPO_URL="${SALLY_REPO_URL:-https://github.com/Fikisq/sally-vpn.git}"
REPO_DIR="${SALLY_REPO_DIR:-/opt/sally-vpn-repo}"

if ! command -v git >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq git python3
fi

if [ -d "$REPO_DIR/.git" ]; then
  git -C "$REPO_DIR" pull --ff-only -q || true
else
  git clone --depth 1 "$REPO_URL" "$REPO_DIR"
fi

if [ ! -t 0 ] && [ -r /dev/tty ]; then
  exec python3 -B "$REPO_DIR/sally-deploy/sally.py" "$@" </dev/tty
fi
exec python3 -B "$REPO_DIR/sally-deploy/sally.py" "$@"
