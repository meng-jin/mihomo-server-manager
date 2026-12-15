#!/usr/bin/env bash
set -euo pipefail

if [ "${EUID:-$(id -u)}" -ne 0 ]; then
  echo "请使用 root 身份运行" >&2
  exit 1
fi

SCRIPT_URL="https://raw.githubusercontent.com/meng-jin/mihomo-server-manager/main/mihomo-manager.sh"
DEST="/usr/local/sbin/mihomo-manager"

mkdir -p /usr/local/sbin
curl -fsSL "$SCRIPT_URL" -o "$DEST"
chmod +x "$DEST"

if [ -t 0 ]; then
  exec "$DEST" "$@"
elif [ -r /dev/tty ]; then
  exec "$DEST" "$@" </dev/tty
else
  echo "当前没有可用的交互终端，请下载后手动运行：$DEST" >&2
  exit 1
fi
