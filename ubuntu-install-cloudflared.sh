#!/bin/sh
# =====================================================================
# ubuntu-install-cloudflared.sh — Ubuntu の中に cloudflared を入れる
#
# 実行場所: Ubuntu の chroot の中 (root)
# 設置先:   /usr/local/bin/cloudflared
#
# Ubuntu の中は名前解決 (resolv.conf + use-vc) も証明書も正常なので、
# 公式リリースをそのままダウンロードするだけでよい。
# 設置済みで動くものがあれば取り直さない。
# =====================================================================

set -u

DEST=/usr/local/bin/cloudflared
URL=https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-arm64

if [ -x "$DEST" ] && "$DEST" --version >/dev/null 2>&1; then
  echo "already installed: $($DEST --version)"
  exit 0
fi

TMP=$DEST.new
rm -f "$TMP"
if command -v curl >/dev/null 2>&1; then
  curl -fL --connect-timeout 20 -o "$TMP" "$URL" || { echo "download failed (curl)"; exit 1; }
elif command -v wget >/dev/null 2>&1; then
  wget -O "$TMP" "$URL" || { echo "download failed (wget)"; exit 1; }
else
  echo "curl/wget がありません。先に: apt-get update && apt-get install -y curl"
  exit 1
fi

chmod 0755 "$TMP"
# rename で差し替える (実行中でも Text file busy にならない)
mv "$TMP" "$DEST"
"$DEST" --version
echo "installed: $DEST"
