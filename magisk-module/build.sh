#!/bin/sh
# Magisk モジュール ZIP を組み立てる。
# 使い方: sh build.sh [出力ZIPパス]
# スクリプト本体は ../phone-scripts/ のものをそのまま取り込む（二重管理しない）。
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SRC="$HERE/../phone-scripts"
VER=$(sed -n 's/^version=v//p' "$HERE/module.prop")
OUT=${1:-"$HERE/../vyline-galaxy-magisk-v$VER.zip"}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

mkdir -p "$WORK/scripts" "$WORK/META-INF/com/google/android"
cp "$HERE/module.prop" "$HERE/customize.sh" "$HERE/uninstall.sh" "$HERE/action.sh" "$WORK/"
cp "$SRC/vyline-start.sh" "$SRC/vyline-service2.sh" \
   "$SRC/vyline-update.sh" "$SRC/vyline-sync-scripts.sh" \
   "$SRC/vyline-tunnel2.sh" \
   "$SRC/ubuntu-build-rootfs.sh" "$SRC/ubuntu-install-cloudflared.sh" \
   "$WORK/scripts/"
cp "$HERE/META-INF/com/google/android/update-binary" \
   "$HERE/META-INF/com/google/android/updater-script" \
   "$WORK/META-INF/com/google/android/"

rm -f "$OUT"
(cd "$WORK" && zip -r -X "$OUT" . >/dev/null)
echo "built: $OUT"
unzip -l "$OUT"
