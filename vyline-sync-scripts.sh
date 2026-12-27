#!/system/bin/sh
# =====================================================================
# vyline-sync-scripts.sh — 電話側スクリプト一式の自動同期
#
# 設置先: /data/local/vyline/bin/vyline-sync-scripts.sh (権限 0755)
#
# 目的: vyline-galaxy のスクリプト更新を、QR や手動実行なしで電話へ
#   反映する。vyline-update.sh の先頭から呼ばれる (起動時・深夜02:00
#   の両方の更新経路)。同期に失敗してもイメージ更新は続ける。
#
# 流れ:
#   1. 対象7ファイルを GitHub main から $TMP へ取得 (各3回まで再試行)。
#   2. 全ファイルについて「空でない・先頭が #!・sh -n が通る」を確認。
#      1つでもNGなら何も置き換えず終了 (all-or-nothing)。
#   3. 現行ファイルを $BASE/bin/.script-bak/<日時>/ へ控えてから、
#      別名→rename で差し替える (実行中のスクリプトでも Text file
#      busy にならない。置き換えた service2 / tunnel2 / update.sh は
#      次回の起動・実行から有効になる)。
#
# 触らないもの: tunnel.conf / cf-token / data/ / storage/
# ログ: /data/local/vyline/update.log ([sync] 付き)
# =====================================================================

set -u

BASE=/data/local/vyline
BIN=$BASE/bin
UBUNTU=/data/local/ubuntu
SERVICE_D=/data/adb/service.d
RAW=https://raw.githubusercontent.com/almeki876/vyline-galaxy/main
CURL=/data/data/com.termux/files/usr/bin/curl
TMP=$BASE/.sync-tmp
ULOG=$BASE/update.log
BAKDIR=$BIN/.script-bak/$(date '+%Y%m%d-%H%M%S')

PATH=/system/bin:/system/xbin:/sbin:/data/data/com.termux/files/usr/bin
export PATH

log() {
  M="$(date '+%Y-%m-%d %H:%M:%S') [sync] $*"
  echo "$M"
  echo "$M" >> "$ULOG"
}

[ -x "$CURL" ] || { log "ERROR: Termux の curl が見つかりません"; exit 1; }
mkdir -p "$TMP" || { log "ERROR: $TMP を作れません"; exit 1; }

fetch() {
  # fetch <url> <dest> — 最大3回まで再試行する
  URL="$1"; DEST="$2"
  TRY=1
  while [ $TRY -le 3 ]; do
    if "$CURL" -fsL --connect-timeout 10 --max-time 60 -o "$DEST" "$URL"; then
      return 0
    fi
    TRY=$((TRY + 1))
    sleep 3
  done
  return 1
}

check_file() {
  # check_file <path> <name> — 空でない・先頭が #!・sh -n が通る・
  # 自分のファイル名マーカーを含む (別ファイル/切り捨てを弾く)
  F="$1"; NAME="$2"
  [ -s "$F" ] || return 1
  IFS= read -r FIRST < "$F" 2>/dev/null || return 1
  case "$FIRST" in
    '#!'*) ;;
    *) return 1 ;;
  esac
  /system/bin/sh -n "$F" 2>/dev/null || return 1
  grep -q "$NAME" "$F" || return 1
  return 0
}

install_file() {
  # install_file <tmpfile> <dest> — rename で差し替える
  SRC="$1"; DEST="$2"
  mkdir -p "$(dirname "$DEST")" || return 1
  cp "$SRC" "$DEST.new" || return 1
  chmod 0755 "$DEST.new" || return 1
  mv "$DEST.new" "$DEST" || return 1
  return 0
}

# ---- 取得 ---------------------------------------------------------------
# 形式: "<リポジトリ内のパス> <電話側の設置先>"
LIST="vyline-service2.sh $SERVICE_D/vyline.sh
vyline-tunnel2.sh $BIN/vyline-tunnel2.sh
vyline-start.sh $BIN/vyline-start.sh
vyline-update.sh $BIN/vyline-update.sh
vyline-sync-scripts.sh $BIN/vyline-sync-scripts.sh
ubuntu-install-cloudflared.sh $UBUNTU/usr/local/bin/ubuntu-install-cloudflared.sh
ubuntu-build-rootfs.sh $UBUNTU/usr/local/bin/ubuntu-build-rootfs.sh"

rm -f "$TMP"/*.sh "$TMP/.fail" "$TMP/.done"
FAIL=0
echo "$LIST" | while read -r NAME DEST; do
  [ -n "$NAME" ] || continue
  if ! fetch "$RAW/$NAME" "$TMP/$NAME"; then
    echo "FETCH_FAIL $NAME" >> "$TMP/.fail"
  fi
done
if [ -f "$TMP/.fail" ]; then
  log "ERROR: 取得に失敗したファイルがあります。何も置き換えません:"
  cat "$TMP/.fail" >> "$ULOG"
  rm -f "$TMP/.fail"
  exit 1
fi

# ---- 検証 (all-or-nothing) ------------------------------------------------
echo "$LIST" | while read -r NAME DEST; do
  [ -n "$NAME" ] || continue
  if ! check_file "$TMP/$NAME" "$NAME"; then
    echo "CHECK_FAIL $NAME" >> "$TMP/.fail"
  fi
done
if [ -f "$TMP/.fail" ]; then
  log "ERROR: 検証に失敗したファイルがあります。何も置き換えません:"
  cat "$TMP/.fail" >> "$ULOG"
  rm -f "$TMP/.fail"
  exit 1
fi

# ---- バックアップと差し替え ----------------------------------------------
mkdir -p "$BAKDIR" 2>/dev/null
echo "$LIST" | while read -r NAME DEST; do
  [ -n "$NAME" ] || continue
  [ -f "$DEST" ] && cp "$DEST" "$BAKDIR/$NAME" 2>/dev/null
  if install_file "$TMP/$NAME" "$DEST"; then
    echo "OK $NAME -> $DEST" >> "$TMP/.done"
  else
    echo "INSTALL_FAIL $NAME" >> "$TMP/.fail"
  fi
done
if [ -f "$TMP/.fail" ]; then
  log "ERROR: 設置に失敗したファイルがあります (成功分は適用済み)。バックアップ: $BAKDIR"
  cat "$TMP/.fail" >> "$ULOG"
  cat "$TMP/.done" >> "$ULOG" 2>/dev/null
  rm -f "$TMP/.fail" "$TMP/.done"
  exit 1
fi

log "スクリプト7件を同期しました (バックアップ: $BAKDIR)。service2/tunnel2 は次回起動・実行から新版になります"
# バックアップは直近5件だけ残す (毎晩増えて容量を圧迫しない)
ls -1d "$BIN"/.script-bak/*/ 2>/dev/null | sort | head -n -5 | while read -r D; do
  case "$D" in
    "$BIN"/.script-bak/*/) rm -rf "$D" 2>/dev/null ;;
  esac
done
rm -f "$TMP/.done"
exit 0
