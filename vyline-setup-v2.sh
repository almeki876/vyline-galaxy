#!/system/bin/sh
# =====================================================================
# vyline-setup-v2.sh — 堅牢版スタック (監視2 + トンネル2) の導入
#
# 実行: ファイルに落としてから root で実行する (対話入力は無いので
#       パイプ実行でも構わないが、従来通りファイル実行を推奨)。
#
# 前提: 旧セットアップで tunnel.conf と cf-token が電話に保存済みで
#       あること。無ければ先に vyline-setup-all.sh を実行すること。
#
# 流れ:
#   段階0 旧スタックを止める (service.d を外し、残っているプロセスを
#         止める)。自分の cmdline に一致しないパターンで探す。
#   段階1 スクリプト一式を新しく取り、別名→rename で差し替える
#         (実行中でも Text file busy にならない)。
#   段階2 Ubuntu の中に cloudflared を入れる (設置済みなら取り直さない)。
#   段階3 設定ファイルの有無を確認する。
#   段階4 新しい監視 (service2) を起動し、ログの末尾を表示する。
# データ (data/ と storage/) には触らない。
# =====================================================================

set -u

BASE=/data/local/vyline
BIN=$BASE/bin
UBUNTU=/data/local/ubuntu
SERVICE_D=/data/adb/service.d
RAW=https://raw.githubusercontent.com/almeki876/vyline-galaxy/main
CURL=/data/data/com.termux/files/usr/bin/curl
BB=/data/data/com.termux/files/usr/bin/busybox
TOYBOX=/system/bin/toybox
TMP=$BASE/.setup-v2-tmp

PATH=/system/bin:/system/xbin:/sbin:/data/data/com.termux/files/usr/bin
export PATH

say() { echo "[setup-v2] $*"; }
die() { echo "[setup-v2] ERROR: $*" >&2; exit 1; }

[ "$(id -u)" = "0" ] || die "root で実行してください (su -c)"
[ -x "$CURL" ] || die "Termux の curl が見つかりません"
mkdir -p "$BASE" "$BIN" "$TMP" "$SERVICE_D"

fetch() {
  # fetch <url> <dest> — 最大6回まで再試行する
  URL="$1"; DEST="$2"
  TRY=1
  while [ $TRY -le 6 ]; do
    if "$CURL" -fsL --connect-timeout 20 -o "$DEST" "$URL"; then
      return 0
    fi
    say "取得に失敗 (試行 $TRY): $URL"
    sleep 5
    TRY=$((TRY + 1))
  done
  die "取得できませんでした: $URL"
}

install_file() {
  # install_file <tmpfile> <dest> <mode> — rename で差し替える
  SRC="$1"; DEST="$2"; MODE="$3"
  mkdir -p "$(dirname "$DEST")"
  cp "$SRC" "$DEST.new" || die "コピーに失敗: $DEST"
  chmod "$MODE" "$DEST.new"
  mv "$DEST.new" "$DEST" || die "差し替えに失敗: $DEST"
  say "設置: $DEST"
}

# ---- 段階0: 旧スタックを止める ------------------------------------------
say "段階0: 旧スタックを止めます"
if [ -f "$SERVICE_D/vyline.sh" ]; then
  mv "$SERVICE_D/vyline.sh" "$SERVICE_D/vyline.sh.off" 2>/dev/null
fi
for p in /proc/[0-9]*; do
  if grep -qaE 'vyline-tunne[l]|cloudflare[d]|Vyline/backend|vyline-star[t]|service[.]d/vyline' "$p/cmdline" 2>/dev/null; then
    kill "${p#/proc/}" 2>/dev/null
  fi
done
sleep 2
say "段階0: 完了"

# ---- 段階1: スクリプト一式 ------------------------------------------------
say "段階1: スクリプトを取り寄せます"
fetch "$RAW/vyline-service2.sh" "$TMP/vyline-service2.sh"
fetch "$RAW/vyline-tunnel2.sh" "$TMP/vyline-tunnel2.sh"
fetch "$RAW/vyline-start.sh" "$TMP/vyline-start.sh"
fetch "$RAW/vyline-update.sh" "$TMP/vyline-update.sh"
fetch "$RAW/vyline-sync-scripts.sh" "$TMP/vyline-sync-scripts.sh"
fetch "$RAW/ubuntu-install-cloudflared.sh" "$TMP/ubuntu-install-cloudflared.sh"
fetch "$RAW/ubuntu-build-rootfs.sh" "$TMP/ubuntu-build-rootfs.sh"

install_file "$TMP/vyline-service2.sh" "$SERVICE_D/vyline.sh" 0755
install_file "$TMP/vyline-tunnel2.sh" "$BIN/vyline-tunnel2.sh" 0755
install_file "$TMP/vyline-start.sh" "$BIN/vyline-start.sh" 0755
install_file "$TMP/vyline-update.sh" "$BIN/vyline-update.sh" 0755
install_file "$TMP/vyline-sync-scripts.sh" "$BIN/vyline-sync-scripts.sh" 0755
install_file "$TMP/ubuntu-install-cloudflared.sh" "$UBUNTU/usr/local/bin/ubuntu-install-cloudflared.sh" 0755
install_file "$TMP/ubuntu-build-rootfs.sh" "$UBUNTU/usr/local/bin/ubuntu-build-rootfs.sh" 0755
say "段階1: 完了"

# ---- 段階2: Ubuntu の中に cloudflared --------------------------------------
say "段階2: Ubuntu の中に cloudflared を入れます (設置済みなら取り直しません)"
is_mounted() { grep -q " $1 " /proc/mounts; }
if ! is_mounted "$UBUNTU/proc"; then $BB mount -t proc proc "$UBUNTU/proc" 2>/dev/null; fi
if ! is_mounted "$UBUNTU/sys"; then $BB mount --rbind /sys "$UBUNTU/sys" 2>/dev/null; fi
if ! is_mounted "$UBUNTU/dev"; then $BB mount --rbind /dev "$UBUNTU/dev" 2>/dev/null; fi
if ! is_mounted "$UBUNTU/run"; then $BB mount -t tmpfs -o mode=755,nosuid,nodev tmpfs "$UBUNTU/run" 2>/dev/null; fi
$TOYBOX chroot "$UBUNTU" /usr/bin/env -i \
  PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/root \
  /bin/sh /usr/local/bin/ubuntu-install-cloudflared.sh \
  || die "cloudflared の導入に失敗しました"
say "段階2: 完了"

# ---- 段階3: 設定の確認 --------------------------------------------------------
if [ -f "$BASE/tunnel.conf" ] && [ -s "$BASE/cf-token" ]; then
  say "段階3: トンネルの設定 (tunnel.conf / cf-token) を確認しました"
else
  say "段階3: 注意: tunnel.conf か cf-token がありません。トンネルは動きません (Vyline 本体は動きます)。先に vyline-setup-all.sh を実行してください"
fi
if [ -f "$BASE/tunnel.disabled" ]; then
  say "段階3: 注意: tunnel.disabled があるためトンネルは起動しません (恒久オフのスイッチ)"
fi

# ---- 段階4: 監視を起動 ----------------------------------------------------------
say "段階4: 新しい監視 (service2) を起動します"
rm -f "$BASE/.boots2"
nohup /system/bin/sh "$SERVICE_D/vyline.sh" >> "$BASE/service2-start.log" 2>&1 &
sleep 20
say "==== service.log の末尾 ===="
tail -n 15 "$BASE/service.log" 2>/dev/null
say "============================"
say "完了しました。Vyline は http://127.0.0.1:3000 、外からは https://vyline.slimy-avatar935.workers.dev です"
say "様子は $BASE/service.log と $BASE/tunnel2.log で確認できます"
