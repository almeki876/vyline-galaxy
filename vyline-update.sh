#!/system/bin/sh
# =====================================================================
# vyline-update.sh — Vyline 自動更新スクリプト (Android 側 / root)
#
# 設置先: /data/local/vyline/bin/vyline-update.sh (権限 0755)
#
# 流れ:
#   1. Ubuntu ビルドセッション (別の単一 chroot) に入り、
#      ubuntu-build-rootfs.sh にイメージの pull と rootfs の
#      ステージングを任せる。新イメージが無ければそこで終了 (no-op)。
#   2. 新しい rootfs がステージングされたら (READY フラグ):
#      稼働中サーバーを止め、rootfs -> rootfs.prev へ退避し、
#      ステージングを rootfs へ繰り上げて再起動する。
#   3. 120 秒以内に /healthz が返らなければロールバックする
#      (rootfs.prev を戻して再起動。監視側 service2 の起動待ちと
#      同じ長さにする。短いと遅いだけの新版を誤って戻してしまう)。
#   4. 成功したら rootfs.prev を削除し、.image-id を更新する。
#
# 安全装置:
#   - /data/local/vyline/data と /storage には一切触れない
#     (削除対象は rootfs / rootfs.prev / ステージングのみで、
#      パスを case で検証してから rm する)
#   - 実行中は .updating フラグを立て、watchdog の再起動と競合しない
#   - 手動実行も可能 (watchdog 経由でなくても単独で動く)
#
# 終了コード: 0=成功/新イメージなし、1=失敗 (再試行してよい)、
#   2=ロールバック済み (同じイメージをその晩に再試行しない)
# ログ: /data/local/vyline/update.log
# =====================================================================

set -u

BASE=/data/local/vyline
BIN=$BASE/bin
U=/data/local/ubuntu
BUILD=$U/vyline-build
STAGE=$U/vyline-rootfs-new
ROOTFS=$BASE/rootfs
PREV=$BASE/rootfs.prev
PIDFILE=$BASE/vyline.pid
FLAG=$BASE/.updating
IDFILE=$BASE/.image-id
ULOG=$BASE/update.log
SERVER_LOG=$BASE/server.log
BB=/data/data/com.termux/files/usr/bin/busybox
TOYBOX=/system/bin/toybox
HEALTH_URL=http://127.0.0.1:3000/healthz

PATH=/system/bin:/system/xbin:/sbin:/vendor/bin
export PATH

log() {
  # 512KB を超えたら後ろ 256KB だけ残す (無制限に育てない)
  if [ -f "$ULOG" ] && [ "$(wc -c < "$ULOG" 2>/dev/null || echo 0)" -gt 524288 ]; then
    tail -c 262144 "$ULOG" > "$ULOG.tmp" 2>/dev/null && mv "$ULOG.tmp" "$ULOG"
  fi
  M="$(date '+%Y-%m-%d %H:%M:%S') [update] $*"
  echo "$M"
  echo "$M" >> "$ULOG"
}

is_mounted() {
  grep -q " $1 " /proc/mounts
}

# $1 配下のマウントを深いものから順に外す (失敗したら lazy で外す)
unmount_tree() {
  for MP in $(awk -v root="$1" '$2 == root || index($2, root "/") == 1 {print $2}' /proc/mounts | $BB sort -r); do
    $BB umount "$MP" 2>/dev/null || $BB umount -l "$MP" 2>/dev/null || log "WARN: umount に失敗: $MP"
  done
}

# rm -rf の対象パスが想定どおりか検証する (data / storage を守る)
check_deletable() {
  case "$1" in
    /data/local/vyline/rootfs|/data/local/vyline/rootfs.prev|/data/local/ubuntu/vyline-rootfs-new)
      return 0 ;;
    *)
      log "ERROR: 削除対象として想定外のパスです: $1"
      return 1 ;;
  esac
}

stop_vyline() {
  if [ -f "$PIDFILE" ]; then
    P=$(cat "$PIDFILE" 2>/dev/null)
    case "$P" in ''|*[!0-9]*) P="" ;; esac
    if [ -n "$P" ] && kill -0 "$P" 2>/dev/null; then
      log "stopping vyline (pid $P)"
      kill "$P" 2>/dev/null
      N=0
      while kill -0 "$P" 2>/dev/null && [ $N -lt 15 ]; do
        sleep 1
        N=$((N + 1))
      done
      if kill -0 "$P" 2>/dev/null; then
        log "force killing pid $P"
        kill -9 "$P" 2>/dev/null
        sleep 2
      fi
    fi
  fi
  rm -f "$PIDFILE"
}

start_vyline_bg() {
  "$BIN/vyline-start.sh" >> "$SERVER_LOG" 2>&1 &
}

# $1 = タイムアウト秒数。/healthz が ok を返したら 0。
# JSON の空白の有無に依存しない ({"ok": true} でも通す)。
wait_health() {
  N=0
  while [ $N -lt "$1" ]; do
    if $BB wget -q -O - "$HEALTH_URL" 2>/dev/null | $BB grep -Eq '"ok":[[:space:]]*true'; then
      return 0
    fi
    sleep 3
    N=$((N + 3))
  done
  return 1
}

# pidfile のプロセスが生きているか。healthz だけでは、止め損ねた
# 旧プロセスが応答している場合に新版の成功と誤判定してしまう。
vyline_pid_alive() {
  [ -f "$PIDFILE" ] || return 1
  P=$(cat "$PIDFILE" 2>/dev/null)
  case "$P" in ''|*[!0-9]*) return 1 ;; esac
  kill -0 "$P" 2>/dev/null
}

# Ubuntu セッション用のマウント一式 (冪等。実証済みの構成)
ubuntu_mounts() {
  if ! is_mounted "$U"; then
    $BB mount --bind "$U" "$U" || log "WARN: ubuntu self-bind に失敗"
    $BB mount --make-rslave "$U" 2>/dev/null
  fi
  if ! is_mounted "$U/dev"; then
    $BB mount --rbind /dev "$U/dev" || log "WARN: ubuntu dev のマウントに失敗"
    $BB mount --make-rslave "$U/dev" 2>/dev/null
  fi
  if ! is_mounted "$U/proc"; then
    $BB mount -t proc proc "$U/proc" || log "WARN: ubuntu proc のマウントに失敗"
  fi
  if ! is_mounted "$U/sys"; then
    $BB mount --rbind /sys "$U/sys" || log "WARN: ubuntu sys のマウントに失敗"
    $BB mount --make-rslave "$U/sys" 2>/dev/null
  fi
  if ! is_mounted "$U/run"; then
    $BB mount -t tmpfs tmpfs "$U/run" || log "WARN: ubuntu run のマウントに失敗"
  fi
}

# ---- 前提チェック -------------------------------------------------------
if [ ! -x "$BB" ]; then
  log "ERROR: busybox が見つかりません: $BB"
  exit 1
fi
if [ ! -x "$TOYBOX" ]; then
  log "ERROR: toybox が見つかりません: $TOYBOX"
  exit 1
fi
if [ ! -f "$U/usr/local/bin/ubuntu-build-rootfs.sh" ]; then
  log "ERROR: ubuntu-build-rootfs.sh が Ubuntu 側に設置されていません"
  exit 1
fi

# ---- 多重実行防止 + メンテナンスフラグ ----------------------------------
if [ -e "$FLAG" ]; then
  C=$(cat "$FLAG" 2>/dev/null)
  case "$C" in
    ''|*[!0-9]*) : ;;
    *)
      if [ "$C" != "$$" ] && kill -0 "$C" 2>/dev/null; then
        log "別の更新が実行中です (pid $C)。終了します"
        exit 1
      fi
      ;;
  esac
fi
echo $$ > "$FLAG"
trap 'rm -f "$FLAG"' 0

log "=== update check started ==="

# スクリプト自体の同期 (失敗してもイメージ更新は続ける)
if [ -x "$BIN/vyline-sync-scripts.sh" ]; then
  /system/bin/sh "$BIN/vyline-sync-scripts.sh" >> "$ULOG" 2>&1 \
    || log "WARN: スクリプト同期に失敗しました (イメージ更新は続けます)"
fi

# ---- 状態ファイルの受け渡し準備 -----------------------------------------
# 現在のイメージ ID を Ubuntu 側から読める場所へ渡す
mkdir -p "$BUILD"
rm -f "$BUILD/READY" "$BUILD/image-id.new" "$BUILD/result.txt"
if [ -f "$IDFILE" ]; then
  cp "$IDFILE" "$BUILD/image-id.current"
else
  : > "$BUILD/image-id.current"
fi

# ---- Ubuntu セッションでビルド -------------------------------------------
ubuntu_mounts
log "Ubuntu セッションでイメージを確認します (podman pull ...)"
$TOYBOX chroot "$U" /usr/bin/env -i \
  HOME=/root TERM=xterm \
  PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  /bin/bash -lc 'exec /usr/local/bin/ubuntu-build-rootfs.sh' >> "$ULOG" 2>&1
BUILD_RC=$?
if [ $BUILD_RC -ne 0 ]; then
  log "ERROR: ビルドに失敗しました (rc=$BUILD_RC)。詳細は $ULOG を確認してください"
  exit 1
fi

if [ ! -e "$BUILD/READY" ]; then
  log "新しいイメージはありません。何もしません"
  exit 0
fi

NEWID=$(cat "$BUILD/image-id.new" 2>/dev/null)
if [ -z "$NEWID" ]; then
  log "ERROR: READY なのに image-id.new がありません。入れ替えを中止します"
  exit 1
fi
if [ ! -f "$STAGE/usr/local/bin/vyline-entrypoint" ] || [ ! -f "$STAGE/app/package.json" ]; then
  log "ERROR: ステージングされた rootfs が不完全です。入れ替えを中止します"
  exit 1
fi

# ---- rootfs の入れ替え ----------------------------------------------------
log "新しいイメージ ($NEWID) を適用します"
if [ ! -d "$ROOTFS" ]; then
  log "ERROR: 現在の rootfs が見つかりません: $ROOTFS"
  exit 1
fi

stop_vyline
unmount_tree "$ROOTFS"

if [ -e "$PREV" ]; then
  # 前回の残骸があれば片付ける (rootfs.prev は削除してよい対象)
  unmount_tree "$PREV"
  if check_deletable "$PREV"; then
    rm -rf "$PREV"
  fi
fi
if ! mv "$ROOTFS" "$PREV"; then
  log "ERROR: 現在の rootfs を退避できません。入れ替えを中止して再起動します"
  start_vyline_bg
  exit 1
fi
if ! mv "$STAGE" "$ROOTFS"; then
  log "ERROR: 新しい rootfs を配置できません。旧 rootfs を戻して再起動します"
  mv "$PREV" "$ROOTFS"
  start_vyline_bg
  exit 1
fi

start_vyline_bg
if wait_health 120 && vyline_pid_alive; then
  log "更新に成功しました: image $NEWID"
  echo "$NEWID" > "$IDFILE" || log "WARN: .image-id を書けませんでした (次回に同じイメージを再適用します)"
  unmount_tree "$PREV"
  if check_deletable "$PREV"; then
    rm -rf "$PREV"
  fi
  rm -f "$BUILD/READY"
  exit 0
fi

# ---- ロールバック -----------------------------------------------------------
log "ERROR: 新しい rootfs でヘルスチェックが通りませんでした。ロールバックします"
stop_vyline
unmount_tree "$ROOTFS"
if check_deletable "$ROOTFS"; then
  rm -rf "$ROOTFS"
fi
if ! mv "$PREV" "$ROOTFS"; then
  log "ERROR: ロールバックの rootfs 復帰に失敗しました。手動確認が必要です"
fi
start_vyline_bg
if wait_health 120; then
  log "ロールバック完了。以前のバージョンで起動しています"
else
  log "ERROR: ロールバック後もヘルスチェックが通りません。watchdog.log と server.log を確認してください"
fi
rm -f "$BUILD/READY"
# 同じイメージをその晩に再試行させないため、通常の失敗 (1) と分ける
exit 2
