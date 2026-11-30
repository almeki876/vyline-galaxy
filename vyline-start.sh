#!/system/bin/sh
# =====================================================================
# vyline-start.sh — Vyline 起動スクリプト (Android 側 / root で実行)
#
# 設置先: /data/local/vyline/bin/vyline-start.sh (権限 0755)
#
# 役割:
#   1. rootfs へのマウント一式を冪等に用意する (済んでいるものは飛ばす)
#   2. toybox chroot で Vyline の rootfs に「一度だけ」入り、
#      エントリポイントをフォアグラウンドで exec する
#
# 注意 (Samsung Rooting Restriction):
#   root のプロセス系譜は root を一度しか変更できない。したがって本
#   スクリプトは必ず Android 側から直接実行すること。別の chroot
#   セッションの中から呼んではいけない。
#
# 本スクリプトは exec でサーバー本体に置き換わる。PID は exec を通じて
# 引き継がれるため、起動直前に自分の PID を pidfile へ書いておくと、
# 最終的な bun プロセスの PID がそのまま記録される。
# =====================================================================

set -u

BASE=/data/local/vyline
R=$BASE/rootfs
DATA=$BASE/data
STORAGE=$BASE/storage
BB=/data/data/com.termux/files/usr/bin/busybox
TOYBOX=/system/bin/toybox
PIDFILE=$BASE/vyline.pid

PATH=/system/bin:/system/xbin:/sbin:/vendor/bin
export PATH

log() {
  echo "[vyline-start] $*"
}

# $1 (マウントポイント) がマウント済みかどうかを /proc/mounts で判定
is_mounted() {
  grep -q " $1 " /proc/mounts
}

# ---- 前提チェック ---------------------------------------------------
if [ ! -x "$BB" ]; then
  log "ERROR: busybox が見つかりません: $BB"
  exit 1
fi
if [ ! -x "$TOYBOX" ]; then
  log "ERROR: toybox が見つかりません: $TOYBOX"
  exit 1
fi
if [ ! -d "$R/app" ]; then
  log "ERROR: rootfs が見つかりません: $R"
  exit 1
fi

# データ置き場は存在しなければ作る (中身を消すことは決してしない)
mkdir -p "$DATA" "$STORAGE"

# ---- pidfile ---------------------------------------------------------
# exec 後も PID は変わらないため、ここで書いた PID が bun の PID になる
echo $$ > "$PIDFILE"
log "starting vyline (pid $$) rootfs=$R"

# ---- マウント (冪等。再起動で全て消えるため毎回張り直す) -------------
if ! is_mounted "$R/proc"; then
  $BB mount -t proc proc "$R/proc" || log "WARN: proc のマウントに失敗"
fi
if ! is_mounted "$R/sys"; then
  $BB mount --rbind /sys "$R/sys" || log "WARN: sys のマウントに失敗"
fi
if ! is_mounted "$R/dev"; then
  $BB mount --rbind /dev "$R/dev" || log "WARN: dev のマウントに失敗"
fi
if ! is_mounted "$R/dev/shm"; then
  [ -d "$R/dev/shm" ] || mkdir -p "$R/dev/shm"
  $BB mount -t tmpfs -o mode=1777 tmpfs "$R/dev/shm" || log "WARN: dev/shm のマウントに失敗"
fi
if ! is_mounted "$R/app/data"; then
  $BB mount --bind "$DATA" "$R/app/data" || log "WARN: data のバインドに失敗"
fi
if ! is_mounted "$R/app/storage"; then
  $BB mount --bind "$STORAGE" "$R/app/storage" || log "WARN: storage のバインドに失敗"
fi

# ---- 起動 -------------------------------------------------------------
# イメージに焼かれている環境変数は bare chroot では引き継がれないため、
# ここで全て明示的に渡し直す。これが本系譜で唯一の chroot である。
exec $TOYBOX chroot "$R" /usr/bin/env -i \
  PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  HOME=/home/bun \
  NODE_ENV=production \
  VYLINE_HOST=0.0.0.0 \
  PORT=3000 \
  VYLINE_DATA_DIR=/app/data \
  VYLINE_STORAGE_DIR=/app/storage \
  VYLINE_CDN_CACHE_DIR=/app/storage/cache/cdn-cache \
  VYLINE_ICON_CACHE_DIR=/app/storage/cache/icons \
  VYLINE_MEDIA_STORAGE_DIR=/app/storage/saved-media \
  VYLINE_LAN_ACCESS=true \
  /bin/sh -c "cd /app && exec /usr/local/bin/vyline-entrypoint bun Vyline/backend/src/index.ts"
