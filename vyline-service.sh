#!/system/bin/sh
# =====================================================================
# vyline-service.sh — Magisk service.d 用 常駐監視スクリプト (watchdog)
#
# 設置先: /data/adb/service.d/vyline.sh (権限 0755)
#         ※ ファイル名は vyline.sh にして設置すること
#
# 役割:
#   1. 起動完了 (sys.boot_completed) とネットワーク到達を待つ
#   2. vyline-start.sh をバックグラウンドで起動し、pidfile 経由で監視
#   3. 30 秒ごとに /healthz を確認し、プロセス死亡またはヘルス失敗
#      4 回連続で再起動する (再起動カウンタ + バックオフ付き)
#   4. 毎日 02:00 を過ぎたら vyline-update.sh を 1 日 1 回だけ実行する
#
# 更新スクリプトとの協調:
#   更新中は /data/local/vyline/.updating (中身 = 更新スクリプトの PID)
#   が存在する。その間 watchdog は再起動を行わない。更新スクリプトが
#   異常終了してフラグが残った場合は、PID が死んでいて 1 分以上経過
#   したものを stale とみなして掃除する。
# =====================================================================

set -u

BASE=/data/local/vyline
BIN=$BASE/bin
LOG=$BASE/watchdog.log
SERVER_LOG=$BASE/server.log
PIDFILE=$BASE/vyline.pid
FLAG=$BASE/.updating
LAST_NIGHTLY=$BASE/.last-nightly-update
BB=/data/data/com.termux/files/usr/bin/busybox
HEALTH_URL=http://127.0.0.1:3000/healthz

PATH=/system/bin:/system/xbin:/sbin:/vendor/bin
export PATH

mkdir -p "$BASE"

log() {
  echo "$(date '+%Y-%m-%d %H:%M:%S') [watchdog] $*" >> "$LOG"
}

# ログ肥大対策: 起動時に 5MB を超えていたら世代交代する
if [ -f "$LOG" ]; then
  SIZE=$(wc -c < "$LOG" 2>/dev/null || echo 0)
  case "$SIZE" in ''|*[!0-9]*) SIZE=0 ;; esac
  if [ "$SIZE" -gt 5242880 ]; then
    mv "$LOG" "$LOG.old"
  fi
fi

# ---- 起動完了待ち -----------------------------------------------------
log "service started; waiting for sys.boot_completed"
while [ "$(getprop sys.boot_completed 2>/dev/null)" != "1" ]; do
  sleep 5
done
log "boot completed"

# ---- ネットワーク待ち (最大約3分。Vyline 自体はローカルで起動できる ---
# ---- ため、タイムアウトしても起動は進める) ------------------------------
NET_WAIT=0
while [ $NET_WAIT -lt 36 ]; do
  if $BB ping -c 1 -W 3 1.1.1.1 >/dev/null 2>&1; then
    log "network reachable"
    break
  fi
  NET_WAIT=$((NET_WAIT + 1))
  sleep 5
done
if [ $NET_WAIT -ge 36 ]; then
  log "WARN: network wait timed out; starting anyway"
fi

# ---- ヘルパー ----------------------------------------------------------
server_pid() {
  if [ -f "$PIDFILE" ]; then
    P=$(cat "$PIDFILE" 2>/dev/null)
    case "$P" in
      ''|*[!0-9]*) echo "" ;;
      *) echo "$P" ;;
    esac
  else
    echo ""
  fi
}

server_alive() {
  P=$(server_pid)
  [ -n "$P" ] && kill -0 "$P" 2>/dev/null
}

health_ok() {
  $BB wget -q -O - "$HEALTH_URL" 2>/dev/null | $BB grep -q '"ok":true'
}

# ---- 監視ループ ---------------------------------------------------------
RESTARTS=0
HEALTH_FAILS=0
UPD_PID=""

log "watchdog loop started"
while true; do
  # 更新が終わっていたら起動 PID の記録をリセット
  if [ ! -e "$FLAG" ]; then
    UPD_PID=""
  fi

  # --- 深夜 02:00 の自動更新 (1 日 1 回) ---
  TODAY=$(date '+%Y-%m-%d')
  HOUR=$(date '+%H')
  LASTRUN=""
  if [ -f "$LAST_NIGHTLY" ]; then
    LASTRUN=$(cat "$LAST_NIGHTLY" 2>/dev/null)
  fi
  case "$HOUR" in ''|*[!0-9]*) HOUR=0 ;; esac
  if [ "$HOUR" -ge 2 ] && [ "$LASTRUN" != "$TODAY" ]; then
    # 先に日付を記録する: 更新が失敗しても同日中は再実行しない
    echo "$TODAY" > "$LAST_NIGHTLY"
    log "nightly update: launching vyline-update.sh"
    "$BIN/vyline-update.sh" >/dev/null 2>&1 &
    UPD_PID=$!
    # 更新スクリプトが .updating を作るまで少し待つ (競合回避)
    sleep 5
    continue
  fi

  # --- メンテナンス中は監視しない ---
  if [ -n "$UPD_PID" ] && kill -0 "$UPD_PID" 2>/dev/null; then
    sleep 10
    continue
  fi
  if [ -e "$FLAG" ]; then
    C=$(cat "$FLAG" 2>/dev/null)
    STALE=0
    case "$C" in
      ''|*[!0-9]*) STALE=0 ;;                    # 作成直後は待つ
      *) kill -0 "$C" 2>/dev/null || STALE=1 ;;  # PID が死んでいれば stale 候補
    esac
    if [ $STALE -eq 1 ] && [ -n "$($BB find "$FLAG" -mmin +1 2>/dev/null)" ]; then
      log "stale maintenance flag (pid $C) removed"
      rm -f "$FLAG"
    else
      sleep 10
      continue
    fi
  fi

  # --- トンネル監視 (設定ファイルがある場合のみ) ---
  if [ -f "$BASE/tunnel.conf" ] && [ -x "$BIN/vyline-tunnel.sh" ]; then
    TP=""
    if [ -f "$BASE/tunnel.pid" ]; then
      TP=$(cat "$BASE/tunnel.pid" 2>/dev/null)
      case "$TP" in ''|*[!0-9]*) TP="" ;; esac
    fi
    if [ -z "$TP" ] || ! kill -0 "$TP" 2>/dev/null; then
      log "starting vyline-tunnel.sh"
      "$BIN/vyline-tunnel.sh" >/dev/null 2>&1 &
    fi
  fi

  # --- プロセス監視 ---
  if ! server_alive; then
    if [ $RESTARTS -gt 0 ]; then
      BACKOFF=$((RESTARTS * 15))
      if [ $BACKOFF -gt 180 ]; then
        BACKOFF=180
      fi
      log "restart backoff ${BACKOFF}s (restarts=$RESTARTS)"
      sleep $BACKOFF
      # バックオフ中にメンテナンスが始まっていたらそちらに任せる
      if [ -e "$FLAG" ]; then
        continue
      fi
    fi
    log "starting vyline (restarts=$RESTARTS)"
    "$BIN/vyline-start.sh" >> "$SERVER_LOG" 2>&1 &
    RESTARTS=$((RESTARTS + 1))
    HEALTH_FAILS=0
    sleep 10
    continue
  fi

  # --- ヘルスチェック (30 秒間隔) ---
  if health_ok; then
    HEALTH_FAILS=0
    RESTARTS=0
  else
    HEALTH_FAILS=$((HEALTH_FAILS + 1))
    log "health check failed ($HEALTH_FAILS/4)"
    if [ $HEALTH_FAILS -ge 4 ]; then
      P=$(server_pid)
      log "health failed 4 times in a row; killing pid $P"
      if [ -n "$P" ]; then
        kill "$P" 2>/dev/null
        sleep 5
        kill -9 "$P" 2>/dev/null
      fi
      rm -f "$PIDFILE"
      HEALTH_FAILS=0
    fi
  fi

  sleep 30
done
