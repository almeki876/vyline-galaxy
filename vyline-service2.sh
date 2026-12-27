#!/system/bin/sh
# =====================================================================
# vyline-service2.sh — 堅牢版の常駐監視 (Magisk service.d)
#
# 設置先: /data/adb/service.d/vyline.sh (権限 0755)
#
# 設計方針 (2026-12-02 の度重なる再起動・固まりを受けての作り替え):
#   「端末はいつ落ちてもおかしくない」ことを前提に、落ちても壊れず、
#   落ち続けたら自分で止まる、実用向けの形にする。原因の追跡はしない。
#
#   1. 起動のたびに、前回の異常終了の記録 (pstore と再起動理由) を
#      /data/local/vyline/crashlog/<日時>/ へ自動で控える。
#      人の手を借りずに記録が残る。
#   2. 起動回数のサーキットブレーカ: 1時間に3回以上の起動があったら
#      トンネルは張らない (Vyline 本体のみ)。5回以上なら何も起動
#      せず、人の確認を待つ。私どもの仕組みが再起動ループの燃料に
#      なることは、構造的にあり得ないようにする。
#   3. 段階起動: Vyline を起こし、/healthz の応答を確認してから、
#      健康な場合だけトンネル (vyline-tunnel2.sh) を起こす。
#   4. Vyline の再起動にも上限と間隔を付ける: 間隔は指数に広げ
#      (15秒→最大300秒)、1時間に6回を超えたら10分休む。
#   5. ログは大きくなり過ぎたら自動で切り詰める。
#   6. 自動更新は2つのタイミングで行う: 起動時に Vyline の健康を
#      確認したあと1回 (トンネルを起こす前) と、深夜02:00に1日1回
#      (健康なときだけ)。どちらも更新側にロールバックがある。
#      起動が頻発している状態 (1時間に3回以上) では起動時の更新は
#      行わない。
#   7. 設定が欠けていたら、何も起動せず理由をログに残して終わる。
#      データ (data/ と storage/) にはどの経路でも触らない。
# =====================================================================

set -u

BASE=/data/local/vyline
BIN=$BASE/bin
LOG=$BASE/service.log
PIDFILE=$BASE/service2.pid
BOOTS=$BASE/.boots2
RESTARTS=$BASE/.vyline-restarts
CRASHDIR=$BASE/crashlog
START_SH=$BIN/vyline-start.sh
UPDATE_SH=$BIN/vyline-update.sh
TUNNEL_SH=$BIN/vyline-tunnel2.sh
TUNNEL_PIDFILE=$BASE/tunnel2.pid
CONF=$BASE/tunnel.conf
DISABLED=$BASE/tunnel.disabled
BB=/data/data/com.termux/files/usr/bin/busybox
TERMUX_CURL=/data/data/com.termux/files/usr/bin/curl

PATH=/system/bin:/system/xbin:/sbin:/vendor/bin
export PATH

mkdir -p "$BASE" "$CRASHDIR"

log() {
  # 512KB を超えたら後ろ 256KB だけ残す
  if [ -f "$LOG" ] && [ "$(wc -c < "$LOG" 2>/dev/null || echo 0)" -gt 524288 ]; then
    tail -c 262144 "$LOG" > "$LOG.tmp" 2>/dev/null && mv "$LOG.tmp" "$LOG"
  fi
  echo "$(date '+%Y-%m-%d %H:%M:%S') [service2] $*" >> "$LOG"
}

# ---- 多重起動防止 ---------------------------------------------------------
if [ -f "$PIDFILE" ]; then
  OLD=$(cat "$PIDFILE" 2>/dev/null)
  case "$OLD" in
    ''|*[!0-9]*) ;;
    *) if kill -0 "$OLD" 2>/dev/null; then
         exit 0
       fi ;;
  esac
fi
echo $$ > "$PIDFILE"
trap 'rm -f "$PIDFILE"' EXIT INT TERM

# ---- 起動を待つ -------------------------------------------------------------
WAIT=0
while [ $WAIT -lt 60 ]; do
  [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ] && break
  sleep 3
  WAIT=$((WAIT + 1))
done
sleep 5

# ---- 前回の異常終了の記録を控える -------------------------------------------
STAMP=$(date '+%Y%m%d-%H%M%S')
if [ -d /sys/fs/pstore ] && ls /sys/fs/pstore/* >/dev/null 2>&1; then
  mkdir -p "$CRASHDIR/$STAMP"
  cp /sys/fs/pstore/* "$CRASHDIR/$STAMP/" 2>/dev/null
  {
    echo "bootreason: $(getprop sys.boot.reason 2>/dev/null)"
    echo "ro.boot.bootreason: $(getprop ro.boot.bootreason 2>/dev/null)"
    echo "boot_id: $(cat /proc/sys/kernel/random/boot_id 2>/dev/null)"
    echo "archived: $(date '+%Y-%m-%d %H:%M:%S')"
  } > "$CRASHDIR/$STAMP/info.txt" 2>/dev/null
  log "archived previous-boot records to crashlog/$STAMP"
  # 控えは直近10件だけ残す
  ls -1d "$CRASHDIR"/*/ 2>/dev/null | sort | head -n -10 | while read -r D; do
    rm -rf "$D" 2>/dev/null
  done
fi

# ---- 起動回数のサーキットブレーカ -------------------------------------------
BOOT_ID=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)
NOW=$(date +%s)
BOOT_COUNT=1
if [ -n "$BOOT_ID" ] && [ -n "$NOW" ]; then
  TMPB=$BOOTS.tmp
  : > "$TMPB"
  SEEN=0
  COUNT=0
  if [ -f "$BOOTS" ]; then
    while read -r T B; do
      case "$T" in ''|*[!0-9]*) continue ;; esac
      if [ $((NOW - T)) -lt 3600 ]; then
        echo "$T $B" >> "$TMPB"
        COUNT=$((COUNT + 1))
        [ "$B" = "$BOOT_ID" ] && SEEN=1
      fi
    done < "$BOOTS"
  fi
  if [ "$SEEN" = "0" ]; then
    echo "$NOW $BOOT_ID" >> "$TMPB"
    COUNT=$((COUNT + 1))
  fi
  mv "$TMPB" "$BOOTS"
  BOOT_COUNT=$COUNT
fi
log "boot count within 1h: $BOOT_COUNT"
if [ "$BOOT_COUNT" -ge 5 ]; then
  log "BREAKER: too many boots; starting NOTHING. Human check required (delete $BOOTS to reset)"
  exit 1
fi
VYLINE_ONLY=0
if [ "$BOOT_COUNT" -ge 3 ]; then
  VYLINE_ONLY=1
  log "BREAKER: tunnel skipped this boot (Vyline only)"
fi

# ---- ヘルパー -----------------------------------------------------------------
find_curl() {
  if [ -x "$TERMUX_CURL" ]; then
    echo "$TERMUX_CURL"
  elif command -v curl >/dev/null 2>&1; then
    command -v curl
  else
    echo ""
  fi
}
CURL=$(find_curl)

healthy() {
  # /healthz が {"ok":true...} を返せば健康 (JSON の空白に依存しない)
  if [ -n "$CURL" ]; then
    "$CURL" -s -m 5 http://127.0.0.1:3000/healthz 2>/dev/null | grep -Eq '"ok":[[:space:]]*true'
    return $?
  fi
  $BB wget -q -O - http://127.0.0.1:3000/healthz 2>/dev/null | grep -Eq '"ok":[[:space:]]*true'
  return $?
}

# 更新を1回実行し、結果を返す (0=成功/なし、1=失敗、2=ロールバック済み)
run_update() {
  /system/bin/sh "$UPDATE_SH" >> "$BASE/update.log" 2>&1
  return $?
}

vyline_alive() {
  if [ -f "$BASE/vyline.pid" ]; then
    P=$(cat "$BASE/vyline.pid" 2>/dev/null)
    case "$P" in
      ''|*[!0-9]*) return 1 ;;
      *) kill -0 "$P" 2>/dev/null ;;
    esac
    return $?
  fi
  return 1
}

start_vyline() {
  log "starting vyline"
  nohup /system/bin/sh "$START_SH" >> "$BASE/vyline.log" 2>&1 &
}

start_tunnel() {
  if [ "$VYLINE_ONLY" = "1" ]; then
    return 0
  fi
  if [ ! -f "$CONF" ] || [ -f "$DISABLED" ]; then
    return 0
  fi
  if [ -f "$TUNNEL_PIDFILE" ]; then
    P=$(cat "$TUNNEL_PIDFILE" 2>/dev/null)
    case "$P" in
      ''|*[!0-9]*) ;;
      *) if kill -0 "$P" 2>/dev/null; then
           return 0
         fi ;;
    esac
  fi
  log "starting tunnel2"
  nohup /system/bin/sh "$TUNNEL_SH" >> "$BASE/tunnel2-start.log" 2>&1 &
}

restart_budget_ok() {
  # 直近1時間の Vyline 再起動が6回未満なら true
  NOW=$(date +%s)
  CNT=0
  if [ -f "$RESTARTS" ]; then
    while read -r T; do
      case "$T" in ''|*[!0-9]*) continue ;; esac
      [ $((NOW - T)) -lt 3600 ] && CNT=$((CNT + 1))
    done < "$RESTARTS"
  fi
  [ "$CNT" -lt 6 ]
}

note_restart() {
  NOW=$(date +%s)
  echo "$NOW" >> "$RESTARTS"
  # 古い記録は捨てる (直近1時間分だけ残す)
  if [ -f "$RESTARTS" ]; then
    grep -v '^$' "$RESTARTS" | while read -r T; do
      case "$T" in ''|*[!0-9]*) continue ;; esac
      [ $((NOW - T)) -lt 3600 ] && echo "$T"
    done > "$RESTARTS.tmp" 2>/dev/null
    mv "$RESTARTS.tmp" "$RESTARTS" 2>/dev/null
  fi
}

# ---- 段階起動 -------------------------------------------------------------------
if [ ! -x "$START_SH" ]; then
  log "ERROR: $START_SH not found; nothing to do"
  exit 1
fi
start_vyline
WAIT=0
while [ $WAIT -lt 40 ]; do
  if healthy; then
    break
  fi
  sleep 3
  WAIT=$((WAIT + 1))
done
if healthy; then
  log "vyline healthy"
  # 起動時の更新確認 (1回の起動につき1回だけ、トンネルを起こす前)。
  # 新しいイメージが無ければ更新スクリプト側ですぐ終わる。ある場合は
  # 入れ替えて再起動まで更新側が行い、失敗すれば自動で戻される。
  # 起動が頻発している状態 (VYLINE_ONLY) では行わない。
  BOOT_UPDATE_RETRY_AT=0
  if [ "$VYLINE_ONLY" != "1" ] && [ -x "$UPDATE_SH" ]; then
    log "boot update check"
    run_update
    URC=$?
    if [ "$URC" = "1" ]; then
      # 起動直後は Wi-Fi がまだ繋がっていないことがある。
      # 一過性の失敗なら10分後にもう1回だけ試す (ロールバック済み=2 は試さない)。
      BOOT_UPDATE_RETRY_AT=$(( $(date +%s) + 600 ))
      log "WARN: boot update failed (rc=1); one retry in 10 minutes"
    fi
  fi
  start_tunnel
else
  log "WARN: vyline not healthy after 120s; watchdog loop will keep trying"
fi

# ---- 監視ループ -------------------------------------------------------------------
BACKOFF=15
FAIL=0
LAST_UPDATE_DAY=""
LAST_UPDATE_TRY=0
BOOT_UPDATE_RETRY_AT=${BOOT_UPDATE_RETRY_AT:-0}
while true; do
  sleep 30

  if ! vyline_alive || ! healthy; then
    FAIL=$((FAIL + 1))
  else
    FAIL=0
    BACKOFF=15
  fi

  if [ "$FAIL" -ge 4 ]; then
    if restart_budget_ok; then
      log "vyline unhealthy (fail=$FAIL); restarting after ${BACKOFF}s backoff"
      sleep "$BACKOFF"
      # 古いプロセスが残っていれば止める (pidfile の PID のみ)
      if [ -f "$BASE/vyline.pid" ]; then
        P=$(cat "$BASE/vyline.pid" 2>/dev/null)
        case "$P" in
          ''|*[!0-9]*) ;;
          *) kill "$P" 2>/dev/null ;;
        esac
      fi
      sleep 3
      start_vyline
      note_restart
      BACKOFF=$((BACKOFF * 2))
      [ "$BACKOFF" -gt 300 ] && BACKOFF=300
    else
      log "restart budget exhausted (6/hour); waiting 10 minutes"
      sleep 600
    fi
    FAIL=0
    continue
  fi

  # 健康なら、トンネルが落ちていれば起こし直す (トンネル側にも
  # 独自のブレーカとバックオフがある)
  if [ "$FAIL" = "0" ]; then
    start_tunnel
  fi

  # 起動時更新の一過性失敗の再試行 (1回だけ、健康なときだけ)
  if [ "$BOOT_UPDATE_RETRY_AT" != "0" ] && [ "$FAIL" = "0" ] && [ -x "$UPDATE_SH" ]; then
    NOW_S=$(date +%s)
    if [ "$NOW_S" -ge "$BOOT_UPDATE_RETRY_AT" ]; then
      BOOT_UPDATE_RETRY_AT=0
      log "boot update retry"
      run_update
      log "boot update retry finished (rc=$?)"
    fi
  fi

  # 深夜02:00の自動更新 (成功するまで1日1回分、健康なときだけ)。
  # 一過性の失敗 (Wi-Fi 断など rc=1) は02時台のうち15分間隔で再試行する。
  # ロールバック済み (rc=2) は同じイメージを繰り返さないため完了扱い。
  HH=$(date '+%H')
  TODAY=$(date '+%Y%m%d')
  if [ "$HH" = "02" ] && [ "$LAST_UPDATE_DAY" != "$TODAY" ] && [ "$FAIL" = "0" ] && [ -x "$UPDATE_SH" ]; then
    NOW_S=$(date +%s)
    if [ $((NOW_S - LAST_UPDATE_TRY)) -ge 900 ]; then
      LAST_UPDATE_TRY=$NOW_S
      log "nightly update check"
      run_update
      URC=$?
      if [ "$URC" = "0" ] || [ "$URC" = "2" ]; then
        LAST_UPDATE_DAY="$TODAY"
      else
        log "WARN: nightly update failed (rc=$URC); will retry within the 02:00 hour"
      fi
    fi
  fi
done
