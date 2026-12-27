#!/system/bin/sh
# =====================================================================
# vyline-tunnel2.sh — 安全設計版 Quick Tunnel 監視役 (Android 側)
#
# 設置先: /data/local/vyline/bin/vyline-tunnel2.sh (権限 0755)
# 起動:   su -c '/data/local/vyline/bin/vyline-tunnel2.sh'
# 停止:   su -c '/data/local/vyline/bin/vyline-tunnel2.sh stop'
#
# 旧版 (vyline-tunnel.sh) との違い = 事故の教訓を受けた設計変更:
#   1. cloudflared は Ubuntu の chroot の中で動かす。
#      Ubuntu の中には正常な /etc/resolv.conf (use-vc) と証明書置き場
#      (/etc/ssl/certs) が最初からあるため、Android 側で名前解決させる
#      ための unshare + tmpfs の包み紙 (旧 ns ヘルパー) が不要になる。
#      入室は Vyline 本体と同じ「Android 側から toybox で 1 回だけ」
#      という実績のある形。マウントは起動時に冪等に用意するだけで、
#      cloudflared の再起動のたびに張り直したりはしない。
#   2. --protocol http2 を常時付ける。既定の QUIC (UDP) は検証した
#      WLAN では通らず、接続が短時間で落ち続けた。
#   3. 再起動は指数バックオフ (15秒→最大600秒)。固定10秒で作り直し
#      続けた結果、Cloudflare の発行レート制限 (HTTP 429) に当たり
#      悪循環になった反省から。300秒以上保った接続は安定したとみなし
#      間隔を初期値に戻す。発行自体が失敗した場合は枠を温めないよう
#      もっと大きく空ける: 429 なら30分→60分 (上限)、それ以外の
#      発行失敗でも10分→20分→30分 (上限)。
#   4. 再起動ループのブレーキ: 端末の起動が1時間に3回以上あったら、
#      トンネルは自動では起動しない (ログに理由を残して終了する)。
#      万一この仕組み自体が端末の再起動を招いても、無限には続かない。
#      また $BASE/tunnel.disabled というファイルがあれば絶対に起動
#      しない (恒久オフのスイッチ)。
#   5. 登録した URL が実際に通信できるかを定期確認し、応答が無い
#      状態が続けば cloudflared を作り直す (登録だけ済んで死んでいる
#      状態を放置しない)。判定では 000 (接続不可) に加え、Cloudflare
#      が返す 530 (トンネル未接続) と 502 (origin 到達不可) も死と
#      数える。プロセスが生きていても入口が壊れている状態を取り逃が
#      さないため。また KV の origin が現在の URL とずれていたら
#      (登録の失敗や取り残し) 定期確認のついでに登録し直す。
#
# 前提:
#   - Ubuntu の rootfs が /data/local/ubuntu にあり、その中に
#     /usr/local/bin/cloudflared が入っていること
#     (ubuntu-install-cloudflared.sh を Ubuntu の中で実行して入れる)
#   - /data/local/vyline/tunnel.conf と /data/local/vyline/cf-token
#     (旧版と同じもの)
#
# 接続先は必ず電話の LAN IP :3000 にする。127.0.0.1 にすると外部の
# 訪問者全員が Vyline に所有者扱いされてしまう (旧版と同じ理由)。
# =====================================================================

set -u

BASE=/data/local/vyline
BIN=$BASE/bin
LOG=$BASE/tunnel2.log
CFLOG=$BASE/cloudflared2.log
PIDFILE=$BASE/tunnel2.pid
URLFILE=$BASE/.tunnel-url
CONF=$BASE/tunnel.conf
TOKENFILE=$BASE/cf-token
DISABLED=$BASE/tunnel.disabled
BOOTS=$BASE/.boots
UBUNTU=/data/local/ubuntu
CF_INNER=/usr/local/bin/cloudflared
BB=/data/data/com.termux/files/usr/bin/busybox
TOYBOX=/system/bin/toybox
TERMUX_CURL=/data/data/com.termux/files/usr/bin/curl

PATH=/system/bin:/system/xbin:/sbin:/vendor/bin
export PATH

mkdir -p "$BASE"

log() {
  # 512KB を超えたら後ろ 256KB だけ残す (無制限に育てない)
  if [ -f "$LOG" ] && [ "$(wc -c < "$LOG" 2>/dev/null || echo 0)" -gt 524288 ]; then
    tail -c 262144 "$LOG" > "$LOG.tmp" 2>/dev/null && mv "$LOG.tmp" "$LOG"
  fi
  echo "$(date '+%Y-%m-%d %H:%M:%S') [tunnel2] $*" >> "$LOG"
}

# ---- stop モード --------------------------------------------------------
if [ "${1:-}" = "stop" ]; then
  if [ -f "$PIDFILE" ]; then
    kill "$(cat "$PIDFILE" 2>/dev/null)" 2>/dev/null
  fi
  # chroot の入口 (toybox) ごと止める。自プロセスの cmdline には
  # パターン文字列そのもの (cloudflare[d]) しか含まれないため、
  # 正規表現 cloudflare[d] は自分には一致しない。
  for p in /proc/[0-9]*; do
    if grep -qa 'cloudflare[d]' "$p/cmdline" 2>/dev/null; then
      kill "${p#/proc/}" 2>/dev/null
    fi
  done
  log "stopped by request"
  echo "tunnel2 stopped"
  exit 0
fi

# ---- 恒久オフと多重起動の防止 -------------------------------------------
if [ -f "$DISABLED" ]; then
  log "disabled by $DISABLED; exit"
  echo "tunnel2 is disabled ($DISABLED exists)"
  exit 0
fi
if [ -f "$PIDFILE" ]; then
  OLD=$(cat "$PIDFILE" 2>/dev/null)
  case "$OLD" in
    ''|*[!0-9]*) ;;
    *) if kill -0 "$OLD" 2>/dev/null; then
         log "already running (pid $OLD); exit"
         exit 0
       fi ;;
  esac
fi
echo $$ > "$PIDFILE"
trap 'rm -f "$PIDFILE"' EXIT INT TERM

# ---- 再起動ループのブレーキ ----------------------------------------------
# /proc の boot_id が変わっていたら「新しい起動」と数える。
# 直近1時間の起動回数が3以上なら、自動起動を止める。
BOOT_ID=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)
NOW=$(date +%s)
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
  if [ "$COUNT" -ge 3 ]; then
    log "BRAKE: $COUNT boots within 1h; refusing to start (remove $BOOTS to reset)"
    echo "tunnel2 brake: too many recent boots; not starting"
    exit 1
  fi
fi

# ---- 設定読み込み ---------------------------------------------------------
if [ ! -f "$CONF" ]; then
  log "ERROR: $CONF not found; tunnel disabled"
  exit 1
fi
CF_ACCOUNT_ID=""
CF_KV_NAMESPACE_ID=""
# shellcheck disable=SC1090
. "$CONF"
if [ -z "$CF_ACCOUNT_ID" ] || [ -z "$CF_KV_NAMESPACE_ID" ]; then
  log "ERROR: CF_ACCOUNT_ID / CF_KV_NAMESPACE_ID missing in $CONF"
  exit 1
fi
if [ ! -f "$TOKENFILE" ]; then
  log "ERROR: $TOKENFILE not found; tunnel disabled"
  exit 1
fi
CF_TOKEN=$(cat "$TOKENFILE" 2>/dev/null)
if [ -z "$CF_TOKEN" ]; then
  log "ERROR: token file is empty"
  exit 1
fi
if [ ! -d "$UBUNTU" ] || [ ! -f "$UBUNTU$CF_INNER" ]; then
  log "ERROR: cloudflared not installed in Ubuntu ($UBUNTU$CF_INNER)"
  exit 1
fi

# ---- ヘルパー (旧版と同一の実績あるもの) ----------------------------------
lan_ip() {
  IP=$(ip -4 addr show wlan0 2>/dev/null | $BB grep -o 'inet [0-9.]*' | $BB cut -d' ' -f2 | $BB head -n 1)
  if [ -z "$IP" ]; then
    IP=$(ip route get 1.1.1.1 2>/dev/null | $BB grep -o 'src [0-9.]*' | $BB cut -d' ' -f2 | $BB head -n 1)
  fi
  echo "$IP"
}

find_curl() {
  if [ -x "$TERMUX_CURL" ]; then
    echo "$TERMUX_CURL"
  elif command -v curl >/dev/null 2>&1; then
    command -v curl
  else
    echo ""
  fi
}

kv_put_origin() {
  URL="$1"
  CURL=$(find_curl)
  if [ -z "$CURL" ]; then
    log "ERROR: curl not found; cannot update KV"
    return 1
  fi
  API="https://api.cloudflare.com/client/v4/accounts/$CF_ACCOUNT_ID/storage/kv/namespaces/$CF_KV_NAMESPACE_ID/values/origin"
  RESP=$("$CURL" -s -m 20 -X PUT "$API" \
    -H "Authorization: Bearer $CF_TOKEN" \
    -H "Content-Type: text/plain" \
    --data-binary "$URL" 2>/dev/null)
  case "$RESP" in
    *'"success":true'*)
      log "KV updated: origin=$URL"
      return 0
      ;;
    *)
      log "ERROR: KV update failed: $RESP"
      return 1
      ;;
  esac
}

kv_get_origin() {
  # KV に登録されている origin を返す。読めなければ空。
  CURL=$(find_curl)
  if [ -z "$CURL" ]; then
    return 0
  fi
  API="https://api.cloudflare.com/client/v4/accounts/$CF_ACCOUNT_ID/storage/kv/namespaces/$CF_KV_NAMESPACE_ID/values/origin"
  VAL=$("$CURL" -s -m 20 "$API" \
    -H "Authorization: Bearer $CF_TOKEN" 2>/dev/null)
  case "$VAL" in
    https://*) echo "$VAL" ;;
    *) echo "" ;;
  esac
}

extract_url() {
  # エラー文中の https://api.trycloudflare.com を本物と間違えないよう、
  # それを含む行を先に除いてから拾う (旧版で実際に起きた事故)
  $BB grep -v 'api\.trycloudflare\.com' "$CFLOG" 2>/dev/null \
    | $BB grep -o 'https://[a-z0-9-]*\.trycloudflare\.com' | $BB tail -n 1
}

is_mounted() {
  grep -q " $1 " /proc/mounts
}

# ---- Ubuntu のマウントを冪等に用意する (起動時に一度だけ) ------------------
prepare_ubuntu() {
  if ! is_mounted "$UBUNTU/proc"; then
    $BB mount -t proc proc "$UBUNTU/proc" 2>/dev/null || log "WARN: proc mount failed"
  fi
  if ! is_mounted "$UBUNTU/sys"; then
    $BB mount --rbind /sys "$UBUNTU/sys" 2>/dev/null || log "WARN: sys mount failed"
  fi
  if ! is_mounted "$UBUNTU/dev"; then
    $BB mount --rbind /dev "$UBUNTU/dev" 2>/dev/null || log "WARN: dev mount failed"
  fi
  if ! is_mounted "$UBUNTU/run"; then
    $BB mount -t tmpfs -o mode=755,nosuid,nodev tmpfs "$UBUNTU/run" 2>/dev/null || log "WARN: run mount failed"
  fi
  # Ubuntu 側の resolv.conf が無ければ (パッケージ導入で消えることがある)
  # 動く内容で書き直す
  if ! grep -q 'use-vc' "$UBUNTU/etc/resolv.conf" 2>/dev/null; then
    printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\noptions use-vc\n' > "$UBUNTU/etc/resolv.conf" 2>/dev/null \
      || log "WARN: resolv.conf rewrite failed"
  fi
}

# ---- 監視ループ -------------------------------------------------------------
BACKOFF=15
FAIL429=0
FAILPROV=0
prepare_ubuntu
log "tunnel2 supervisor started"
while true; do
  IP=$(lan_ip)
  if [ -z "$IP" ]; then
    log "WARN: LAN IP not found; retry in 15s"
    sleep 15
    continue
  fi

  : > "$CFLOG"
  RUN_START=$(date +%s)
  log "starting cloudflared (in Ubuntu chroot) -> http://$IP:3000"
  $TOYBOX chroot "$UBUNTU" /usr/bin/env -i \
    PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    HOME=/root \
    $CF_INNER tunnel --url "http://$IP:3000" --no-autoupdate --protocol http2 \
    >> "$CFLOG" 2>&1 &
  CF_PID=$!

  # URL の発行を最大 90 秒待つ
  URL=""
  WAIT=0
  while [ $WAIT -lt 45 ]; do
    if ! kill -0 "$CF_PID" 2>/dev/null; then
      break
    fi
    URL=$(extract_url)
    if [ -n "$URL" ]; then
      break
    fi
    WAIT=$((WAIT + 1))
    sleep 2
  done

  KV_OK=0
  if [ -n "$URL" ]; then
    echo "$URL" > "$URLFILE"
    TRY=0
    while [ $TRY -lt 3 ]; do
      if kv_put_origin "$URL"; then
        KV_OK=1
        break
      fi
      TRY=$((TRY + 1))
      sleep 10
    done
  else
    log "ERROR: no tunnel URL issued (cloudflared log tail follows)"
    $BB tail -n 5 "$CFLOG" >> "$LOG" 2>/dev/null
  fi

  # 生存監視: プロセスの有無に加え、登録した URL が実際に通信できるか
  # を60秒ごとに確かめる。通常の HTTP 応答 (403 でも) が返ればトンネル
  # は生きているとみなす。ただし 000 (接続不可) のほか、Cloudflare が
  # 返す 530 (トンネル未接続) と 502 (origin 到達不可) は、プロセスが
  # 生きていても入口が壊れている印なので死と数える。死が3回続いたら
  # 作り直す。あわせて、KV の origin が現在の URL とずれていたら
  # (起動時の登録が失敗したまま等) ここで登録し直す。
  CURL=$(find_curl)
  DEAD=0
  CHECK_EVERY=0
  CHECKS=0
  while kill -0 "$CF_PID" 2>/dev/null; do
    sleep 10
    if [ -n "$URL" ] && [ -n "$CURL" ]; then
      CHECK_EVERY=$((CHECK_EVERY + 10))
      if [ "$CHECK_EVERY" -ge 60 ]; then
        CHECK_EVERY=0
        CHECKS=$((CHECKS + 1))
        CODE=$("$CURL" -s -o /dev/null -m 15 -w '%{http_code}' "$URL/healthz" 2>/dev/null)
        if [ -z "$CODE" ] || [ "$CODE" = "000" ] || [ "$CODE" = "530" ] || [ "$CODE" = "502" ]; then
          DEAD=$((DEAD + 1))
          log "WARN: tunnel health check failed (code=$CODE, $DEAD/3)"
          if [ "$DEAD" -ge 3 ]; then
            log "tunnel unresponsive; restarting cloudflared"
            kill "$CF_PID" 2>/dev/null
            break
          fi
        else
          DEAD=0
        fi
        # KV のずれ直し: 未登録なら毎回、登録済みなら5回に1回照合する
        if [ "$KV_OK" = "0" ]; then
          if kv_put_origin "$URL"; then
            KV_OK=1
          fi
        elif [ $((CHECKS % 5)) -eq 0 ]; then
          CUR=$(kv_get_origin)
          if [ -n "$CUR" ] && [ "$CUR" != "$URL" ]; then
            log "WARN: KV origin drift ($CUR != $URL); re-registering"
            if kv_put_origin "$URL"; then
              :
            else
              KV_OK=0
            fi
          fi
        fi
      fi
    fi
  done

  RAN=$(( $(date +%s) - RUN_START ))
  if [ -n "$URL" ]; then
    # 発行まで成功したトンネルが落ちた。発行の失敗ではないので
    # 失敗カウンタを戻し、従来どおりの短い間隔で作り直す。
    FAIL429=0
    FAILPROV=0
    if [ "$RAN" -ge 300 ]; then
      BACKOFF=15
    fi
    WAIT_NEXT=$BACKOFF
    BACKOFF=$((BACKOFF * 2))
    [ "$BACKOFF" -gt 600 ] && BACKOFF=600
  elif grep -q 'status 429' "$CFLOG" 2>/dev/null; then
    # 発行制限 (429): 枠を温めないよう大きく空ける。30分→60分 (上限)。
    FAIL429=$((FAIL429 + 1))
    FAILPROV=0
    BACKOFF=15
    if [ "$FAIL429" -ge 2 ]; then
      WAIT_NEXT=3600
    else
      WAIT_NEXT=1800
    fi
  else
    # 発行失敗 (429 以外: タイムアウト等): 10分→20分→30分 (上限)。
    FAILPROV=$((FAILPROV + 1))
    FAIL429=0
    BACKOFF=15
    case "$FAILPROV" in
      1) WAIT_NEXT=600 ;;
      2) WAIT_NEXT=1200 ;;
      *) WAIT_NEXT=1800 ;;
    esac
  fi
  log "cloudflared exited (ran ${RAN}s); restarting in ${WAIT_NEXT}s"
  sleep "$WAIT_NEXT"
done
