#!/system/bin/sh
# =====================================================================
# vyline-tunnel.sh — Cloudflare Quick Tunnel の起動と接続先の自動登録
#
# 設置先: /data/local/vyline/bin/vyline-tunnel.sh (権限 0755)
#         vyline-service.sh (watchdog) から起動・監視される。
#         手動実行も可能 (多重起動は pidfile で防止)。
#
# 役割:
#   1. cloudflared (Quick Tunnel) を電話の LAN IP :3000 向けに起動する
#      ※ 127.0.0.1 向けには絶対にしない。Vyline は接続元 IP で
#        所有者判定をするため、ループバック向けにすると外部の訪問者
#        全員が所有者扱いになってしまう。LAN IP 向けなら外部接続は
#        「リモート」扱いになり、サブデバイス認証が効く。
#   2. 発行された https://*.trycloudflare.com の URL をログから拾い、
#      Cloudflare KV (vyline-origin / キー "origin") に PUT する。
#      固定の入口である Worker (vyline.slimy-avatar935.workers.dev) は
#      この値を読んで中継するので、トンネルが再起動して URL が
#      変わっても入口の住所は変わらない。
#   3. cloudflared が落ちたら 10 秒後に再起動し、新しい URL を
#      再登録する (無限ループ)。
#
# 設定ファイル (端末上にのみ置く。リポジトリには含めない):
#   /data/local/vyline/tunnel.conf — 下記2行 (権限 0600 推奨)
#       CF_ACCOUNT_ID=<Cloudflare アカウント ID>
#       CF_KV_NAMESPACE_ID=<vyline-origin の名前空間 ID>
#   /data/local/vyline/cf-token — API トークン本体のみを1行で (権限 0600)
#       必要権限: Workers KV Storage の書き込み (対象アカウントのみ)
#
# バイナリ:
#   /data/local/vyline/bin/cloudflared (arm64 静的バイナリ)
#
# 既知の制限:
#   - 電話の LAN IP が変わると (DHCP)、再起動するまで接続先が古い
#     IP のままになる。IP が変わったら本スクリプトを再起動すること。
# =====================================================================

set -u

BASE=/data/local/vyline
BIN=$BASE/bin
LOG=$BASE/tunnel.log
CFLOG=$BASE/cloudflared.log
PIDFILE=$BASE/tunnel.pid
URLFILE=$BASE/.tunnel-url
CONF=$BASE/tunnel.conf
TOKENFILE=$BASE/cf-token
CLOUDFLARED=$BIN/cloudflared
BB=/data/data/com.termux/files/usr/bin/busybox
TERMUX_CURL=/data/data/com.termux/files/usr/bin/curl

PATH=/system/bin:/system/xbin:/sbin:/vendor/bin
export PATH

mkdir -p "$BASE"

log() {
  echo "$(date '+%Y-%m-%d %H:%M:%S') [tunnel] $*" >> "$LOG"
}

# ---- 多重起動防止 -------------------------------------------------------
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

# ---- 設定読み込み -------------------------------------------------------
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
if [ ! -x "$CLOUDFLARED" ]; then
  log "ERROR: $CLOUDFLARED not found or not executable"
  exit 1
fi

# ---- ヘルパー -----------------------------------------------------------
lan_ip() {
  # wlan0 の IPv4 を優先し、無ければデフォルト経路の src を使う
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
  RESP=$("$CURL" -s -X PUT "$API" \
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

extract_url() {
  # 注意: エラー文中の https://api.trycloudflare.com も同じ形をしているため、
  # それを含む行を先に除いてから発行済み URL を拾う
  $BB grep -v 'api\.trycloudflare\.com' "$CFLOG" 2>/dev/null \
    | $BB grep -o 'https://[a-z0-9-]*\.trycloudflare\.com' | $BB tail -n 1
}

# ---- DNS ラッパーの選択 ---------------------------------------------------
# Android 側には /etc/resolv.conf が無く、cloudflared は名前解決できない。
# unshare が使える場合は vyline-cloudflared-ns.sh 経由で起動し、
# マウント名前空間の中にだけ resolv.conf を用意する。
NSHELPER=$BIN/vyline-cloudflared-ns.sh
UNSHARE=""
if [ -x "$NSHELPER" ]; then
  if $BB unshare -m true 2>/dev/null; then
    UNSHARE="$BB unshare -m"
  elif /system/bin/toybox unshare -m true 2>/dev/null; then
    UNSHARE="/system/bin/toybox unshare -m"
  fi
fi
if [ -n "$UNSHARE" ]; then
  log "DNS wrapper enabled (unshare + resolv.conf)"
else
  log "WARN: DNS wrapper unavailable; starting cloudflared directly"
fi

# ---- 監視ループ ---------------------------------------------------------
# 再起動間隔は指数バックオフにする (15秒→最大600秒)。
# 固定10秒で作り直し続けると Cloudflare 側の発行レート制限 (HTTP 429) に
# 当たり、落ちる→作る→拒否される の悪循環になる (2026-12-02 実機で確認)。
# 300秒以上保った接続は「安定した」とみなして間隔を初期値に戻す。
# --protocol http2: 既定の QUIC (UDP) が通らない WLAN でも TCP で張る。
BACKOFF=15
log "tunnel supervisor started"
while true; do
  IP=$(lan_ip)
  if [ -z "$IP" ]; then
    log "WARN: LAN IP not found; retry in 15s"
    sleep 15
    continue
  fi

  : > "$CFLOG"
  RUN_START=$(date +%s)
  log "starting cloudflared -> http://$IP:3000"
  # SSL_CERT_DIR: Go 製 cloudflared は Linux の証明書置き場 (/etc/ssl/certs) を
  # 探すため、Android の証明書置き場を環境変数で教える (TLS 検証エラー対策)
  if [ -n "$UNSHARE" ]; then
    SSL_CERT_DIR=/system/etc/security/cacerts $UNSHARE /system/bin/sh "$NSHELPER" \
      "$CLOUDFLARED" tunnel --url "http://$IP:3000" --no-autoupdate --protocol http2 \
      >> "$CFLOG" 2>&1 &
  else
    SSL_CERT_DIR=/system/etc/security/cacerts \
      "$CLOUDFLARED" tunnel --url "http://$IP:3000" --no-autoupdate --protocol http2 \
      >> "$CFLOG" 2>&1 &
  fi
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

  if [ -n "$URL" ]; then
    echo "$URL" > "$URLFILE"
    # KV 登録は3回まで再試行する (失敗してもトンネル自体は維持)
    TRY=0
    while [ $TRY -lt 3 ]; do
      if kv_put_origin "$URL"; then
        break
      fi
      TRY=$((TRY + 1))
      sleep 10
    done
  else
    log "ERROR: no tunnel URL issued (cloudflared log tail follows)"
    $BB tail -n 5 "$CFLOG" >> "$LOG" 2>/dev/null
  fi

  # cloudflared の終了を待つ
  while kill -0 "$CF_PID" 2>/dev/null; do
    sleep 10
  done
  RAN=$(( $(date +%s) - RUN_START ))
  if [ "$RAN" -ge 300 ]; then
    BACKOFF=15
  fi
  if grep -q 'status 429' "$CFLOG" 2>/dev/null && [ "$BACKOFF" -lt 300 ]; then
    BACKOFF=300
  fi
  log "cloudflared exited (ran ${RAN}s); restarting in ${BACKOFF}s"
  sleep "$BACKOFF"
  BACKOFF=$((BACKOFF * 2))
  [ "$BACKOFF" -gt 600 ] && BACKOFF=600
done
