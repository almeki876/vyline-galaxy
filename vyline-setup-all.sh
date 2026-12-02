#!/system/bin/sh
# =====================================================================
# vyline-setup-all.sh — Vyline 一括セットアップ (Galaxy A30 / root)
#
# 実行方法 (Termux) — ファイル不要の1行:
#   su -c '/data/data/com.termux/files/usr/bin/curl -Ls https://raw.githubusercontent.com/almeki876/vyline-galaxy/main/vyline-setup-all.sh | /system/bin/sh'
#
# ファイルに落として実行する場合:
#   curl -L -o ~/vyline-setup-all.sh https://raw.githubusercontent.com/almeki876/vyline-galaxy/main/vyline-setup-all.sh
#   su
#   sh /data/data/com.termux/files/home/vyline-setup-all.sh
#
# 行うこと:
#   1. cloudflared と運用スクリプト一式をダウンロードして配置
#   2. tunnel.conf の作成、cf-token の保存 (未保存なら貼り付けを促す)
#   3. Vyline 本体を最新イメージへ更新 (vyline-update.sh、失敗時は自動で巻き戻し)
#   4. watchdog (vyline-service.sh) を起動 — Vyline とトンネルの常駐監視
#   5. ログの要約を表示
#
# 安全策:
#   - pidfile 管理外の Vyline が :3000 で動いている場合は、更新に進まず
#     中止する (古い手動起動を止めてから再実行すること)。
#   - data / storage には一切触れない。
# =====================================================================

set -u

BASE=/data/local/vyline
BIN=$BASE/bin
DL=/data/data/com.termux/files/home
TMP=$BASE/.setup-tmp
CURL=/data/data/com.termux/files/usr/bin/curl
BB=/data/data/com.termux/files/usr/bin/busybox
RAW=https://raw.githubusercontent.com/almeki876/vyline-galaxy/main

say() { echo ""; echo "=== $* ==="; }
die() { echo "中止: $*"; exit 1; }

# ---- root 確認 ----------------------------------------------------------
[ "$(id -u)" = "0" ] || die "root で実行してください (su してから)"

[ -x "$CURL" ] || die "Termux の curl が見つかりません: $CURL"
mkdir -p "$BIN" /data/adb/service.d "$TMP"

fetch() {
  # fetch <url> <dest> — Termux ホームに同名ファイルがあれば再利用する
  URL="$1"; DEST="$2"; NAME=$(basename "$DEST")
  if [ -s "$DL/$NAME" ]; then
    echo "再利用: $DL/$NAME"
    cp "$DL/$NAME" "$DEST"
    return 0
  fi
  echo "ダウンロード: $URL"
  "$CURL" -fL -o "$DEST" "$URL" || die "ダウンロードに失敗しました: $URL"
}

# ---- 1. ダウンロードと配置 ----------------------------------------------
say "1/5 バイナリとスクリプトの配置"
fetch "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-arm64" "$TMP/cloudflared"
fetch "$RAW/vyline-tunnel.sh"  "$TMP/vyline-tunnel.sh"
fetch "$RAW/vyline-start.sh"   "$TMP/vyline-start.sh"
fetch "$RAW/vyline-update.sh"  "$TMP/vyline-update.sh"
fetch "$RAW/vyline-service.sh" "$TMP/vyline-service.sh"
fetch "$RAW/ubuntu-build-rootfs.sh" "$TMP/ubuntu-build-rootfs.sh"

cp "$TMP/cloudflared"     "$BIN/cloudflared"
cp "$TMP/vyline-tunnel.sh"  "$BIN/vyline-tunnel.sh"
cp "$TMP/vyline-start.sh"   "$BIN/vyline-start.sh"
cp "$TMP/vyline-update.sh"  "$BIN/vyline-update.sh"
cp "$TMP/vyline-service.sh" /data/adb/service.d/vyline.sh
chmod 755 "$BIN/cloudflared" "$BIN/vyline-tunnel.sh" "$BIN/vyline-start.sh" \
          "$BIN/vyline-update.sh" /data/adb/service.d/vyline.sh
if [ -d /data/local/ubuntu/usr/local/bin ]; then
  cp "$TMP/ubuntu-build-rootfs.sh" /data/local/ubuntu/usr/local/bin/
  chmod 755 /data/local/ubuntu/usr/local/bin/ubuntu-build-rootfs.sh
fi
"$BIN/cloudflared" --version || die "cloudflared が実行できません"
echo "配置完了"

# ---- 2. 設定 ------------------------------------------------------------
say "2/5 トンネル設定"
if [ ! -f "$BASE/tunnel.conf" ]; then
  printf 'CF_ACCOUNT_ID=5a96e9c0fbd1a1438a8873b0efe00bc8\nCF_KV_NAMESPACE_ID=73858960dba14d429ef79f90f695b907\n' > "$BASE/tunnel.conf"
  echo "tunnel.conf を作成しました"
fi
chmod 600 "$BASE/tunnel.conf"

TOKBYTES=0
[ -f "$BASE/cf-token" ] && TOKBYTES=$($BB wc -c < "$BASE/cf-token" 2>/dev/null || echo 0)
if [ "${TOKBYTES:-0}" -lt 40 ]; then
  echo "cf-token が未保存です。トークンの値を貼り付けて Enter を押してください:"
  read -r TOKENLINE < /dev/tty || die "入力が読めませんでした"
  [ -n "$TOKENLINE" ] || die "空でした。もう一度実行してください"
  printf '%s\n' "$TOKENLINE" > "$BASE/cf-token"
  echo "cf-token を保存しました"
else
  echo "cf-token は保存済みです ($TOKBYTES バイト)"
fi
chmod 600 "$BASE/cf-token"

# ---- 3. 管理外サーバーの検出 --------------------------------------------
say "3/5 起動中サーバーの確認"
MANAGED=0
if [ -f "$BASE/vyline.pid" ]; then
  VP=$(cat "$BASE/vyline.pid" 2>/dev/null)
  case "$VP" in
    ''|*[!0-9]*) ;;
    *) kill -0 "$VP" 2>/dev/null && MANAGED=1 ;;
  esac
fi
if [ "$MANAGED" = "0" ]; then
  if $BB wget -q -O /dev/null "http://127.0.0.1:3000/healthz" 2>/dev/null; then
    die "管理外の Vyline が :3000 で動いています。古い Termux 画面で Ctrl+C して止めてから、もう一度実行してください"
  fi
fi
echo "問題ありません"

# ---- 4. Vyline 本体の更新 -------------------------------------------------
say "4/5 Vyline 本体を最新へ更新 (数分かかります)"
"$BIN/vyline-update.sh"
UPD=$?
$BB tail -n 15 "$BASE/update.log" 2>/dev/null
if [ $UPD -ne 0 ]; then
  echo "注意: 更新が完了しませんでした (ログ: $BASE/update.log)。巻き戻しが効いていれば旧版で動いています"
fi

# ---- 5. watchdog 起動 -----------------------------------------------------
say "5/5 watchdog とトンネルの起動"
ALREADY=0
for p in /proc/[0-9]*; do
  if $BB grep -qa 'vyline-service' "$p/cmdline" 2>/dev/null; then ALREADY=1; fi
done
if [ "$ALREADY" = "1" ]; then
  echo "watchdog はすでに動いています"
else
  nohup /data/adb/service.d/vyline.sh >/dev/null 2>&1 &
  echo "watchdog を起動しました"
fi

echo "トンネルの登録を待っています (最大60秒)..."
WAIT=0
while [ $WAIT -lt 30 ]; do
  if $BB grep -q 'KV updated' "$BASE/tunnel.log" 2>/dev/null; then
    break
  fi
  WAIT=$((WAIT + 1))
  sleep 2
done

say "結果"
$BB tail -n 5 "$BASE/tunnel.log" 2>/dev/null
$BB grep 'KV updated' "$BASE/tunnel.log" 2>/dev/null | $BB tail -n 1
echo ""
echo "入口: https://vyline.slimy-avatar935.workers.dev"
echo "ここを開いて合言葉 → 認証アプリのコードの順に入れば Vyline につながります"
