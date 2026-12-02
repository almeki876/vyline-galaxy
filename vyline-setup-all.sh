#!/system/bin/sh
# =====================================================================
# vyline-setup-all.sh — Vyline 一括セットアップ (Galaxy A30 / root)
#
# 実行方法 (Termux) — 1行:
#   su -c 'mkdir -p /data/local/vyline && /data/data/com.termux/files/usr/bin/curl -Ls -o /data/local/vyline/vyline-setup-all.sh https://raw.githubusercontent.com/almeki876/vyline-galaxy/main/vyline-setup-all.sh && sh /data/local/vyline/vyline-setup-all.sh'
#
# ※ パイプ実行 (curl | sh) はしないこと。この起動方法では端末 (/dev/tty) が
#   使えず、トークン入力が読めない。ファイルに落として実行すれば標準入力が
#   キーボードにつながる。
#
# 行うこと:
#   1. tunnel.conf の作成、cf-token の保存 (未保存なら最初に貼り付けを確認しながら受け付ける)
#   2. cloudflared と運用スクリプト一式をダウンロードして配置
#   3. 管理外サーバーの検出
#   4. Vyline 本体を最新イメージへ更新 (vyline-update.sh、失敗時は自動で巻き戻し)
#   5. watchdog (vyline-service.sh) を起動 — Vyline とトンネルの常駐監視、ログの要約を表示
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

# ---- 1. 設定 (トークン入力を一番最初に行う) -------------------------------
say "1/5 トンネル設定"
if [ ! -f "$BASE/tunnel.conf" ]; then
  printf 'CF_ACCOUNT_ID=5a96e9c0fbd1a1438a8873b0efe00bc8\nCF_KV_NAMESPACE_ID=73858960dba14d429ef79f90f695b907\n' > "$BASE/tunnel.conf"
  echo "tunnel.conf を作成しました"
fi
chmod 600 "$BASE/tunnel.conf"

TOKBYTES=0
[ -f "$BASE/cf-token" ] && TOKBYTES=$($BB wc -c < "$BASE/cf-token" 2>/dev/null || echo 0)
if [ "${TOKBYTES:-0}" -ge 40 ]; then
  echo "cf-token は保存済みです ($TOKBYTES バイト)"
else
  echo "cf-token が未保存です"
  SAVED=0
  # まずクリップボードから試す (Termux:API がある場合、貼り付け不要)
  TCB=/data/data/com.termux/files/usr/bin/termux-clipboard-get
  if [ -x "$TCB" ]; then
    CLIP=$("$TCB" 2>/dev/null | tr -d '[:space:]')
    if [ "${#CLIP}" -ge 40 ]; then
      printf '%s\n' "$CLIP" > "$BASE/cf-token"
      echo "クリップボードから cf-token を保存しました (${#CLIP} 文字)"
      SAVED=1
    fi
  fi
  # 貼り付けで受け付ける: 行ごとに連結し、空行で確定。確認入力はなし
  TRY=0
  while [ "$SAVED" = "0" ] && [ $TRY -lt 3 ]; do
    TRY=$((TRY + 1))
    echo "トークンを貼り付けてください。途中で切れて何行になっても構いません"
    echo "貼り終わったら、空行で Enter を押してください:"
    ACC=""
    while true; do
      LINE=""
      read -r LINE || break
      if [ -z "$LINE" ]; then
        [ -n "$ACC" ] && break
        continue
      fi
      CLEAN=$(printf '%s' "$LINE" | tr -d '[:space:]')
      ACC="$ACC$CLEAN"
      echo "  現在 ${#ACC} 文字"
    done
    if [ "${#ACC}" -ge 40 ]; then
      printf '%s\n' "$ACC" > "$BASE/cf-token"
      echo "cf-token を保存しました (${#ACC} 文字)"
      SAVED=1
    else
      echo "短すぎます (${#ACC} 文字)。もう一度お願いします"
    fi
  done
  [ "$SAVED" = "1" ] || die "cf-token を保存できませんでした"
fi
chmod 600 "$BASE/cf-token"

fetch() {
  # fetch <url> <dest> — スクリプト用: 毎回新しく取る (小さいため)。
  # DNS が不安定な回線向けに最大6回まで再試行し、全部失敗したら
  # 前回の残りがあればそれで続行する
  URL="$1"; DEST="$2"; NAME=$(basename "$DEST")
  if [ -s "$DL/$NAME" ]; then
    echo "再利用: $DL/$NAME"
    cp "$DL/$NAME" "$DEST"
    return 0
  fi
  TRY=1
  while [ $TRY -le 6 ]; do
    echo "ダウンロード (試行 $TRY): $URL"
    if "$CURL" -fL --connect-timeout 20 -o "$DEST" "$URL"; then
      return 0
    fi
    echo "失敗しました。5秒待って再試行します"
    sleep 5
    TRY=$((TRY + 1))
  done
  if [ -s "$DEST" ]; then
    echo "警告: 新しく取れなかったため、前回の残りを使います: $DEST"
    return 0
  fi
  die "ダウンロードに失敗しました: $URL"
}

fetch_big() {
  # fetch_big <url> <dest> <installed> — 大きいバイナリ用:
  # 設置済みが動けば取り直さない。前回の残りがあればそれを使う
  URL="$1"; DEST="$2"; INST="$3"
  if [ -x "$INST" ] && "$INST" --version >/dev/null 2>&1; then
    echo "設置済みを再利用します: $INST"
    cp "$INST" "$DEST"
    return 0
  fi
  if [ -s "$DEST" ]; then
    echo "前回の残りを再利用します: $DEST"
    return 0
  fi
  fetch "$URL" "$DEST"
}

# ---- 2. ダウンロードと配置 ----------------------------------------------
say "2/5 バイナリとスクリプトの配置"
# 実行中のファイルを上書きすると "Text file is busy" になるため、
# 先に旧いトンネル監視と cloudflared を止める (watchdog が後で新版を起動する)
if [ -f "$BASE/tunnel.pid" ]; then
  TP=$(cat "$BASE/tunnel.pid" 2>/dev/null)
  case "$TP" in
    ''|*[!0-9]*) ;;
    *) if kill -0 "$TP" 2>/dev/null; then
         echo "旧いトンネル監視 (pid $TP) を止めます"
         kill "$TP" 2>/dev/null
       fi ;;
  esac
fi
for p in /proc/[0-9]*; do
  if $BB grep -qa 'cloudflared' "$p/cmdline" 2>/dev/null; then
    CPID=$(basename "$p")
    echo "旧い cloudflared (pid $CPID) を止めます"
    kill "$CPID" 2>/dev/null
  fi
done
sleep 2
fetch_big "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-arm64" "$TMP/cloudflared" "$BIN/cloudflared"
fetch "$RAW/vyline-tunnel.sh"  "$TMP/vyline-tunnel.sh"
fetch "$RAW/vyline-cloudflared-ns.sh" "$TMP/vyline-cloudflared-ns.sh"
fetch "$RAW/vyline-start.sh"   "$TMP/vyline-start.sh"
fetch "$RAW/vyline-update.sh"  "$TMP/vyline-update.sh"
fetch "$RAW/vyline-service.sh" "$TMP/vyline-service.sh"
fetch "$RAW/ubuntu-build-rootfs.sh" "$TMP/ubuntu-build-rootfs.sh"

# 配置は「別名で書いてから rename」で行う (実行中でも Text file is busy にならない)
install_file() {
  cp "$1" "$2.new" && chmod 755 "$2.new" && mv "$2.new" "$2"
}
install_file "$TMP/cloudflared"     "$BIN/cloudflared"
install_file "$TMP/vyline-tunnel.sh"  "$BIN/vyline-tunnel.sh"
install_file "$TMP/vyline-cloudflared-ns.sh" "$BIN/vyline-cloudflared-ns.sh"
install_file "$TMP/vyline-start.sh"   "$BIN/vyline-start.sh"
install_file "$TMP/vyline-update.sh"  "$BIN/vyline-update.sh"
install_file "$TMP/vyline-service.sh" /data/adb/service.d/vyline.sh
if [ -d /data/local/ubuntu/usr/local/bin ]; then
  install_file "$TMP/ubuntu-build-rootfs.sh" /data/local/ubuntu/usr/local/bin/ubuntu-build-rootfs.sh
fi
"$BIN/cloudflared" --version || die "cloudflared が実行できません"
echo "配置完了"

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
# (旧いトンネル監視と cloudflared は 2/5 の冒頭で停止済み。
#  watchdog が新版のスクリプトで起動し直す)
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
