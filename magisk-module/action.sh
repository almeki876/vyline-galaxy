#!/system/bin/sh
# Vyline Galaxy — Magisk の「Action」ボタン用
# 押すと、その場で Vyline の最新版を確認し、新版があれば入れ替える。
# 実体は深夜 02:00 の自動更新と同じ vyline-update.sh
# （新版が無ければ何もしない／失敗時は自動ロールバック）。

UPDATE=/data/local/vyline/bin/vyline-update.sh

echo "=== Vyline 更新チェック ==="
if [ -x "$UPDATE" ]; then
  "$UPDATE"
  RC=$?
else
  echo "更新スクリプトが見つかりません: $UPDATE"
  echo "モジュールをインストールし直してください"
  RC=1
fi

echo ""
if [ "$RC" -eq 0 ]; then
  echo "完了しました（最新版でなかった場合は入れ替え済みです）"
else
  echo "更新に失敗しました。ログ: /data/local/vyline/update.log"
fi
sleep 3
exit $RC
