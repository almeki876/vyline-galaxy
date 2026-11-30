#!/system/bin/sh
# Vyline Galaxy モジュール インストーラ
# スクリプト一式を、運用スクリプトが前提とする配置先へコピーする。
# Vyline 本体の rootfs (/data/local/vyline/rootfs) や永続データには一切触れない。

ui_print "- Vyline Galaxy 運用スクリプトを配置します"

BIN=/data/local/vyline/bin
mkdir -p "$BIN" /data/adb/service.d

cp -f "$MODPATH/scripts/vyline-start.sh" "$BIN/vyline-start.sh"
cp -f "$MODPATH/scripts/vyline-update.sh" "$BIN/vyline-update.sh"
cp -f "$MODPATH/scripts/vyline-tunnel.sh" "$BIN/vyline-tunnel.sh"
cp -f "$MODPATH/scripts/vyline-service.sh" /data/adb/service.d/vyline.sh
set_perm "$BIN/vyline-start.sh" 0 0 0755
set_perm "$BIN/vyline-update.sh" 0 0 0755
set_perm "$BIN/vyline-tunnel.sh" 0 0 0755
set_perm /data/adb/service.d/vyline.sh 0 0 0755
ui_print "- 起動スクリプト・更新スクリプト・トンネル・watchdog を配置しました"

if [ -d /data/local/ubuntu/usr/local/bin ]; then
  cp -f "$MODPATH/scripts/ubuntu-build-rootfs.sh" /data/local/ubuntu/usr/local/bin/ubuntu-build-rootfs.sh
  set_perm /data/local/ubuntu/usr/local/bin/ubuntu-build-rootfs.sh 0 0 0755
  ui_print "- Ubuntu 側の rootfs 構築スクリプトも配置しました"
else
  ui_print "- 注意: Ubuntu rootfs (/data/local/ubuntu) が未設置のため"
  ui_print "  ubuntu-build-rootfs.sh は配置していません"
fi

ui_print "- 完了。再起動すると watchdog が Vyline を自動起動します"
