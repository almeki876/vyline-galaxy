#!/system/bin/sh
# Vyline Galaxy モジュール アンインストール
# customize.sh が配置したスクリプトだけを削除する。
# Vyline 本体の rootfs・永続データ (/data/local/vyline/data, storage) には触れない。

rm -f /data/adb/service.d/vyline.sh
rm -f /data/local/vyline/bin/vyline-start.sh
rm -f /data/local/vyline/bin/vyline-update.sh
rm -f /data/local/ubuntu/usr/local/bin/ubuntu-build-rootfs.sh
