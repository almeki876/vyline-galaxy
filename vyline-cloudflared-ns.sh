#!/system/bin/sh
# =====================================================================
# vyline-cloudflared-ns.sh — cloudflared 用に DNS を見える場所へ用意する
#
# 設置先: /data/local/vyline/bin/vyline-cloudflared-ns.sh (権限 0755)
#         vyline-tunnel.sh から unshare -m 経由で呼ばれる。
#
# 問題: この電話の Android 側には /etc/resolv.conf が存在しない。
#       cloudflared (Go 製) は DNS の宛先をそこから読むため、宛先不明で
#       [::1]:53 へ問い合わせて拒否され、名前解決が一切できない。
#
# 対策: マウント名前空間を分けたうえで /system/etc に tmpfs を重ね、
#       resolv.conf だけを用意してから cloudflared を exec する。
#       システム全体には影響しない (このプロセスの名前空間内だけ)。
#       CA 証明書 (/system/etc/security) は退避して戻すので TLS は壊れない。
#       内容は Ubuntu 側で実績のある処方 (1.1.1.1 + TCP で引く use-vc)。
#
# 使い方: vyline-cloudflared-ns.sh <実行したいコマンド...> 
# =====================================================================

set -u

BASE=/data/local/vyline
BB=/data/data/com.termux/files/usr/bin/busybox
STAGE=$BASE/.etc-stage

mkdir -p "$STAGE/security"

# CA 証明書を退避 (この名前空間内での bind)
$BB mount --bind /system/etc/security "$STAGE/security" 2>/dev/null

# /system/etc を tmpfs で覆い、resolv.conf を置く
$BB mount -t tmpfs tmpfs /system/etc || exit 1
mkdir -p /system/etc/security
$BB mount --bind "$STAGE/security" /system/etc/security 2>/dev/null
# Go の証明書探し (/etc/ssl/certs) にも Android の証明書置き場をつないでおく
mkdir -p /system/etc/ssl
$BB mount --bind "$STAGE/security/cacerts" /system/etc/ssl/certs 2>/dev/null
printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\noptions use-vc\n' > /system/etc/resolv.conf

exec "$@"
