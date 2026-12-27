#!/bin/bash
# =====================================================================
# ubuntu-build-rootfs.sh — Ubuntu ビルドセッション内用スクリプト
#
# 設置先: Ubuntu rootfs 内 /usr/local/bin/ubuntu-build-rootfs.sh
#         (Android 側パス: /data/local/ubuntu/usr/local/bin/)
#         権限 0755
#
# 役割 (Vyline の実行には使わない。rootfs の組み立て専用):
#   1. ghcr.io/almeki876/vyline:latest を podman pull する
#   2. pull したイメージの Id を、Android 側から渡された
#      /vyline-build/image-id.current と比較する
#   3. 変わっていたら create + mount + cp -a で新しい rootfs を
#      /vyline-rootfs-new へステージングし、利用可能化の調整
#      (bun のプライマリ GID を 3003 に / resolv.conf) を済ませ、
#      /vyline-build/READY を立てる
#
# 注意:
#   - tar はこの環境では ENOSYS で展開に失敗するため使わない。
#     podman が実体化したディレクトリを cp -a する。
#   - 渡し値はファイル経由: /vyline-build/ 以下
#       image-id.current : 現在稼働中のイメージ Id (入力)
#       image-id.new     : 新しいイメージ Id (出力)
#       result.txt       : changed / unchanged / failed (出力)
#       READY            : ステージング完了フラグ (出力)
# =====================================================================

set -u

BUILD=/vyline-build
STAGE=/vyline-rootfs-new
IMAGE=ghcr.io/almeki876/vyline:latest
NAME=vyline-build-tmp

log() {
  echo "[build] $*"
}

mkdir -p "$BUILD"

# ---- podman の前提 (実証済みの手順) --------------------------------------
# crun の cgroup モード判定回避と、libpod の SHM ロック回避のための tmpfs
mount -t tmpfs tmpfs /sys/fs/cgroup 2>/dev/null || true
mkdir -p /dev/shm /dev/mqueue
mount -t tmpfs tmpfs /dev/shm 2>/dev/null || true

CURRENT=""
if [ -f "$BUILD/image-id.current" ]; then
  CURRENT=$(cat "$BUILD/image-id.current")
fi

rm -f "$BUILD/READY" "$BUILD/image-id.new" "$BUILD/result.txt"

fail() {
  log "ERROR: $1"
  echo "failed" > "$BUILD/result.txt"
  exit 1
}

# ---- pull と比較 -----------------------------------------------------------
log "podman pull $IMAGE"
if ! podman pull --arch arm64 "$IMAGE"; then
  fail "podman pull に失敗しました"
fi

NEWID=$(podman image inspect "$IMAGE" --format '{{.Id}}')
if [ -z "$NEWID" ]; then
  fail "イメージの inspect に失敗しました"
fi
log "pulled image id: $NEWID (current: ${CURRENT:-none})"

# podman の Id 表記 (sha256: 前置の有無) が設置経路で違っても、
# 同じイメージを毎晩入れ直さないよう前置を外して比べる
if [ -n "${CURRENT#sha256:}" ] && [ "${NEWID#sha256:}" = "${CURRENT#sha256:}" ]; then
  log "イメージに変化はありません"
  echo "unchanged" > "$BUILD/result.txt"
  exit 0
fi

# ---- rootfs の組み立て -------------------------------------------------------
cleanup_container() {
  podman unmount "$NAME" >/dev/null 2>&1 || true
  podman rm -f "$NAME" >/dev/null 2>&1 || true
}
trap cleanup_container EXIT
cleanup_container

rm -rf "$STAGE"
if ! podman create --name "$NAME" --network none "$IMAGE" >/dev/null; then
  fail "podman create に失敗しました"
fi

D=$(podman mount "$NAME")
if [ -z "$D" ] || [ ! -d "$D" ]; then
  fail "podman mount に失敗しました"
fi

mkdir -p "$STAGE"
log "rootfs をコピーします: $D -> $STAGE"
if ! cp -a "$D/." "$STAGE/"; then
  rm -rf "$STAGE"
  fail "rootfs のコピーに失敗しました"
fi
cleanup_container
trap - EXIT

# ---- 利用可能化の調整 ---------------------------------------------------------
if [ ! -f "$STAGE/usr/local/bin/vyline-entrypoint" ] || [ ! -f "$STAGE/app/package.json" ]; then
  rm -rf "$STAGE"
  fail "ステージングされた rootfs が不完全です (entrypoint / app/package.json)"
fi

# bun のプライマリ GID を 3003 (Android の AID_INET) にする。
# 補助グループでは gosu の setgroups で落とされるためプライマリ必須。
sed -i -E 's/^bun:x:1000:[0-9]+:/bun:x:1000:3003:/' "$STAGE/etc/passwd"
if ! grep -q '^bun:x:1000:3003:' "$STAGE/etc/passwd"; then
  rm -rf "$STAGE"
  fail "bun の GID 3003 化に失敗しました (etc/passwd の形式が想定と異なります)"
fi

# DNS: この WLAN では UDP/53 が塞がれているため TCP で引く (use-vc)
printf 'nameserver 1.1.1.1\noptions use-vc\n' > "$STAGE/etc/resolv.conf"

echo "$NEWID" > "$BUILD/image-id.new"
echo "changed" > "$BUILD/result.txt"
touch "$BUILD/READY"
# 旧イメージはタグを失って残り続けるため、ここで掃除する
# (ロールバックは rootfs.prev の複写で行うのでイメージは不要)。
# 失敗しても更新は止めない。
timeout 120 podman image prune -f >/dev/null 2>&1 \
  || log "WARN: podman image prune に失敗しました (続行します)"
log "新しい rootfs を $STAGE に用意しました (image $NEWID)"
exit 0
