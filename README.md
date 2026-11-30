# Vyline 電話側運用スクリプト (Galaxy A30 / SCV43)

Galaxy A30 (Android 10 / Magisk root) で Vyline を常駐運用するためのスクリプト一式です。
コンテナエンジンは使わず、イメージの rootfs へ Android 側から toybox chroot で
一度だけ入って直接起動する構成 (実証済み) を、起動・監視・自動更新まで含めて
スクリプト化したものです。

## リポジトリと取得方法

このスクリプト一式は GitHub リポジトリ
[almeki876/vyline-galaxy](https://github.com/almeki876/vyline-galaxy)
で管理しています。電話側で直接取得する場合は、Termux から:

```sh
mkdir -p /sdcard/vyline-scripts && cd /sdcard/vyline-scripts
BASE=https://raw.githubusercontent.com/almeki876/vyline-galaxy/main
curl -fsSLO $BASE/vyline-start.sh
curl -fsSLO $BASE/vyline-service.sh
curl -fsSLO $BASE/vyline-update.sh
curl -fsSLO $BASE/ubuntu-build-rootfs.sh
```

あとは下記「設置手順」のとおりに配置してください。

## 全体像

```
/data/adb/service.d/vyline.sh        起動時に watchdog を常駐させる
        │
        ├─ vyline-start.sh           マウント + chroot で Vyline 本体を起動
        │
        └─ 毎日 02:00 以降に 1 回だけ vyline-update.sh を実行
                │
                └─ Ubuntu セッション (podman) で新 rootfs を組み立て、
                   ヘルスチェック付きで入れ替え (失敗時は自動ロールバック)
```

- Vyline 本体: `/data/local/vyline/rootfs` (イメージの rootfs)
- 永続データ: `/data/local/vyline/data` と `/data/local/vyline/storage`
  (rootfs の `/app/data` と `/app/storage` へバインドマウント)
  **この 2 つは更新でもロールバックでも絶対に削除されません。**
- ヘルスチェック: `GET http://127.0.0.1:3000/healthz` → `{"ok":true,"status":"ready"}`

## ファイルと設置先

| ファイル | 設置先 | 権限 |
|---|---|---|
| `vyline-start.sh` | `/data/local/vyline/bin/vyline-start.sh` | 0755 |
| `vyline-update.sh` | `/data/local/vyline/bin/vyline-update.sh` | 0755 |
| `vyline-service.sh` | `/data/adb/service.d/vyline.sh` ※ファイル名変更 | 0755 |
| `ubuntu-build-rootfs.sh` | `/data/local/ubuntu/usr/local/bin/ubuntu-build-rootfs.sh` (Ubuntu rootfs 内の `/usr/local/bin/`) | 0755 |

## 設置手順

スクリプト一式を電話の `/sdcard/vyline-scripts/` に置いた場合の例です。
Termux で root シェル (`su`) に入ってから実行してください。

```sh
su
SRC=/sdcard/vyline-scripts
mkdir -p /data/local/vyline/bin
cp $SRC/vyline-start.sh    /data/local/vyline/bin/vyline-start.sh
cp $SRC/vyline-update.sh   /data/local/vyline/bin/vyline-update.sh
cp $SRC/vyline-service.sh  /data/adb/service.d/vyline.sh
cp $SRC/ubuntu-build-rootfs.sh /data/local/ubuntu/usr/local/bin/ubuntu-build-rootfs.sh
chmod 755 /data/local/vyline/bin/vyline-start.sh \
          /data/local/vyline/bin/vyline-update.sh \
          /data/adb/service.d/vyline.sh \
          /data/local/ubuntu/usr/local/bin/ubuntu-build-rootfs.sh
```

設置前に注意:

- **手動で起動している Vyline があれば先に止めてください。**
  Termux のセッションでフォアグラウンド実行している場合は、そのセッションで
  `Ctrl+C` してから設置し、再起動してください。二重に起動するとポート 3000 が
  競合し、watchdog の監視が正しく働きません。
- 設置後は電話を再起動すれば、service.d 経由で自動的に Vyline が起動します。
  再起動したくない場合は、root シェルで次を実行しても同じです
  (ただし端末を閉じると watchdog も終わるため、恒常運用は再起動経由が確実です)。

  ```sh
  su -c 'nohup /data/adb/service.d/vyline.sh >/dev/null 2>&1 &'
  ```

## 初回だけの注意 (イメージ ID の記録)

稼働中イメージの ID は `/data/local/vyline/.image-id` に記録され、更新判定に
使われます。このファイルが無い状態で初めて更新を実行すると、「現在の ID が
不明」として扱われ、**同じバージョンでも rootfs の再構築と入れ替えが 1 回だけ
行われて** ID が記録されます (データは data / storage 側にあるため消えません)。
2 回目以降は、新しいイメージが無い限り何もしません。

## 日常の動作

### 起動と監視 (watchdog)

- 起動完了 (`sys.boot_completed=1`) とネットワーク到達を待ってから起動します。
- 30 秒ごとに `/healthz` を確認します。プロセスが死んでいたら再起動、
  ヘルス失敗が 4 回連続しても再起動します。再起動が続く場合は
  15 秒 × 回数 (最大 180 秒) のバックオフが入ります。
- マウントは再起動で全て消えるため、起動のたびに vyline-start.sh が
  冪等に張り直します。

### 深夜の自動更新

- watchdog のループが、毎日 02:00 を過ぎて最初の周回で
  `vyline-update.sh` を実行します (1 日 1 回。実行日は
  `/data/local/vyline/.last-nightly-update` に記録)。
  端末の時刻がずれていると判定もずれますので、自動日時設定を推奨します。
- 更新の流れ:
  1. Ubuntu セッションに入り `podman pull ghcr.io/almeki876/vyline:latest`
  2. イメージ Id が `.image-id` と同じなら何もしない
  3. 違えば新しい rootfs を `/data/local/ubuntu/vyline-rootfs-new` に
     組み立て、bun の GID 3003 化と resolv.conf を適用
  4. 稼働中サーバーを停止し、`rootfs` → `rootfs.prev` に退避、
     新しい rootfs を繰り上げて起動
  5. 60 秒以内に `/healthz` が返れば成功。`rootfs.prev` を削除し
     `.image-id` を更新
  6. 返らなければ**自動でロールバック**: 新 rootfs を捨て、
     `rootfs.prev` を戻して再起動する

### 更新を手動で実行する

一番簡単なのは、Magisk アプリで本モジュール（Vyline Galaxy）の
**「Action」ボタンを押す**ことです。その場で `vyline-update.sh` が
実行され、最新版の確認と入れ替え（失敗時は自動ロールバック）が
画面に表示されます（モジュール v1.1.0 以降）。

Termux から実行することもできます。

```sh
su -c /data/local/vyline/bin/vyline-update.sh
```

新しいイメージが無ければ pull の確認だけで終わります (no-op)。
実行中は `/data/local/vyline/.updating` フラグが立ち、watchdog の
再起動と競合しません。多重実行も防止されます。

## ログと状態ファイル

| パス | 内容 |
|---|---|
| `/data/local/vyline/watchdog.log` | watchdog の起動・再起動・ヘルス失敗の記録 (5MB で世代交代) |
| `/data/local/vyline/server.log` | Vyline 本体の標準出力 (起動ごとに追記) |
| `/data/local/vyline/update.log` | 更新の経過と、Ubuntu 側ビルド (podman) の出力 |
| `/data/local/vyline/.image-id` | 現在稼働中のイメージ Id |
| `/data/local/vyline/.last-nightly-update` | 深夜更新を最後に実行した日付 |
| `/data/local/vyline/vyline.pid` | 稼働中サーバーの PID (start スクリプトが記録) |
| `/data/local/ubuntu/vyline-build/` | Android ⇔ Ubuntu 間の受け渡しファイル (READY / image-id.* / result.txt) |

## ロールバックの挙動まとめ

- 入れ替え直前の rootfs は `rootfs.prev` として保持され、
  新 rootfs のヘルスチェック成功が確認できて初めて削除されます。
- ヘルスチェックに失敗した場合、新 rootfs は削除され、`rootfs.prev` が
  `rootfs` に戻されて再起動します。`.image-id` は変更されません。
- どちらの経路でも `data` / `storage` には触れません。

## 設計上の注意 (なぜこうなっているか)

- **Samsung Rooting Restriction**: root のプロセス系譜は root を一度しか
  変更できません。そのため Vyline の起動は必ず Android 側からの toybox
  chroot 一回限りとし、Ubuntu セッション (ビルド専用) とは系譜を分けて
  います。Ubuntu の中から Vyline を起動する経路は作らないでください。
- **tar を使わない**: この環境では tar の展開が ENOSYS で失敗するため、
  rootfs の組み立ては podman が実体化したディレクトリの `cp -a` で行います。
- **bun の GID 3003**: Android の paranoid networking により、ソケットを
  作る非 root プロセスには GID 3003 (AID_INET) が必要です。gosu は補助
  グループを引き継がないため、rootfs の `/etc/passwd` で bun の
  プライマリ GID を 3003 に書き換えています (ビルド時に自動適用)。
- **DNS**: この WLAN では UDP/53 が塞がれているため、rootfs の
  resolv.conf は `nameserver 1.1.1.1` + `options use-vc` (TCP 解決) です
  (ビルド時に自動適用)。
