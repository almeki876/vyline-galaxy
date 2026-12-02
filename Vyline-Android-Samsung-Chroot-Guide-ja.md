# Vyline を Samsung Galaxy（純正カーネル）で動かすためのガイド ― Docker を使わない chroot 方式

このガイドは、root 化した Samsung Galaxy の **純正カーネル** の上で Vyline を動かすための手順書です。
通常の Docker 方式が使えない端末向けに、実際に端末で確認した制限と、その回避方法をまとめました。

- 検証した端末: **Galaxy A30（SCV43）**、Android 10、カーネル 4.4.177、Magisk で root 化済み
- 使うイメージ: `ghcr.io/almeki876/vyline`（arm64）
- 関連文書: 通常の Docker 方式は [Vyline-Android-Docker-Complete-Guide-ja.md](https://github.com/almeki876/vyline/blob/main/docs/Vyline-Android-Docker-Complete-Guide-ja.md)（tqmane 氏のガイド）を参照してください。本書は、その方式が使えない端末のための **別方式** です。

> **検証状況について（正直にお伝えします）**
> 本書に書いた「端末の制限」と「動かない理由」は、すべて Galaxy A30（SCV43）の実機で確認済みです。
> 起動手順についても、2026-11-30 に実機で Vyline サーバーの起動を確認しました（ポート 3000 で待ち受け、実行ユーザー `bun` の Gid が 3003 であることを `/proc/<PID>/status` で確認）。電話自身のブラウザ（127.0.0.1）からのログインも完了しています。
> なお、起動後に判明した通話まわりの不具合（通話用 WebSocket が開発用ポート 3001 を指していた問題）は、本体側 v1.2.6 で修正済みです。自動起動・自動更新スクリプトは本リポジトリの Magisk モジュールとして配布しています。
> 外部公開（§10）については、2026-12-02 に一度は接続まで確認しましたが、その後の運用でトンネルの切断が繰り返される問題と、端末の予期しない再起動が重なり、現在は外部公開を止めて切り分け中です。再起動の原因は特定できておらず、本書では分かったことと分からないことを分けて記録します。

---

## 1. 最初に知っておくこと：なぜ普通の方法が使えないのか

### 1.1 Docker が起動できない（カーネルに部品が足りない）

Docker は、カーネルにいくつかの機能が入っていることを前提にしています。
Galaxy A30 の純正カーネルでは、次が **入っていません**（`/proc/config.gz` と `/proc/cgroups` で実機確認済み）。

| 足りないもの | 何が起きるか |
|---|---|
| `CONFIG_CGROUP_DEVICE`（devices cgroup） | Docker（dockerd）が起動の時点で止まる |
| `CONFIG_OVERLAY_FS` | 標準のストレージ方式（overlay2）が使えない |
| `CONFIG_BRIDGE` / `CONFIG_VETH` | コンテナ用のネットワーク（ブリッジ）が作れない |
| `CONFIG_IPC_NS` | 名前空間の一部が作れず、コンテナの起動条件を満たせない |
| `CONFIG_POSIX_MQUEUE` | コンテナの標準マウント（/dev/mqueue）が失敗する |

つまりこの端末では、設定を工夫しても Docker は動きません。部品そのものが無いのです。

### 1.2 Samsung の root 化対策（Rooting Restriction）

Docker の代わりに Podman を使っても、コンテナは起動できませんでした。
原因は Samsung 独自のセキュリティ機能 **Rooting Restriction**（カーネルの設定 `CONFIG_SEC_RESTRICT_ROOTING` / `CONFIG_SEC_RESTRICT_FORK`、実機で有効を確認済み）です。

仕組みを門番にたとえると、こうなります。

- プログラムが別のプログラムを起動しようとするたびに、カーネルが「**起動する側のあんた自身は、どこに住んでいる？**」を確認します。
- 起動する側の住所が `/data`（利用者が書き込める場所）で始まり、root 権限で動いていると、「危険」と判断して起動を **黙って** 拒否します（`Permission denied`、ログも残りません）。
- 同じ部屋（同じ root ディレクトリ）の中で起動する分には、住所が部屋内の短い名前で見えるため通ります。だから普通の道具は動きます。
- しかし **chroot やコンテナは「別の部屋に移ってから起動する」方式** です。部屋を移った瞬間、起動する側の住所が `/data/...` という正式住所で見えてしまい、門番に止められます。

このため、この端末では「部屋を移る」回数が **プロセスの系統ごとに 1 回だけ** に限られます。
唯一の例外は、電話本体の道具である **toybox**（`/system/bin/toybox`）です。toybox は `/system` 住まいなので、門番の対象外です。

### 1.3 このガイドの方式

以上から、このガイドでは次の方式を取ります。

1. Vyline のイメージの中身（rootfs）を、ファイルとして組み立てる（コンテナは起動しない）。
2. 電話本体の **toybox で 1 回だけ** その rootfs に入る。
3. 中では二度と部屋を移らず、Vyline の entrypoint をそのまま実行する。

コンテナエンジン（Docker / Podman）は実行時には使いません。Podman は「イメージの中身を取り出す」ためだけに使います。

---

## 2. 端末環境による制限の一覧

| 制限 | 影響 | このガイドでの対処 |
|---|---|---|
| Rooting Restriction（`SEC_RESTRICT_*`） | 部屋を移った後のプログラム起動がすべて拒否される | toybox で 1 回だけ入る。中で chroot / コンテナを使わない |
| devices cgroup が無い | Docker が起動できない | Docker を使わない |
| ブリッジ / veth が無い | コンテナ専用ネットワークが作れない | 電話のネットワークをそのまま使う（3000 番が電話に直接出る） |
| IPC 名前空間 / POSIX mqueue が無い | コンテナの標準構成が満たせない | コンテナを使わないので無関係になる |
| Android のソケット制限（paranoid networking） | root 以外のプロセスは、グループ ID 3003（AID_INET）を持たないとソケットを作れない | Vyline を動かすユーザー `bun` の主グループを 3003 にする（手順 Step 2） |
| DNS の UDP が通らない環境がある（検証した WLAN では遮断） | 名前解決ができず、ダウンロードや接続が失敗する | `resolv.conf` に `options use-vc` を書いて DNS を TCP で行う |
| Android 側に `/etc/resolv.conf` が無い | Go 製のプログラム（cloudflared など）が名前解決の宛先を持てず、`[::1]:53` へ送って失敗する。Termux の curl 等は Android の仕組みを使うため平気で、気付きにくい | cloudflared を専用のマウント名前空間の中で起動し、その中だけ `/etc/resolv.conf` を見せる（§10.3） |
| WLAN が UDP を通さない（DNS 以外も） | QUIC（UDP）で張るトンネル接続が保てず、cloudflared が短時間で落ち続ける | cloudflared に `--protocol http2` を付け、TCP で張る（§10.3） |
| cgroup は v1 のみ・overlay 不可 | 組み立て時に Podman の標準設定が合わない | ストレージ方式を `vfs` にする（組み立て専用の設定） |

### この方式で「できない」こと

- コンテナによる隔離（名前空間やリソース制限）はありません。Vyline 専用の電話で使う前提です。
- 自動再起動はコンテナエンジンではなく、監視スクリプトが担当します（Step 4）。
- イメージの更新は `docker pull` 一発ではなく、rootfs を作り直して入れ替える手順になります（「更新のしかた」参照）。
- Vyline の **機能そのものは変わりません**。動くプログラムは公開イメージと同一で、メッセージ・通話・E2EE・MCP・サブデバイス連携はすべてそのままです。

---

## 3. 必要なもの

- root 化済みの Galaxy（検証機は SCV43 + Magisk）
- 端末アプリ（Termux または Terminal_EX）と、Ubuntu の rootfs に入れる環境
  - Ubuntu 側の用意と chroot への入り方の基本は、tqmane 氏のガイド §7〜§9 が詳しいです。本書の方式でも、Ubuntu は「組み立て作業場」として使います。
- 作業用の空き容量（イメージと rootfs で数 GB 程度）
- Wi-Fi 接続

このガイドでは、Ubuntu の rootfs が `/data/local/ubuntu` にあり、toybox で入室できる状態から始めます。

---

## 4. 手順の全体像

```text
Step 1  Ubuntu の中で、Vyline イメージの中身（rootfs）を組み立てる
Step 2  Android 側へ rootfs を配置し、GID と DNS の下準備をする
Step 3  Android 側から toybox で 1 回だけ入って、Vyline を起動する
Step 4  Magisk の自動起動と監視を入れる
確認    ブラウザでログインし、動作を確認する
```

ポイントは、**Step 3 の入室は必ず Android 側から行う** ことです。
Ubuntu の中からさらに入り直す（2 回目の部屋移動）と、Rooting Restriction に止められます。

---

## 5. Step 1：rootfs を組み立てる（Ubuntu の中での作業）

Ubuntu に入った状態（プロンプトが `root@localhost:/#`）で実行します。
ここではコンテナを **起動しません**。ダウンロードと取り出しだけを行います。

まず、Podman がこの端末で動くための前提を整えます（セッションごとに必要なマウントです）。

```bash
mount -t tmpfs tmpfs /sys/fs/cgroup
mkdir -p /dev/shm /dev/mqueue
mount -t tmpfs tmpfs /dev/shm
```

ストレージ方式は `vfs` にしておきます（`/etc/containers/storage.conf`）。

```ini
[storage]
driver = "vfs"
runroot = "/run/containers/storage"
graphroot = "/var/lib/containers/storage"
```

イメージを取得し、中身を取り出します。

> **tar は使いません。** 当初は `podman export` で tar を作り Android 側で展開する方式でしたが、この環境では tar の展開が `Function not implemented`（ENOSYS）で全面的に失敗しました。実際に動いたのは、Ubuntu の中で `podman mount` が返す実体ディレクトリを `cp -a` でコピーする方式です。

```bash
podman pull --arch arm64 ghcr.io/almeki876/vyline:latest
podman image inspect ghcr.io/almeki876/vyline:latest --format '{{.Architecture}}'
podman create --name vyline-extract --network none ghcr.io/almeki876/vyline:latest
D=$(podman mount vyline-extract)
mkdir -p /vyline-rootfs
cp -a "$D/." /vyline-rootfs/
ls /vyline-rootfs/usr/local/bin/vyline-entrypoint
```

成功の目印：

- `inspect` の結果が `arm64` と表示されること
- 最後に entrypoint のパスが表示されること

組み立てた `/vyline-rootfs` は、Android 側からは `/data/local/ubuntu/vyline-rootfs` に見えます。Step 2 で所定の場所へ移します。

> `podman create` はコンテナの「器と中身」を用意するだけで、プロセスは起動しません。
> `podman run` はこの端末では使えません（Rooting Restriction のため）。使わないでください。

---

## 6. Step 2：配置と下準備（Android 側での作業）

いったん Ubuntu から抜けて、Android 側の root シェルで作業します。
Step 1 で組み立てた rootfs は、Android 側からは `/data/local/ubuntu/vyline-rootfs` に見えます。

### 6.1 配置する

```bash
su -c '
mkdir -p /data/local/vyline/data /data/local/vyline/storage
mv /data/local/ubuntu/vyline-rootfs /data/local/vyline/rootfs
ls /data/local/vyline/rootfs/usr/local/bin/vyline-entrypoint
'
```

成功の目印：最後の `ls` で entrypoint のパスが表示されること。

置き場所の考え方：

- `/data/local/vyline/rootfs` … Vyline のプログラム一式（更新のときに入れ替える）
- `/data/local/vyline/data`、`/data/local/vyline/storage` … **大切なデータ。絶対に消さないこと**
  - ログイン情報や保存データはここに入ります。rootfs を入れ替えてもデータは残ります。

### 6.2 ユーザー `bun` のグループを 3003 にする

Android のソケット制限のため、Vyline を実際に動かすユーザー `bun` の **主グループ** を 3003（AID_INET）に変えます。
これを忘れると、Vyline がソケットを作れず起動に失敗します。

```bash
su -c '
sed -i -E "s/^bun:x:1000:[0-9]+:/bun:x:1000:3003:/" /data/local/vyline/rootfs/etc/passwd
grep "^bun:" /data/local/vyline/rootfs/etc/passwd
'
```

成功の目印：`bun:x:1000:3003:...` と表示されること。

> イメージを更新して rootfs を作り直すたびに、この書き換えは必要です（「更新のしかた」参照）。

### 6.3 DNS を書く

```bash
su -c 'printf "nameserver 1.1.1.1\noptions use-vc\n" > /data/local/vyline/rootfs/etc/resolv.conf'
```

`options use-vc` は「DNS を TCP で行う」という指定です。UDP の 53 番が通らない Wi-Fi 環境で必要になります（検証した環境では必須でした）。

---

## 7. Step 3：起動する（Android 側から 1 回だけ入る）

Android 側の root シェルで実行します。マウントの準備をしてから、toybox で入ります。
**この入室が、この系統で唯一の「部屋移動」です。**

```bash
su -c '
R=/data/local/vyline/rootfs
mount -t proc proc $R/proc
mount -o bind /sys $R/sys
mount -o bind /dev $R/dev
mount -t tmpfs -o mode=1777 tmpfs $R/dev/shm
mount -o bind /data/local/vyline/data $R/app/data
mount -o bind /data/local/vyline/storage $R/app/storage
/system/bin/toybox chroot $R /usr/bin/env -i \
  PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  HOME=/home/bun NODE_ENV=production VYLINE_HOST=0.0.0.0 PORT=3000 \
  VYLINE_DATA_DIR=/app/data VYLINE_STORAGE_DIR=/app/storage \
  VYLINE_CDN_CACHE_DIR=/app/storage/cache/cdn-cache VYLINE_ICON_CACHE_DIR=/app/storage/cache/icons \
  VYLINE_MEDIA_STORAGE_DIR=/app/storage/saved-media VYLINE_LAN_ACCESS=true \
  /bin/sh -c "cd /app && exec /usr/local/bin/vyline-entrypoint bun Vyline/backend/src/index.ts"
'
```

説明：

- 環境変数は、イメージに焼き込まれているものを明示的に渡し直しています（素の chroot では引き継がれないため）。
- entrypoint は root で起動し、データの所有権を整えてから `bun` ユーザーで本体を実行します。この一連の起動は **部屋を移らない** ので、Rooting Restriction には止められません。
- バックグラウンドで動かし続ける方法と自動起動は、次の Step 4 でまとめます。まずは動作確認のため、手元の端末で起動状態を確認してください。

### 動作確認

起動したら、電話自身のブラウザで開きます。

```text
http://127.0.0.1:3000
```

- 最初の LINE ログインは、**必ず電話自身のブラウザ（127.0.0.1）から** 行ってください。所有者向けの画面は loopback（電話自身）からしか使えない設計です。
- 健康チェック用の応答は `http://127.0.0.1:3000/healthz` で、`{"ok":true,"status":"ready"}` が返れば正常です。
- 他の端末から使う場合は、設定の「サブデバイス」から QR コードでペアリングします（QR の有効期限は 2 分です）。`VYLINE_LAN_ACCESS=true` のとき、電話自身以外からのアクセスはペアリング済みのセッションだけに限られます。

---

## 8. Step 4：自動起動と監視（Magisk）

再起動するとマウントはすべて消えます。電話の起動時に自動で立て直すため、Magisk の `service.d` にスクリプトを置きます。

**一番簡単な入れ方**：本リポジトリ（[almeki876/vyline-galaxy](https://github.com/almeki876/vyline-galaxy)）の Releases から Magisk モジュール `vyline-galaxy-magisk-v1.0.0.zip` をダウンロードし、Magisk アプリの「モジュール」→「ストレージからインストール」で読み込んでください。起動スクリプト・監視スクリプト・更新スクリプト・Ubuntu 側の構築スクリプトが、所定の場所へ自動で配置されます。手作業で置く場合は、本リポジトリのスクリプトを下記の場所へ置いてください。

スクリプトの役割は次の 5 つです。

1. 起動完了（`sys.boot_completed`）と Wi-Fi の接続を待つ
2. Step 3 と同じマウントを、無ければ作る（あっても壊さない）
3. toybox で Vyline を起動する
4. 監視ループ：プロセスが居なければ起こし直し、`http://127.0.0.1:3000/healthz` が続けて失敗したら再起動する
5. **深夜 02:00 に 1 日 1 回だけ、自動更新（後述）を起動する**

置き場所：

```text
/data/adb/service.d/vyline.sh   （chmod 0755）
/data/local/vyline/bin/vyline-start.sh   （起動本体）
/data/local/vyline/bin/vyline-update.sh  （更新本体）
```

ポイント：

- `service.d` のスクリプトは Android 側の系統（root が `/`）で動きます。ここから toybox で入る分には、Rooting Restriction の「1 回だけ」の条件を毎回満たせます。
- ログはファイル（例：`/data/local/vyline/vyline.log`）に残すようにすると、起動に失敗したときの切り分けが楽になります。
- 健康チェックに使う道具（`curl` や `wget` など）は、端末で実際に使えるものを導入時に 1 つ選んで固定してください。

---

## 9. 止め方・更新のしかた

### 止める

1. 監視スクリプト（watchdog）を止める
2. Vyline のプロセスを止める（`Vyline/backend/src/index.ts` を実行しているプロセス）

監視を先に止めないと、止めたそばから起こし直されます。

### 更新する

更新スクリプト `vyline-update.sh` が一式を自動で行います。監視スクリプトが **毎晩 02:00** に自動で起動するほか、手動でもいつでも実行できます（新しいイメージが無ければ何もしません）。

```bash
su -c '/data/local/vyline/bin/vyline-update.sh'
```

スクリプトの流れ：

1. Ubuntu 側で最新イメージを取得し、イメージ ID が前回と違う場合だけ、Step 1 と同じ `podman mount` + `cp -a` 方式で新しい rootfs を組み立てる（このとき **Step 2.2（bun の GID 3003）と 2.3（resolv.conf）も自動で適用** される）
2. Vyline を止め、マウントを外し、旧 rootfs を `rootfs.prev` に退避してから新しい rootfs を所定の場所へ入れる（データのある `data` / `storage` には触らない）
3. 起動し直し、60 秒以内に `healthz` が応答するか確認する
4. 成功したら `rootfs.prev` を消す。**失敗したら自動で旧 rootfs に戻して起動し直す**（ロールバック）

手作業で更新する場合も、考え方は同じです。Step 1 → Step 2 を新しい場所で行い、止めてから入れ替え、確認が取れるまで旧 rootfs を残してください。

---

## 10. 外部から使うための仕組み（任意）

電話の外（外出先など）からも Vyline を使うための仕組みです。固定の URL・無料・個人情報をどこにも登録しない、という条件で組み立てました。**この節の仕組みは 2026-12-02 現在、切り分けのため停止中です**（理由は 10.4）。本体（§1〜§9）とは独立しているので、必要な人だけ読んでください。

### 10.1 全体の形

```text
利用者のブラウザ
  → Cloudflare Worker（固定 URL。合言葉＋認証アプリの門番つき）
  → Quick Tunnel（電話側の cloudflared が張る一時的なトンネル）
  → 電話の LAN アドレス :3000 の Vyline
```

- 固定の入口は Worker です（`https://<自分の名前>.workers.dev`）。トンネル側の住所は再起動のたびに変わるため、電話側のスクリプトが新しい住所を Worker の KV（`origin` というキー）に書き込み、Worker はそこへ中継します。
- 門番は Worker の中に入っています。合言葉（パスワード）が正しければ、初めての端末に限り認証アプリの 6 桁コードを求め、通った端末は Cookie で覚えます。失敗が続くと段階的に待たせ、一定回数で締め出します（ブルートフォース対策）。入室の記録は KV に残します。
- **トンネルの接続先は、必ず電話の LAN アドレス（例：`http://192.168.x.x:3000`）にします。`127.0.0.1` にしてはいけません。** Vyline は「誰が来たか」を実際の接続元で判定します。電話自身（loopback）から来た訪問者は所有者扱いになるため、トンネルを loopback に向けると、外の訪問者全員が所有者になってしまいます。LAN アドレス経由なら訪問者は「リモート」扱いになり、Vyline 側のサブデバイスのペアリングが二重目の門として働きます。

### 10.2 電話側の部品

| ファイル | 役割 |
|---|---|
| `/data/local/vyline/tunnel.conf` | Worker 側の接続情報（アカウント ID と KV の ID）。秘密ではありません |
| `/data/local/vyline/cf-token` | KV の `origin` を書き換えるためだけの API トークン（権限は Workers KV の編集のみ）。端末の中だけに置き、権限は `0600` |
| `/data/local/vyline/bin/vyline-tunnel.sh` | 監視役。LAN アドレスを調べ、cloudflared を起動し、発行されたトンネルの住所を KV に登録する |
| `/data/local/vyline/bin/vyline-cloudflared-ns.sh` | cloudflared に DNS と証明書を見せるための包み紙（10.3） |

監視（Step 4 の `service.d`）は、`tunnel.conf` がある場合にこの監視役も一緒に起動します。

### 10.3 端末側でつまずいた 3 点（実機で確認）

1. **名前解決ができない**：Android 側には `/etc/resolv.conf` がありません。Go 製の cloudflared は宛先が無いと `[::1]:53`（自分自身）へ問い合わせて失敗します。対処として、cloudflared を専用のマウント名前空間の中で起動し、その中だけ `/system/etc` に tmpfs を被せて `resolv.conf`（`1.1.1.1` / `8.8.8.8` + `options use-vc`）と証明書置き場を見せます。電話全体の設定は変えません。証明書は、環境変数 `SSL_CERT_DIR=/system/etc/security/cacerts` でも場所を教えます（Go は Linux の置き場 `/etc/ssl/certs` を探すため）。
2. **トンネルが短時間で落ち続ける**：既定の接続方式 QUIC は UDP を使います。検証した WLAN は UDP を通さないため（DNS の UDP が通らないのと同じ事情）、接続が保てませんでした。`--protocol http2` を付けて TCP で張るのが対処です。
3. **作り直しの間隔**：落ちたそばから固定 10 秒で作り直し続けると、Cloudflare 側の発行レート制限（HTTP 429）に当たり、「落ちる→作る→拒否される」の悪循環になります（2026-12-02 の実機ログで確認）。再起動の間隔は指数バックオフ（15 秒から最大 600 秒まで。300 秒以上保った接続は安定したとみなして間隔を戻す。429 を見たら最低 300 秒空ける）にします。

なお、トンネルの住所をログから拾うときは、エラーメッセージの中に出てくる `https://api.trycloudflare.com` を本物と間違えないよう、先にその行を除いてから拾ってください（実際に一度、間違った住所が登録されました）。

### 10.4 停止中の理由（正直な記録）

2026-12-02、外部公開まわりの作業中に、端末が予期しない再起動を繰り返しました（4 回）。スクリプトの中に再起動の命令が無いことは全文検索で確認済みです。端末自身の再起動理由の記録は `reboot` とだけあり、カーネル側の記録（pstore の dmesg）は Samsung の暗号化で読めませんでした。利用者側の記録にも、システムが再起動を命じた形跡はありません。状況としては「外部公開の仕組みが動いている間だけ起きた」ため、その仕組みが一番怪しいとは見ていますが、**原因の特定には至っていません**。現在は自動起動ごと止め、Vyline 本体だけを手動で動かして様子を見ています。再開するときは、本体→自動起動→トンネル（対策版）の順に一段ずつ戻し、各段で様子を見ます。

対策版（`vyline-tunnel2.sh`）は設計・作成済みで、本リポジトリにあります。主な変更は、cloudflared を Ubuntu の chroot の中で動かして名前空間の包み紙をやめたこと、再起動間隔の指数バックオフ、端末の再起動が1時間に3回以上あったら自動起動しないブレーキ、恒久オフのスイッチ（`tunnel.disabled` ファイル）、登録した住所が実際に通信できるかの定期確認です。**まだ端末には入れていません。** 入れるときは上記の順で一段ずつにします。

### 10.5 導入スクリプトについての注意

導入を一括で行うスクリプト（`vyline-setup-all.sh`）を用意していますが、端末での作業には次の注意が要ります（いずれも実機で踏んだものです）。

- 対話入力が必要なスクリプトを `curl … | sh` の形で流してはいけません。`su -c` のパイプ実行では端末（tty）が無く、入力待ちが失敗します。ファイルに落としてから実行し、標準入力をキーボードにつなぎます。
- 実行中のバイナリを上書きすると `Text file is busy` で失敗します。先に旧プロセスを止め、書き込みは「別名で書いてから rename」で行います。
- 大きなバイナリ（cloudflared は約 36MB）は、設置済みのものが動くなら取り直しません。再実行のたびに取り直すのは時間と回線の無駄です。
- トークンの貼り付けは、端末への貼り付けが分割されて届くことがあり、対話の確認待ちと相性が悪いです。クリップボードから読める場合はそちらを優先します。

---

## 11. トラブルシューティング

| 症状 | 原因と対処 |
|---|---|
| プログラムの起動が `Permission denied`（EACCES）になる | Rooting Restriction です。部屋を移った後に起動しようとしています。入口が toybox か、Ubuntu の中から入り直していないかを確認してください |
| Docker（dockerd）が起動しない | この端末では正常な限界です（devices cgroup が無い）。Docker 方式は使えません |
| `podman run` が失敗する | 同じく想定内です。Podman は組み立て（pull / create / export）専用です |
| apt がサーバーにつながらない | Android のソケット制限です。apt のユーザー `_apt` の主 GID を 3003 にしてください（`/etc/passwd` の `_apt` の行）。グループ所属ではなく **主 GID** が必要です |
| 名前解決（DNS）ができない | `resolv.conf` に `options use-vc` があるか確認してください。パッケージの導入で `resolv.conf` が置き換わることがあるので、その場合は書き直します |
| Vyline がソケットのエラーで起動しない | `bun` の主 GID が 3003 になっているか（Step 2.2）を確認してください。起動後に `/proc/<bun の PID>/status` の `Gid:` が `3003` なら正解です |
| ログイン画面が他の端末から使えない | 仕様です。最初のログインは電話自身のブラウザ（127.0.0.1）から行い、他の端末はサブデバイスのペアリングで使います |
| 再起動したら Vyline が居ない | マウントとプロセスは再起動で消えます。Step 4 の自動起動が入っているか、ログを確認してください |
| 外部公開で Error 1033（Tunnel error）が出る | KV に登録されたトンネルの住所がすでに死んでいます。cloudflared の落ち続けと作り直しの悪循環が典型です（§10.3 の 2 と 3） |
| cloudflared が `lookup … on [::1]:53` で失敗する | Android 側に `/etc/resolv.conf` が無いためです。名前空間の中で見せる包み紙（§10.3 の 1）を使ってください |
| `quick tunnel provisioning failed with status 429` | トンネルの作り直しが速すぎて Cloudflare 側に拒否されています。再起動の間隔を広げてください（§10.3 の 3） |
| スクリプトの上書きで `Text file is busy` | 実行中のバイナリを上書きしています。先に旧プロセスを止め、別名で書いてから rename してください（§10.5） |

---

## 12. 補足：制限の確認方法（興味のある人向け）

自分の端末がこのガイドの対象かどうかは、次で確認できます。

```bash
# カーネルの設定を見る
zcat /proc/config.gz | grep -E 'SEC_RESTRICT|OVERLAY_FS|BRIDGE|VETH|CGROUP_DEVICE|IPC_NS|POSIX_MQUEUE'

# Rooting Restriction の関数がカーネルに入っているか
grep -w sec_check_execpath /proc/kallsyms

# cgroup のコントローラー一覧（devices があるか）
cat /proc/cgroups
```

`CONFIG_SEC_RESTRICT_ROOTING=y` で `sec_check_execpath` が見つかれば、この端末ではコンテナ方式は使えず、本書の方式が必要です。

---

## 13. 謝辞・参考

- 本書の方式は、tqmane 氏の [Android Docker 完全ガイド](https://github.com/almeki876/vyline/blob/main/docs/Vyline-Android-Docker-Complete-Guide-ja.md) が土台になっています。real chroot の構成、マウントの作法、DNS の扱いなど、多くの知見をそのまま使わせていただきました。Docker が使えない端末向けに、入口と実行方式だけを置き換えたものが本書です。
- Rooting Restriction（`sec_restrict_fork` / `sec_check_execpath`）の仕様は、Samsung の公開カーネルソース（universal7904 系）で確認しました。
- 制限事項と症状の対応は、Galaxy A30（SCV43）の実機で一つずつ切り分けて確認したものです。
