# 入口 Worker ゲート

固定入口（workers.dev）から Quick Tunnel 先へ中継する Worker。
合言葉＋初回 TOTP＋信頼端末、Durable Object カウンタによる締め出し、
端末一覧・失効（`/__devices`）、署名付き短命証明による
セルフペアリング連携を持つ。

- ソース: `worker.src.js`（`otpauth` / `jose` 使用）
- 配布物: `worker.js`（esbuild バンドル。手で編集しない）
- 検査: `npm install && npm test`（17件）
- ビルド: `npm run build`
- デプロイ: cf.py の `upload`（secret 保持、Durable Object
  マイグレーションのため非バージョン付き PUT が必要）
- 秘密: Worker secret のみ（合言葉 / TOTP / Turnstile /
  署名秘密鍵）。コード・KV・ログに書かない
- トークンは KV に SHA-256 ハッシュ鍵で保存。旧平文鍵は
  初回使用時に移行して削除する
