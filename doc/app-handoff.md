# OAuthログインをアプリに引き継ぐ

システムの認証画面で確認したアカウントに対し、アプリのWebViewで使う通常セッションを発行する。すべてのAPIはサーバー間のBearer認証を必要とする。

## 設定とセッションの役割

`handoff_clients` に、クライアントごとの固定のHTTPS復帰先、OAuthプロバイダー、規約バージョン、セッションの用途を登録する。

```json
{"handoff_clients":{"mobile":{
  "source_context":"web-login",
  "target_context":"web",
  "redirect_uri":"https://app.example.test/account/app/return",
  "terms_version":2,
  "providers":["google"]
}}}
```

context名は呼び出し側が決める。Accountsは指定されたcontextとセッションの対応を検証する。通常用と認証用のCookieの選択、Cookieの送信先、認証途中に利用者へ提供する操作はクライアント側Webサーバーが管理する。

## リクエスト

1. `/session` で設定したsource contextの新しいセッションを取得する。既存の `/login` に `handoff_client`、`handoff_state`（32〜128文字）、`handoff_challenge`（S256、43文字）を渡す。引き継ぎ付きOAuthの開始時に元セッションの残り時間を最大10分に制限する。ログイン応答の `callback_state` はOAuthのstateで、ブラウザから共通のコールバックへ戻った際に認証用Cookieを選ぶために使える。コールバックのstateは従来どおりAccountsが照合する。
2. OAuthのコールバックと必要なアカウント選択が完了すると、認証方式・サービスと認証時刻が保留情報に結び付く。アプリ側の復帰照合に使う `handoff_state` はOAuthのstateとは別に保持する。
3. `/session/handoff/issue` に元の `sk`、`sk_context`、`client_info` をPOSTする。`client_info` はアプリの分類用のJSONオブジェクト（最大1024バイト）。例は `{"application":"mobile","platform":"ios"}`。サーバー側で分類情報だけを組み立て、Cookie・コード・認証情報を含めない。OAuth済みで規約同意だけが不足する場合は400と `needs_agreement` が返る。利用者の同意を受けてから `/agree` を呼び、発行を再試行する。
4. 発行が成功すると `code`、`state`、`redirect_uri` が返る。保留情報を行ロック下で一度だけ消費し、認証用セッションから今回のOAuthプロバイダーの一時情報を取り除く。交換用のレコードには元セッションの公開識別子を記録し、元のキーと復帰用stateは複製しない。コードはハッシュ化して保存し、有効期間は60秒以内、かつ元セッションの期限までとする。
5. 復帰を受けたアプリはstateを照合する。サーバーが `/session/handoff/redeem` に `client_id`、`code`、`code_verifier`、元の `sk_context` をPOSTする。S256の照合は必須。Accountsは既存のセッション履歴から公開識別子で元セッションを引き、元セッション・アカウント・規約を再確認し、通常セッション作成、履歴記録、コード削除を一つのトランザクションで確定する。応答の `sk`、`sk_expires` を使ってクライアント側Webサーバーがアプリ用Cookieを設定する。

監査履歴の `data` に `source_operation`、`login_method`、`service_name`、元の公開識別子 `source_session_id`、`client_info` を記録する。セッションキー・コード・verifierはこの情報に含めない。交換済みの通常セッションは独立して失効する。交換応答を受信できず結果が不明な場合は、新しくログインを開始する。

## テスト

`./prove t/http/session-handoff*.t` で両方のテストを実行する。通常の `make test-http` にも含まれる。

- `session-handoff.t` は既存のテスト用OAuthプロバイダーを使い、本人確認から規約同意、交換、通常セッションでの本人・履歴取得までを通す。
- `session-handoff-storage.t` はテストサーバーの隔離MariaDB上にケースごとに専用のアカウントを用意し、競合、ロールバックと再試行、失効、用途分離、保存項目を検証する。各ケースは既存のPerlテストと同じ形式で結果を報告する。
- `make test-browser` に含まれる `browser-session-handoff.t` はChromeでテスト用OAuthフォームを操作し、許可した場合の交換と、フォームを離れた場合に発行されないことを確認する。
