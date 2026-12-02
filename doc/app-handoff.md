# 認証したアカウントをアプリに引き継ぐ

システムの認証画面で本人確認とアカウント選択を済ませ、選んだアカウントでアプリのWebView用に通常セッションを作る。Accountsへのリクエストにはサーバー間のBearer認証を使う。

## クライアントの設定

```json
{"handoff_clients":{"mobile":{
  "source_context":"web-login",
  "target_context":"web",
  "redirect_uri":"https://app.example.test/account/app/return",
  "providers":["google","email"]
}}}
```

呼び出し側は、認証専用と通常のセッションを別々のCookieで管理し、認証中に表示する画面を選ぶ。Accountsは指定されたcontextとセッションの対応を検証する。

## 認証と交換

1. アプリはログインのたびに新しいstateとPKCE verifierを生成する。ログイン側のWebサーバーは `/session` でsource contextの新しいセッションを作る。開始時に `handoff_client`、`handoff_state`（32〜128文字）、`handoff_challenge`（S256、43文字）を渡すと、このセッションの残り時間は最大10分になる。
2. OAuthなら開始先は `/login`。従来どおり `/cb` でOAuthのstateを照合する。開始応答の `callback_state` はブラウザのCookie選択に使える。メールなら開始先は `/login/email/request`。既存の手順でコードを届け、同じセッションで同じアドレスとコードを `/login/email/verify` に渡す。
3. 候補が複数ならログイン画面に候補を表示し、同じセッションで `/login/continue` に選んだ `selected_account_id` を送る。1件ならそのまま進む。本人とアカウントが確定してから発行できる。
4. `/session/handoff/issue` に元の `sk`、`sk_context`、`client_info`（例 `{"platform":"ios"}`、最大1024バイトのJSONオブジェクト）をPOSTする。応答の `redirect_uri`、`code`、`state` でアプリに戻す。コードの発行と認証専用セッションの失効を一つのトランザクションで確定する。発行前にログアウトした場合は発行できない。コードの保存にはハッシュを使い、有効期限は発行から60秒とする。この時点で元セッションは失効済みとなり、コードだけを期限内に一度交換できる。
5. アプリはHTTPS復帰先とstateを照合する。Webサーバーは `/session/handoff/redeem` に `client_id`、`code`、`code_verifier`、元の `sk_context` をPOSTする。Accountsはコードの期限、クライアントとcontext、S256、交換時点のアカウントの有効性を確認し、通常セッション作成・履歴記録・コード消費を一括で確定する。Webサーバーは返された `sk` と `sk_expires` でアプリ用Cookieを設定する。
6. 通常セッションでアプリが `/info` の `terms_version` を確認する。必要ならアプリの同意画面を表示し、利用者の同意後に既存の `/agree` で記録する。

交換先の履歴には元セッションの公開識別子 `source_session_id`、`login_method`、OAuthの場合の `service_name`、呼び出し元が組み立てた `client_info` を記録する。キーやコードはこの履歴に含めない。

## 中断したときの復帰

| アプリから見える状態 | 次の操作 |
| --- | --- |
| 発行後に応答が届かず、HTTPS復帰先に到達しない | 認証画面を閉じてアプリのログインに戻る。次回は新しい認証専用セッション・state・verifierで始める。 |
| 交換要求を送った後で通信が切れた | Cookieを受け取り保存できた場合は、既存セッションで本人を確認する。保存前なら新しくログインする。元のコードを再送しない。 |
| コードが期限切れになった | 試行を終了し、新しいログインからコードを取得する。 |
| 認証画面を閉じた、またはアプリを終了した | 進行中のstateとverifierを破棄する。再起動後は保存済みの通常セッションを確認し、必要ならログインする。 |

入力や期限の問題には400を返す。DB接続など内部の問題は通常のリクエストエラー処理で記録する。

## 検証

各エンドポイントのテストは `t/http/` にある。`handoff-login-methods.t` はOAuth・メールの各1件・複数件の候補で選んだ本人を確認し、通常セッションで規約同意を記録する。`handoff-recovery.t` は応答喪失、期限切れ、中断のあとに新しいログインで同じ本人に戻ることを確認する。セッション、リンク、失効、履歴はHTTP APIを通して検証する。ChromeでのOAuth操作は `t/browser/browser-session-handoff.t` で確認できる。

## License

Copyright 2026 Junya Kondo.

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.

This program is distributed in the hope that it will be useful, but
WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
Affero General Public License for more details.

You does not have received a copy of the GNU Affero General Public
License along with this program, see <https://www.gnu.org/licenses/>.
