# 貢献方法

[English](../CONTRIBUTING.md) · [简体中文](CONTRIBUTING.zh-CN.md) · [日本語](CONTRIBUTING.ja.md) · [Русский](CONTRIBUTING.ru.md) · [فارسی](CONTRIBUTING.fa.md)

再現可能な問題、互換性の結果、文書修正、目的を絞ったプルリクエストを歓迎します。

## 問題の報告

- [不具合の報告](https://github.com/beezcheyenna/Proxy-Guard/issues/new?template=bug_report.yml)
- [機能の提案](https://github.com/beezcheyenna/Proxy-Guard/issues/new?template=feature_request.yml)

操作手順、期待した結果、実際の結果を記載してください。関係する通信経路だけを示し、実際のアドレスは `192.0.2.0/24` などの例示用アドレスに置き換えます。

一般的な不具合は機密情報を除いて公開 Issue に投稿できます。未修正の脆弱性の詳細は公開しないでください。 [プライバシー](PRIVACY.ja.md)

## 互換性の報告

- [互換性の報告](https://github.com/beezcheyenna/Proxy-Guard/issues/new?template=compatibility.yml)

ファームウェア、アーキテクチャ、Proxy Guard の版、使用中のクライアントとコアの版、転送モードを記載してください。構成、実機か仮想環境か、どの通信が遮断または許可されたかを添えてください。

<a id="動作を変更する前に"></a>

## コードの変更

サービス、経路、ファイアウォールを変更するテストには使い捨ての隔離 VM を使ってください。アクセス制御と証明書検証を維持し、無関係なネットワーク設定には手を加えないでください。

[ビルド](BUILDING.ja.md) · [テストマトリクス](TEST-MATRIX.ja.md)

<a id="プルリクエストと証拠"></a>

## プルリクエストを送る

変更点、テスト方法、制限を説明し、パッケージや非公開ログを除外してください。既存のライセンスと通知を保持します。 [ライセンス](LICENSING.ja.md)

## 文書と翻訳

- [文書へのフィードバック](https://github.com/beezcheyenna/Proxy-Guard/issues/new?template=documentation.yml)

文書の原文は英語です。英語の Markdown ファイルには言語サフィックスを付けません。翻訳には `.zh-CN.md`、`.ja.md`、`.ru.md`、`.fa.md` を使用します。動作を変更したら英語の原文と対応する翻訳を更新します。本文のリンクは同じ言語のページに向け、言語の切り替えには言語メニューを使います。最近の更新履歴は 5 言語で公開しています。以前の項目は英語版に掲載しています。ライセンス原文と通知を保持します。

プルリクエストを送る前に、関連する翻訳を通読してください。リポジトリのルートで次のスクリプトを実行すると、ローカルリンク、言語メニュー、パッケージ名、バージョンを確認できます。

```sh
python3 tools/check_docs.py
```
