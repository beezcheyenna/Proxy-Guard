# ライセンスの範囲と第三者の素材

[English](LICENSING.md) · [简体中文](LICENSING.zh-CN.md) · [日本語](LICENSING.ja.md) · [Русский](LICENSING.ru.md) · [فارسی](LICENSING.fa.md)

プロジェクトのオリジナルコードと文書には [MIT ライセンス](../LICENSE) を適用します。第三者のコンポーネントと上流由来の素材には各自の利用条件が適用されます。

## ライセンスの記録

[第三者通知](THIRD_PARTY_NOTICES.ja.md) に素材、ランタイム依存関係、開発ツールを記載します。[コンポーネント一覧](THIRD_PARTY_COMPONENTS.json) と [出典記録](../LICENSES/SOURCES.json) は版・リビジョン、出典、ライセンス写しのチェックサムを記録します。[ライセンス一覧](../LICENSES/README.ja.md) に原文があります。各コンポーネントの著作権、NOTICE、ファイル別条件、対応するソースの義務は別途適用されます。

## 同梱の HTTPS ライブラリ

IPK と APK に含まれる `proxy_guard_native.so` には、nghttp2 1.72.0（MIT）、libcurl 8.23.0（curl ライセンス）と OpenSSL 4.1.1（Apache-2.0）が静的にリンクされています。3 件のライセンス原文は `/usr/share/proxy-guard/LICENSES/UPSTREAM/` にインストールされます。

## UCI とファームウェア依存関係

Lua、ucode、LuCI、UCI、rpcd、firewall4、`ca-bundle` は対応ファームウェアから取得します。UCI リビジョン `16ff0badbde7e17ec3bd1f827ffe45922956cf86` の `libuci.c` は LGPL v2.1、`lua/uci.c` は GPL v2 のヘッダーです。パッケージのキャッシュされたメタデータは LGPL-2.1 表記です。Lua バックエンドは Lua バインディングを直接読み込みます。JavaScript と ucode の UCI モジュールは別です。

配布物が GPL の適用を受ける組み合わせなら、その条件と該当する対応ソースの義務に従います。実際に含まれる素材と結合方式を確認してください。

## ログ認識素材

固定上流リビジョンからメッセージと翻訳を取得します。完全一致は PassWall 系 55 件、OpenClash 15 件、Nikki 11 件、HomeProxy 4 件です。動的パターンは別です。

- PassWall と PassWall2 の GPL v3 の通知を保持します。
- OpenClash の MIT の著作権表示を保持します。
- Nikki レシピは GPL-3.0-or-later です。
- HomeProxy の起動スクリプトは GPL-2.0-only です。

解析・制御は独自コードです。著作権の対象となる上流由来素材は上流条件を保ちます。短い機能識別子、翻訳、配列は個別に評価します。ログ監視は別 ucode プロセスで動き、Lua と JSON 状態ファイルで連携します。配布時は実ファイル、依存関係、構成を確認してください。

## 配布

自作ソースの配布では MIT、著作権、該当通知を保持します。上流の複製・変更では元の通知と変更記録を保ち、該当条件に従います。システムライブラリー、ファームウェア、コア、`node_modules`、外部バイナリを含める場合は実際の内容とソース要件を確認します。[免責事項](DISCLAIMER.ja.md) を参照してください。

上流資料（英語）:

[GNU GPL FAQ](https://www.gnu.org/licenses/gpl-faq.en.html) · [GNU license compatibility](https://www.gnu.org/licenses/license-compatibility.en.html) · [Apache 2.0](https://www.apache.org/licenses/LICENSE-2.0)
