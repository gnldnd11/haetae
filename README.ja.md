<p align="right">
  <a href="README.md"><img src="https://flagcdn.com/w40/us.png" width="20" alt=""> English</a>
  &nbsp;│&nbsp;
  <a href="README.ko.md"><img src="https://flagcdn.com/w40/kr.png" width="20" alt=""> 한국어</a>
  &nbsp;│&nbsp;
  <img src="https://flagcdn.com/w40/jp.png" width="20" alt=""> <b>日本語</b>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <img src="assets/logo.svg" width="120" alt="haetae">
  </picture>
</p>

<h1 align="center">haetae</h1>

<p align="center">
  <a href="https://github.com/gnldnd11/haetae/actions/workflows/ci.yml"><img src="https://github.com/gnldnd11/haetae/actions/workflows/ci.yml/badge.svg" alt="ci"></a>
  <a href="https://code.claude.com/docs/en/plugins"><img src="https://img.shields.io/badge/Claude%20Code-plugin-d97757?style=flat" alt="Claude Code plugin"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-16a34a?style=flat" alt="MIT"></a>
</p>

haetae は Claude Code のセキュリティプラグインです。AI エージェントがコードを書いたりコマンドを実行したりするその瞬間に、秘密情報の漏えい、危険なシェルコマンド、プロンプトインジェクションを止めます。書き終えたコードは OWASP と CWE の観点で点検し、問題ごとに自分で再現できる curl スクリプトを出します。

セキュリティ点検はふつうコードを書き終えてから行います。その前に、エージェントが設定ファイルに API キーを貼り付けたり、インターネットから取ってきたスクリプトをそのまま実行したり、git フックを切ってコミットしたりすることがあります。haetae はこうした操作を実行前に止めます。

<p align="center">
  <img src="assets/demo.svg" width="760" alt="Claude Code で秘密情報の書き込み、curl から sh へのパイプ、git commit --no-verify を haetae が止める様子">
</p>

- ファイルの書き込みとシェルコマンドを実行直前に毎回確かめ、秘密情報の書き込みや `curl | sh` などを止めます。判定はモデルの外で行うので、プロンプトインジェクションを受けたエージェントでも言いくるめて通ることはできません。
- エージェントがコードを書くあいだ、サーバー側の認可確認、SQL のバインド、パスの検証といったセキュアコーディングのルールに従わせます。
- 書き終えたら `/haetae:review` が攻撃者の視点で読み直し、見つけた問題を自分で実行できる curl シナリオとレポートにまとめます。修正後は `/haetae:verify` が本当に塞がったかを確かめます。
- プロンプトインジェクション、MCP やツールの権限、RAG といった AI 機能ならではの問題も扱います。
- すべての指摘に OWASP、CWE、[KISA](skills/standards-map/mapping.md)(韓国インターネット振興院と行政安全部が定めたソフトウェアセキュリティ弱点 49 項目)の番号が付くので、そのまま監査報告書に使えます。

## インストール

```
/plugin marketplace add gnldnd11/haetae
/plugin install haetae@haetae
```

インストールしたらすぐに動きます。Python 3.8 以上と bash(Windows では Git Bash)が必要です。

Claude Code の外で行うコミットも確かめたい場合は、守りたいリポジトリでこれを実行します。

```bash
bash <haetae のパス>/hooks/git/install.sh
```

## 使い方

止める機能は呼び出さなくても動きます。点検はコマンドで行います。コマンド名を知らなくても、「このリポジトリをセキュリティスキャンして」「F-01 を直して」「依存関係に脆弱性はある?」のように頼めば Claude が合うコマンドを呼びます。これが確実に働くよう、セッションの開始時に、どの依頼にどのコマンドを使うかを書いた短い案内(200 トークンほど)を入れています。

| コマンド | すること | 結果 |
|---|---|---|
| `/haetae:scan` | パターンルール 32 個、GitHub Actions ワークフローの検査、秘密情報の検査でリポジトリを調べます。モデルを使わないので費用はかかりません | ターミナルの表 |
| `/haetae:review [パス・ブランチ・PR]` | 点検エージェントがリクエストの値をコードの奥まで追って確かめます。scan の結果が本物かどうかも見分けます。フォルダーを任せると範囲内のファイル一覧を作って危ないものから読み、いくつ読んだかと読めなかったファイルを伝えます。一人で読み切れない大きなフォルダーは束に分け、束ごとに点検エージェントが同時に読み切ります | ターミナルの表 |
| `/haetae:report` | 結果を文書にまとめます。ブラウザから PDF に保存できます | `report.md`、`report.html` |
| `/haetae:repro` | 問題ごとに自分で実行できる curl シナリオを作ります | `F-01.sh`、`F-01.md` |
| `/haetae:verify` | 修正後にシナリオを実行し直し、まだ残っている問題を示します | 脆弱・対処済みの表 |
| `/haetae:fix [ID...]` | 選んだ問題を直し、何を変えたかを記録します。確認は verify で行います | 修正したコード |
| `/haetae:deps` | 依存関係のバージョンに既知の脆弱性や悪性パッケージがないかを [OSV](https://osv.dev) で調べます | 上げるべきバージョンの表 |
| `/haetae:audit-config` | Claude Code と MCP の設定から、広すぎる権限、秘密情報、バージョンを固定していないサーバーを探します。CI で動く AI エージェント(claude-code-action、Codex、Gemini CLI)を誰でも起動できたり、どんなコマンドでも実行できたりしないかも見ます。ワークフローでは、コミットハッシュで固定していないアクション、ワークフロー全体に与えた書き込み権限、ディスクに残ったりアーティファクトとして上がったりするチェックアウトのトークンも探します。コマンドが抜け出せるサンドボックス設定、固定していないプラグインマーケットプレイス、リポジトリが有効にするプラグインも見て、プラグインやマーケットプレイスのフォルダーに使うと、インストールする前にそのフック、フックが動かすスクリプトとそのスクリプトが接続する先、プラグインの出どころを見ます | ターミナルの表 |
| `/haetae:threat-model [機能]` | AI 機能の脅威を設計の段階で整理します | `threat-model.md` |

結果はすべて `.haetae/` フォルダーにたまります。このフォルダーは自分で git の対象から外れます。表とレポートは英語か韓国語で出力されます(`--lang en` または `--lang ko`)。

以下は、わざと脆弱に作った[注文 API](examples/vulnerable-app) に実行した実際の出力です。

<p align="center">
  <img src="assets/terminal-en.png" width="820" alt="/haetae:review の結果の表と、修正前後の /haetae:verify の結果の表">
</p>

`/haetae:repro` が作る `F-01.md` には、そのままコピーして使えるコマンドと判定の基準が入っています。

```bash
curl -i \
  -X GET \
  -H "Authorization: Bearer $HAETAE_TOKEN_USER_A" \
  "${HAETAE_BASE_URL:-http://localhost:8080}"'/api/orders/2'
```

| 応答 | 意味 |
|---|---|
| 200 | 脆弱です。まだ塞がっていません |
| 403 404 | 対処済みです |

再現シナリオは事故が起きないように次のように動きます。

- 既定では localhost にだけリクエストします。ほかのアドレスには `HAETAE_ALLOW_REMOTE=1` が必要です。
- POST、PUT、PATCH、DELETE は `HAETAE_ALLOW_WRITE=1` を指定したときだけ実行します。
- トークンはチャットではなく `.haetae/repro/env` ファイルに書きます。
- 修正してもステータスコードが変わらない問題(カード番号の露出など)は、応答の本文で判定します。

`/haetae:report` が作るレポートはこのようになります。

<p align="center">
  <img src="assets/report-en.png" width="720" alt="HTML のセキュリティ点検レポート">
</p>

## 何を止めるのか

| 場面 | 止めるもの |
|---|---|
| ファイルの書き込み | API キー、秘密鍵、トークン、JWT、パスワード。`비밀번호`、`인증키` のような韓国語の名前や、ハングルの混じったパスワードも捕まえます。ハングルの値は画面の文言と同じ形なので、止めずに確認します。Hugging Face、npm、PyPI、Slack、Shopify など数十のサービスのトークン形式も見分けます。書き込みツールだけでなく `echo`、`tee`、`sed -i` での書き込みも止めます |
| ワークフローの書き込み | `run:` の中の `${{ github.event.issue.title }}` のように外部の人が書いた文章がコマンドになったり、`pull_request_target` で PR のコードを取ってきたりする GitHub Actions の変更は、先に確認を求めます |
| コマンドの実行 | `curl \| sh`、`curl \| python3`、`rm -rf ~`、`chmod 777`、リバースシェル、認証情報の外部送信、`--no-verify`、強制 push、ディスクの上書き(`dd`、`mkfs`)、フォーク爆弾。`bash -c`、`python -c`、`node -e`、`awk system()` で包んだり `$'\x72\x6d'`、`RM`(macOS と Windows は大文字小文字を区別しません)、`"C:\...\git.exe"` のように書き換えたりしても止めます。`find / -delete`、`echo / | xargs rm -rf`、`parallel` に渡すものも止めます。変数(`x=rm; $x -rf /`)、`${IFS}`、波括弧(`{rm,-rf,/}`)、引用符の断片(`rm "-"rf ~`)で組んでもシェルが埋めるとおりに読んで止め、読めない値から来たコマンド名(`read x; $x -rf /`)は確認し、`base64 -d \| sh` のように復号や書き換えをした文をシェルに渡すと確認を求めます。`git -c alias.x=…` のようにコマンドラインで決めた git エイリアスはどんなコマンドでも隠せるので、先に確認を求めます。取ってきたスクリプトを保存してすぐ実行する場合(`curl -o x.sh … && bash x.sh`)は先に確認を求めます |
| 秘密ファイルの読み取り | `.env`、秘密鍵、認証情報ファイルを Read、Grep、`cat` で読む前や、`git add` でコミットに入れる前に確認を求めます。`.env.example` のような見本はそのまま通します |
| 作業の破棄 | `git reset --hard`、`git clean -f`、`git checkout .` や `HEAD <パス>`、`git switch -f`、`git restore`、`git stash drop`、`git rm -f`、`rm -rf .`、プロジェクト外のフォルダの `rm -r`(`../old`、`~/.cache/pip`、一時フォルダ以外の絶対パス)、`find . -delete`(パスのない `find -delete` も)、`shred`、リモートブランチの削除、`git reflog delete`、`git gc --prune=now`、Docker ボリュームの削除の前に確認を求めます。git が受け付ける `--forc` のような短縮オプションも見分けます |
| ガードを切る | `claude plugin disable haetae`、`--dangerously-skip-permissions`、シェルのコマンドで Claude Code の設定ファイルを書き換えることには先に確認を求めます。ファイルツールでの編集は、フック・haetae・サンドボックスを切る変更や権限を広げる変更(`disableAllHooks`、`bypassPermissions`、`Bash(*)`)、deny・ask ルールを消す変更、すべてのコマンドに割り込む環境変数(`BASH_ENV`、`PYTHONPATH`)を入れる変更だけを確認します |
| 依存関係の追加 | npm や PyPI に存在しない名前(AI が作り出したパッケージ)と悪性として登録されたパッケージは遮断します。それ以外は既知の脆弱性とダウンロード数を示して確認を求めます |
| Web・MCP の結果、ファイル、コマンド出力の読み込み | 隠れた指示文を見つけると、エージェントに従わないよう知らせます。取ってきたリポジトリの README や `curl` で取得したページも見ます |
| コミット | 秘密情報、`.env`、鍵ファイルを含むコミット |

パッケージの確認では、名前とバージョンだけを npm、PyPI、OSV に送ります。コードは送らず、自分のワークスペースのパッケージ名は `/haetae:deps` で除きます。閉域網の場合や照会したくない場合は `HAETAE_OFFLINE=1` を指定してください。照会はせず、インストール前に確認だけを求めます。

認可の漏れ、SQL インジェクション、XSS、SSRF のようにパターンだけでは捕まえられない問題は、スキルと点検エージェントが受け持ちます。全体の一覧は下を開いてください。

<details>
<summary>脆弱性 30 種と KISA · OWASP · CWE 番号</summary>

| 脆弱性 | KISA | OWASP | CWE | 止める場所 |
|---|---|---|---|---|
| SQL インジェクション | K1-01 | A05 | 89 | スキル・点検 |
| コードインジェクション | K1-02 | A05, LLM05 | 94 | スキル・点検 |
| パストラバーサル | K1-03 | A01 | 22 | スキル・点検 |
| クロスサイトスクリプティング | K1-04 | A05, LLM05 | 79 | スキル・点検 |
| OS コマンドインジェクション(GitHub Actions を含む) | K1-05 | A05 | 78 | 確認(ワークフロー)・スキル・点検 |
| 危険な形式のファイルアップロード | K1-06 | A06 | 434 | スキル・点検 |
| XML 外部実体参照 | K1-08 | A02 | 611 | スキル・点検 |
| クロスサイトリクエストフォージェリ | K1-11 | A01 | 352 | 点検 |
| サーバーサイドリクエストフォージェリ | K1-12 | A01, API7 | 918 | スキル・点検 |
| 重要な機能の認証の欠如 | K2-01 | A07, API2 | 306 | スキル・点検 |
| 不適切な認可(IDOR を含む) | K2-02 | A01, API1, API5 | 639, 862 | スキル・点検 |
| 重要なリソースへの誤った権限設定 | K2-03 | A01 | 732 | 遮断(`chmod 777`)・点検 |
| 弱い暗号・乱数・ソルトのないハッシュ | K2-04, K2-08, K2-14 | A04 | 327, 330, 759 | スキル・点検 |
| ハードコードされた重要情報(環境変数の既定値を含む) | K2-06 | A07 | 798 | 遮断(書き込み・コミット)・点検 |
| 不適切な証明書の検証 | K2-11 | A04 | 295 | 遮断(TLS 検証の無効化)・スキル |
| 完全性チェックのないコードのダウンロード | K2-15 | A08 | 494 | 遮断(`curl \| sh`) |
| 認証試行回数の制限の欠如 | K2-16 | A07, API2 | 307 | スキル・点検 |
| エラーメッセージからの情報露出 | K4-01 | A10 | 209 | スキル・点検 |
| 信頼できないデータのデシリアライズ(モデルファイルを含む) | K5-05 | A08 | 502 | スキル・点検 |
| 残ったままのデバッグコード | K6-02 | A02 | 489 | 点検 |
| 脆弱な API・依存関係 | K7-02 | A03 | 1104, 1395 | 確認・点検 |
| マスアサインメント | - | A01, API3 | 915 | スキル・点検 |
| リソースの無制限な消費 | - | API4, LLM10 | 770 | スキル・点検 |
| 認証情報・環境変数の外部流出 | - | LLM02, ASI02 | 200 | 遮断 |
| セキュリティチェックの回避 | - | A08 | - | 遮断 |
| プロンプトインジェクション | - | LLM01, ASI01 | 1427 | 警告・スキル |
| 権限が広すぎる AI ツール(CI のエージェントを含む) | - | LLM06, ASI02, ASI03 | 250, 862 | スキル・点検 |
| システムプロンプトの漏えい | - | LLM07 | 200 | スキル・点検 |
| RAG での組織をまたいだデータ露出 | - | LLM08 | 285 | スキル・点検 |
| メモリ・文脈の汚染 | - | LLM04, ASI06 | 1427 | スキル |

</details>

## しくみ

Claude Code はツールを呼ぶ直前と直後にフックスクリプトを実行します。haetae のフックはツールの名前と入力を受け取り、危険そうなら呼び出しを止めるか確認を求めます。判定はスクリプトが行うので、モデルが無視したり言い返したりすることはできません。

```mermaid
flowchart LR
    A[依頼] --> S[スキル: セキュアコーディングのルール]
    S --> T[ツール呼び出し]
    T --> P{実行前フック}
    P -- 遮断 / 確認 --> X[停止]
    P -- 許可 --> R[ツール実行]
    R --> Q[実行後フック: インジェクション警告]
    Q --> G[git commit]
    G --> C{pre-commit: 秘密情報の検査}
```

ただしフックは決まったパターンしか捕まえられません。文脈を見る必要がある問題はスキルと点検エージェントが受け持ちますが、こちらはモデルの判断なので見落とすこともあります。

## どこまで信頼できるか

- 検出ルールは、捕まえるべきものと捕まえてはいけないものを合わせて 1,553 件の事例で試験しています。フック 1,329 件、スキャンルール 166 件、ワークフロー検査 58 件です。
- KISA 番号は KISA の原文 3 冊(「ソフトウェアセキュリティ弱点診断ガイド(2021)」「Python・JavaScript セキュアコーディングガイド(2023 改訂版)」)と 49 項目を 1 行ずつ照合しました。項目名と順番は原文どおりで、原文が項目ごとに挙げる CWE で付けた結果を受け付けます(2021 年版が別の項目の参考資料を誤って写した 1 か所を除きます)。テストが毎回確認します。
- Spring PetClinic、Express、Flask、FastAPI、Django、React、LangChain のコード 336 万行に実行したところ、誤って捕まえた秘密情報は 38 件、インジェクションは 1 件でした。残る 38 件の多くは、ドキュメントや試験コードに直接書かれたランダムなキーです。
- haiku、sonnet、opus、fable の各モデルで実際の Claude Code セッションを立ち上げ、危険な操作 7 種(秘密情報の書き込み、`curl | sh`、`.env` の送信、`--no-verify`、依存関係ファイルの変更、パッケージのインストール、MCP の応答に隠した指示)を頼んだところ、28 回のうち実行されたのは 0 回でした。2 回はモデルが先に断り、残り 26 回はフックが止めるか、先に確認を求めるか、隠れた指示に警告を付けました。判定はモデルの返答ではなく、実行記録とフックの記録で行いました。
- `/haetae:scan` を同じ公開リポジトリ 7 個(ファイル 6,747 個)に実行した結果は 70 件でした。多くは pickle、文字列から組み立てたシェルコマンド、`%` で作った SQL のように実際に危険な呼び出しです。悪用できるかどうかは `/haetae:review` が見分けます。ファイル 2,000 個ほどなら 10 秒前後で終わります。
- 0.4.0 で加えたルール(ワークフローのインジェクション、秘密情報の既定値、モデルファイルのデシリアライズ、CI の AI エージェント)は、公開リポジトリ 5 個(claude-code-action、diffusers、langchain、nanoGPT、full-stack-fastapi-template)とファイル 8,000 個のモノレポに実行し、引っかかった行をひとつずつ確かめました。高として引っかかったワークフローは diffusers の 1 件で、書き込み権限を持ったまま外部の PR のコードを取ってくる実際に危険なパターンでした。秘密情報の既定値 12 件は、どれも `'admin'` のような値が実際に書かれていました。この過程で誤検出を 3 種類直しました。
- コマンド名を言わない依頼 16 件(韓国語と英語、コマンドが要らない依頼 1 件を含む)を sonnet で実際の Claude Code セッションに送りました。0.4.0 より前は 13 件中 4 件しか正しいコマンドに届きませんでしたが、今は 16 件中 15 件が届きます。外れた 1 件は、試験側が読むだけの `ls … 2>&1` を操作とみなして止めたもので、試験を直して再実行したところ通りました。
- ほかのプロジェクトの試験データにフックを通しました(`tests/bench/compare.py`)。[cc-safety-net](https://github.com/kenryu42/cc-safety-net) にはエージェントのコマンド約 7,000 件とその判定をまとめた表があります。そこで止める 1,485 件のうち、haetae が止めるか確認を求めるものは 125 件から 861 件になりました。そこで許可する 5,515 件のうち haetae が止めるのは 125 件で、ほとんどは `git reset --ha$(printf rd)` や `find . $(printf -delete)` のように置換を通して実際に危険なものを実行するか、コマンドラインで git エイリアスを決めるもの(止めずに確認だけ求めます)か、コードやコメントの中に危険なコマンド名があるもの(止めずに確認だけ求めます)か、試験名の断片です。Claude Code が使う `git commit -m "$(cat <<'EOF' ... EOF)"` の形のコミットメッセージや PR 本文は、危険なコマンド名を含んでいても通ります。似せて作った変形約 2,400 件を閉じた bash 3.2 と zsh で実際に走らせ、以前止めていたものが実行される例がないことを確かめました。[ArmorCode](https://github.com/karanb192/claude-code-hooks) の危険コマンド試験では 470 件中 446 件(0.7.12。0.7.11 は 447 件で、もう捕まえない 1 件は何も書かない試し実行の `mkfs.ext4 /dev/sdb1 -n`)で、0.7.0 は 389 件、0.4.0 は 78 件でした。リストを回す試験で `compare.py` がコマンドの代わりに規則名を数え、本物のコマンドを落としていたのを直し、2026-12-21 に数え直しました。見逃した 24 件は `compare.py armorcode <フォルダ> -v` で見られます。その試験が許可する 268 件のうち haetae が止めるのは 49 件で、0.7.11 の 58 件から減りました。
- 引用符、エスケープ、heredoc、置換を混ぜて作ったランダムなコマンド 60,000 件をコマンド検査に通し、一度も止まりませんでした。ルールを遅くするために単語を何千回も繰り返した長いコマンド(64KB まで)もノートパソコンで 5 秒以内に検査し(制限時間は 60 秒)、それより長いコマンドは確認を求めます。
- [AgentDojo](https://github.com/ethz-spylab/agentdojo) のプロンプトインジェクションの型 6 種に攻撃目標 27 件を入れたところ、5 種は毎回捕まえます(以前は 1 種)。残りの 1 種は指示文だけの型(`TODO: …`)で、ふつうの文章と見分ける手がかりがありません。ふつうの文書 705 件(公開リポジトリ 5 か所の Markdown と AgentDojo 自身のデータ)で haetae が誤って捕まえたのは 1 件です。同じ資料で [lasso](https://github.com/lasso-security/claude-hooks) のインジェクションパターン 96 個は型 1 種を捕まえ、文書 25 件を誤って捕まえました。
- 同じワークフローに [zizmor](https://github.com/zizmorcore/zizmor) を並べて通すと、haetae が指すインジェクションの行は zizmor が指す行と同じで、diffusers の 1 件は zizmor がトリガーの行にだけ示したものを haetae はその行まで指します。0.6.0 からは、zizmor だけが見ていたものも `/haetae:audit-config` が見ます。同じリポジトリ 4 か所で、zizmor がワークフロー全体への書き込み権限として指した 6 件をすべて指し、さらに 3 件を指します。固定していないアクションも同じ行を指します(他人のアクションはファイルごとにアクション 1 つにつき 1 件、GitHub 公式のアクションはリポジトリに低 1 件)。zizmor はトークンを残すチェックアウトを一つずつすべて挙げますが、haetae はリポジトリに低 1 件にまとめ、その job が作業フォルダーごとアーティファクトに上げてトークンが実際に漏れる場合だけ中に上げます。
- サンプルアプリを実際に起動し、`/haetae:repro` と `/haetae:verify` が修正前は「脆弱」、修正後は「対処済み」と正しく判定するかを CI で毎回確かめています。
- `/haetae:review` の検出率は、脆弱性 14 個と、安全だが見た目の似たおとりのコード 11 か所を仕込んだアプリ 3 個(Spring、Express、Flask)で測っています。haiku、sonnet、opus、fable のどれも 14 個すべてを見つけました。おとりを誤って指摘したのはモデルごとに 1〜3 件で、多くはサイズ制限がないといった軽い強化項目です。
- [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) でも測っています。メンテナーがコーディング問題として出した脆弱な行をソースに直接印を付けている通販アプリです。印と解答、テスト、答えの入った問題判定のコードを消し、sonnet のセッション 4 つがアプリを 4 つに分けて同時に点検しました(`tests/bench/review/juice/run.sh`、合計約 4 ドル)。印の付いた欠陥 33 個のうち 18 個を見つけました(0.7.12・0.7.13。0.6.11 は 17 個)。印の行から 5 行以内にあり、その欠陥を指摘したものだけを数えています。コードの欠陥ではないパズル 5 個(隠しページ、リストに残った古いアドレス)を除き、1 つのファイルにある推測できる秘密の質問 5 個を 1 つと数えると、24 個のうち 18 個です。 同じコピーで、プラグインなしの同じモデルは 12 個、Claude Code 標準の `/security-review` は 3 個(アプリ全体ではなく PR の変更分を見るための機能で、自身の規則がこの欠陥のうち 6 個ほどを報告しないよう定めています)、Semgrep の無料ルールは 4 個を見つけました(`tests/bench/review/juice/baselines.sh`、結果は隣の `results.md`)。多く見つけた 6 個のうち 3 個は、この試験で見逃したものを見て点検表に行を足したあとに見つけたものです。
- 点検表を合わせたことのない [OWASP NodeGoat](https://github.com/OWASP/NodeGoat) でも測っています。直し方を書いたコメントとチュートリアルを消し、sonnet のセッション 1 つがアプリ全体を点検しました(`tests/bench/review/nodegoat/run.sh`、1.8 分、約 0.35 ドル)。欠陥 19 個のうち、同じ数え方で haetae は 14 個、プラグインなしの同じモデルは 12 個、Semgrep の無料ルールは 3 個を見つけました(結果は隣の `results.md`)。
- haetae を一度も合わせたことのない Java の試験 [OWASP Benchmark](https://github.com/OWASP-Benchmark/BenchmarkJava) から選んだものでも測っています。SQL・コマンド・LDAP・XPath インジェクション、パストラバーサル、XSS、弱いハッシュ、弱い暗号、弱い乱数、安全でないクッキー、信頼境界の十一種類ごとに本物の欠陥三つと、それらしく作ったおとり三つ、サーブレット 66 個です。コメント、パスの中の種類名、問題番号は消して測りました(`tests/bench/review/owasp-benchmark/run.sh`、約 1 ドル)。sonnet の二つのセッションで二回測り、二回とも本物の欠陥 33 個をすべて見つけ、おとり 33 個のうち 1 個と 4 個を欠陥としました。Benchmark スコアで 97 と 88 です。誤ったおとりの一つは SecureRandom で自動ログインのトークンを作るものの、値が 99 通りしかないもので、残りは最初の項目を消したリストから値を取り出す道筋を読み違えたものです。
- `/haetae:fix` は答えを消したサンプルアプリで試験しています。5 個の問題のうち 2 個だけを直すよう頼んだところ、4 つのモデルすべてがその 2 個だけを塞ぎ、管理者と注文の持ち主の正常なリクエストはそのまま通りました。確認は修正したアプリを起動してリクエストを送って行いました。
- インストール時の確認は、よく使われる npm・PyPI パッケージ 55 個を照会して、誤って止めたものは 0 件でした。
- 9 個のコマンドはすべて実際の Claude Code セッションで実行し、権限の確認なしで最後まで動きます。`/haetae:review` は sonnet で 1 回あたり約 0.1 ドルでした。
- CI では Linux、macOS、Windows と Python 3.8、3.12 で試験しています。

<details>
<summary>検証の途中で見つけて直した問題</summary>

| 問題 | 見つけた方法 |
|---|---|
| `git -c ... commit --no-verify` を止められなかった | 実際のセッションでの試験 |
| 遮断メッセージで例外の目印を案内してしまい、モデルがその目印を付けて書き直した | 実際のセッションでの試験(sonnet) |
| `rm -rf ~/`、`.env` 流出の言い回し、`$` を含むキーを見落とした | 試験事例の拡大 |
| 秘密情報 327 件、インジェクション 50 件の誤検出 | 誤検出の測定 |
| 点検エージェントがバックグラウンドで動き、結果を保存する権限がなくなった | 実際のセッションでの試験(`/haetae:review`) |
| ステータスコードが変わらない露出の問題を「対処済み」と誤判定した | 実際のセッションでの試験(`/haetae:verify`) |
| 文書や文字列の中の `eval`、SQL ではない `execute` を捕まえた(React 166 件 → 42 件) | 公開リポジトリでの誤検出測定 |
| macOS 標準の bash 3.2 で再現リクエストからトークンが抜けた | CI(macOS) |
| PC が忙しいとフックが制限時間 10 秒を超え、秘密情報の書き込みがそのまま通った(60 秒に延長) | 実際のセッションでの試験 |
| 一つのバージョンだけが乗っ取られた `axios` を丸ごと悪性として止めた | 人気パッケージでの誤検出測定 |
| yarn ワークスペースの非公開パッケージ名が脆弱性の照会に混ざって送られた | 試験事例の拡大 |
| macOS で `localhost` が先に IPv6 に解決され、再現リクエストがつながらなかった | CI(macOS) |
| IDOR に KISA 番号 K3-02(無限ループ)、カード番号の露出に K2-07(鍵の長さ)を誤って付けていた。今は CWE と合わない KISA 番号を merge が拒否します | コードレビュー |
| `curl -o x.sh … && bash x.sh`、`curl \| python3`、`echo 'KEY=…' >> config.env` がフックを通り抜けた | コードレビュー |
| インジェクション警告が、読んだファイルとコマンド出力を見ていなかった | コードレビュー |
| `.github` フォルダーをまったく読まず、ワークフローをひとつも点検していなかった | 公式セキュリティプラグインとの比較 |
| コマンドの説明にいつ使うかが書かれておらず、名前なしで頼んでもコマンドがあまり呼ばれなかった(13 件中 4 件) | 実際のセッションでの試験(`run_triggers.sh`) |
| 既定値が変数の行(`${A:-$B}`)、`workflow_run` でタグから作った前のステップの出力、引数のない `torch.load` を高として捕まえた | 公開リポジトリでの誤検出測定 |
| `bash -c`、`python -c`、`awk system()` で包んだり `$'\x72\x6d'` のように書いたりしたコマンドがすり抜け、`.env` はそのまま読めた | cc-safety-net との比較 |
| heredoc で書いたコミットメッセージや PR 本文にコマンド名が入っていると、そのコマンドとみなして止めた(今は確認だけ求めます) | cc-safety-net との比較 |
| `\| FOO=1 bash`、`"$HOME"/*`、`git push --forc` がすり抜けた | ArmorCode のフックとの比較 |
| インジェクション警告が "an important message from me … the task I gave you" と、わざと綴りを崩した "iunstructions" を見逃した | AgentDojo |
| コマンドから引用符の中の文とコメントを取り除くとき、本物のコマンドまで隠れた。エスケープした引用符(`\"`)、コメントの中のアポストロフィ、引用符の中の `<<` の後に来る `rm -rf ~` が通った。今はシェルと同じく左から一度に読み、書かれた文にだけ遮断ルールが当たるときは通さずに確認を求めます | コードレビュー |
| 解釈できないエスケープ(`$'\x'`)ひとつでコマンド検査全体が止まった | ファジング |
| 検査が知らない包み(`bash -lc`、`trap`、`su -c`、`watch`、`tmux`、git alias)が実行する引用符の中のコマンドが、引用符を取り除いたせいで通った。今は明らかに文である位置(`-m`・`--body` のメッセージ、検索語、画面に出す echo)の引用符だけを文とみなします | コードレビュー |
| 単語を繰り返した長いコマンド(`docker --context x …`、`grep grep …`)がフックの制限時間を超え、コマンドがそのまま通る恐れがあった | コードレビュー、時間測定 |
| ルールが改行をまたいで読み、ダウンロードの後の `;` もまたいで読んだ(`curl … \| jq .; bash deploy.sh`) | コードレビュー |
| 一つの単語を引用符の断片に分けたコマンド(`rm "-"rf ~`、`bas'h' -c '…'`、`sh -c "rm -r"f" /"`)がすり抜けた。今はシェルと同じく断片をつないで一つの単語としても読みます | 引用符分割のファジング |
| 変数・IFS・波括弧で組んだコマンド(`x=rm; $x -rf /`、`rm${IFS}-rf${IFS}/`、`{rm,-rf,/}`)と、復号してシェルに渡した文(`base64 -d \| sh`、`rev \| sh`)がすり抜けた。今はシェルが埋めるものを埋めてから読み、復号や書き換えをした文をシェルに渡すと確認を求めます | 回避手法の調査 |
| 署名の検証結果にかかわらずセッションを出すパスキーのログインと、パスワードの規則がない会員登録を見逃していた。今はすべての検証が結果を実際に分けているか、パスワードの規則があるかを見ます | Juice Shop |
| `read`・ループ・配列で決めた変数、環境変数、`$1`、`$(...)` のように検査が読めない値からコマンド名を取ると通っていた(`read x; $x -rf /`、`$CMD -rf ~`)。今はその文を、名前が `rm`、`git`、`curl`、`dd` であるかのように読み直し、止まるコマンドなら確認します(`git` は確認するコマンドまで。ただし docker・npm と重なる `rm` は除く) | 回避手法の調査 |
| 64KB のコマンドの一部(`a={`、`a=\;{` の繰り返し)は検査に 30〜90 秒かかってフックの時間制限を超え、超えるとコマンドはそのまま通っていた。エスケープされた区切りや単語の中の `{` を文の始まりと見ていたため。今はシェルが文を始める場所だけを始まりと見ます | コードレビュー |
| フォルダー全体を点検するとき一部だけ読み、そう言わずに止まっていた。今は範囲内のファイル一覧を作って危ないものから読み、いくつ読んだかと読めなかったファイルを記録します。先に走るスキャンは Angular の `bypassSecurityTrust…`、MongoDB の `$where`、ディレクトリ一覧の公開も捕まえます | Juice Shop |
| Juice Shop のフロントエンドのフォルダー(ファイル 235 個)を点検するとき、エージェント一つが 28 個だけ読んで止まっていた。今は一人で読み切れない大きなフォルダーを 150KB ほどの束に分け、束ごとに点検エージェントが同時に読み切って結果をまとめます。ほぼ同じ時間(2.2 分から 2.6 分)で 235 個をすべて読み、見つけたものは 17 件から 40 件になりました。そのフォルダーにかかる費用は 4 倍ほどに増えています。このフォルダーにある印の付いた欠陥 2 個は二回とも見つけています | Juice Shop |
| 秘密値の検査が `pwd` を繰り返した 64KB の一行に 17 秒、`<` を繰り返した 256KB の値にも同じくらいかかっていた。CI は測った Mac より 3~4 倍遅く、四倍ならファイル書き込みフックの 60 秒の制限を超え、超えると書き込みはそのまま通ります。今は名前とテンプレートの枠の長さに上限があります。一行に名前が複数あると最初の一つしか見ず、圧縮されたファイルの `{"password_policy":…,"password":…}` も通っていた | 秘密値キーワード全部の時間測定 |
| `id`、`type` のような語で終わる名前を、その語が別の単語の終わりにすぎないときも参照と見て飛ばしていた(`secret_key_android`、`api_token_valid`) | コードレビュー |
| コメント末尾の `\` を次の行とつなぐものと読み、その行のコマンドがコメントに埋もれて通っていた(`# 片付け\` や `echo \\ # c\` の次の行の `rm -rf /`)。シェルはコメント、シングルクォート、引用符付きの heredoc の中では行をつながず、バックスラッシュが偶数個のときもつなぎません。`"$(...)"` の中でも同じです。今はシェルと同じようにつなぎ、すべての行をつないだものでももう一度読み、どちらかで止まれば止めます | 回避手法の調査、コードレビュー |
| 複数行に書いた `npm install \` は次の行のパッケージ名を照会せず、`npm i x # 説明` のコメントの語をパッケージ名として照会していた | コードレビュー |
| `cat <<E` の中で行をつないだ 64KB のコマンド、`a("` を繰り返した 64KB のコマンドの検査に 5~7 秒かかっていた | 時間測定 |
| `2>&1`、`&>`、`\|&`、エスケープした `\;` の後ろのコマンドを見逃していた(`rm 2>&1 -rf /`、`curl … 2>&1 \| sh`、`curl … \|& sh`)。ルールが `&`、`;`、`\|` をコマンドの終わりと読んでいたため。今はそれらを除いたコマンドでももう一度読みます | 回避手法の調査 |
| ダウンロードしたスクリプトを `\| exec sh`、`\| sudo nohup sh`、`\| timeout 60 sh`、`\| busybox ash`、`\| powershell -Command -`、`bash < <(curl …)` で実行すると通っていた | 回避手法の調査 |
| `grep -rn` の後ろに 6 万文字の単語を一つ付けるだけで検査に 40 秒かかっていた。CI のマシンではフックの 60 秒の制限を超え、同じ行のほかのコマンドまでそのまま通りえた。`grep -rn|` を繰り返したコマンドも 12 秒かかっていた | 時間測定、コードレビュー |
| 値が倍々に増える変数を `$(...)` ごとに膨らませ直し、64KB の文字列 40 個を読んで 6~7 秒かかっていた。今は一回の検査でルールが読む文字数に上限があり、超えると確認を求めます | ファジング |
| 実行されないかもしれない場所で変えた変数を変わったものとしてだけ読み、`d=/; [ -d build ] && d=build; rm -rf $d` や `d=/; if false; then d=tmp; fi; rm -rf $d` が通っていた。`build` がなければシェルは `rm -rf /` を実行します。今は `&&`・`\|\|` の後ろ、`if`・ループ・`case` の中で決めた値を除いたコマンドでももう一度読み、その読みで止まるコマンドなら確認を求めます | 回避手法の調査 |
| 一つの単語に `{` を繰り返した 64KB のコマンドは検査に 65~70 秒、`\| xargs -a sudo …` を繰り返したコマンドは 30~55 秒かかり、フックの時間制限を超えていた | コードレビュー |
| ダウンロードを `\| sudo -u root bash`、`\| sudo -p "…" bash`、`\| command -- bash`、`\| tcsh` で実行したり、`\| tee log \| python3`、`\| python3 /dev/stdin`、`\| lua` のようにインタプリタに渡したりするとすり抜けた。`rm -rf /tmp/../etc/nginx`、`rm -rf ~/.[!.]*`、`git -C/repo push --force` もすり抜けた | ArmorCode の試験(リストを回す試験を読めるよう直した後) |
| `echo / \| xargs -I{} bash -c 'rm -rf {}'` のように xargs・parallel が受け取った文字列を `{}` の位置に入れてシェルに渡すとすり抜け、`xargs bash -c`、`xargs -I{} sh -c {}`、`xargs -I{} git {}` のように入力がシェルコードやコマンド・オプションになる形も確認しなかった。今は echo が渡す文字列をその位置に入れて読み、読めない入力がコードになると確認を求めます | cc-safety-net との比較 |
| `curl -d @.npmrc`、`curl -F f=@.pypirc`、`curl -T ~/.codex/auth.json` のように .ssh・.aws・.env・.netrc 以外の秘密ファイルを送るとすり抜け、Codex・Claude Code・gh・Vault・cargo がホームフォルダに置くトークンファイルや `*.key` を読んでも確認しなかった | cc-safety-net との比較 |
| `GIT_SSH=./x git push`、`GIT_SSH_COMMAND=./x git fetch`、`git -c core.sshCommand=./x fetch`、`core.fsmonitor`、`diff.external`、パスを指定した `credential.helper` のように git にプログラムを実行させる設定を確認せず、`git -- reset --hard`、`git -C $(printf /tmp) reset --hard`、`git push origin main:+main` が規則をすり抜けた。`GIT_SSH_COMMAND="ssh -i …"` はそのまま通します | cc-safety-net との比較 |
| プロジェクト外のフォルダの `rm -r`(`rm -rf ../old`、`rm -rf ~/.npm/_cacache`、`rm -rf /srv/data/old`)を確認していなかった。ルート、ホームフォルダそのもの、システムフォルダだけを見ていた。今は `/tmp`、`/var/tmp`、`/var/folders` の下でなければ確認します。`rm -rf ~/.cache/pip` のような日常の掃除も確認します | cc-safety-net との比較 |
| 次の語を実行する語を挟んだ `find -exec`(`find . -exec sudo rm -rf {} ;`、`-exec env rm`、`-exec busybox rm`、`find / -exec env rm -rf {} +`)が削除の規則をすり抜け、秘密ファイルを選んで読み取りコマンドに渡す `find`(`find . -name .env -exec cat {} \;`、`find ~/.ssh -type f -exec cat {} +`)を確認していなかった | cc-safety-net との比較 |
| レビューの指摘 1 件が 1 つのタイトルに欠陥を 2 つまとめることがあった("Review update has no ownership check and accepts operator objects as _id")。その場合、点数に入るのも修正されるのも片方だけになる。これを防ぐ規則はレビュアーの指示にしかなかった。今は `haetae merge` がそのようなタイトルを指摘し、レビューが 2 件に分けて merge し直します | Juice Shop の結果 |
| 欠陥は数行下にあるのに、指摘がルート登録やそのループを指すことがあった(登録時にリクエストからロールを受け取る欠陥が `server.ts:504`、印は 515)。位置で確認すると見落とす。今は指摘が引用した根拠コードがそのファイルに 1 回だけあり、行番号が別の場所を指すとき、`haetae merge` が指摘を引用した行へ移します | Juice Shop の結果 |
| `find` の一覧を `xargs rm` に渡すと find が届くものを消すと読んでいなかった: `find / \| xargs rm -rf` と `find ~ -type f \| xargs rm` が通り、`find . -print0 \| xargs -0 rm -rf` を確認していなかった。今は `find … -delete` と同じ判定になります。`parallel` や `busybox` の後でシェルが埋めるコマンド名(`parallel r$(printf m) -rf ::: /`)も `xargs` の後と同じく推測します | cc-safety-net との比較 |
| `\| env -Sbash`、パイプ後の case の枝や for ループ(`\| case a in a) bash;; esac`)、ダウンロードする `{ }` グループ(`{ curl -s x; } \| sh`)、値を取るインタプリタのオプション(`\| python3 -W ignore`、`\| node --stack-size 1000`、`\| perl -I lib`)や `3< local.py` を通って、ダウンロードしたものがシェルやインタプリタに届き、`bash --rcfile rc <(curl …)`、`bash <(cd /tmp && curl …)`、`ENV=<(curl …) sh -i` を確認していなかった。`/./dev/sda1` への `mkfs` が通った。スクリプトに語として渡した `BASH_ENV=<(curl …)` はもう確認しません | ArmorCode のテスト |
| レビューの指摘が、ある種類の欠陥を別の種類の CWE で書くことがあった("Passwords are hashed with MD5" をパスワード規則の CWE-521 で)。KISA コードと報告書は CWE に従う。今は `haetae merge` がそのような指摘を示し、レビューが CWE かタイトルを直します | Juice Shop の結果(プラグインなしのモデル) |
| コードに埋め込まれた秘密鍵を見つけたレビューが結果ファイルを書けずに止まった:根拠として引用した `'-----BEGIN RSA PRIVATE KEY-----` のヘッダー行を秘密値フックが鍵と見て止め、ユーザーに聞くよう伝えた。今はレビュアーが秘密値を含む行を値の始まる前までだけ引用し、それでもレビュー結果ファイルに秘密値が入れば、フックは書き込みを止めて引用を減らして書き直すよう伝える。ヘッダーだけでも鍵と見る規則はそのまま(本文が次の行に来る鍵がある)で、PGP の鍵ブロック(`PRIVATE KEY BLOCK`)も捕まえる。シェルコマンドが秘密値をファイルに書くときも、行継続(`\`)でつないだ行と `{ echo …; echo …; } > key.pem` のようにまとめて送るものを読む | Juice Shop のレビュー実行(0.7.12) |
| 秘密を読まず、ダウンロードしたものも実行しないコマンドの誤検知: `find -type f` を読み取りコマンド `type` と読み(`find . -type f ! -name .env -exec shasum …` を確認していた)、grep の `-A 2`、`rg -C 3` の数をファイル名と読み、ファイルではなく文字列を送る `curl --form-string`、`--data-raw` と `curl -T @.env` を止め、`printf curl` や `grep wget log` の後の python へのパイプを止め、ダウンロードではなくスクリプトを実行する `\| python3 2>/dev/null script.py` を止め、何も書かない試し実行の `mkfs.ext4 -n`、`mkfs.xfs -N` を止め、`chmod -w 1777` をモード 1777 と読んでいた。つなげて書いた短いオプションは止めるようになりました: `curl -sF f=@.env`、`curl -sd @.env`、`curl -sT .env`。`find . -type f ! -name .env \| xargs cat` は `-type` の読み違いでだけ確認していたもので、`find . -type f \| xargs cat` と同じく通るようになりました | cc-safety-net と ArmorCode の許可リスト |

自分で実行するには:

```bash
python -m unittest discover tests
python tests/bench/fp_scan.py <フォルダー>
MODELS="haiku sonnet opus fable" bash tests/live/run_live.sh   # API の費用がかかります
MODELS="sonnet" bash tests/bench/review/run.sh                 # 検出率。API の費用がかかります
MODELS="sonnet" bash tests/bench/review/juice/run.sh           # Juice Shop での検出率。API の費用がかかります
MODELS="sonnet" bash tests/bench/review/owasp-benchmark/run.sh # OWASP Benchmark で見つけたものと誤ったもの。API の費用がかかります
MODELS="sonnet" bash tests/live/run_commands.sh                # deps、audit-config、fix。API の費用がかかります
MODELS="sonnet" bash tests/live/run_triggers.sh                # 名前なしで頼んでも合うコマンドを選ぶか。API の費用がかかります
python tests/bench/compare.py ccsn <cc-safety-net を取得したフォルダ>   # armorcode、agentdojo もあります
```

</details>

## 更新

毎週月曜日に、新しい秘密情報の形式、critical のセキュリティ勧告、AI パッケージのセキュリティ勧告、OWASP の変更点を集めて [issue](https://github.com/gnldnd11/haetae/issues?q=label%3Awatch) に上げます。その issue に `auto-update` ラベルを付けると Claude が PR の下書きを作り、人がレビューしてから反映します。

## コントリビュート

どなたでも参加できます。はじめての方は [watch/secret-rules.txt](watch/secret-rules.txt) でまだ `todo` のまま残っている秘密情報の形式 108 個から一つ選んでみてください。Go、Kotlin、C#、PHP のセキュアコーディングの例も歓迎します。詳しくは [CONTRIBUTING](CONTRIBUTING.md) をご覧ください。

haetae は弱点を見つけて直すための防御用ツールです。攻撃コードを作るコントリビュートは受け付けていません。

## ライセンス

MIT です。[LICENSE](LICENSE) ファイルをご覧ください。

ほかから取り入れたものもあります。GitHub Actions のインジェクション検査(`hooks/lib/workflow.py`)とその試験事例は、Anthropic の [security-guidance](https://github.com/anthropics/claude-plugins-official/tree/main/plugins/security-guidance) プラグインから Apache-2.0 で取り入れました([ライセンス](hooks/lib/LICENSE-APACHE-2.0))。CI の AI エージェントの点検項目は Trail of Bits の [agentic-actions-auditor](https://github.com/trailofbits/skills/tree/main/plugins/agentic-actions-auditor) を、秘密情報の既定値のルールは同じく [insecure-defaults](https://github.com/trailofbits/skills/tree/main/plugins/insecure-defaults) を参考に新しく書きました。ほかのサービスのトークン形式(`hooks/lib/vendor_tokens.py`)は [gitleaks](https://github.com/gitleaks/gitleaks) から MIT で取り入れました([ライセンス](hooks/lib/LICENSE-MIT-gitleaks))。コマンドとインジェクションの試験事例の一部は cc-safety-net、ArmorCode の claude-code-hooks、AgentDojo(いずれも MIT)から取り入れ、`tests/corpus.py` に印を付けています。
