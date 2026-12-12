# zzip

ファイルとフォルダを圧縮・展開する独自形式 `.zz` のアーカイバです。C11 / CMake で書かれ、Windows・Linux・macOS で動きます。

- 独自の LZ77 系ブロック圧縮(ブロック最大 1 MiB、並列圧縮)
- パスワード暗号化: AES-256-GCM + Argon2id
- ファイル名・フォルダ構造を公開 / 非公開から選択
- CRC-32 と認証タグによる破損・改ざん検出
- 危険なパス(絶対パス、`..`、シンボリックリンク経由)への展開を拒否

## ビルド

必要なもの: C11 コンパイラ、CMake 3.16 以上、OpenSSL、libargon2

```sh
# Debian / Ubuntu
sudo apt install build-essential cmake libssl-dev libargon2-dev
# macOS
brew install cmake openssl argon2

cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

Windows では vcpkg などで `openssl` と `argon2` を用意してください。

## 使い方

```sh
zzip create backup.zz Documents                 # 作成 (短縮形: c)
zzip create project.zz src assets README.md     # 複数の入力
zzip create secret.zz notes --metadata private  # 名前も隠す(パスワード必須)
zzip create fast.zz data -l 1 -j 8              # 速度優先、8 スレッド

zzip extract backup.zz                          # 現在のディレクトリへ展開 (x)
zzip extract secret.zz --output restored
zzip list backup.zz                             # 一覧 (l)
zzip test backup.zz                             # 整合性検査 (t)
zzip info backup.zz                             # 形式情報 (i)
```

| オプション | 説明 |
|---|---|
| `-o, --output` | create: アーカイブのパス(指定すると位置引数はすべて入力扱い) / extract: 展開先 |
| `-l, --level 1-9` | 1 = 速度優先、5 = 標準、9 = 圧縮率優先 |
| `--password` | パスワードで暗号化 |
| `--metadata public\|private` | 既定は `public`。`private` は暗号化を伴う |
| `-j, --threads` | 並列数(既定: CPU 数) |
| `-f, --force` | 既存ファイルの上書きを許可 |
| `--verbose` / `-q, --quiet` | 詳細表示 / 出力抑制 |

パスワードは端末から非表示で入力します(引数やログには出ません)。
標準入力が端末でない場合は 1 行目をパスワードとして読みます。

入力にシンボリックリンクや特殊ファイルが含まれる場合は警告して読み飛ばします。

### 終了コード

| コード | 意味 |
|---|---|
| 0 | 成功 |
| 1 | 一般エラー |
| 2 | 引数エラー |
| 3 | 入出力エラー |
| 4 | 形式エラー・破損 |
| 5 | パスワード・認証エラー |
| 6 | リソース不足 |
| 7 | 上書き拒否 |

## 安全性

- 既存ファイルは `--force` なしでは上書きしません。上書きの有無は書き込み前にすべて確認します。
- 展開は一時ファイルに書いてから、すべて成功した後で配置します。失敗時に不完全な結果は残りません。
- 暗号化アーカイブは全チャンクの認証が済むまで何も出力しません。
- ヘッダー(KDF パラメーター含む)とメタデータは認証対象です。KDF の過大なパラメーターは拒否します。

## ドキュメント

バイナリ形式の詳細は [docs/FORMAT.md](docs/FORMAT.md) を参照してください。

## ライブラリ構成

`src/` は静的ライブラリ `zzip_core` と CLI (`src/main.c`) に分かれています。公開 API は `include/zzip.h` です。
