# arib-b61-tools

ARIB STD-B60 および ARIB STD-B61 Vol.1 Part 3 の公開仕様に基づいて実装した、MMT/TLV ストリーム向けスクランブル暗号化・復号 CLI ツール `b61tool` と vCAS エミュレータです。

- **MMT/TLV の暗号化・復号**: MMTP MPU ペイロード (`payload[8..]`) の AES-128-CTR および Camellia-128-CTR (`--cipher aes|camellia`) 暗号化・復号と、CAT / EMM / ECM / MPT / MH-SDT / MH-EIT の生成・解析・書き換え
- **内蔵 vCAS エミュレータ**: 検証用に単体起動 (`--vcas-server`) または `encode` / `decode` との同時起動に対応し、vCAS RPC v2 で鍵生成・復号処理を実施
- **マルチ CID・IPv4/IPv6 HCIP 処理**: `(context_id, packet_id)` 単位の独立状態管理により、IPv4 (`0x20`/`0x21`)・IPv6 (`0x60`/`0x61`) コンテキストと複数 CID 同一 PID 多重化ストリームを処理
- **SID 別・事業者別の鍵管理**: サービス ID ごとのホワイトリスト契約制御、事業者 ID 単位のワーク鍵 `Kw` 共有・ローテーション、EMM セクション単位の 1 モジュール 1 エントリ分離配送
- **標準入出力フィルタ**: `--input - --output -` でストリーマーや別ツールとパイプ接続可能

全オプション・鍵設定・RPC 仕様・制限事項の詳細は [USAGE.md](USAGE.md) を参照してください。

## ビルドとテスト

```bash
# リリースビルド
cargo build --release

# テスト実行
cargo test
```

## クイックスタート

### 1 台構成の暗号化・復号（ファイル入力）

ファイル入力など短いストリームでは、送信側の終了で内蔵 vCAS サーバが先に停止しないよう、受信側で `--vcas-server` を起動します。

```bash
b61tool encode --input plain.tlv --no-vcas | b61tool decode --vcas-server > decoded.tlv
```

### Camellia-128-CTR による暗号化・復号

```bash
b61tool encode --input plain.tlv --cipher camellia --no-vcas | b61tool decode --vcas-server > decoded.tlv
```

### 外部 MMT/TLV ストリーマーとの連携

[arib-b60-streamer](https://github.com/m1tore/arib-b60-streamer) などの出力をパイプで連結できます。

```bash
mmt-testgen | b61tool encode | b61tool decode > decoded.tlv
```

## ライセンス

カスタムライセンスの下で提供されます。利用条件の詳細は [LICENSE](LICENSE) を参照してください（日本語版を正文とします）。
