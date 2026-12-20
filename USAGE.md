# arib-b61-tools 詳細ガイド (`USAGE.md`)

`b61tool` の CLI オプション、運用パターン、鍵設定、vCAS RPC v2 接続仕様、制限事項を記載します。

---

## 1. 処理対象と暗号仕様

- **入力形式**: ARIB STD-B60 準拠 TLV ストリーム（先頭 `0x7F`）。同期喪失時は連続 2 パケットの整合性検証により再同期します。
- **処理対象 (`0x03`)**: ヘッダ圧縮 IP (`HCIP`: IPv4 `0x20`/`0x21`, IPv6 `0x60`/`0x61`) 内の MMTP パケットを `(context_id, packet_id)` 単位で独立処理します。
  - **MPU (`payload_type = 0x00`)**: 対象 `packet_id` の `payload[8..]` を AES-128-CTR または Camellia-128-CTR で暗号化・復号します（先頭 8 B は平文）。
  - **制御信号 (`SI`, `payload_type = 0x02`)**: CAT / PLT / MPT / EMM / ECM / MH-SDT / MH-EIT を解析し、必要に応じて生成・マージ・書き換え・CAS 連携を行います。
- **非対象パケット**: IPv4 (`0x01`)、IPv6 (`0x02`)、NTP、TLV-SI (`0xFE`)、Null (`0xFF`) などの非 HCIP パケットと対象外 CID・対象外 MPU は平文のまま無変更通過します。
- **暗号方式の優先順位 (`decode`)**: `MMTP 拡張ヘッダ 0x0001 scrambling_subsystem_id` > `MPT 0x8005` > `CAT 0x8005`（未指定時は `AES-128`）。`0x01`（AES-128）および `0x02`（Camellia-128）以外の方式 ID はエラー警告を `stderr` へ出力し該当パケットを破棄します。
- **拡張ヘッダ (`0x0001`)**: 予約 3 ビットは `111`（`Clear = 0xE0`, `Even = 0xF0`, `Odd = 0xF8`）。`MMT_scrambling_control = 01`（Reserved）のパケットは破棄します。
- **IV 方式**: 既定は暗黙 IV (`iv_flag = 0`: `packet_id[2B] || packet_sequence_number[4B] || 0x00 * 10B`)。`--explicit-iv` 指定時はランダム 16 B IV (`iv_flag = 1`) を拡張ヘッダ (`0x0001`) へ格納します。
- **HCIP フルヘッダ再送**: `encode` は対象 CID のフロー形式（IPv4/IPv6）に一致するフルヘッダ（`0x20` / `0x60`）を初回バーストおよび定期周期（1 秒間隔）で再送し、途中参加受信機がフロー情報を取得できるようにします。IPv4 圧縮パケット (`0x21`) の `ipv4_id` は単調増加させます。

| テーブル / メッセージ | `encode` 時の動作 | `decode` 時の動作 |
| --- | --- | --- |
| `CAT` (`PID 0x0001`) | 既存 CAT があれば他 `CA_system_ID` と非 CA 記述子を保持してマージ（なければ新規生成）し、対象 CID へ送出 | `0x8004` / `0x8005` / `0x8006` を解析し、更新時は該当 CID の EMM 経路を置換。既定は保持、`--strip-ca` で除去 |
| `EMM` (既定 `0x0111`) | 1 セクション内に同一 `CAS_module_ID` を含めず `[min, max, 昇順...]` 順で分割送出 | `table_id = 0x84` を識別し CRC-32 検証後に CAS へ送信。`--strip-ca` で除去 |
| `ECM` (既定 `0x0110`) | 鍵更新（`Ks` / `Kw`）時および周期的に安定暗号文キャッシュを用いて送出 | `table_id = 0x82` を識別し CRC-32 検証・重複キャッシュ判定後に CAS へ送信。`--strip-ca` で除去 |
| `MPT` (PLT から取得) | 対象サービスの MPT のみ `0x8004` / `0x8005` を付与（他 `CA_system_ID` と非 CA 記述子・アセット単位 `0xFFFF` 除外を保持） | 全 MPT とアセット単位 `0x8004`・別フロー位置情報（`0x01`/`0x02`）を解決。`--strip-ca` で `0x8004`/`0x8005`/`0x8006` を除去 |
| `MH-SDT` / `MH-EIT` | `--set-free-ca-mode` 指定時に対象サービスのみ `free_CA_mode = 1` に更新（`MH-SDT` `0x9F` は `0x8041` 記述子を挿入） | 既定は保持、`--strip-ca` で対象サービスのみ `free_CA_mode = 0` および `MH-SDT` の `0x8041` を除去 |

---

## 2. CLI リファレンス

サブコマンドは `encode` と `decode` です。サブコマンドなしで `--vcas-server` を指定すると、独立した内蔵 vCAS サーバとして常駐起動します（`Ctrl+C` または `SIGTERM` で停止）。

### `b61tool encode`

MMT/TLV ストリームを暗号化し、既定で内蔵 vCAS TCP サーバを並列起動します。

| オプション | 既定値 | 説明 |
| --- | --- | --- |
| `--input <PATH>` | `-` | 入力 MMT/TLV ファイルパス（`-` は標準入力） |
| `--output <PATH>` | `-` | 出力 MMT/TLV ファイルパス（`-` は標準出力） |
| `--pid <PID>` | 自動抽出 | 暗号化対象 MMTP パケット ID。複数指定可、10 進・16 進対応、`0x0100..=0x7FFF` のみ許可 |
| `--cipher <aes\|camellia>` | `aes` | スクランブル暗号方式（`aes` または `camellia`） |
| `--keys <PATH>` | 埋め込み | 鍵設定 JSON ファイルパス |
| `--master-key <HEX>` | 設定値 | 128 ビットマスタ鍵の 16 進文字列 |
| `--cas-id <HEX>` | 設定値 | 6 バイト CAS モジュール ID の 16 進文字列 |
| `--ca-system-id <U16>` | `0xFFFE` | CA システム ID（10 進・16 進対応） |
| `--protocol-number <U8>` | `0x01` | 独自 vCAS 用プロトコル番号（10 進・16 進対応） |
| `--broadcaster-id <U8>` | `1` | 事業者 ID（10 進・16 進対応） |
| `--service <SPEC>` | 既定設定 | 契約サービス設定。複数指定可（`<SID>`, `<SID>:<BID>`, `<SID>:<BID>:<allow\|deny>`, `<SID>::<allow\|deny>`） |
| `--service-id <U16>` | 自動抽出 | 暗号化ストリームのサービス ID（10 進・16 進対応） |
| `--strict-key` | 無効 | 埋め込みデフォルト鍵へのフォールバックを禁止 |
| `--ecm-pid <U16>` | `0x0110` | ECM 送出用 MMTP パケット ID（`0x0100..=0x7FFF` のみ許可） |
| `--emm-pid <U16>` | `0x0111` | EMM 送出用 MMTP パケット ID（`0x0100..=0x7FFF` のみ許可） |
| `--key-interval <SECS>` | `5.0` | スクランブル鍵 `Ks` の更新間隔（秒、`2.0` 以上必須） |
| `--work-key-interval <SECS>` | `60.0` | ワーク鍵 `Kw` の更新間隔（秒）。`0` で固定（`--external-cas` 併用不可） |
| `--vcas <ADDR:PORT>` | `127.0.0.1:19061` | 内蔵 vCAS サーバの待ち受けアドレス |
| `--no-vcas` | 無効 | 内蔵 vCAS サーバを起動しない |
| `--explicit-iv` | 無効 | `iv_flag = 1` で明示 16 B IV を付与（暗黙 IV 前提の受信実装では処理不可） |
| `--set-free-ca-mode` | 無効 | 対象サービスの `MH-SDT` (`0x9F`, `0x8041` 挿入) と `MH-EIT` の `free_CA_mode` を `1` に更新 |
| `--clock <media\|wall>` | `media` | 鍵ローテーション・再送周期の基準クロック |
| `--ecm-interval-ms <MS>` | `100` | ECM 再送間隔（ミリ秒、`0` で無効、`1..=99` はエラー） |
| `--cat-interval-ms <MS>` | `500` | CAT 再送間隔（ミリ秒、`0` で無効） |
| `--emm-interval-ms <MS>` | `1000` | EMM 再送間隔（ミリ秒、`0` で無効、`1..=999` はエラー） |
| `--no-rewrite-tables` | 無効 | CAT・MPT・MH-SDT・MH-EIT のテーブル書き換えを抑止 |
| `--external-cas <ADDR:PORT>` | 無効 | EMM/ECM 生成を委譲する外部 CAS サーバ（内蔵 vCAS および鍵オプション併用不可） |
| `--external-cas-timeout-ms <MS>` | `500` | `--external-cas` 指定時の TCP RPC タイムアウト（ミリ秒） |

### `b61tool decode`

暗号化済み MMT/TLV ストリームを vCAS TCP RPC 経由で復号します。`decode` 本体はマスタ鍵や鍵設定 JSON を保持しません。

| オプション | 既定値 | 説明 |
| --- | --- | --- |
| `--input <PATH>` | `-` | 入力 MMT/TLV ファイルパス（`-` は標準入力） |
| `--output <PATH>` | `-` | 出力 MMT/TLV ファイルパス（`-` は標準出力） |
| `--vcas <ADDR:PORT>` | `127.0.0.1:19061` | 接続先 vCAS サーバアドレス（`--vcas-server` 併用時は待ち受けアドレス） |
| `--vcas-timeout-ms <MS>` | `500` | vCAS TCP RPC タイムアウト（ミリ秒） |
| `--strip-ca` | 無効 | スクランブル拡張ヘッダ・CAT/EMM/ECM・MPT CA 記述子 (`0x8004`/`0x8005`/`0x8006`)・対象サービスの `free_CA_mode` と `0x8041` を除去 |
| `--vcas-server` | 無効 | 独立 vCAS サーバを並列起動し、`decode` 本体は TCP RPC で接続 |
| `--keys` / `--master-key` / `--cas-id` / `--ca-system-id` / `--protocol-number` / `--broadcaster-id` / `--service` / `--work-key-interval` / `--strict-key` | - | `--vcas-server` 併用時のみ指定可（未指定で渡すとエラー終了） |

### `b61tool --vcas-server`

サブコマンドを省略して `--vcas-server` を指定すると、vCAS TCP サーバのみを常駐起動します。`--vcas` と上記 `decode --vcas-server` 用の鍵オプションに加え、ロール／ポート分離用の次のオプションを受け付け、`Ctrl+C` または `SIGTERM` で停止します（`Ks` 更新間隔を外部 CAS 側で変更する場合は `--keys` JSON の `key_interval_secs` で指定します）。

| オプション | 既定値 | 説明 |
| --- | --- | --- |
| `--decode-only` | 無効 | 復号側コマンド（`INIT` / `EMM` / `ECM`）のみを許可し、`GEN_EMM_REQ` / `GEN_ECM_REQ` を `UNSUPPORTED_CMD` で拒否 |
| `--vcas-encode <ADDR:PORT>` | 無効 | `--vcas` を復号側専用（`DecodeOnly`）、本アドレスを暗号化側専用（`EncodeOnly`: `INIT` / `GEN_EMM` / `GEN_ECM`）として同一状態で 2 ポート分離起動（`--decode-only` と併用不可） |

`encode` 内蔵 vCAS サーバおよび `decode --vcas-server` は常に `DecodeOnly` として動作し、`GEN_EMM_REQ` / `GEN_ECM_REQ` を `UNSUPPORTED_CMD` で拒否します。

---

## 3. 運用パターン

### 1 台構成のゼロ設定パイプライン

ファイル入力など短いストリームでは、`encode` が EOF で先に終了して内蔵 vCAS サーバを止める競合を避けるため、受信側で `--vcas-server` を起動します。

```bash
b61tool encode --input plain.tlv --no-vcas | b61tool decode --vcas-server > decoded.tlv
```

### 2 台構成の送受信分離（同時接続ライブ配信向け）

`encode` が EOF に達して終了すると内蔵 vCAS サーバも停止します。ファイル書き出し後にオフライン復号する場合は、次の独立 `--vcas-server` 構成を使ってください。

```bash
# 送信機
mmt-live | b61tool encode --vcas 0.0.0.0:19061 --keys /etc/b61/keys.json --strict-key | nc 192.168.10.30 19062

# 受信機
nc -l -p 19062 | b61tool decode --vcas 192.168.10.20:19061 > decoded.tlv
```

### 送受信ともに外部 CAS サーバへ委譲（完全鍵分離）

```bash
b61tool --vcas-server --vcas 127.0.0.1:19061 --keys /etc/b61/keys.json --strict-key
b61tool encode --input plain.tlv --output encrypted.tlv --external-cas 127.0.0.1:19061
b61tool decode --input encrypted.tlv --output decoded.tlv --vcas 127.0.0.1:19061
```

### 複数サービス共有と多重化復号

1 つの `encode` は単一の `service_id`（およびその対象 CID）のみを暗号化します。同一 CID に多重化する場合は、サービスごとに異なる `--ecm-pid`・`--emm-pid`（および一意なメディア・MPT PID）を割り当ててください。別 CID であれば同一 PID を共有していても他 CID は無変更のまま通過します。

```bash
# 独立 vCAS サーバ
b61tool --vcas-server --vcas 127.0.0.1:19061 --keys /etc/b61/keys.json --strict-key \
  --work-key-interval 60 \
  --service 101:1:allow --service 102:1:allow --service 103:2:allow --service 104:2:deny

# 複数送信機
b61tool encode --input ch101.tlv --output ch101_enc.tlv --external-cas 127.0.0.1:19061 \
  --service-id 101 --ecm-pid 0x0201 --emm-pid 0x0301
b61tool encode --input ch102.tlv --output ch102_enc.tlv --external-cas 127.0.0.1:19061 \
  --service-id 102 --ecm-pid 0x0202 --emm-pid 0x0302

# 受信機
b61tool decode --input mux_enc.tlv --output mux_dec.tlv --vcas 127.0.0.1:19061
```

---

## 4. 外部 CAS / vCAS TCP RPC v2 仕様

独自 CAS サーバを実装し、`encode --external-cas <ADDR:PORT>` や `decode --vcas <ADDR:PORT>` から接続する場合の仕様です。

- **エンディアン / 上限**: ビッグエンディアン、最大ペイロード長 `4096` B。
- **既定タイムアウト**: `500 ms`（`--vcas-timeout-ms` / `--external-cas-timeout-ms` で変更可）。切断時は 1 回再接続を試み、失敗時は指数バックオフに入ります。
- **サーバ上限**: 同時接続 `64`、無通信アイドル切断 `30` 秒。
- **リプレイ / サービス検証**: `ECM_REQ` は `service_id` 一致と `ecm_sequence` 単調非減少を検証し、`EMM_REQ` は `kw_generation` 単調非減少を検証します。違反時は `AUTH_FAILED` (`0x02`) を返します。

### フレームヘッダ（固定 6 B）

| オフセット | サイズ | フィールド | 値 |
| --- | --- | --- | --- |
| `0` | `1 B` | `magic` | `0xB6` 固定 |
| `1` | `1 B` | `version` | `0x02` 固定 |
| `2` | `1 B` | `cmd` | コマンド種別 |
| `3` | `1 B` | `status` | 応答ステータス（要求時は `0x00`） |
| `4..6` | `2 B` | `payload_len` | 後続ペイロード長 `0..=4096` |
| `6..` | `payload_len B` | `payload` | コマンド別ペイロード |

### コマンド一覧

| 値 | 名称 | 方向 | ペイロード仕様 |
| --- | --- | --- | --- |
| `0x01` | `INIT_REQ` | Client -> Server | 空 `0 B` |
| `0x81` | `INIT_RES` | Server -> Client | `status == 0x00` 時 `8 B`: `ca_system_id[2B BE] \|\| cas_module_id[6B]` |
| `0x02` | `ECM_REQ` | Client -> Server | `2..=4096 B`: `service_id[2B BE] \|\| ecm_body` |
| `0x82` | `ECM_RES` | Server -> Client | `status == 0x00` 時 `32 B`: `ks_odd[16B] \|\| ks_even[16B]` |
| `0x03` | `EMM_REQ` | Client -> Server | 個別 EMM ペイロード（`cas_module_id[6B] \|\| associated_len[1B] \|\| ...`） |
| `0x83` | `EMM_RES` | Server -> Client | 空 `0 B` |
| `0x04` | `GEN_ECM_REQ` | Client -> Server | `10 B`: `service_id[2B BE] \|\| elapsed_ms[8B BE]` |
| `0x84` | `GEN_ECM_RES` | Server -> Client | `status == 0x00` 時: `ecm_version[1B] \|\| is_odd_active[1B] \|\| ks_even[16B] \|\| ks_odd[16B] \|\| ecm_len[2B BE] \|\| ecm_bytes` |
| `0x05` | `GEN_EMM_REQ` | Client -> Server | `8 B`: `elapsed_ms[8B BE]` |
| `0x85` | `GEN_EMM_RES` | Server -> Client | `status == 0x00` 時: `section_count[2B BE] \|\| (len[2B BE] \|\| section_body)*` |

### ステータスコード一覧

| 値 | 名称 | 意味 |
| --- | --- | --- |
| `0x00` | `OK` | 正常完了 |
| `0x01` | `IGNORED_NOT_ADDRESSED` | 自モジュール宛てではない、または契約済み事業者不一致 |
| `0x02` | `AUTH_FAILED` | MAC 認証失敗、事業者 ID 不一致、`service_id` 不一致、リプレイ/ロールバック検知 |
| `0x03` | `UNKNOWN_WORK_KEY` | 指定された `work_key_id` が未登録 |
| `0x04` | `INVALID_PAYLOAD` | ペイロード長・関連情報長・プロトコル番号が不正 |
| `0x05` | `UNSUPPORTED_CMD` | 未対応のコマンド |
| `0x06` | `NOT_ENTITLED` | 対象 `service_id` が未登録または未契約 |
| `0xFF` | `INTERNAL_ERROR` | サーバ内部エラー |

---

## 5. 鍵設定ファイル (`config/keys.json`) と解決優先順位

リポジトリ同梱の `config/keys.json` には検証用のダミー値が入っています。実運用時は外部ファイルや CLI / 環境変数で変更し、`--strict-key` を指定してください。

```json
{
  "master_key_hex": "00112233445566778899aabbccddeeff",
  "cas_module_id_hex": "000102030405",
  "ca_system_id": "0xFFFE",
  "protocol_number": "0x01",
  "broadcaster_id": 1,
  "ecm_pid": "0x0110",
  "emm_pid": "0x0111",
  "key_interval_secs": 5.0,
  "work_key_interval_secs": 60.0,
  "ecm_interval_ms": 100,
  "emm_interval_ms": 1000,
  "cipher": "aes",
  "services": [
    {
      "service_id": 999,
      "entitled": true
    }
  ]
}
```

### 解決優先順位

上位が下位を上書きします（`encode --external-cas` は鍵設定および鍵関連環境変数を読みません）。

1. CLI オプション
2. 環境変数（`B61_MASTER_KEY`, `B61_CAS_ID`, `B61_KEYS_FILE`）
3. `--keys` または `B61_KEYS_FILE` の外部 JSON
4. 埋め込み既定の `config/keys.json`（`--strict-key` 指定時は拒否）

### 入力検証ルール

CLI 引数とマージ済み設定の両方で厳格検証を行い、違反時はハードエラーで終了します。

- `--pid`・`ecm_pid`・`emm_pid` は `0x0100..=0x7FFF` のみ許可し、`ecm_pid` と `emm_pid` の重複は不可。
- `key_interval_secs` は `2.0` 秒以上の有限値、`work_key_interval_secs` は `0.0` 秒以上の有限値。
- `ecm_interval_ms` は `0` または `100` 以上（`1..=99` はエラー）。
- `emm_interval_ms` は `0` または `1000` 以上（`1..=999` はエラー）。
- `cipher` は `aes` または `camellia` のみ許可。
- JSON に未知のフィールドがある場合はエラー終了します。

---

## 6. 統計サマリ (`stderr`)

終了時に `stderr` へ統計が出力されます。

- **`encode 完了:`**: `tlv_in` / `tlv_out`, `mpu_enc` / `mpu_pass`, `cat` / `emm` / `ecm`, `mpt_rw` / `sdt_eit_rw`, `ks_rot` / `kw_rot`, `ext_cas_err`, `resync_skip`, `malformed_skip`, `broken_pipe` / `canceled`
- **`decode 完了:`**: `tlv_in` / `tlv_out`, `mpu_dec` / `mpu_clear`, `mpu_drop_nokey`, `mac_drop`, `resv_drop`, `cipher_drop`, `emm_rpc` / `ecm_rpc` / `ecm_hit`, `vcas_err`, `not_entitled`, `ca_strip`, `resync_skip`, `malformed_skip`, `broken_pipe` / `canceled`

---

## 7. 注意点と制限事項

- **`stdout` と `stderr` の分離**: `stdout` には MMT/TLV ストリームのみ、ログ・統計・エラーはすべて `stderr` に出力します。鍵バイト列はログに出力されません。
- **`--explicit-iv` の互換性**: 明示 IV (`iv_flag = 1`) は本ツール同士では利用できますが、暗黙 IV (`iv_flag = 0`) 前提の受信実装では処理できません。
- **メッセージ認証 (`0x8006`) の扱い**: `message_authentication_control = 0` の通常パケットは MAC 処理をバイパスして復号します。`message_authentication_control = 1` のパケットは `mac_payload_length` 境界を確認した上で未検証・未対応として `stderr` へ警告し破棄（`mac_drop` 計上）します。
- **未対応暗号方式・予約制御値**: 未知の暗号方式 ID（`cipher_drop`）や `MMT_scrambling_control = 01`（`resv_drop`）は AES へフォールバックせず破棄します。
- **複数サービス多重化**: 1 つの `encode` は単一の `service_id` のみを対象とします。`--pid` を `--service-id` なしで指定した場合も、PLT/MPT で実 `service_id` と対象 CID が確定するまでデフォルト `999` での初回バーストや暗号化を行いません。
- **多社 CAS 共存と単一 CAS 復号モデル**: `encode` は既存の他 `CA_system_ID` 記述子を保持したまま CAT マージや MPT 更新を行えますが、`decode` は単一受信機モデルのため、自局鍵を持たない他 `CA_system_ID` のスクランブル MPU を平文混入防止のため破棄（`mpu_drop_nokey`）し、`--strip-ca` 指定時は他社の CA テーブルも除去します。1 本の多重ストリームを異なる `CA_system_ID` の `decode` で多段逐次復号（2 パス復号）する構成には対応していません。
- **外部 `vcas-server` のリプレイ保護とメディア時刻**: 稼働中の `vcas-server` は `service_id` ごとの `ecm_sequence` および `(broadcaster_id, kw_id)` ごとの `kw_generation` の単調性を検証します。`--clock media` で時刻 0 から別セッションを同一サーバへ再投入するとリプレイ／ロールバックと判定され `AUTH_FAILED` になるため、再試験時は `vcas-server` を再起動してください。
- **鍵未到着時の MPU ドロップ**: `Ks` 未取得・失効中、または未契約サービスの暗号化 MPU は、平文混入を防ぐためドロップされます。
- **不正パケットと再同期の打ち切り条件**: 非同期ゴミデータ内の偽 `0x7F` は連続 2 パケット検証でスキップし、不正な HCIP/MMTP パケット（`PayloadTooLarge` を含む）は継続しますが、不正パケットが 10 秒間連続した場合、有効パケット 0 件のまま EOF に達した場合、または同期済みパケット境界上で不完全パケットのまま EOF に達した場合はエラー終了します。
- **vCAS RPC のセキュリティ前提**: vCAS TCP RPC は無認証・非暗号化で平文の `Ks` を送受信します。`encode` 内蔵 vCAS と `decode --vcas-server` は `DecodeOnly` 固定です。独立 `--vcas-server` は既定で `Full` のため、用途に応じて `--decode-only` または `--vcas-encode <ADDR:PORT>` によるロール／ポート分離を利用してください。インターネット等へ直接公開せず、閉域 LAN または暗号化トンネル経由で利用してください。
- **利用用途**: 内蔵 vCAS サーバは学習・開発・閉域検証用の独自エミュレーション（AES-128-CBC + HMAC-SHA256）であり、商用放送のアクセス制御回避を目的とするものではありません。
