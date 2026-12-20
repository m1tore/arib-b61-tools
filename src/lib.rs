//! ARIB STD-B61 に基づく AES-128-CTR および Camellia-128-CTR スクランブル処理と vCAS エミュレータライブラリ

#![warn(missing_docs)]

/// ARIB STD-B61 規定の Camellia-128 ブロック暗号および CTR 処理
pub mod camellia;
/// 擬似 CAS 処理および ECM と EMM の暗号化と復号
pub mod cas;
/// MPEG-2 CRC-32 算出およびセクション検証
pub mod crc32;
/// AES-128-CTR と Camellia-128-CTR 共通暗号インタフェースおよび秘密鍵のメモリ保護
pub mod crypto;
/// TLV ペイロード内の HCIP ヘッダ解析と再構築
pub mod hcip;
/// スクランブル鍵およびワーク鍵のローテーション管理
pub mod key_manager;
/// 鍵設定 JSON の読み込みと検証
pub mod keys_config;
/// MMTP ヘッダとスクランブル拡張ヘッダおよび SI パケタイザ
pub mod mmtp;
/// スクランブルおよびデスクランブルのストリーミングパイプライン
pub mod pipeline;
/// ARIB STD-B60 制御テーブルの解析と書き換え
pub mod tables;
/// TLV パケットのストリーム読み書きと同期復帰
pub mod tlv;
/// 外部 vCAS RPC サーバへ接続する TCP クライアント
pub mod vcas_client;
/// vCAS RPC バイナリフレームのエンコードとデコード
pub mod vcas_proto;
/// 外部 vCAS TCP RPC サーバの制御ハンドルと応答処理
pub mod vcas_server;
