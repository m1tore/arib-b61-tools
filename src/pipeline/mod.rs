use std::fmt;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use crate::crypto::ScrambleCipher;
use crate::hcip::HcipError;
use crate::key_manager::ClockMode;
use crate::keys_config::{KeysConfigError, ResolvedKeysConfig};
use crate::mmtp::MmtpError;
use crate::tables::TableError;
use crate::tlv::TlvError;
use crate::vcas_client::VcasClientError;

mod common;
mod decoder;
mod encoder;
#[cfg(test)]
mod tests;

pub use decoder::DecoderPipeline;
pub use encoder::EncoderPipeline;

/// 連続不正パケットを許容する既定タイムアウト時間
pub const DEFAULT_MALFORMED_PACKET_TIMEOUT: Duration = Duration::from_secs(10);

// 既定の CAT 送出間隔ミリ秒
pub(super) const DEFAULT_CAT_INTERVAL_MS: u64 = 500;

// 既定の vCAS RPC タイムアウトミリ秒
pub(super) const DEFAULT_VCAS_TIMEOUT_MS: u64 = 500;

/// パイプライン実行時に発生するエラー
#[derive(Debug)]
pub enum PipelineError {
    /// 標準入出力エラー
    Io(std::io::Error),
    /// TLV ストリーム処理エラー
    Tlv(TlvError),
    /// HCIP ヘッダ処理エラー
    Hcip(HcipError),
    /// MMTP パケット処理エラー
    Mmtp(MmtpError),
    /// 制御テーブル処理エラー
    Table(TableError),
    /// 鍵設定エラー
    Keys(KeysConfigError),
    /// 外部 CAS サーバ通信エラー
    ExternalCas(VcasClientError),
    /// PID 衝突エラー
    PidConflict(String),
}

impl fmt::Display for PipelineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "パイプラインの入出力エラーが発生しました: {err}"),
            Self::Tlv(err) => write!(f, "TLV 処理エラーが発生しました: {err}"),
            Self::Hcip(err) => write!(f, "HCIP 処理エラーが発生しました: {err}"),
            Self::Mmtp(err) => write!(f, "MMTP 処理エラーが発生しました: {err}"),
            Self::Table(err) => write!(f, "制御テーブル処理エラーが発生しました: {err}"),
            Self::Keys(err) => write!(f, "鍵設定エラーが発生しました: {err}"),
            Self::ExternalCas(err) => write!(f, "外部 CAS 通信エラーが発生しました: {err}"),
            Self::PidConflict(msg) => write!(f, "PID 衝突エラーが発生しました: {msg}"),
        }
    }
}

impl std::error::Error for PipelineError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Tlv(err) => Some(err),
            Self::Hcip(err) => Some(err),
            Self::Mmtp(err) => Some(err),
            Self::Table(err) => Some(err),
            Self::Keys(err) => Some(err),
            Self::ExternalCas(err) => Some(err),
            Self::PidConflict(_) => None,
        }
    }
}

impl From<std::io::Error> for PipelineError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<TlvError> for PipelineError {
    fn from(err: TlvError) -> Self {
        Self::Tlv(err)
    }
}

impl From<HcipError> for PipelineError {
    fn from(err: HcipError) -> Self {
        Self::Hcip(err)
    }
}

impl From<MmtpError> for PipelineError {
    fn from(err: MmtpError) -> Self {
        Self::Mmtp(err)
    }
}

impl From<TableError> for PipelineError {
    fn from(err: TableError) -> Self {
        Self::Table(err)
    }
}

impl From<KeysConfigError> for PipelineError {
    fn from(err: KeysConfigError) -> Self {
        Self::Keys(err)
    }
}

/// エンコーダパイプラインの設定
#[derive(Debug, Clone)]
pub struct EncoderConfig {
    /// 解決済み鍵設定
    pub keys: ResolvedKeysConfig,
    /// 送信対象サービス ID 上書き値
    pub service_id: Option<u16>,
    /// 暗号化対象 MMTP パケット ID 一覧
    pub target_pids: Option<Vec<u16>>,
    /// スクランブル暗号方式
    pub cipher: ScrambleCipher,
    /// 明示 16 バイト IV 付与フラグ
    pub explicit_iv: bool,
    /// MH-SDT と MH-EIT の free_CA_mode 更新フラグ
    pub set_free_ca_mode: bool,
    /// 鍵ローテーション基準クロック種別
    pub clock_mode: ClockMode,
    /// ECM 再送間隔ミリ秒
    pub ecm_interval_ms: u64,
    /// CAT 再送間隔ミリ秒
    pub cat_interval_ms: u64,
    /// EMM 再送間隔ミリ秒
    pub emm_interval_ms: u64,
    /// 制御テーブル書き換え抑止フラグ
    pub no_rewrite_tables: bool,
    /// 外部 CAS TCP RPC サーバアドレス
    pub external_cas_addr: Option<String>,
    /// 外部 CAS RPC タイムアウトミリ秒
    pub external_cas_timeout_ms: u64,
    /// 連続不正パケット許容タイムアウト時間
    pub malformed_packet_timeout: Duration,
    /// 処理中断用キャンセルフラグ
    pub cancel_flag: Option<Arc<AtomicBool>>,
}

impl EncoderConfig {
    /// 解決済み鍵設定から既定値付きエンコーダ設定を構築する
    pub fn from_keys(keys: ResolvedKeysConfig) -> Self {
        let ecm_interval_ms = keys.ecm_interval_ms;
        let emm_interval_ms = keys.emm_interval_ms;
        let cipher = keys.cipher;
        Self {
            keys,
            service_id: None,
            target_pids: None,
            cipher,
            explicit_iv: false,
            set_free_ca_mode: false,
            clock_mode: ClockMode::Media,
            ecm_interval_ms,
            cat_interval_ms: DEFAULT_CAT_INTERVAL_MS,
            emm_interval_ms,
            no_rewrite_tables: false,
            external_cas_addr: None,
            external_cas_timeout_ms: DEFAULT_VCAS_TIMEOUT_MS,
            malformed_packet_timeout: DEFAULT_MALFORMED_PACKET_TIMEOUT,
            cancel_flag: None,
        }
    }
}

/// エンコーダパイプラインの実行統計
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EncoderStats {
    /// 入力 TLV パケット総数
    pub tlv_packets_in: u64,
    /// 出力 TLV パケット総数
    pub tlv_packets_out: u64,
    /// 暗号化した MPU パケット数
    pub mpu_packets_encrypted: u64,
    /// 平文通過した MPU パケット数
    pub mpu_packets_passthrough: u64,
    /// 送出した CAT パケット数
    pub cat_packets_emitted: u64,
    /// 送出した EMM パケット数
    pub emm_packets_emitted: u64,
    /// 送出した ECM パケット数
    pub ecm_packets_emitted: u64,
    /// 書き換えた MPT メッセージ数
    pub mpt_rewritten: u64,
    /// 書き換えた MH-SDT と MH-EIT メッセージ数
    pub sdt_eit_rewritten: u64,
    /// スクランブル鍵 Ks の切替回数
    pub key_rotations: u64,
    /// ワーク鍵 Kw の切替回数
    pub work_key_rotations: u64,
    /// 外部 CAS RPC 失敗回数
    pub external_cas_errors: u64,
    /// TLV 再同期で読み飛ばしたバイト数
    pub resync_bytes_skipped: u64,
    /// 不正 HCIP または MMTP により破棄したパケット数
    pub malformed_packets_skipped: u64,
    /// BrokenPipe による正常終了フラグ
    pub stopped_by_broken_pipe: bool,
    /// キャンセルフラグによる停止フラグ
    pub stopped_by_cancel: bool,
}

/// デコーダパイプラインの設定
#[derive(Debug, Clone)]
pub struct DecoderConfig {
    /// 接続先 vCAS サーバアドレス
    pub vcas_addr: String,
    /// vCAS RPC タイムアウトミリ秒
    pub vcas_timeout_ms: u64,
    /// CA 情報とスクランブル拡張ヘッダ除去フラグ
    pub strip_ca: bool,
    /// 連続不正パケット許容タイムアウト時間
    pub malformed_packet_timeout: Duration,
    /// 処理中断用キャンセルフラグ
    pub cancel_flag: Option<Arc<AtomicBool>>,
}

impl DecoderConfig {
    /// 接続先 vCAS サーバアドレスから既定値付きデコーダ設定を構築する
    pub fn new(vcas_addr: String) -> Self {
        Self {
            vcas_addr,
            vcas_timeout_ms: DEFAULT_VCAS_TIMEOUT_MS,
            strip_ca: false,
            malformed_packet_timeout: DEFAULT_MALFORMED_PACKET_TIMEOUT,
            cancel_flag: None,
        }
    }
}

/// デコーダパイプラインの実行統計
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DecoderStats {
    /// 入力 TLV パケット総数
    pub tlv_packets_in: u64,
    /// 出力 TLV パケット総数
    pub tlv_packets_out: u64,
    /// 復号した MPU パケット数
    pub mpu_packets_decrypted: u64,
    /// 非暗号化として通過した MPU パケット数
    pub mpu_packets_clear: u64,
    /// 復号鍵未取得により破棄した MPU パケット数
    pub mpu_dropped_missing_key: u64,
    /// メッセージ認証未対応または未検証により破棄した MPU パケット数
    pub mac_dropped: u64,
    /// 予約スクランブル制御値 01 により破棄した MPU パケット数
    pub reserved_scrambling_dropped: u64,
    /// 未対応暗号方式により破棄した MPU パケット数
    pub unknown_cipher_dropped: u64,
    /// vCAS へ送信した EMM RPC 回数
    pub emm_rpc_sent: u64,
    /// vCAS へ送信した ECM RPC 回数
    pub ecm_rpc_sent: u64,
    /// ECM キャッシュ一致回数
    pub ecm_cache_hits: u64,
    /// vCAS RPC エラー発生回数
    pub vcas_rpc_errors: u64,
    /// 視聴権限なし応答回数
    pub vcas_not_entitled: u64,
    /// strip-ca により除去した CA 関連パケット数
    pub ca_packets_stripped: u64,
    /// TLV 再同期で読み飛ばしたバイト数
    pub resync_bytes_skipped: u64,
    /// 不正 HCIP または MMTP により破棄したパケット数
    pub malformed_packets_skipped: u64,
    /// BrokenPipe による正常終了フラグ
    pub stopped_by_broken_pipe: bool,
    /// キャンセルフラグによる停止フラグ
    pub stopped_by_cancel: bool,
}
