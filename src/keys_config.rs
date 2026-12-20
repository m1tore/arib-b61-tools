use std::ffi::OsString;
use std::fmt;
use std::path::PathBuf;

use serde::de::{self, Deserializer, Visitor};
use serde::Deserialize;
use zeroize::{Zeroize, Zeroizing};

use crate::cas::PROTOCOL_NUMBER_B61_EMU;
use crate::crypto::{
    parse_hex_exact, parse_u16_hex_or_dec, CryptoError, ScrambleCipher, SecretKey128,
};

/// 開発用デフォルト鍵設定の埋め込みJSON文字列
pub const EMBEDDED_KEYS_JSON: &str = include_str!("../config/keys.json");

/// マスタ鍵を上書きする環境変数名
pub const ENV_MASTER_KEY: &str = "B61_MASTER_KEY";
/// CASモジュールIDを上書きする環境変数名
pub const ENV_CAS_ID: &str = "B61_CAS_ID";
/// 鍵設定JSONファイルパスを指定する環境変数名
pub const ENV_KEYS_FILE: &str = "B61_KEYS_FILE";

/// ECM 定期再送間隔の既定値ミリ秒
pub const DEFAULT_ECM_INTERVAL_MS: u64 = 100;
/// EMM 定期再送間隔の既定値ミリ秒
pub const DEFAULT_EMM_INTERVAL_MS: u64 = 1000;

// 文字列と数値の両方で符号なし整数を受け付ける共通デシリアライザ
fn deserialize_opt_uint_flexible<'de, D, T>(
    deserializer: D,
    expected: &'static str,
    out_of_range_label: &'static str,
) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: TryFrom<u64> + TryFrom<i64> + TryFrom<u16>,
{
    struct OptUintVisitor<T> {
        expected: &'static str,
        out_of_range_label: &'static str,
        marker: std::marker::PhantomData<T>,
    }

    impl<'de, T> Visitor<'de> for OptUintVisitor<T>
    where
        T: TryFrom<u64> + TryFrom<i64> + TryFrom<u16>,
    {
        type Value = Option<T>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str(self.expected)
        }

        fn visit_none<E>(self) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(None)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(None)
        }

        fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            T::try_from(v)
                .map(Some)
                .map_err(|_| E::custom(format!("{}の範囲外です: {}", self.out_of_range_label, v)))
        }

        fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            T::try_from(v)
                .map(Some)
                .map_err(|_| E::custom(format!("{}の範囲外です: {}", self.out_of_range_label, v)))
        }

        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            let parsed = parse_u16_hex_or_dec(v).map_err(|err| E::custom(err.to_string()))?;
            T::try_from(parsed)
                .map(Some)
                .map_err(|_| E::custom(format!("{}の範囲外です: {}", self.out_of_range_label, v)))
        }
    }

    deserializer.deserialize_any(OptUintVisitor {
        expected,
        out_of_range_label,
        marker: std::marker::PhantomData,
    })
}

// 文字列と数値の両方でu16を受け付けるデシリアライザ
fn deserialize_opt_u16_flexible<'de, D>(deserializer: D) -> Result<Option<u16>, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_opt_uint_flexible(deserializer, "16進文字列または0から65535の整数値", "u16")
}

// 文字列と数値の両方で必須のu16を受け付けるデシリアライザ
fn deserialize_u16_flexible<'de, D>(deserializer: D) -> Result<u16, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_opt_u16_flexible(deserializer)?
        .ok_or_else(|| de::Error::custom("service_id は必須のu16値です"))
}

// 文字列と数値の両方でu8を受け付けるデシリアライザ
fn deserialize_opt_u8_flexible<'de, D>(deserializer: D) -> Result<Option<u8>, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_opt_uint_flexible(deserializer, "16進文字列または0から255の整数値", "u8")
}

// JSON内のサービス別鍵設定エントリ
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawServiceJson {
    #[serde(deserialize_with = "deserialize_u16_flexible")]
    service_id: u16,
    #[serde(default, deserialize_with = "deserialize_opt_u8_flexible")]
    broadcaster_id: Option<u8>,
    entitled: bool,
}

// services キーが存在する場合に null を拒否して配列のみ受け付けるデシリアライザ
fn deserialize_services_present<'de, D>(
    deserializer: D,
) -> Result<Option<Vec<RawServiceJson>>, D::Error>
where
    D: Deserializer<'de>,
{
    Vec::<RawServiceJson>::deserialize(deserializer).map(Some)
}

// JSON鍵設定ファイルのデシリアライズ構造体
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawKeysJson {
    #[serde(default)]
    master_key_hex: Option<String>,
    #[serde(default)]
    cas_module_id_hex: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_u16_flexible")]
    ca_system_id: Option<u16>,
    #[serde(default, deserialize_with = "deserialize_opt_u8_flexible")]
    protocol_number: Option<u8>,
    #[serde(default, deserialize_with = "deserialize_opt_u8_flexible")]
    broadcaster_id: Option<u8>,
    #[serde(default, deserialize_with = "deserialize_opt_u16_flexible")]
    ecm_pid: Option<u16>,
    #[serde(default, deserialize_with = "deserialize_opt_u16_flexible")]
    emm_pid: Option<u16>,
    #[serde(default)]
    key_interval_secs: Option<f64>,
    #[serde(default)]
    work_key_interval_secs: Option<f64>,
    #[serde(default)]
    ecm_interval_ms: Option<u64>,
    #[serde(default)]
    emm_interval_ms: Option<u64>,
    #[serde(default)]
    cipher: Option<ScrambleCipher>,
    #[serde(default, deserialize_with = "deserialize_services_present")]
    services: Option<Vec<RawServiceJson>>,
}

impl Drop for RawKeysJson {
    fn drop(&mut self) {
        if let Some(ref mut hex) = self.master_key_hex {
            hex.zeroize();
        }
    }
}

/// 解決済みサービス別の事業者IDと視聴可否設定
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceConfig {
    /// サービスID
    pub service_id: u16,
    /// 事業者ID
    pub broadcaster_id: u8,
    /// 視聴許可フラグ
    pub entitled: bool,
}

/// CLI等によるサービス別の事業者IDと視聴可否上書き指定
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceOverride {
    /// サービスID
    pub service_id: u16,
    /// 上書きする事業者ID
    pub broadcaster_id: Option<u8>,
    /// 視聴許可フラグ
    pub entitled: bool,
}

// 16進表記または10進表記の文字列をu8へ解析する
fn parse_u8_hex_or_dec(s: &str) -> Result<u8, CryptoError> {
    let val = parse_u16_hex_or_dec(s)?;
    u8::try_from(val).map_err(|_| CryptoError::InvalidInteger(s.trim().to_string()))
}

/// サービス指定文字列からサービスIDと任意事業者IDと視聴可否を解析する
pub fn parse_service_spec(s: &str) -> Result<ServiceOverride, CryptoError> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(CryptoError::InvalidInteger(trimmed.to_string()));
    }
    let parts: Vec<&str> = trimmed.split(':').collect();
    match parts.as_slice() {
        [sid] => Ok(ServiceOverride {
            service_id: parse_u16_hex_or_dec(sid)?,
            broadcaster_id: None,
            entitled: true,
        }),
        [sid, bid] => {
            if bid.trim().is_empty() {
                return Err(CryptoError::InvalidInteger(trimmed.to_string()));
            }
            Ok(ServiceOverride {
                service_id: parse_u16_hex_or_dec(sid)?,
                broadcaster_id: Some(parse_u8_hex_or_dec(bid)?),
                entitled: true,
            })
        }
        [sid, bid, policy] => {
            let service_id = parse_u16_hex_or_dec(sid)?;
            let broadcaster_id = if bid.trim().is_empty() {
                None
            } else {
                Some(parse_u8_hex_or_dec(bid)?)
            };
            let entitled = match policy.trim().to_ascii_lowercase().as_str() {
                "allow" => true,
                "deny" => false,
                _ => return Err(CryptoError::InvalidInteger(trimmed.to_string())),
            };
            Ok(ServiceOverride {
                service_id,
                broadcaster_id,
                entitled,
            })
        }
        _ => Err(CryptoError::InvalidInteger(trimmed.to_string())),
    }
}

/// CLI引数などによる鍵設定の上書き指定
#[derive(Clone, Default)]
pub struct KeysOverrides {
    /// 外部鍵設定JSONファイルのパス
    pub keys_path: Option<PathBuf>,
    /// 128ビットマスタ鍵の16進文字列
    pub master_key_hex: Option<String>,
    /// CASモジュールIDの16進文字列
    pub cas_module_id_hex: Option<String>,
    /// CAシステムID
    pub ca_system_id: Option<u16>,
    /// 独自vCASエミュレーション用プロトコル番号
    pub protocol_number: Option<u8>,
    /// 既定の事業者ID
    pub broadcaster_id: Option<u8>,
    /// ECM用MMTPパケットID
    pub ecm_pid: Option<u16>,
    /// EMM用MMTPパケットID
    pub emm_pid: Option<u16>,
    /// スクランブル鍵Ksの更新間隔秒数
    pub key_interval_secs: Option<f64>,
    /// ワーク鍵Kwの更新間隔秒数
    pub work_key_interval_secs: Option<f64>,
    /// ECM再送間隔ミリ秒
    pub ecm_interval_ms: Option<u64>,
    /// EMM再送間隔ミリ秒
    pub emm_interval_ms: Option<u64>,
    /// スクランブル暗号方式
    pub cipher: Option<ScrambleCipher>,
    /// 埋め込みデフォルト鍵へのフォールバック禁止フラグ
    pub strict_key: bool,
    /// サービス別の上書き設定一覧
    pub services: Vec<ServiceOverride>,
}

impl Drop for KeysOverrides {
    fn drop(&mut self) {
        if let Some(ref mut hex) = self.master_key_hex {
            hex.zeroize();
        }
    }
}

impl fmt::Debug for KeysOverrides {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeysOverrides")
            .field("keys_path", &self.keys_path)
            .field(
                "master_key_hex",
                &self.master_key_hex.as_ref().map(|_| "<redacted>"),
            )
            .field("cas_module_id_hex", &self.cas_module_id_hex)
            .field("ca_system_id", &self.ca_system_id)
            .field("protocol_number", &self.protocol_number)
            .field("broadcaster_id", &self.broadcaster_id)
            .field("ecm_pid", &self.ecm_pid)
            .field("emm_pid", &self.emm_pid)
            .field("key_interval_secs", &self.key_interval_secs)
            .field("work_key_interval_secs", &self.work_key_interval_secs)
            .field("ecm_interval_ms", &self.ecm_interval_ms)
            .field("emm_interval_ms", &self.emm_interval_ms)
            .field("cipher", &self.cipher)
            .field("strict_key", &self.strict_key)
            .field("services", &self.services)
            .finish()
    }
}

/// 優先順位解決と検証を経た最終鍵設定
#[derive(Clone)]
pub struct ResolvedKeysConfig {
    /// 解決済み128ビットマスタ鍵
    pub master_key: SecretKey128,
    /// 6バイトCASモジュールID
    pub cas_module_id: [u8; 6],
    /// CAシステムID
    pub ca_system_id: u16,
    /// 独自vCASエミュレーション用プロトコル番号
    pub protocol_number: u8,
    /// 既定の事業者ID
    pub broadcaster_id: u8,
    /// ECM用MMTPパケットID
    pub ecm_pid: u16,
    /// EMM用MMTPパケットID
    pub emm_pid: u16,
    /// スクランブル鍵Ksの更新間隔秒数
    pub key_interval_secs: f64,
    /// ワーク鍵Kwの更新間隔秒数
    pub work_key_interval_secs: f64,
    /// ECM再送間隔ミリ秒
    pub ecm_interval_ms: u64,
    /// EMM再送間隔ミリ秒
    pub emm_interval_ms: u64,
    /// スクランブル暗号方式
    pub cipher: ScrambleCipher,
    /// 埋め込みデフォルト鍵が使用されたかを示すフラグ
    pub used_embedded_default: bool,
    /// 解決済みサービス設定一覧
    pub services: Vec<ServiceConfig>,
}

impl ResolvedKeysConfig {
    /// 視聴許可済みの先頭サービスIDを返す
    pub fn default_entitled_service_id(&self) -> Option<u16> {
        self.services
            .iter()
            .find(|service| service.entitled)
            .map(|service| service.service_id)
    }

    /// 指定サービスに対応する事業者IDを返す
    pub fn broadcaster_id_for_service(&self, service_id: u16) -> u8 {
        self.services
            .iter()
            .find(|service| service.service_id == service_id)
            .map(|service| service.broadcaster_id)
            .unwrap_or(self.broadcaster_id)
    }
}

impl fmt::Debug for ResolvedKeysConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedKeysConfig")
            .field("master_key", &"<redacted>")
            .field("cas_module_id", &self.cas_module_id)
            .field("ca_system_id", &self.ca_system_id)
            .field("protocol_number", &self.protocol_number)
            .field("broadcaster_id", &self.broadcaster_id)
            .field("ecm_pid", &self.ecm_pid)
            .field("emm_pid", &self.emm_pid)
            .field("key_interval_secs", &self.key_interval_secs)
            .field("work_key_interval_secs", &self.work_key_interval_secs)
            .field("ecm_interval_ms", &self.ecm_interval_ms)
            .field("emm_interval_ms", &self.emm_interval_ms)
            .field("cipher", &self.cipher)
            .field("used_embedded_default", &self.used_embedded_default)
            .field("services", &self.services)
            .finish()
    }
}

/// 鍵設定読み込みおよび検証時のエラー種別
#[derive(Debug)]
pub enum KeysConfigError {
    /// 鍵設定ファイルの入出力エラー
    Io {
        /// 対象ファイルパス
        path: PathBuf,
        /// 元となったI/Oエラー
        source: std::io::Error,
    },
    /// JSON構文またはフィールド定義の解析エラー
    JsonParse(String),
    /// 必須フィールド欠落エラー
    MissingField(&'static str),
    /// マスタ鍵形式不正エラー
    InvalidMasterKey(CryptoError),
    /// CASモジュールID形式不正エラー
    InvalidCasModuleId(CryptoError),
    /// 環境変数の文字エンコーディング不正エラー
    InvalidEnvEncoding(&'static str),
    /// 予約済みPID指定エラー
    ReservedPid(u16),
    /// ECMとEMMのPID重複エラー
    DuplicateEcmEmmPid(u16),
    /// Ks更新間隔の範囲外エラー
    InvalidKeyInterval(f64),
    /// Kw更新間隔の範囲外エラー
    InvalidWorkKeyInterval(f64),
    /// ECM再送間隔の範囲外エラー
    InvalidEcmInterval(u64),
    /// EMM再送間隔の範囲外エラー
    InvalidEmmInterval(u64),
    /// strict-key指定時のデフォルト鍵使用エラー
    StrictKeyRequired,
}

impl fmt::Display for KeysConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => {
                write!(
                    f,
                    "鍵設定ファイルを読み込めません: {}: {}",
                    path.display(),
                    source
                )
            }
            Self::JsonParse(msg) => write!(f, "鍵設定JSONの解析に失敗しました: {}", msg),
            Self::MissingField(name) => {
                write!(f, "必須の鍵設定フィールドが不足しています: {}", name)
            }
            Self::InvalidMasterKey(err) => write!(f, "マスタ鍵の形式が不正です: {}", err),
            Self::InvalidCasModuleId(err) => write!(f, "CASモジュールIDの形式が不正です: {}", err),
            Self::InvalidEnvEncoding(name) => {
                write!(f, "環境変数の文字エンコーディングが不正です: {}", name)
            }
            Self::ReservedPid(pid) => {
                write!(
                    f,
                    "間接指定の許可範囲 0x0100..=0x7FFF 外のPIDは指定できません: 0x{:04X}",
                    pid
                )
            }
            Self::DuplicateEcmEmmPid(pid) => {
                write!(f, "ECMとEMMに同一のPIDは指定できません: 0x{:04X}", pid)
            }
            Self::InvalidKeyInterval(val) => {
                write!(
                    f,
                    "Ks更新間隔は2.0秒以上の有限値である必要があります: {}",
                    val
                )
            }
            Self::InvalidWorkKeyInterval(val) => {
                write!(
                    f,
                    "Kw更新間隔は0.0以上の有限値である必要があります: {}",
                    val
                )
            }
            Self::InvalidEcmInterval(val) => {
                write!(
                    f,
                    "ECM再送間隔は0または100ミリ秒以上である必要があります: {}",
                    val
                )
            }
            Self::InvalidEmmInterval(val) => {
                write!(
                    f,
                    "EMM再送間隔は0または1000ミリ秒以上である必要があります: {}",
                    val
                )
            }
            Self::StrictKeyRequired => {
                write!(
                    f,
                    "strict-key有効時は埋め込みデフォルト鍵を使用できません: 外部JSONまたは環境変数またはCLIで鍵を指定してください"
                )
            }
        }
    }
}

impl std::error::Error for KeysConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::InvalidMasterKey(err) | Self::InvalidCasModuleId(err) => Some(err),
            _ => None,
        }
    }
}

/// 間接指定 PID が許可範囲 0x0100..=0x7FFF 内であることを検証する
pub fn validate_indirect_pid(pid: u16, label: &str) -> Result<(), String> {
    if !(0x0100..=0x7FFF).contains(&pid) {
        return Err(format!(
            "{label} PID 0x{pid:04X} は間接指定の許可範囲 0x0100..=0x7FFF の外です"
        ));
    }
    Ok(())
}

/// ECM 再送間隔が 0 または 100 ミリ秒以上であることを検証する
pub fn validate_ecm_interval_ms(interval_ms: u64) -> Result<(), String> {
    if (1..=99).contains(&interval_ms) {
        return Err(format!(
            "ECM 再送間隔 {interval_ms}ms は 0 または 100ms 以上である必要があります"
        ));
    }
    Ok(())
}

/// EMM 再送間隔が 0 または 1000 ミリ秒以上であることを検証する
pub fn validate_emm_interval_ms(interval_ms: u64) -> Result<(), String> {
    if (1..=999).contains(&interval_ms) {
        return Err(format!(
            "EMM 再送間隔 {interval_ms}ms は 0 または 1000ms 以上である必要があります"
        ));
    }
    Ok(())
}

// 環境変数のOsStringをUTF-8文字列へ変換し空白のみなら未設定とみなす
fn parse_utf8_env(
    name: &'static str,
    raw: Option<OsString>,
) -> Result<Option<String>, KeysConfigError> {
    match raw {
        None => Ok(None),
        Some(os_val) => {
            let text = os_val
                .into_string()
                .map_err(|_| KeysConfigError::InvalidEnvEncoding(name))?;
            if text.trim().is_empty() {
                Ok(None)
            } else {
                Ok(Some(text))
            }
        }
    }
}

// 環境変数のパス値をOsStringのままPathBufへ変換し空値のみ未設定とみなす
fn parse_path_env(raw: Option<OsString>) -> Option<PathBuf> {
    let os_val = raw?;
    if os_val.is_empty() || os_val.to_str().is_some_and(|s| s.trim().is_empty()) {
        return None;
    }
    Some(PathBuf::from(os_val))
}

/// 実環境の環境変数を用いて鍵設定を解決する
pub fn resolve_keys_config(
    overrides: &KeysOverrides,
) -> Result<ResolvedKeysConfig, KeysConfigError> {
    resolve_keys_config_with_os_env(overrides, |name| std::env::var_os(name))
}

/// 文字列ベースの環境変数取得関数を注入して鍵設定を優先順位解決する
pub fn resolve_keys_config_with_env<F: Fn(&str) -> Option<String>>(
    overrides: &KeysOverrides,
    env_fn: F,
) -> Result<ResolvedKeysConfig, KeysConfigError> {
    resolve_keys_config_with_os_env(overrides, |name| env_fn(name).map(OsString::from))
}

// サービスIDをキーとして設定リストへ上書きまたは追加する
fn upsert_service_config(
    services: &mut Vec<ServiceConfig>,
    service_id: u16,
    broadcaster_id: Option<u8>,
    entitled: bool,
    default_broadcaster_id: u8,
) {
    let resolved = ServiceConfig {
        service_id,
        broadcaster_id: broadcaster_id.unwrap_or(default_broadcaster_id),
        entitled,
    };
    if let Some(existing) = services
        .iter_mut()
        .find(|item| item.service_id == service_id)
    {
        *existing = resolved;
    } else {
        services.push(resolved);
    }
}

// 外部JSONとCLI指定と埋め込みJSONからサービス一覧を厳格ホワイトリスト規則で解決する
fn resolve_services(
    external_services: Option<&Vec<RawServiceJson>>,
    cli_services: &[ServiceOverride],
    embedded_services: Option<&Vec<RawServiceJson>>,
    default_broadcaster_id: u8,
) -> Vec<ServiceConfig> {
    let mut resolved = Vec::new();
    if let Some(ext) = external_services {
        for item in ext {
            upsert_service_config(
                &mut resolved,
                item.service_id,
                item.broadcaster_id,
                item.entitled,
                default_broadcaster_id,
            );
        }
        for ov in cli_services {
            upsert_service_config(
                &mut resolved,
                ov.service_id,
                ov.broadcaster_id,
                ov.entitled,
                default_broadcaster_id,
            );
        }
    } else if !cli_services.is_empty() {
        for ov in cli_services {
            upsert_service_config(
                &mut resolved,
                ov.service_id,
                ov.broadcaster_id,
                ov.entitled,
                default_broadcaster_id,
            );
        }
    } else if let Some(embedded) = embedded_services {
        for item in embedded {
            upsert_service_config(
                &mut resolved,
                item.service_id,
                item.broadcaster_id,
                item.entitled,
                default_broadcaster_id,
            );
        }
    }
    resolved
}

// JSON解析エラーをパスと行番号と列番号付きメッセージへ整形する
fn format_json_parse_error(path: Option<&std::path::Path>, err: &serde_json::Error) -> String {
    match path {
        Some(p) => format!(
            "{} の {} 行目 {} 列目: {}",
            p.display(),
            err.line(),
            err.column(),
            err
        ),
        None => format!(
            "埋め込みデフォルトJSON の {} 行目 {} 列目: {}",
            err.line(),
            err.column(),
            err
        ),
    }
}

/// OsStringベースの環境変数取得関数を注入して鍵設定を優先順位解決する
pub fn resolve_keys_config_with_os_env<F: Fn(&str) -> Option<OsString>>(
    overrides: &KeysOverrides,
    env_fn: F,
) -> Result<ResolvedKeysConfig, KeysConfigError> {
    let mut base: RawKeysJson = serde_json::from_str(EMBEDDED_KEYS_JSON)
        .map_err(|e| KeysConfigError::JsonParse(format_json_parse_error(None, &e)))?;

    let env_keys_file = parse_path_env(env_fn(ENV_KEYS_FILE));
    let mut env_master_key =
        parse_utf8_env(ENV_MASTER_KEY, env_fn(ENV_MASTER_KEY))?.map(Zeroizing::new);
    let env_cas_id = parse_utf8_env(ENV_CAS_ID, env_fn(ENV_CAS_ID))?;

    // 外部JSONファイルはCLI指定と環境変数指定の両方に対応しCLIを優先する
    let external_path = overrides.keys_path.clone().or(env_keys_file);

    let mut external = match external_path {
        Some(path) => {
            let text = Zeroizing::new(std::fs::read_to_string(&path).map_err(|source| {
                KeysConfigError::Io {
                    path: path.clone(),
                    source,
                }
            })?);
            let parsed: RawKeysJson = serde_json::from_str(&text).map_err(|e| {
                KeysConfigError::JsonParse(format_json_parse_error(Some(&path), &e))
            })?;
            Some(parsed)
        }
        None => None,
    };

    let external_has_master_key = external
        .as_ref()
        .and_then(|j| j.master_key_hex.as_ref())
        .is_some();

    let used_embedded_default =
        overrides.master_key_hex.is_none() && env_master_key.is_none() && !external_has_master_key;

    if overrides.strict_key && used_embedded_default {
        return Err(KeysConfigError::StrictKeyRequired);
    }

    let master_key_hex = Zeroizing::new(
        overrides
            .master_key_hex
            .clone()
            .or_else(|| env_master_key.as_mut().map(|s| std::mem::take(&mut **s)))
            .or_else(|| external.as_mut().and_then(|j| j.master_key_hex.take()))
            .or_else(|| base.master_key_hex.take())
            .ok_or(KeysConfigError::MissingField("master_key_hex"))?,
    );

    let cas_module_id_hex = overrides
        .cas_module_id_hex
        .clone()
        .or(env_cas_id)
        .or_else(|| external.as_ref().and_then(|j| j.cas_module_id_hex.clone()))
        .or_else(|| base.cas_module_id_hex.take())
        .ok_or(KeysConfigError::MissingField("cas_module_id_hex"))?;

    let ca_system_id = overrides
        .ca_system_id
        .or_else(|| external.as_ref().and_then(|j| j.ca_system_id))
        .or(base.ca_system_id)
        .ok_or(KeysConfigError::MissingField("ca_system_id"))?;

    let protocol_number = overrides
        .protocol_number
        .or_else(|| external.as_ref().and_then(|j| j.protocol_number))
        .or(base.protocol_number)
        .unwrap_or(PROTOCOL_NUMBER_B61_EMU);

    let broadcaster_id = overrides
        .broadcaster_id
        .or_else(|| external.as_ref().and_then(|j| j.broadcaster_id))
        .or(base.broadcaster_id)
        .ok_or(KeysConfigError::MissingField("broadcaster_id"))?;

    let ecm_pid = overrides
        .ecm_pid
        .or_else(|| external.as_ref().and_then(|j| j.ecm_pid))
        .or(base.ecm_pid)
        .ok_or(KeysConfigError::MissingField("ecm_pid"))?;

    let emm_pid = overrides
        .emm_pid
        .or_else(|| external.as_ref().and_then(|j| j.emm_pid))
        .or(base.emm_pid)
        .ok_or(KeysConfigError::MissingField("emm_pid"))?;

    let key_interval_secs = overrides
        .key_interval_secs
        .or_else(|| external.as_ref().and_then(|j| j.key_interval_secs))
        .or(base.key_interval_secs)
        .ok_or(KeysConfigError::MissingField("key_interval_secs"))?;

    let work_key_interval_secs = overrides
        .work_key_interval_secs
        .or_else(|| external.as_ref().and_then(|j| j.work_key_interval_secs))
        .or(base.work_key_interval_secs)
        .ok_or(KeysConfigError::MissingField("work_key_interval_secs"))?;

    let ecm_interval_ms = overrides
        .ecm_interval_ms
        .or_else(|| external.as_ref().and_then(|j| j.ecm_interval_ms))
        .or(base.ecm_interval_ms)
        .unwrap_or(DEFAULT_ECM_INTERVAL_MS);

    let emm_interval_ms = overrides
        .emm_interval_ms
        .or_else(|| external.as_ref().and_then(|j| j.emm_interval_ms))
        .or(base.emm_interval_ms)
        .unwrap_or(DEFAULT_EMM_INTERVAL_MS);

    let cipher = overrides
        .cipher
        .or_else(|| external.as_ref().and_then(|j| j.cipher))
        .or(base.cipher)
        .unwrap_or_default();

    let master_key =
        SecretKey128::from_hex(&master_key_hex).map_err(KeysConfigError::InvalidMasterKey)?;
    let cas_module_id =
        parse_hex_exact::<6>(&cas_module_id_hex).map_err(KeysConfigError::InvalidCasModuleId)?;

    validate_indirect_pid(ecm_pid, "ECM").map_err(|_| KeysConfigError::ReservedPid(ecm_pid))?;
    validate_indirect_pid(emm_pid, "EMM").map_err(|_| KeysConfigError::ReservedPid(emm_pid))?;
    if ecm_pid == emm_pid {
        return Err(KeysConfigError::DuplicateEcmEmmPid(ecm_pid));
    }
    if !key_interval_secs.is_finite() || key_interval_secs < 2.0 {
        return Err(KeysConfigError::InvalidKeyInterval(key_interval_secs));
    }
    if !work_key_interval_secs.is_finite() || work_key_interval_secs < 0.0 {
        return Err(KeysConfigError::InvalidWorkKeyInterval(
            work_key_interval_secs,
        ));
    }
    validate_ecm_interval_ms(ecm_interval_ms)
        .map_err(|_| KeysConfigError::InvalidEcmInterval(ecm_interval_ms))?;
    validate_emm_interval_ms(emm_interval_ms)
        .map_err(|_| KeysConfigError::InvalidEmmInterval(emm_interval_ms))?;

    let services = resolve_services(
        external.as_ref().and_then(|j| j.services.as_ref()),
        &overrides.services,
        base.services.as_ref(),
        broadcaster_id,
    );

    Ok(ResolvedKeysConfig {
        master_key,
        cas_module_id,
        ca_system_id,
        protocol_number,
        broadcaster_id,
        ecm_pid,
        emm_pid,
        key_interval_secs,
        work_key_interval_secs,
        ecm_interval_ms,
        emm_interval_ms,
        cipher,
        used_embedded_default,
        services,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn write_temp_json(content: &str) -> PathBuf {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "b61_keys_config_test_{}_{}.json",
            std::process::id(),
            seq
        ));
        std::fs::write(&path, content).unwrap();
        path
    }

    #[test]
    fn resolves_embedded_default_and_redacts_debug() {
        let cfg = resolve_keys_config_with_env(&KeysOverrides::default(), |_| None).unwrap();
        assert!(cfg.used_embedded_default);
        assert_eq!(cfg.ca_system_id, 0xFFFE);
        assert_eq!(cfg.protocol_number, 0x01);
        assert_eq!(cfg.broadcaster_id, 1);
        assert_eq!(cfg.ecm_pid, 0x0110);
        assert_eq!(cfg.emm_pid, 0x0111);
        assert_eq!(cfg.cas_module_id, [0x00, 0x01, 0x02, 0x03, 0x04, 0x05]);
        assert!((cfg.key_interval_secs - 5.0).abs() < f64::EPSILON);
        assert!((cfg.work_key_interval_secs - 60.0).abs() < f64::EPSILON);
        assert_eq!(
            cfg.services,
            vec![ServiceConfig {
                service_id: 999,
                broadcaster_id: 1,
                entitled: true,
            }]
        );
        assert_eq!(cfg.default_entitled_service_id(), Some(999));
        assert_eq!(cfg.broadcaster_id_for_service(999), 1);
        assert_eq!(cfg.broadcaster_id_for_service(101), 1);

        let dbg = format!("{:?}", cfg);
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("00112233"));
    }

    fn empty_overrides() -> KeysOverrides {
        KeysOverrides {
            keys_path: None,
            master_key_hex: None,
            cas_module_id_hex: None,
            ca_system_id: None,
            protocol_number: None,
            broadcaster_id: None,
            ecm_pid: None,
            emm_pid: None,
            key_interval_secs: None,
            work_key_interval_secs: None,
            ecm_interval_ms: None,
            emm_interval_ms: None,
            cipher: None,
            strict_key: false,
            services: Vec::new(),
        }
    }

    fn overrides_with_path(path: &std::path::Path) -> KeysOverrides {
        let mut overrides = empty_overrides();
        overrides.keys_path = Some(path.to_path_buf());
        overrides
    }

    #[test]
    fn strict_key_rejects_embedded_default_and_allows_explicit_sources() {
        let mut strict = empty_overrides();
        strict.strict_key = true;
        assert!(matches!(
            resolve_keys_config_with_env(&strict, |_| None),
            Err(KeysConfigError::StrictKeyRequired)
        ));

        let env_map = HashMap::from([(
            ENV_MASTER_KEY.to_string(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        )]);
        let from_env = resolve_keys_config_with_env(&strict, |k| env_map.get(k).cloned()).unwrap();
        assert!(!from_env.used_embedded_default);

        let mut cli = empty_overrides();
        cli.strict_key = true;
        cli.master_key_hex = Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string());
        let from_cli = resolve_keys_config_with_env(&cli, |_| None).unwrap();
        assert!(!from_cli.used_embedded_default);
    }

    #[test]
    fn priority_cli_over_env_over_json_over_embedded() {
        let json_path = write_temp_json(
            r#"{
              "master_key_hex": "11111111111111111111111111111111",
              "cas_module_id_hex": "112233445566",
              "ca_system_id": 10,
              "protocol_number": "0x02",
              "broadcaster_id": 2,
              "ecm_pid": 512,
              "emm_pid": "0x0201",
              "key_interval_secs": 3.0,
              "work_key_interval_secs": 0.0
            }"#,
        );

        let env_map = HashMap::from([
            (
                ENV_MASTER_KEY.to_string(),
                "22222222222222222222222222222222".to_string(),
            ),
            (ENV_CAS_ID.to_string(), "aabbccddeeff".to_string()),
        ]);

        // 外部JSONのみの解決を確認する
        let mut only_json = overrides_with_path(&json_path);
        only_json.strict_key = true;
        let cfg_json = resolve_keys_config_with_env(&only_json, |_| None).unwrap();
        assert!(!cfg_json.used_embedded_default);
        assert_eq!(
            cfg_json.master_key,
            SecretKey128::from_hex("11111111111111111111111111111111").unwrap()
        );
        assert_eq!(cfg_json.cas_module_id, [0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        assert_eq!(cfg_json.ca_system_id, 10);
        assert_eq!(cfg_json.protocol_number, 2);
        assert_eq!(cfg_json.ecm_pid, 512);
        assert_eq!(cfg_json.emm_pid, 0x0201);
        assert_eq!(cfg_json.work_key_interval_secs, 0.0);

        // 環境変数が外部JSONを上書きすることを確認する
        let cfg_env =
            resolve_keys_config_with_env(&only_json, |k| env_map.get(k).cloned()).unwrap();
        assert_eq!(
            cfg_env.master_key,
            SecretKey128::from_hex("22222222222222222222222222222222").unwrap()
        );
        assert_eq!(cfg_env.cas_module_id, [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);

        // CLIが環境変数と外部JSONの両方を上書きすることを確認する
        let mut cli = overrides_with_path(&json_path);
        cli.master_key_hex = Some("33333333333333333333333333333333".to_string());
        cli.cas_module_id_hex = Some("010203040506".to_string());
        cli.protocol_number = Some(0x09);
        cli.ecm_pid = Some(0x0300);
        let cfg_cli = resolve_keys_config_with_env(&cli, |k| env_map.get(k).cloned()).unwrap();
        assert_eq!(
            cfg_cli.master_key,
            SecretKey128::from_hex("33333333333333333333333333333333").unwrap()
        );
        assert_eq!(cfg_cli.cas_module_id, [0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);
        assert_eq!(cfg_cli.protocol_number, 0x09);
        assert_eq!(cfg_cli.ecm_pid, 0x0300);

        let _ = std::fs::remove_file(&json_path);
    }

    #[test]
    fn env_keys_file_is_loaded_when_cli_keys_path_absent() {
        let json_path = write_temp_json(
            r#"{
              "master_key_hex": "44444444444444444444444444444444",
              "cas_module_id_hex": "060504030201",
              "ca_system_id": "0x0007",
              "broadcaster_id": 3,
              "ecm_pid": "0x0150",
              "emm_pid": "0x0151",
              "key_interval_secs": 2.0,
              "work_key_interval_secs": 10.0
            }"#,
        );
        let env_map = HashMap::from([(
            ENV_KEYS_FILE.to_string(),
            json_path.to_string_lossy().to_string(),
        )]);

        let mut strict = empty_overrides();
        strict.strict_key = true;
        let cfg = resolve_keys_config_with_env(&strict, |k| env_map.get(k).cloned()).unwrap();
        assert!(!cfg.used_embedded_default);
        assert_eq!(cfg.ca_system_id, 0x0007);
        assert_eq!(cfg.protocol_number, PROTOCOL_NUMBER_B61_EMU);
        assert_eq!(cfg.ecm_pid, 0x0150);
        assert_eq!(cfg.emm_pid, 0x0151);

        let _ = std::fs::remove_file(&json_path);
    }

    #[test]
    fn protocol_number_accepts_numeric_and_rejects_out_of_range() {
        let json_num = write_temp_json(r#"{ "protocol_number": 7 }"#);
        let cfg_num =
            resolve_keys_config_with_env(&overrides_with_path(&json_num), |_| None).unwrap();
        assert_eq!(cfg_num.protocol_number, 7);
        let _ = std::fs::remove_file(&json_num);

        let json_oob = write_temp_json(r#"{ "protocol_number": 256 }"#);
        let err_oob =
            resolve_keys_config_with_env(&overrides_with_path(&json_oob), |_| None).unwrap_err();
        assert!(matches!(err_oob, KeysConfigError::JsonParse(_)));
        let _ = std::fs::remove_file(&json_oob);
    }

    #[test]
    fn pid_and_interval_validation() {
        for bad_pid in [
            0x0000, 0x0001, 0x0002, 0x0003, 0x003F, 0x00FF, 0x8000, 0x8004, 0x8FFF, 0x9000, 0xFFFE,
            0xFFFF,
        ] {
            let err = validate_indirect_pid(bad_pid, "ECM").unwrap_err();
            assert!(err.contains("ECM"), "ラベルが含まれるべき: {err}");
        }
        for good_pid in [0x0100, 0x0110, 0x7FFF] {
            assert!(validate_indirect_pid(good_pid, "EMM").is_ok());
        }

        let mut dup = empty_overrides();
        dup.ecm_pid = Some(0x0120);
        dup.emm_pid = Some(0x0120);
        assert!(matches!(
            resolve_keys_config_with_env(&dup, |_| None),
            Err(KeysConfigError::DuplicateEcmEmmPid(0x0120))
        ));

        let mut bad_ks_low = empty_overrides();
        bad_ks_low.key_interval_secs = Some(1.99);
        assert!(matches!(
            resolve_keys_config_with_env(&bad_ks_low, |_| None),
            Err(KeysConfigError::InvalidKeyInterval(_))
        ));

        let mut ok_ks = empty_overrides();
        ok_ks.key_interval_secs = Some(2.0);
        assert!(resolve_keys_config_with_env(&ok_ks, |_| None).is_ok());

        let mut nan_ks = empty_overrides();
        nan_ks.key_interval_secs = Some(f64::NAN);
        assert!(matches!(
            resolve_keys_config_with_env(&nan_ks, |_| None),
            Err(KeysConfigError::InvalidKeyInterval(_))
        ));

        let mut neg_kw = empty_overrides();
        neg_kw.work_key_interval_secs = Some(-1.0);
        assert!(matches!(
            resolve_keys_config_with_env(&neg_kw, |_| None),
            Err(KeysConfigError::InvalidWorkKeyInterval(_))
        ));

        assert!(validate_ecm_interval_ms(0).is_ok());
        assert!(validate_ecm_interval_ms(1).is_err());
        assert!(validate_ecm_interval_ms(99).is_err());
        assert!(validate_ecm_interval_ms(100).is_ok());

        assert!(validate_emm_interval_ms(0).is_ok());
        assert!(validate_emm_interval_ms(1).is_err());
        assert!(validate_emm_interval_ms(999).is_err());
        assert!(validate_emm_interval_ms(1000).is_ok());

        let mut bad_ecm_iv = empty_overrides();
        bad_ecm_iv.ecm_interval_ms = Some(50);
        assert!(matches!(
            resolve_keys_config_with_env(&bad_ecm_iv, |_| None),
            Err(KeysConfigError::InvalidEcmInterval(50))
        ));

        let mut bad_emm_iv = empty_overrides();
        bad_emm_iv.emm_interval_ms = Some(500);
        assert!(matches!(
            resolve_keys_config_with_env(&bad_emm_iv, |_| None),
            Err(KeysConfigError::InvalidEmmInterval(500))
        ));

        let json_cipher = write_temp_json(
            r#"{
              "cipher": "camellia",
              "ecm_interval_ms": 150,
              "emm_interval_ms": 0
            }"#,
        );
        let cfg_cipher =
            resolve_keys_config_with_env(&overrides_with_path(&json_cipher), |_| None).unwrap();
        assert_eq!(cfg_cipher.cipher, ScrambleCipher::Camellia128);
        assert_eq!(cfg_cipher.ecm_interval_ms, 150);
        assert_eq!(cfg_cipher.emm_interval_ms, 0);
        let _ = std::fs::remove_file(&json_cipher);
    }

    #[test]
    fn overrides_debug_redacts_master_key() {
        let mut ov = empty_overrides();
        ov.master_key_hex = Some("deadbeefdeadbeefdeadbeefdeadbeef".to_string());
        let dbg = format!("{:?}", ov);
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("deadbeef"));
    }

    #[cfg(windows)]
    fn make_non_utf8_os_string() -> OsString {
        use std::os::windows::ffi::OsStringExt;
        OsString::from_wide(&[0x0041, 0xD800, 0x0042])
    }

    #[cfg(unix)]
    fn make_non_utf8_os_string() -> OsString {
        use std::os::unix::ffi::OsStringExt;
        OsString::from_vec(vec![b'A', 0xFF, b'B'])
    }

    #[test]
    fn non_utf8_env_values_are_not_treated_as_unset() {
        let bad = make_non_utf8_os_string();

        // 非UTF-8のB61_MASTER_KEYは未設定へ丸めずエラーを返す
        let err_mk = resolve_keys_config_with_os_env(&KeysOverrides::default(), |k| {
            (k == ENV_MASTER_KEY).then(|| bad.clone())
        })
        .unwrap_err();
        assert!(matches!(
            err_mk,
            KeysConfigError::InvalidEnvEncoding(ENV_MASTER_KEY)
        ));
        let msg_mk = err_mk.to_string();
        assert!(msg_mk.contains(ENV_MASTER_KEY));
        assert!(!msg_mk.contains("AB"));

        // 非UTF-8のB61_CAS_IDも未設定へ丸めずエラーを返す
        let err_cas = resolve_keys_config_with_os_env(&KeysOverrides::default(), |k| {
            (k == ENV_CAS_ID).then(|| bad.clone())
        })
        .unwrap_err();
        assert!(matches!(
            err_cas,
            KeysConfigError::InvalidEnvEncoding(ENV_CAS_ID)
        ));

        // 非UTF-8のB61_KEYS_FILEはPathBufとして直接読み込みを試みる
        let expected_path = PathBuf::from(&bad);
        let err_file = resolve_keys_config_with_os_env(&KeysOverrides::default(), |k| {
            (k == ENV_KEYS_FILE).then(|| bad.clone())
        })
        .unwrap_err();
        assert!(matches!(
            err_file,
            KeysConfigError::Io { path, .. } if path == expected_path
        ));
    }

    #[test]
    fn parse_service_spec_supports_all_forms_and_rejects_invalid() {
        assert_eq!(
            parse_service_spec("101").unwrap(),
            ServiceOverride {
                service_id: 101,
                broadcaster_id: None,
                entitled: true,
            }
        );
        assert_eq!(
            parse_service_spec("0x03E7").unwrap(),
            ServiceOverride {
                service_id: 999,
                broadcaster_id: None,
                entitled: true,
            }
        );
        assert_eq!(
            parse_service_spec("102:2").unwrap(),
            ServiceOverride {
                service_id: 102,
                broadcaster_id: Some(2),
                entitled: true,
            }
        );
        assert_eq!(
            parse_service_spec("0x0067:0x10:deny").unwrap(),
            ServiceOverride {
                service_id: 103,
                broadcaster_id: Some(16),
                entitled: false,
            }
        );
        assert_eq!(
            parse_service_spec("104::ALLOW").unwrap(),
            ServiceOverride {
                service_id: 104,
                broadcaster_id: None,
                entitled: true,
            }
        );
        assert_eq!(
            parse_service_spec(" 105 : : deny ").unwrap(),
            ServiceOverride {
                service_id: 105,
                broadcaster_id: None,
                entitled: false,
            }
        );

        for invalid in [
            "",
            "101:",
            "101:256",
            "101:0x100:allow",
            "65536",
            "101:1:unknown",
            "101:1:allow:extra",
            ":1:allow",
        ] {
            assert!(
                parse_service_spec(invalid).is_err(),
                "不正指定は失敗すべき: {invalid}"
            );
        }
    }

    #[test]
    fn services_resolution_strict_whitelist_and_override_rules() {
        // 外部JSONに services がある場合は埋め込み 999 を引き継がない
        let json_with_services = write_temp_json(
            r#"{
              "broadcaster_id": 5,
              "services": [
                { "service_id": 101, "entitled": true },
                { "service_id": "0x0066", "broadcaster_id": 2, "entitled": false }
              ]
            }"#,
        );
        let cfg_ext =
            resolve_keys_config_with_env(&overrides_with_path(&json_with_services), |_| None)
                .unwrap();
        assert_eq!(
            cfg_ext.services,
            vec![
                ServiceConfig {
                    service_id: 101,
                    broadcaster_id: 5,
                    entitled: true,
                },
                ServiceConfig {
                    service_id: 102,
                    broadcaster_id: 2,
                    entitled: false,
                },
            ]
        );
        assert_eq!(cfg_ext.default_entitled_service_id(), Some(101));
        assert_eq!(cfg_ext.broadcaster_id_for_service(101), 5);
        assert_eq!(cfg_ext.broadcaster_id_for_service(102), 2);
        assert_eq!(cfg_ext.broadcaster_id_for_service(999), 5);

        // 外部JSONとCLI併用時は同一 SID を上書きし新規 SID を追加する
        let mut ext_cli_ov = overrides_with_path(&json_with_services);
        ext_cli_ov.broadcaster_id = Some(7);
        ext_cli_ov.services = vec![
            ServiceOverride {
                service_id: 102,
                broadcaster_id: Some(9),
                entitled: true,
            },
            ServiceOverride {
                service_id: 103,
                broadcaster_id: None,
                entitled: false,
            },
        ];
        let cfg_ext_cli = resolve_keys_config_with_env(&ext_cli_ov, |_| None).unwrap();
        assert_eq!(
            cfg_ext_cli.services,
            vec![
                ServiceConfig {
                    service_id: 101,
                    broadcaster_id: 7,
                    entitled: true,
                },
                ServiceConfig {
                    service_id: 102,
                    broadcaster_id: 9,
                    entitled: true,
                },
                ServiceConfig {
                    service_id: 103,
                    broadcaster_id: 7,
                    entitled: false,
                },
            ]
        );
        let _ = std::fs::remove_file(&json_with_services);

        // 外部JSONで空配列を指定した場合は空のまま保持する
        let json_empty_services = write_temp_json(r#"{ "services": [] }"#);
        let cfg_empty =
            resolve_keys_config_with_env(&overrides_with_path(&json_empty_services), |_| None)
                .unwrap();
        assert!(cfg_empty.services.is_empty());
        assert_eq!(cfg_empty.default_entitled_service_id(), None);
        let _ = std::fs::remove_file(&json_empty_services);

        // 外部JSONに services がなく CLI 指定のみの場合は埋め込み 999 を引き継がない
        let json_no_services = write_temp_json(r#"{ "broadcaster_id": 4 }"#);
        let mut cli_only_ov = overrides_with_path(&json_no_services);
        cli_only_ov.services = vec![
            ServiceOverride {
                service_id: 201,
                broadcaster_id: None,
                entitled: false,
            },
            ServiceOverride {
                service_id: 202,
                broadcaster_id: Some(8),
                entitled: true,
            },
        ];
        let cfg_cli_only = resolve_keys_config_with_env(&cli_only_ov, |_| None).unwrap();
        assert_eq!(
            cfg_cli_only.services,
            vec![
                ServiceConfig {
                    service_id: 201,
                    broadcaster_id: 4,
                    entitled: false,
                },
                ServiceConfig {
                    service_id: 202,
                    broadcaster_id: 8,
                    entitled: true,
                },
            ]
        );
        assert_eq!(cfg_cli_only.default_entitled_service_id(), Some(202));
        let _ = std::fs::remove_file(&json_no_services);

        // 外部JSONとCLIのどちらにも未指定の場合は埋め込み 999 を採用する
        let mut fallback_ov = empty_overrides();
        fallback_ov.broadcaster_id = Some(3);
        let cfg_fallback = resolve_keys_config_with_env(&fallback_ov, |_| None).unwrap();
        assert_eq!(
            cfg_fallback.services,
            vec![ServiceConfig {
                service_id: 999,
                broadcaster_id: 3,
                entitled: true,
            }]
        );

        // JSON で services が null の場合や entitled 省略時はエラーで拒否する
        let json_null_services = write_temp_json(r#"{ "services": null }"#);
        let err_null =
            resolve_keys_config_with_env(&overrides_with_path(&json_null_services), |_| None)
                .unwrap_err();
        assert!(matches!(err_null, KeysConfigError::JsonParse(_)));
        let _ = std::fs::remove_file(&json_null_services);

        let json_missing_entitled = write_temp_json(r#"{ "services": [{ "service_id": 101 }] }"#);
        let err_missing_entitled =
            resolve_keys_config_with_env(&overrides_with_path(&json_missing_entitled), |_| None)
                .unwrap_err();
        assert!(matches!(
            err_missing_entitled,
            KeysConfigError::JsonParse(_)
        ));
        let _ = std::fs::remove_file(&json_missing_entitled);
    }

    #[test]
    fn rejects_unknown_fields_with_line_column_and_field_name() {
        let top_level_json =
            write_temp_json("{\n  \"broadcaster_id\": 1,\n  \"unknown_top_field\": 42\n}");
        let err_top = resolve_keys_config_with_env(&overrides_with_path(&top_level_json), |_| None)
            .unwrap_err();
        let _ = std::fs::remove_file(&top_level_json);
        match &err_top {
            KeysConfigError::JsonParse(msg) => {
                assert!(msg.contains("3 行目"), "行番号が含まれるべき: {msg}");
                assert!(
                    msg.contains("unknown_top_field"),
                    "未知フィールド名が含まれるべき: {msg}"
                );
                assert!(
                    msg.contains(&top_level_json.to_string_lossy().into_owned()),
                    "ファイルパスが含まれるべき: {msg}"
                );
            }
            other => panic!("JsonParseエラーが期待される: {other:?}"),
        }

        let service_json = write_temp_json(
            "{\n  \"services\": [\n    {\n      \"service_id\": 101,\n      \"unknown_svc_field\": true,\n      \"entitled\": true\n    }\n  ]\n}",
        );
        let err_svc = resolve_keys_config_with_env(&overrides_with_path(&service_json), |_| None)
            .unwrap_err();
        let _ = std::fs::remove_file(&service_json);
        match &err_svc {
            KeysConfigError::JsonParse(msg) => {
                assert!(msg.contains("5 行目"), "行番号が含まれるべき: {msg}");
                assert!(
                    msg.contains("unknown_svc_field"),
                    "未知フィールド名が含まれるべき: {msg}"
                );
                assert!(
                    msg.contains(&service_json.to_string_lossy().into_owned()),
                    "ファイルパスが含まれるべき: {msg}"
                );
            }
            other => panic!("JsonParseエラーが期待される: {other:?}"),
        }

        let embedded_err = serde_json::from_str::<RawKeysJson>("{\n  \"extra_embedded\": 1\n}")
            .err()
            .unwrap();
        let embedded_msg = format_json_parse_error(None, &embedded_err);
        assert!(
            embedded_msg.contains("2 行目"),
            "行番号が含まれるべき: {embedded_msg}"
        );
        assert!(
            embedded_msg.contains("extra_embedded"),
            "未知フィールド名が含まれるべき: {embedded_msg}"
        );
    }
}
