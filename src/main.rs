use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::Duration;

use clap::{ArgAction, Args, Parser, Subcommand, ValueEnum};

use arib_b61_tools::cas::VcasState;
use arib_b61_tools::crypto::{parse_u16_hex_or_dec, CryptoError, ScrambleCipher};
use arib_b61_tools::key_manager::ClockMode;
use arib_b61_tools::keys_config::{
    parse_service_spec, resolve_keys_config, resolve_keys_config_with_os_env,
    validate_ecm_interval_ms, validate_emm_interval_ms, validate_indirect_pid, KeysConfigError,
    KeysOverrides, ResolvedKeysConfig, ServiceOverride,
};
use arib_b61_tools::pipeline::{
    DecoderConfig, DecoderPipeline, DecoderStats, EncoderConfig, EncoderPipeline, EncoderStats,
    PipelineError, DEFAULT_MALFORMED_PACKET_TIMEOUT,
};
use arib_b61_tools::vcas_proto::DEFAULT_VCAS_ADDR;
use arib_b61_tools::vcas_server::{VcasServerHandle, VcasServerRole};

// スタンドアロン vCAS サーバ待機ループのポーリング間隔
const SERVER_WAIT_POLL_INTERVAL: Duration = Duration::from_millis(20);

// 埋め込みデフォルト鍵使用時の警告メッセージ
const EMBEDDED_DEFAULT_KEY_WARNING: &str = "警告: 検証用デフォルトの config/keys.json を使用しています。実運用時は --keys 等で鍵を変更してください";

// decode で --vcas-server 未指定時に鍵オプションが渡された場合のエラーメッセージ
const DECODE_KEY_WITHOUT_SERVER_ERR: &str = "decode 本体は鍵を直接保持しません。デコーダ側で vCAS サーバを建てる場合は --vcas-server を併用してください";

// encode で --external-cas 指定時に鍵オプションが渡された場合のエラーメッセージ
const ENCODE_KEY_WITH_EXTERNAL_CAS_ERR: &str = "external-cas 指定時は encode 本体に鍵オプションを指定できません。鍵設定は外部 CAS サーバ側で行ってください";

// encode で --no-vcas と --vcas が同時指定された場合のエラーメッセージ
const ENCODE_NO_VCAS_WITH_VCAS_ERR: &str = "--no-vcas と --vcas は同時に指定できません";

// encode で --external-cas と --vcas が同時指定された場合のエラーメッセージ
const ENCODE_EXTERNAL_CAS_WITH_VCAS_ERR: &str = "--external-cas と --vcas は同時に指定できません";

// encode で --set-free-ca-mode と --no-rewrite-tables が同時指定された場合のエラーメッセージ
const ENCODE_FREE_CA_WITH_NO_REWRITE_ERR: &str =
    "--set-free-ca-mode と --no-rewrite-tables は同時に指定できません";

// 独立 vCAS サーバで --decode-only と --vcas-encode が同時指定された場合のエラーメッセージ
const STANDALONE_ROLE_CONFLICT_ERR: &str = "--decode-only と --vcas-encode は同時に指定できません";

// --vcas-server 未指定時にロール分離オプションが指定された場合のエラーメッセージ
const STANDALONE_ROLE_WITHOUT_SERVER_ERR: &str =
    "--decode-only と --vcas-encode は --vcas-server 併用時のみ指定できます";

// サブコマンドの前にトップレベルオプションが指定された場合のエラーメッセージ
const TOP_LEVEL_OPTS_BEFORE_SUBCMD_ERR: &str =
    "サブコマンド利用時はトップレベルオプション --vcas-server, --vcas, --vcas-encode, --decode-only, 鍵オプションをサブコマンドの前に指定できません";

// 入力と出力が同一ファイルを指す場合のエラーメッセージ
const SAME_INPUT_OUTPUT_ERR: &str = "入力ファイルと出力ファイルに同一のファイルは指定できません";

// 10 進または 16 進表記の文字列を u8 へ解析する
fn parse_u8_hex_or_dec(s: &str) -> Result<u8, CryptoError> {
    let value = parse_u16_hex_or_dec(s)?;
    u8::try_from(value).map_err(|_| CryptoError::InvalidInteger(s.trim().to_string()))
}

// 暗号方式 CLI 文字列を ScrambleCipher へ解析する
fn parse_cipher_arg(s: &str) -> Result<ScrambleCipher, String> {
    ScrambleCipher::from_cli_str(s)
        .ok_or_else(|| format!("未対応の暗号方式です: {s}。aes または camellia を指定してください"))
}

// 鍵設定解決に共通する CLI 引数群
#[derive(Args, Clone, Default)]
struct CommonKeyArgs {
    #[arg(long = "keys", value_name = "PATH", help = "鍵設定 JSON ファイルパス")]
    keys: Option<PathBuf>,

    #[arg(
        long = "master-key",
        value_name = "HEX",
        help = "128 ビットマスタ鍵の 16 進文字列"
    )]
    master_key: Option<String>,

    #[arg(
        long = "cas-id",
        value_name = "HEX",
        help = "6 バイト CAS モジュール ID の 16 進文字列"
    )]
    cas_id: Option<String>,

    #[arg(
        long = "ca-system-id",
        value_name = "U16",
        value_parser = parse_u16_hex_or_dec,
        help = "CA システム ID の 10 進または 16 進値"
    )]
    ca_system_id: Option<u16>,

    #[arg(
        long = "protocol-number",
        value_name = "U8",
        value_parser = parse_u8_hex_or_dec,
        help = "独自 vCAS エミュレーション用プロトコル番号の 10 進または 16 進値"
    )]
    protocol_number: Option<u8>,

    #[arg(
        long = "broadcaster-id",
        value_name = "U8",
        value_parser = parse_u8_hex_or_dec,
        help = "事業者 ID の 10 進または 16 進値"
    )]
    broadcaster_id: Option<u8>,

    #[arg(
        long = "work-key-interval",
        value_name = "SECS",
        help = "ワーク鍵 Kw の更新間隔 秒 0 で固定"
    )]
    work_key_interval: Option<f64>,

    #[arg(
        long = "service",
        value_name = "SID[:BROADCASTER_ID[:allow|deny]]",
        value_parser = parse_service_spec,
        action = ArgAction::Append,
        help = "サービスポリシー指定 SID:事業者ID:allow|deny 複数指定可"
    )]
    services: Vec<ServiceOverride>,

    #[arg(
        long = "strict-key",
        help = "埋め込みデフォルト鍵へのフォールバックを禁止する"
    )]
    strict_key: bool,
}

impl fmt::Debug for CommonKeyArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommonKeyArgs")
            .field("keys", &self.keys)
            .field(
                "master_key",
                &self.master_key.as_ref().map(|_| "<redacted>"),
            )
            .field("cas_id", &self.cas_id)
            .field("ca_system_id", &self.ca_system_id)
            .field("protocol_number", &self.protocol_number)
            .field("broadcaster_id", &self.broadcaster_id)
            .field("work_key_interval", &self.work_key_interval)
            .field("services", &self.services)
            .field("strict_key", &self.strict_key)
            .finish()
    }
}

impl CommonKeyArgs {
    // いずれかの鍵関連オプションが指定されているか判定する
    fn any_specified(&self) -> bool {
        self.keys.is_some()
            || self.master_key.is_some()
            || self.cas_id.is_some()
            || self.ca_system_id.is_some()
            || self.protocol_number.is_some()
            || self.broadcaster_id.is_some()
            || self.work_key_interval.is_some()
            || !self.services.is_empty()
            || self.strict_key
    }

    // 鍵設定上書き構造体へ変換する
    fn to_overrides(&self) -> KeysOverrides {
        KeysOverrides {
            keys_path: self.keys.clone(),
            master_key_hex: self.master_key.clone(),
            cas_module_id_hex: self.cas_id.clone(),
            ca_system_id: self.ca_system_id,
            protocol_number: self.protocol_number,
            broadcaster_id: self.broadcaster_id,
            ecm_pid: None,
            emm_pid: None,
            key_interval_secs: None,
            work_key_interval_secs: self.work_key_interval,
            ecm_interval_ms: None,
            emm_interval_ms: None,
            cipher: None,
            strict_key: self.strict_key,
            services: self.services.clone(),
        }
    }
}

// ストリーム時刻の計測モード指定
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ClockArg {
    Media,
    Wall,
}

impl From<ClockArg> for ClockMode {
    fn from(value: ClockArg) -> Self {
        match value {
            ClockArg::Media => ClockMode::Media,
            ClockArg::Wall => ClockMode::Wall,
        }
    }
}

// b61tool のトップレベル CLI 引数
#[derive(Parser, Debug)]
#[command(
    name = "b61tool",
    version,
    about = "ARIB STD-B61 MMT/TLV スクランブル暗号化・復号ツール AES-128-CTR / Camellia-128-CTR および vCAS エミュレータ"
)]
struct Cli {
    #[arg(long = "vcas-server", help = "独立 vCAS TCP サーバを常駐起動する")]
    vcas_server: bool,

    #[arg(
        long = "vcas",
        value_name = "ADDR:PORT",
        help = "独立 vCAS サーバの待ち受けアドレス 既定 127.0.0.1:19061"
    )]
    vcas: Option<String>,

    #[arg(
        long = "decode-only",
        help = "独立 vCAS サーバで復号側コマンドのみ許可し GEN_EMM と GEN_ECM を拒否する"
    )]
    decode_only: bool,

    #[arg(
        long = "vcas-encode",
        value_name = "ADDR:PORT",
        help = "独立 vCAS サーバで暗号化側 GEN コマンド専用に待ち受ける別アドレス"
    )]
    vcas_encode: Option<String>,

    #[command(flatten)]
    key_args: CommonKeyArgs,

    #[command(subcommand)]
    command: Option<Commands>,
}

// b61tool のサブコマンド一覧
#[derive(Subcommand, Debug)]
enum Commands {
    #[command(about = "MMT/TLV ストリームを ARIB STD-B61 方式で暗号化する")]
    Encode(EncodeArgs),
    #[command(about = "暗号化済み MMT/TLV ストリームを vCAS RPC 経由で復号する")]
    Decode(DecodeArgs),
}

// encode サブコマンドの引数
#[derive(Args, Debug)]
struct EncodeArgs {
    #[arg(
        long = "input",
        value_name = "PATH",
        default_value = "-",
        help = "入力 MMT/TLV ファイルパス または - で標準入力"
    )]
    input: String,

    #[arg(
        long = "output",
        value_name = "PATH",
        default_value = "-",
        help = "出力 MMT/TLV ファイルパス または - で標準出力"
    )]
    output: String,

    #[arg(
        long = "pid",
        value_name = "PID",
        value_parser = parse_u16_hex_or_dec,
        action = ArgAction::Append,
        help = "暗号化対象の MMTP パケット ID 複数指定可 省略時は MPT から自動抽出"
    )]
    pids: Vec<u16>,

    #[command(flatten)]
    key_args: CommonKeyArgs,

    #[arg(
        long = "ecm-pid",
        value_name = "U16",
        value_parser = parse_u16_hex_or_dec,
        help = "ECM 用 MMTP パケット ID の 10 進または 16 進値"
    )]
    ecm_pid: Option<u16>,

    #[arg(
        long = "emm-pid",
        value_name = "U16",
        value_parser = parse_u16_hex_or_dec,
        help = "EMM 用 MMTP パケット ID の 10 進または 16 進値"
    )]
    emm_pid: Option<u16>,

    #[arg(
        long = "service-id",
        value_name = "U16",
        value_parser = parse_u16_hex_or_dec,
        help = "送信対象サービス ID の 10 進または 16 進値 省略時は自動抽出"
    )]
    service_id: Option<u16>,

    #[arg(
        long = "key-interval",
        value_name = "SECS",
        help = "スクランブル鍵 Ks の更新間隔 秒"
    )]
    key_interval: Option<f64>,

    #[arg(
        long = "vcas",
        value_name = "ADDR:PORT",
        help = "内蔵 vCAS サーバの待ち受けアドレス 既定 127.0.0.1:19061"
    )]
    vcas: Option<String>,

    #[arg(long = "no-vcas", help = "内蔵 vCAS サーバを起動しない")]
    no_vcas: bool,

    #[arg(
        long = "cipher",
        value_name = "aes|camellia",
        value_parser = parse_cipher_arg,
        help = "スクランブル暗号方式 既定 aes"
    )]
    cipher: Option<ScrambleCipher>,

    #[arg(
        long = "explicit-iv",
        help = "iv_flag=1 で明示 16 バイト IV を付与する 暗黙 IV 前提の実装では処理不可"
    )]
    explicit_iv: bool,

    #[arg(
        long = "set-free-ca-mode",
        help = "MH-SDT と MH-EIT の free_CA_mode を 1 に書き換える"
    )]
    set_free_ca_mode: bool,

    #[arg(
        long = "clock",
        value_enum,
        default_value_t = ClockArg::Media,
        help = "鍵ローテーションおよび再送周期の基準クロック"
    )]
    clock: ClockArg,

    #[arg(
        long = "ecm-interval-ms",
        value_name = "MS",
        help = "ECM 再送間隔 ミリ秒 既定 100 0 で無効 1 から 99 はエラー"
    )]
    ecm_interval_ms: Option<u64>,

    #[arg(
        long = "cat-interval-ms",
        value_name = "MS",
        default_value_t = 500,
        help = "CAT 再送間隔 ミリ秒"
    )]
    cat_interval_ms: u64,

    #[arg(
        long = "emm-interval-ms",
        value_name = "MS",
        help = "EMM 再送間隔 ミリ秒 既定 1000 0 で無効 1 から 999 はエラー"
    )]
    emm_interval_ms: Option<u64>,

    #[arg(
        long = "no-rewrite-tables",
        help = "MPT と MH-SDT と MH-EIT のテーブル書き換えを抑止する"
    )]
    no_rewrite_tables: bool,

    #[arg(
        long = "external-cas",
        value_name = "ADDR:PORT",
        help = "EMM と ECM の生成を委譲する外部 CAS TCP RPC サーバアドレス"
    )]
    external_cas: Option<String>,

    #[arg(
        long = "external-cas-timeout-ms",
        value_name = "MS",
        default_value_t = 500,
        help = "外部 CAS TCP RPC 通信タイムアウト ミリ秒"
    )]
    external_cas_timeout_ms: u64,
}

// decode サブコマンドの引数
#[derive(Args, Debug)]
struct DecodeArgs {
    #[arg(
        long = "input",
        value_name = "PATH",
        default_value = "-",
        help = "入力 MMT/TLV ファイルパス または - で標準入力"
    )]
    input: String,

    #[arg(
        long = "output",
        value_name = "PATH",
        default_value = "-",
        help = "出力 MMT/TLV ファイルパス または - で標準出力"
    )]
    output: String,

    #[arg(
        long = "vcas",
        value_name = "ADDR:PORT",
        default_value = DEFAULT_VCAS_ADDR,
        help = "接続先 vCAS サーバアドレス --vcas-server 併用時は待ち受けアドレス"
    )]
    vcas: String,

    #[arg(
        long = "vcas-timeout-ms",
        value_name = "MS",
        default_value_t = 500,
        help = "vCAS TCP RPC 通信タイムアウト ミリ秒"
    )]
    vcas_timeout_ms: u64,

    #[arg(
        long = "strip-ca",
        help = "CA 制御テーブルとスクランブル拡張ヘッダを除去して完全平文へ復元する"
    )]
    strip_ca: bool,

    #[arg(
        long = "vcas-server",
        help = "CLI 層で独立 vCAS TCP サーバを並列起動しデコーダ本体から RPC 接続する"
    )]
    vcas_server: bool,

    #[command(flatten)]
    key_args: CommonKeyArgs,
}

// CLI 実行時に発生するエラー種別
#[derive(Debug)]
enum CliError {
    Usage(String),
    Keys(KeysConfigError),
    Io {
        context: &'static str,
        source: io::Error,
    },
    Pipeline(PipelineError),
}

impl CliError {
    // エラー種別に応じたプロセス終了コードを返す
    fn exit_code(&self) -> i32 {
        match self {
            Self::Usage(_) => 2,
            Self::Keys(_) | Self::Io { .. } | Self::Pipeline(_) => 1,
        }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(msg) => write!(f, "{msg}"),
            Self::Keys(err) => write!(f, "{err}"),
            Self::Io { context, source } => write!(f, "{context}: {source}"),
            Self::Pipeline(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for CliError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Usage(_) => None,
            Self::Keys(err) => Some(err),
            Self::Io { source, .. } => Some(source),
            Self::Pipeline(err) => Some(err),
        }
    }
}

impl From<KeysConfigError> for CliError {
    fn from(err: KeysConfigError) -> Self {
        Self::Keys(err)
    }
}

impl From<PipelineError> for CliError {
    fn from(err: PipelineError) -> Self {
        Self::Pipeline(err)
    }
}

// 入力元をファイルと標準入力で抽象化する列挙型
enum InputStream<'a> {
    Stdin(io::StdinLock<'a>),
    File(File),
}

impl Read for InputStream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Stdin(r) => r.read(buf),
            Self::File(r) => r.read(buf),
        }
    }
}

// 出力先をファイルと標準出力で抽象化する列挙型
enum OutputStream<'a> {
    Stdout(io::StdoutLock<'a>),
    File(File),
}

impl Write for OutputStream<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Stdout(w) => w.write(buf),
            Self::File(w) => w.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Stdout(w) => w.flush(),
            Self::File(w) => w.flush(),
        }
    }
}

// Unix 系 OS のファイル識別子型
#[cfg(unix)]
type FileIdentity = (u64, u64);

// Unix 系 OS でファイルをデータ読み取り用に開かず通常ファイルの識別子を取得する
#[cfg(unix)]
fn path_file_identity(path: &str) -> Option<FileIdentity> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::metadata(path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    Some((meta.dev(), meta.ino()))
}

// Unix 系 OS で標準入力が通常ファイルの場合に識別子を取得する
#[cfg(unix)]
fn stdin_file_identity(stdin: &io::Stdin) -> Option<FileIdentity> {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::AsFd;
    let owned = stdin.as_fd().try_clone_to_owned().ok()?;
    let meta = File::from(owned).metadata().ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    Some((meta.dev(), meta.ino()))
}

// Windows のファイル識別子型
#[cfg(windows)]
type FileIdentity = (u32, u32, u32);

// Windows でハンドルからディスクファイルのボリューム番号とインデックスを取得する
#[cfg(windows)]
unsafe fn handle_file_identity(handle: *mut std::ffi::c_void) -> Option<FileIdentity> {
    const FILE_TYPE_DISK: u32 = 1;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
    let invalid_handle = -1isize as *mut std::ffi::c_void;
    if handle.is_null() || handle == invalid_handle {
        return None;
    }

    #[repr(C)]
    struct FileTime {
        dw_low_date_time: u32,
        dw_high_date_time: u32,
    }

    #[repr(C)]
    struct ByHandleFileInformation {
        dw_file_attributes: u32,
        ft_creation_time: FileTime,
        ft_last_access_time: FileTime,
        ft_last_write_time: FileTime,
        dw_volume_serial_number: u32,
        n_file_size_high: u32,
        n_file_size_low: u32,
        n_number_of_links: u32,
        n_file_index_high: u32,
        n_file_index_low: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileType(h_file: *mut std::ffi::c_void) -> u32;
        fn GetFileInformationByHandle(
            h_file: *mut std::ffi::c_void,
            lp_file_information: *mut ByHandleFileInformation,
        ) -> i32;
    }

    // SAFETY: 無効ハンドルを除外した有効なハンドルを渡す
    if unsafe { GetFileType(handle) } != FILE_TYPE_DISK {
        return None;
    }

    let mut info = std::mem::MaybeUninit::<ByHandleFileInformation>::zeroed();
    // SAFETY: 有効なディスクファイルハンドルとゼロ初期化済み出力構造体ポインタを渡す
    let ok = unsafe { GetFileInformationByHandle(handle, info.as_mut_ptr()) };
    if ok == 0 {
        return None;
    }
    // SAFETY: GetFileInformationByHandle が非ゼロを返したため構造体は初期化済み
    let info = unsafe { info.assume_init() };
    if info.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        return None;
    }
    if info.dw_volume_serial_number == 0
        && info.n_file_index_high == 0
        && info.n_file_index_low == 0
    {
        return None;
    }
    Some((
        info.dw_volume_serial_number,
        info.n_file_index_high,
        info.n_file_index_low,
    ))
}

// Windows でデータ読み取り権限を要求せず通常ファイルの識別子を取得する
#[cfg(windows)]
fn path_file_identity(path: &str) -> Option<FileIdentity> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;

    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    let file = fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .open(path)
        .ok()?;
    // SAFETY: 直前に開いた通常ファイル由来のハンドルを渡す
    unsafe { handle_file_identity(file.as_raw_handle()) }
}

// Windows で標準入力が通常ファイルの場合に識別子を取得する
#[cfg(windows)]
fn stdin_file_identity(stdin: &io::Stdin) -> Option<FileIdentity> {
    use std::os::windows::io::AsRawHandle;
    // SAFETY: 標準入力の有効なハンドルを渡す
    unsafe { handle_file_identity(stdin.as_raw_handle()) }
}

// その他プラットフォームのファイル識別子型
#[cfg(not(any(unix, windows)))]
type FileIdentity = ();

// その他プラットフォームではパス識別子の取得を行わない
#[cfg(not(any(unix, windows)))]
fn path_file_identity(_path: &str) -> Option<FileIdentity> {
    None
}

// その他プラットフォームでは標準入力識別子の取得を行わない
#[cfg(not(any(unix, windows)))]
fn stdin_file_identity(_stdin: &io::Stdin) -> Option<FileIdentity> {
    None
}

// 入力指定と出力パスが同一の通常ファイルを指すか判定する
fn is_same_file_with_stdin_id(input: &str, output: &str, stdin_id: Option<FileIdentity>) -> bool {
    if output == "-" {
        return false;
    }
    if input == "-" {
        return match (stdin_id, path_file_identity(output)) {
            (Some(id_in), Some(id_out)) => id_in == id_out,
            _ => false,
        };
    }
    if input == output {
        return true;
    }
    if let (Ok(canon_in), Ok(canon_out)) = (fs::canonicalize(input), fs::canonicalize(output)) {
        if canon_in == canon_out {
            return true;
        }
    }
    if let (Some(id_in), Some(id_out)) = (path_file_identity(input), path_file_identity(output)) {
        return id_in == id_out;
    }
    false
}

// 標準入力リダイレクト先も含めて同一ファイル入出力を切り詰め前に拒否する
fn ensure_distinct_io(input: &str, output: &str, stdin: &io::Stdin) -> Result<(), CliError> {
    let stdin_id = (input == "-").then(|| stdin_file_identity(stdin)).flatten();
    if is_same_file_with_stdin_id(input, output, stdin_id) {
        return Err(CliError::Usage(SAME_INPUT_OUTPUT_ERR.to_string()));
    }
    Ok(())
}

// パス指定のみで同一ファイル入出力を切り詰め前に拒否する
#[cfg(test)]
fn ensure_distinct_io_paths(input: &str, output: &str) -> Result<(), CliError> {
    if is_same_file_with_stdin_id(input, output, None) {
        return Err(CliError::Usage(SAME_INPUT_OUTPUT_ERR.to_string()));
    }
    Ok(())
}

// パス指定に応じて入力ストリームを開く
fn open_input<'a>(path: &str, stdin: &'a io::Stdin) -> Result<InputStream<'a>, CliError> {
    if path == "-" {
        Ok(InputStream::Stdin(stdin.lock()))
    } else {
        let file = File::open(path).map_err(|source| CliError::Io {
            context: "入力ファイルを開けません",
            source,
        })?;
        Ok(InputStream::File(file))
    }
}

// パス指定に応じて出力ストリームを開く
fn open_output<'a>(path: &str, stdout: &'a io::Stdout) -> Result<OutputStream<'a>, CliError> {
    if path == "-" {
        Ok(OutputStream::Stdout(stdout.lock()))
    } else {
        let file = File::create(path).map_err(|source| CliError::Io {
            context: "出力ファイルを作成できません",
            source,
        })?;
        Ok(OutputStream::File(file))
    }
}

// 6 バイト CAS モジュール ID を 16 進文字列へ整形する
fn format_cas_module_id(cas_module_id: [u8; 6]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        cas_module_id[0],
        cas_module_id[1],
        cas_module_id[2],
        cas_module_id[3],
        cas_module_id[4],
        cas_module_id[5]
    )
}

// 待ち受けアドレスからローカル接続用の接続先アドレスを組み立てる
fn connect_addr_for_local(local_addr: SocketAddr) -> String {
    match local_addr {
        SocketAddr::V4(v4) if v4.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), v4.port()).to_string()
        }
        SocketAddr::V6(v6) if v6.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), v6.port()).to_string()
        }
        other => other.to_string(),
    }
}

// 埋め込みデフォルト鍵使用時の警告を標準エラー出力へ出す
fn warn_if_embedded_default(resolved: &ResolvedKeysConfig) {
    if resolved.used_embedded_default {
        eprintln!("{EMBEDDED_DEFAULT_KEY_WARNING}");
    }
}

// 解決済み鍵設定から vCAS状態を構築する
fn build_vcas_state(
    resolved: &ResolvedKeysConfig,
    enable_kw_timer: bool,
) -> Arc<RwLock<VcasState>> {
    let mut state = VcasState::with_protocol_number(
        resolved.ca_system_id,
        resolved.cas_module_id,
        resolved.broadcaster_id,
        resolved.master_key.clone(),
        resolved.protocol_number,
    );
    for svc in &resolved.services {
        state.register_service(svc.service_id, svc.broadcaster_id, svc.entitled);
    }
    let ks_period_ms = (resolved.key_interval_secs * 1000.0).round().max(1.0) as u64;
    state.set_key_period_ms(ks_period_ms);
    let kw_period_ms = if enable_kw_timer && resolved.work_key_interval_secs > 0.0 {
        (resolved.work_key_interval_secs * 1000.0).round().max(1.0) as u64
    } else {
        0
    };
    state.set_work_key_period_ms(kw_period_ms);
    Arc::new(RwLock::new(state))
}

// エンコーダ統計サマリを標準エラー出力へ書き出す
fn print_encoder_stats(stats: &EncoderStats) {
    eprintln!(
        "encode 完了: tlv_in={} tlv_out={} mpu_enc={} mpu_pass={} cat={} emm={} ecm={} mpt_rw={} sdt_eit_rw={} ks_rot={} kw_rot={} ext_cas_err={} resync_skip={} malformed_skip={} broken_pipe={} canceled={}",
        stats.tlv_packets_in,
        stats.tlv_packets_out,
        stats.mpu_packets_encrypted,
        stats.mpu_packets_passthrough,
        stats.cat_packets_emitted,
        stats.emm_packets_emitted,
        stats.ecm_packets_emitted,
        stats.mpt_rewritten,
        stats.sdt_eit_rewritten,
        stats.key_rotations,
        stats.work_key_rotations,
        stats.external_cas_errors,
        stats.resync_bytes_skipped,
        stats.malformed_packets_skipped,
        stats.stopped_by_broken_pipe,
        stats.stopped_by_cancel
    );
}

// デコーダ統計サマリを標準エラー出力へ書き出す
fn print_decoder_stats(stats: &DecoderStats) {
    eprintln!(
        "decode 完了: tlv_in={} tlv_out={} mpu_dec={} mpu_clear={} mpu_drop_nokey={} mac_drop={} resv_drop={} cipher_drop={} emm_rpc={} ecm_rpc={} ecm_hit={} vcas_err={} not_entitled={} ca_strip={} resync_skip={} malformed_skip={} broken_pipe={} canceled={}",
        stats.tlv_packets_in,
        stats.tlv_packets_out,
        stats.mpu_packets_decrypted,
        stats.mpu_packets_clear,
        stats.mpu_dropped_missing_key,
        stats.mac_dropped,
        stats.reserved_scrambling_dropped,
        stats.unknown_cipher_dropped,
        stats.emm_rpc_sent,
        stats.ecm_rpc_sent,
        stats.ecm_cache_hits,
        stats.vcas_rpc_errors,
        stats.vcas_not_entitled,
        stats.ca_packets_stripped,
        stats.resync_bytes_skipped,
        stats.malformed_packets_skipped,
        stats.stopped_by_broken_pipe,
        stats.stopped_by_cancel
    );
}

// 独立 vCAS TCP サーバを常駐起動する
fn run_standalone_vcas_server(
    bind_addr: &str,
    encode_bind_addr: Option<&str>,
    decode_only: bool,
    key_args: &CommonKeyArgs,
    cancel: Arc<AtomicBool>,
) -> Result<(), CliError> {
    if decode_only && encode_bind_addr.is_some() {
        return Err(CliError::Usage(STANDALONE_ROLE_CONFLICT_ERR.to_string()));
    }

    let resolved = resolve_keys_config(&key_args.to_overrides())?;
    warn_if_embedded_default(&resolved);

    let ca_system_id = resolved.ca_system_id;
    let cas_module_id = resolved.cas_module_id;
    let broadcaster_id = resolved.broadcaster_id;
    let service_count = resolved.services.len();
    let state = build_vcas_state(&resolved, true);
    drop(resolved);

    let servers = if let Some(enc_addr) = encode_bind_addr {
        let decode_server = VcasServerHandle::spawn_with_role(
            bind_addr,
            Arc::clone(&state),
            Arc::clone(&cancel),
            VcasServerRole::DecodeOnly,
        )
        .map_err(|source| CliError::Io {
            context: "復号側 vCAS サーバの待ち受け開始に失敗しました",
            source,
        })?;
        let encode_server = match VcasServerHandle::spawn_with_role(
            enc_addr,
            state,
            Arc::clone(&cancel),
            VcasServerRole::EncodeOnly,
        ) {
            Ok(server) => server,
            Err(source) => {
                decode_server.stop_and_join();
                return Err(CliError::Io {
                    context: "暗号化側 vCAS サーバの待ち受け開始に失敗しました",
                    source,
                });
            }
        };
        eprintln!(
            "vCAS サーバを起動しました: decode_listen={} encode_listen={} ca_system_id=0x{:04X} cas_id={} broadcaster_id={} services={}",
            decode_server.local_addr(),
            encode_server.local_addr(),
            ca_system_id,
            format_cas_module_id(cas_module_id),
            broadcaster_id,
            service_count
        );
        (decode_server, Some(encode_server))
    } else {
        let role = if decode_only {
            VcasServerRole::DecodeOnly
        } else {
            VcasServerRole::Full
        };
        let server = VcasServerHandle::spawn_with_role(bind_addr, state, Arc::clone(&cancel), role)
            .map_err(|source| CliError::Io {
                context: "vCAS サーバの待ち受け開始に失敗しました",
                source,
            })?;
        let role_label = match role {
            VcasServerRole::Full => "full",
            VcasServerRole::DecodeOnly => "decode-only",
            VcasServerRole::EncodeOnly => "encode-only",
        };
        eprintln!(
            "vCAS サーバを起動しました: listen={} role={} ca_system_id=0x{:04X} cas_id={} broadcaster_id={} services={}",
            server.local_addr(),
            role_label,
            ca_system_id,
            format_cas_module_id(cas_module_id),
            broadcaster_id,
            service_count
        );
        (server, None)
    };

    while !cancel.load(Ordering::Acquire) {
        thread::sleep(SERVER_WAIT_POLL_INTERVAL);
    }

    servers.0.stop_and_join();
    if let Some(encode_server) = servers.1 {
        encode_server.stop_and_join();
    }
    eprintln!("vCAS サーバを停止しました");
    Ok(())
}

// encode サブコマンドの引数整合性を検証する
fn validate_encode_args(args: &EncodeArgs) -> Result<(), CliError> {
    if args.external_cas.is_some() && args.key_args.any_specified() {
        return Err(CliError::Usage(
            ENCODE_KEY_WITH_EXTERNAL_CAS_ERR.to_string(),
        ));
    }
    if args.no_vcas && args.vcas.is_some() {
        return Err(CliError::Usage(ENCODE_NO_VCAS_WITH_VCAS_ERR.to_string()));
    }
    if args.external_cas.is_some() && args.vcas.is_some() {
        return Err(CliError::Usage(
            ENCODE_EXTERNAL_CAS_WITH_VCAS_ERR.to_string(),
        ));
    }
    if args.set_free_ca_mode && args.no_rewrite_tables {
        return Err(CliError::Usage(
            ENCODE_FREE_CA_WITH_NO_REWRITE_ERR.to_string(),
        ));
    }
    for &pid in &args.pids {
        validate_indirect_pid(pid, "--pid").map_err(CliError::Usage)?;
    }
    if let Some(pid) = args.ecm_pid {
        validate_indirect_pid(pid, "--ecm-pid").map_err(CliError::Usage)?;
    }
    if let Some(pid) = args.emm_pid {
        validate_indirect_pid(pid, "--emm-pid").map_err(CliError::Usage)?;
    }
    if let Some(interval) = args.key_interval {
        if !interval.is_finite() || interval < 2.0 {
            return Err(CliError::Usage(format!(
                "Ks更新間隔は2.0秒以上の有限値である必要があります: {interval}"
            )));
        }
    }
    if let Some(interval_ms) = args.ecm_interval_ms {
        validate_ecm_interval_ms(interval_ms).map_err(CliError::Usage)?;
    }
    if let Some(interval_ms) = args.emm_interval_ms {
        validate_emm_interval_ms(interval_ms).map_err(CliError::Usage)?;
    }
    Ok(())
}

// encode サブコマンドを実行する
fn run_encode(args: EncodeArgs, cancel: Arc<AtomicBool>) -> Result<EncoderStats, CliError> {
    validate_encode_args(&args)?;
    let stdin = io::stdin();
    ensure_distinct_io(&args.input, &args.output, &stdin)?;

    let mut overrides = args.key_args.to_overrides();
    overrides.ecm_pid = args.ecm_pid;
    overrides.emm_pid = args.emm_pid;
    overrides.key_interval_secs = args.key_interval;
    overrides.ecm_interval_ms = args.ecm_interval_ms;
    overrides.emm_interval_ms = args.emm_interval_ms;
    overrides.cipher = args.cipher;

    let resolved = if args.external_cas.is_some() {
        resolve_keys_config_with_os_env(&overrides, |_| None)?
    } else {
        let cfg = resolve_keys_config(&overrides)?;
        warn_if_embedded_default(&cfg);
        cfg
    };

    let service_count = resolved.services.len();
    let shared_state = if args.no_vcas || args.external_cas.is_some() {
        None
    } else {
        Some(build_vcas_state(&resolved, false))
    };

    let target_pids = if args.pids.is_empty() {
        None
    } else {
        Some(args.pids)
    };

    let cipher = resolved.cipher;
    let ecm_interval_ms = resolved.ecm_interval_ms;
    let emm_interval_ms = resolved.emm_interval_ms;
    let config = EncoderConfig {
        keys: resolved,
        service_id: args.service_id,
        target_pids,
        cipher,
        explicit_iv: args.explicit_iv,
        set_free_ca_mode: args.set_free_ca_mode,
        clock_mode: args.clock.into(),
        ecm_interval_ms,
        cat_interval_ms: args.cat_interval_ms,
        emm_interval_ms,
        no_rewrite_tables: args.no_rewrite_tables,
        external_cas_addr: args.external_cas,
        external_cas_timeout_ms: args.external_cas_timeout_ms,
        malformed_packet_timeout: DEFAULT_MALFORMED_PACKET_TIMEOUT,
        cancel_flag: Some(Arc::clone(&cancel)),
    };

    let mut pipeline = EncoderPipeline::new(config, shared_state.clone())?;

    let vcas_server = match shared_state {
        Some(state) => {
            let vcas_addr = args.vcas.as_deref().unwrap_or(DEFAULT_VCAS_ADDR);
            let server = VcasServerHandle::spawn_with_role(
                vcas_addr,
                state,
                Arc::clone(&cancel),
                VcasServerRole::DecodeOnly,
            )
            .map_err(|source| CliError::Io {
                context: "内蔵 vCAS サーバの待ち受け開始に失敗しました",
                source,
            })?;
            eprintln!(
                "内蔵 vCAS サーバを起動しました: listen={} role=decode-only services={}",
                server.local_addr(),
                service_count
            );
            Some(server)
        }
        None => None,
    };

    let stdout = io::stdout();
    let reader = open_input(&args.input, &stdin)?;
    let mut writer = open_output(&args.output, &stdout)?;

    let run_result = pipeline.run(reader, &mut writer);
    let flush_result = writer.flush();

    if let Some(server) = vcas_server {
        server.stop_and_join();
    }

    let stats = run_result?;
    if !stats.stopped_by_broken_pipe {
        if let Err(err) = flush_result {
            if err.kind() != io::ErrorKind::BrokenPipe {
                return Err(CliError::Io {
                    context: "出力ストリームのフラッシュに失敗しました",
                    source: err,
                });
            }
        }
    }

    print_encoder_stats(&stats);
    Ok(stats)
}

// decode サブコマンドの引数整合性を検証する
fn validate_decode_args(args: &DecodeArgs) -> Result<(), CliError> {
    if !args.vcas_server && args.key_args.any_specified() {
        return Err(CliError::Usage(DECODE_KEY_WITHOUT_SERVER_ERR.to_string()));
    }
    Ok(())
}

// decode サブコマンドを実行する
fn run_decode(args: DecodeArgs, cancel: Arc<AtomicBool>) -> Result<DecoderStats, CliError> {
    validate_decode_args(&args)?;
    let stdin = io::stdin();
    ensure_distinct_io(&args.input, &args.output, &stdin)?;

    let (vcas_server, vcas_addr) = if args.vcas_server {
        let resolved = resolve_keys_config(&args.key_args.to_overrides())?;
        warn_if_embedded_default(&resolved);
        let service_count = resolved.services.len();
        let state = build_vcas_state(&resolved, true);
        drop(resolved);

        let server = VcasServerHandle::spawn_with_role(
            &args.vcas,
            state,
            Arc::clone(&cancel),
            VcasServerRole::DecodeOnly,
        )
        .map_err(|source| CliError::Io {
            context: "デコーダ側 vCAS サーバの待ち受け開始に失敗しました",
            source,
        })?;
        let connect_addr = connect_addr_for_local(server.local_addr());
        eprintln!(
            "デコーダ側 vCAS サーバを起動しました: listen={} connect={} role=decode-only services={}",
            server.local_addr(),
            connect_addr,
            service_count
        );
        (Some(server), connect_addr)
    } else {
        (None, args.vcas)
    };

    let config = DecoderConfig {
        vcas_addr,
        vcas_timeout_ms: args.vcas_timeout_ms,
        strip_ca: args.strip_ca,
        malformed_packet_timeout: DEFAULT_MALFORMED_PACKET_TIMEOUT,
        cancel_flag: Some(Arc::clone(&cancel)),
    };

    let stdout = io::stdout();
    let reader = open_input(&args.input, &stdin)?;
    let mut writer = open_output(&args.output, &stdout)?;

    let mut pipeline = DecoderPipeline::new(config);
    let run_result = pipeline.run(reader, &mut writer);
    let flush_result = writer.flush();

    if let Some(server) = vcas_server {
        server.stop_and_join();
    }

    let stats = run_result?;
    if !stats.stopped_by_broken_pipe {
        if let Err(err) = flush_result {
            if err.kind() != io::ErrorKind::BrokenPipe {
                return Err(CliError::Io {
                    context: "出力ストリームのフラッシュに失敗しました",
                    source: err,
                });
            }
        }
    }

    print_decoder_stats(&stats);
    Ok(stats)
}

// 解析済み CLI 引数を各実行モードへ振り分ける
fn dispatch_cli(cli: Cli, cancel: Arc<AtomicBool>) -> Result<(), CliError> {
    match cli.command {
        Some(cmd) => {
            if cli.vcas_server
                || cli.vcas.is_some()
                || cli.vcas_encode.is_some()
                || cli.decode_only
                || cli.key_args.any_specified()
            {
                return Err(CliError::Usage(
                    TOP_LEVEL_OPTS_BEFORE_SUBCMD_ERR.to_string(),
                ));
            }
            match cmd {
                Commands::Encode(args) => {
                    run_encode(args, cancel)?;
                    Ok(())
                }
                Commands::Decode(args) => {
                    run_decode(args, cancel)?;
                    Ok(())
                }
            }
        }
        None => {
            if !cli.vcas_server {
                if cli.decode_only || cli.vcas_encode.is_some() {
                    return Err(CliError::Usage(
                        STANDALONE_ROLE_WITHOUT_SERVER_ERR.to_string(),
                    ));
                }
                return Err(CliError::Usage(
                    "使用方法: b61tool <encode|decode> [OPTIONS] または b61tool --vcas-server [OPTIONS] を指定してください"
                        .to_string(),
                ));
            }
            if cli.decode_only && cli.vcas_encode.is_some() {
                return Err(CliError::Usage(STANDALONE_ROLE_CONFLICT_ERR.to_string()));
            }
            let bind_addr = cli.vcas.as_deref().unwrap_or(DEFAULT_VCAS_ADDR);
            run_standalone_vcas_server(
                bind_addr,
                cli.vcas_encode.as_deref(),
                cli.decode_only,
                &cli.key_args,
                cancel,
            )
        }
    }
}

fn main() {
    let cli = Cli::parse();

    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_for_signal = Arc::clone(&cancel);
    if let Err(err) = ctrlc::set_handler(move || {
        cancel_for_signal.store(true, Ordering::Release);
    }) {
        eprintln!("警告: シグナルハンドラの登録に失敗しました: {err}");
    }

    if let Err(err) = dispatch_cli(cli, cancel) {
        eprintln!("エラー: {err}");
        std::process::exit(err.exit_code());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::net::{SocketAddrV6, TcpListener, TcpStream};
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::AtomicU64;
    use std::sync::Mutex;
    use std::time::Duration;

    use arib_b61_tools::cas::ServicePolicy;
    use arib_b61_tools::vcas_client::VcasClient;
    use arib_b61_tools::vcas_proto::{read_frame, write_frame, VcasCmd, VcasFrame, VcasStatus};

    static TEST_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
    static ENV_TEST_MUTEX: Mutex<()> = Mutex::new(());

    // テスト終了時に環境変数を元の値へ復元するガード
    struct EnvVarGuard {
        saved: Vec<(&'static str, Option<OsString>)>,
    }

    impl EnvVarGuard {
        fn capture(keys: &[&'static str]) -> Self {
            let saved = keys.iter().map(|&k| (k, std::env::var_os(k))).collect();
            Self { saved }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            for (k, v) in &self.saved {
                match v {
                    Some(val) => std::env::set_var(k, val),
                    None => std::env::remove_var(k),
                }
            }
        }
    }

    // テスト用一時ファイルを生成しスコープ終了時に削除するガード
    struct TempPathGuard(PathBuf);

    impl Drop for TempPathGuard {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    // 一意な一時ファイルパスを生成する
    fn unique_temp_path(label: &str, ext: &str) -> PathBuf {
        let seq = TEST_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "b61tool_main_test_{}_{}_{}.{}",
            label,
            std::process::id(),
            seq,
            ext
        ))
    }

    #[test]
    fn rejects_empty_invocation_without_subcommand_or_vcas_server() {
        let cli = Cli::try_parse_from(["b61tool"]).unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let err = dispatch_cli(cli, cancel).unwrap_err();
        assert_eq!(err.exit_code(), 2);
        assert!(matches!(err, CliError::Usage(_)));
    }

    #[test]
    fn rejects_top_level_options_before_subcommand() {
        let cases: &[&[&str]] = &[
            &["b61tool", "--vcas-server", "encode"],
            &["b61tool", "--decode-only", "encode"],
            &["b61tool", "--vcas-encode", "127.0.0.1:19062", "decode"],
            &["b61tool", "--vcas", "127.0.0.1:19061", "decode"],
        ];
        for argv in cases {
            let cli = Cli::try_parse_from(*argv).unwrap();
            let cancel = Arc::new(AtomicBool::new(false));
            let err = dispatch_cli(cli, cancel).unwrap_err();
            assert_eq!(err.exit_code(), 2);
            assert_eq!(err.to_string(), TOP_LEVEL_OPTS_BEFORE_SUBCMD_ERR);
        }
    }

    #[test]
    fn parses_encode_options_with_hex_and_dec_values() {
        let cli = Cli::try_parse_from([
            "b61tool",
            "encode",
            "--input",
            "in.tlv",
            "--output",
            "out.tlv",
            "--pid",
            "0x0100",
            "--pid",
            "257",
            "--ca-system-id",
            "0xFFFE",
            "--protocol-number",
            "0x02",
            "--broadcaster-id",
            "0x02",
            "--ecm-pid",
            "0x0110",
            "--emm-pid",
            "273",
            "--service-id",
            "0x03E7",
            "--key-interval",
            "3.5",
            "--work-key-interval",
            "0",
            "--strict-key",
            "--vcas",
            "0.0.0.0:19061",
            "--no-vcas",
            "--explicit-iv",
            "--set-free-ca-mode",
            "--clock",
            "wall",
            "--cipher",
            "camellia",
            "--ecm-interval-ms",
            "150",
            "--cat-interval-ms",
            "400",
            "--emm-interval-ms",
            "1200",
            "--no-rewrite-tables",
        ])
        .unwrap();

        match cli.command {
            Some(Commands::Encode(args)) => {
                assert_eq!(args.input, "in.tlv");
                assert_eq!(args.output, "out.tlv");
                assert_eq!(args.pids, vec![0x0100, 257]);
                assert_eq!(args.key_args.ca_system_id, Some(0xFFFE));
                assert_eq!(args.key_args.protocol_number, Some(0x02));
                assert_eq!(args.key_args.broadcaster_id, Some(2));
                assert_eq!(args.ecm_pid, Some(0x0110));
                assert_eq!(args.emm_pid, Some(273));
                assert_eq!(args.service_id, Some(0x03E7));
                assert_eq!(args.key_interval, Some(3.5));
                assert_eq!(args.key_args.work_key_interval, Some(0.0));
                assert!(args.key_args.strict_key);
                assert_eq!(args.vcas.as_deref(), Some("0.0.0.0:19061"));
                assert!(args.no_vcas);
                assert_eq!(args.cipher, Some(ScrambleCipher::Camellia128));
                assert!(args.explicit_iv);
                assert!(args.set_free_ca_mode);
                assert_eq!(args.clock, ClockArg::Wall);
                assert_eq!(args.ecm_interval_ms, Some(150));
                assert_eq!(args.cat_interval_ms, 400);
                assert_eq!(args.emm_interval_ms, Some(1200));
                assert!(args.no_rewrite_tables);
            }
            _ => panic!("encode サブコマンドとして解析されるべき"),
        }
    }

    #[test]
    fn rejects_invalid_cipher_and_strict_thresholds() {
        assert!(Cli::try_parse_from(["b61tool", "encode", "--cipher", "des"]).is_err());

        let bad_cases: &[&[&str]] = &[
            &["b61tool", "encode", "--key-interval", "1.5"],
            &["b61tool", "encode", "--ecm-interval-ms", "50"],
            &["b61tool", "encode", "--emm-interval-ms", "500"],
            &["b61tool", "encode", "--ecm-pid", "0x0010"],
            &["b61tool", "encode", "--emm-pid", "0xFFFF"],
            &["b61tool", "encode", "--pid", "0x8000"],
        ];
        for argv in bad_cases {
            let cli = Cli::try_parse_from(*argv).unwrap();
            let cancel = Arc::new(AtomicBool::new(false));
            let err = dispatch_cli(cli, cancel).unwrap_err();
            assert_eq!(err.exit_code(), 2, "argv={argv:?} err={err}");
        }
    }

    #[test]
    fn decode_rejects_key_options_without_vcas_server() {
        let cases: &[&[&str]] = &[
            &["b61tool", "decode", "--keys", "config/keys.json"],
            &[
                "b61tool",
                "decode",
                "--master-key",
                "00112233445566778899aabbccddeeff",
            ],
            &["b61tool", "decode", "--cas-id", "000102030405"],
            &["b61tool", "decode", "--ca-system-id", "0xFFFE"],
            &["b61tool", "decode", "--protocol-number", "0x02"],
            &["b61tool", "decode", "--broadcaster-id", "1"],
            &["b61tool", "decode", "--work-key-interval", "10"],
            &["b61tool", "decode", "--service", "101"],
            &["b61tool", "decode", "--strict-key"],
        ];

        for argv in cases {
            let cli = Cli::try_parse_from(*argv).unwrap();
            let cancel = Arc::new(AtomicBool::new(false));
            let err = dispatch_cli(cli, cancel).unwrap_err();
            assert_eq!(err.exit_code(), 2);
            assert_eq!(err.to_string(), DECODE_KEY_WITHOUT_SERVER_ERR);
        }
    }

    #[test]
    fn decode_allows_key_options_with_vcas_server() {
        let cli = Cli::try_parse_from([
            "b61tool",
            "decode",
            "--vcas-server",
            "--vcas",
            "127.0.0.1:0",
            "--vcas-timeout-ms",
            "750",
            "--strip-ca",
            "--master-key",
            "00112233445566778899aabbccddeeff",
            "--strict-key",
        ])
        .unwrap();

        match cli.command {
            Some(Commands::Decode(args)) => {
                assert!(validate_decode_args(&args).is_ok());
                assert!(args.vcas_server);
                assert!(args.strip_ca);
                assert_eq!(args.vcas_timeout_ms, 750);
                let dbg = format!("{:?}", args);
                assert!(dbg.contains("<redacted>"));
                assert!(!dbg.contains("00112233"));
            }
            _ => panic!("decode サブコマンドとして解析されるべき"),
        }
    }

    #[test]
    fn connect_addr_maps_unspecified_bind_to_loopback() {
        let v4_any: SocketAddr = "0.0.0.0:19061".parse().unwrap();
        assert_eq!(connect_addr_for_local(v4_any), "127.0.0.1:19061");

        let v6_any: SocketAddr = "[::]:19061".parse().unwrap();
        assert_eq!(connect_addr_for_local(v6_any), "[::1]:19061");

        let v4_lo: SocketAddr = "127.0.0.1:45678".parse().unwrap();
        assert_eq!(connect_addr_for_local(v4_lo), "127.0.0.1:45678");

        let v6_scoped = SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 19061, 0, 5));
        assert_eq!(connect_addr_for_local(v6_scoped), "[fe80::1%5]:19061");
    }

    #[test]
    fn rejects_same_input_and_output_files_including_hard_link_without_truncating() {
        let original = TempPathGuard(unique_temp_path("same_io_src", "tlv"));
        let linked = TempPathGuard(unique_temp_path("same_io_link", "tlv"));
        let other = TempPathGuard(unique_temp_path("same_io_other", "tlv"));
        let payload = b"keep-original-data";
        fs::write(&original.0, payload).unwrap();
        fs::hard_link(&original.0, &linked.0).unwrap();

        let src_str = original.0.to_string_lossy().into_owned();
        let link_str = linked.0.to_string_lossy().into_owned();
        let other_str = other.0.to_string_lossy().into_owned();

        assert!(ensure_distinct_io_paths("-", "-").is_ok());
        assert!(ensure_distinct_io_paths(&src_str, &other_str).is_ok());

        let err_same = ensure_distinct_io_paths(&src_str, &src_str).unwrap_err();
        assert_eq!(err_same.exit_code(), 2);
        assert_eq!(err_same.to_string(), SAME_INPUT_OUTPUT_ERR);

        let dot_path = original
            .0
            .parent()
            .unwrap()
            .join(".")
            .join(original.0.file_name().unwrap());
        let dot_str = dot_path.to_string_lossy().into_owned();
        assert_ne!(src_str, dot_str);
        let err_canon = ensure_distinct_io_paths(&src_str, &dot_str).unwrap_err();
        assert_eq!(err_canon.exit_code(), 2);
        assert_eq!(err_canon.to_string(), SAME_INPUT_OUTPUT_ERR);

        let err_link = ensure_distinct_io_paths(&src_str, &link_str).unwrap_err();
        assert_eq!(err_link.exit_code(), 2);
        assert_eq!(err_link.to_string(), SAME_INPUT_OUTPUT_ERR);

        let cli = Cli::try_parse_from([
            "b61tool", "decode", "--input", &src_str, "--output", &link_str,
        ])
        .unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let run_err = dispatch_cli(cli, cancel).unwrap_err();
        assert_eq!(run_err.exit_code(), 2);
        assert_eq!(run_err.to_string(), SAME_INPUT_OUTPUT_ERR);
        assert_eq!(fs::read(&original.0).unwrap(), payload);
    }

    #[test]
    fn standalone_vcas_server_serves_init_and_stops_on_cancel() {
        let _env_lock = ENV_TEST_MUTEX.lock().unwrap();
        let keys_fixture = TempPathGuard(unique_temp_path("standalone_keys", "json"));
        fs::write(
            &keys_fixture.0,
            r#"{
  "master_key_hex": "11111111111111111111111111111111",
  "cas_module_id_hex": "010203040506",
  "ca_system_id": "0x0007",
  "broadcaster_id": 1,
  "ecm_pid": "0x0110",
  "emm_pid": "0x0111",
  "key_interval_secs": 5.0,
  "work_key_interval_secs": 60.0
}"#,
        )
        .unwrap();
        let keys_path = keys_fixture.0.to_string_lossy().into_owned();

        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let addr = format!("127.0.0.1:{port}");

        let cli = Cli::try_parse_from([
            "b61tool",
            "--vcas-server",
            "--vcas",
            &addr,
            "--keys",
            &keys_path,
            "--ca-system-id",
            "0x0007",
            "--cas-id",
            "010203040506",
            "--master-key",
            "11111111111111111111111111111111",
            "--strict-key",
        ])
        .unwrap();

        let cancel = Arc::new(AtomicBool::new(false));
        let server_cancel = Arc::clone(&cancel);
        let handle = thread::spawn(move || dispatch_cli(cli, server_cancel));

        let mut client = VcasClient::new(addr, Duration::from_millis(200));
        let mut init_ok = None;
        for _ in 0..30 {
            client.reset_backoff();
            if let Ok(info) = client.ensure_connected_and_init() {
                init_ok = Some(info);
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }

        assert_eq!(init_ok, Some((0x0007, [1, 2, 3, 4, 5, 6])));

        cancel.store(true, Ordering::Release);
        handle.join().unwrap().unwrap();
    }

    #[test]
    fn parses_encode_external_cas_and_rejects_key_options() {
        let cli = Cli::try_parse_from([
            "b61tool",
            "encode",
            "--external-cas",
            "127.0.0.1:19061",
            "--external-cas-timeout-ms",
            "750",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Encode(args)) => {
                assert!(validate_encode_args(&args).is_ok());
                assert_eq!(args.external_cas.as_deref(), Some("127.0.0.1:19061"));
                assert_eq!(args.external_cas_timeout_ms, 750);
            }
            _ => panic!("encode サブコマンドとして解析されるべき"),
        }

        let cases: &[&[&str]] = &[
            &[
                "b61tool",
                "encode",
                "--external-cas",
                "127.0.0.1:19061",
                "--keys",
                "config/keys.json",
            ],
            &[
                "b61tool",
                "encode",
                "--external-cas",
                "127.0.0.1:19061",
                "--master-key",
                "00112233445566778899aabbccddeeff",
            ],
            &[
                "b61tool",
                "encode",
                "--external-cas",
                "127.0.0.1:19061",
                "--ca-system-id",
                "0xFFFE",
            ],
            &[
                "b61tool",
                "encode",
                "--external-cas",
                "127.0.0.1:19061",
                "--protocol-number",
                "0x02",
            ],
            &[
                "b61tool",
                "encode",
                "--external-cas",
                "127.0.0.1:19061",
                "--work-key-interval",
                "10",
            ],
            &[
                "b61tool",
                "encode",
                "--external-cas",
                "127.0.0.1:19061",
                "--service",
                "101:1:allow",
            ],
            &[
                "b61tool",
                "encode",
                "--external-cas",
                "127.0.0.1:19061",
                "--strict-key",
            ],
        ];
        for argv in cases {
            let cli = Cli::try_parse_from(*argv).unwrap();
            let cancel = Arc::new(AtomicBool::new(false));
            let err = dispatch_cli(cli, cancel).unwrap_err();
            assert_eq!(err.exit_code(), 2);
            assert_eq!(err.to_string(), ENCODE_KEY_WITH_EXTERNAL_CAS_ERR);
        }
    }

    #[test]
    fn parses_service_specs_and_vcas_server_options() {
        let cli = Cli::try_parse_from([
            "b61tool",
            "--vcas-server",
            "--broadcaster-id",
            "5",
            "--work-key-interval",
            "15.5",
            "--service",
            "101",
            "--service",
            "0x0066:2",
            "--service",
            "103:2:allow",
            "--service",
            "104:3:deny",
            "--service",
            "105::deny",
        ])
        .unwrap();

        assert!(cli.vcas_server);
        assert_eq!(cli.key_args.work_key_interval, Some(15.5));
        assert_eq!(
            cli.key_args.services,
            vec![
                ServiceOverride {
                    service_id: 101,
                    broadcaster_id: None,
                    entitled: true,
                },
                ServiceOverride {
                    service_id: 102,
                    broadcaster_id: Some(2),
                    entitled: true,
                },
                ServiceOverride {
                    service_id: 103,
                    broadcaster_id: Some(2),
                    entitled: true,
                },
                ServiceOverride {
                    service_id: 104,
                    broadcaster_id: Some(3),
                    entitled: false,
                },
                ServiceOverride {
                    service_id: 105,
                    broadcaster_id: None,
                    entitled: false,
                },
            ]
        );

        let resolved =
            resolve_keys_config_with_os_env(&cli.key_args.to_overrides(), |_| None).unwrap();
        let state = build_vcas_state(&resolved, true);
        let guard = state.read().unwrap();
        assert_eq!(guard.service_count(), 5);
        assert_eq!(
            guard.service_policy(101),
            Some(ServicePolicy {
                broadcaster_id: 5,
                entitled: true,
            })
        );
        assert_eq!(
            guard.service_policy(102),
            Some(ServicePolicy {
                broadcaster_id: 2,
                entitled: true,
            })
        );
        assert_eq!(
            guard.service_policy(104),
            Some(ServicePolicy {
                broadcaster_id: 3,
                entitled: false,
            })
        );
        assert_eq!(
            guard.service_policy(105),
            Some(ServicePolicy {
                broadcaster_id: 5,
                entitled: false,
            })
        );

        let dec_cli = Cli::try_parse_from([
            "b61tool",
            "decode",
            "--vcas-server",
            "--work-key-interval",
            "20",
            "--service",
            "201:1:allow",
            "--service",
            "202:2:deny",
        ])
        .unwrap();
        match dec_cli.command {
            Some(Commands::Decode(args)) => {
                assert!(validate_decode_args(&args).is_ok());
                assert_eq!(args.key_args.work_key_interval, Some(20.0));
                assert_eq!(args.key_args.services.len(), 2);
            }
            _ => panic!("decode サブコマンドとして解析されるべき"),
        }
    }

    #[test]
    fn encode_external_cas_ignores_invalid_env_vars() {
        let _env_lock = ENV_TEST_MUTEX.lock().unwrap();
        let _env_guard = EnvVarGuard::capture(&["B61_MASTER_KEY", "B61_KEYS_FILE", "B61_CAS_ID"]);
        std::env::set_var("B61_MASTER_KEY", "invalid_not_hex");
        std::env::set_var("B61_KEYS_FILE", "/nonexistent/path/missing_keys.json");
        std::env::set_var("B61_CAS_ID", "bad_cas_id");

        let resolved =
            resolve_keys_config_with_os_env(&KeysOverrides::default(), |_| None).unwrap();
        let state = build_vcas_state(&resolved, false);
        let server_cancel = Arc::new(AtomicBool::new(false));
        let server =
            VcasServerHandle::spawn("127.0.0.1:0", state, Arc::clone(&server_cancel)).unwrap();
        let addr = server.local_addr().to_string();

        let in_file = TempPathGuard(unique_temp_path("ext_cas_env_in", "tlv"));
        let out_file = TempPathGuard(unique_temp_path("ext_cas_env_out", "tlv"));
        fs::write(&in_file.0, []).unwrap();

        let in_str = in_file.0.to_string_lossy().into_owned();
        let out_str = out_file.0.to_string_lossy().into_owned();
        let cli = Cli::try_parse_from([
            "b61tool",
            "encode",
            "--external-cas",
            &addr,
            "--service-id",
            "999",
            "--input",
            &in_str,
            "--output",
            &out_str,
        ])
        .unwrap();

        let cancel = Arc::new(AtomicBool::new(false));
        let res = dispatch_cli(cli, cancel);
        server.stop_and_join();
        assert!(
            res.is_ok(),
            "external-cas は不正な環境変数を無視すべき: {res:?}"
        );
    }

    #[test]
    fn rejects_redirected_stdin_matching_output_and_skips_non_regular_identity() {
        const SUBPROCESS_VAR: &str = "B61_TEST_STDIN_IDENTITY_OUTPUT";
        const SUBPROCESS_EXPECT_VAR: &str = "B61_TEST_STDIN_IDENTITY_EXPECT";
        if let Ok(target) = std::env::var(SUBPROCESS_VAR) {
            let res = ensure_distinct_io("-", &target, &io::stdin());
            if std::env::var(SUBPROCESS_EXPECT_VAR).as_deref() == Ok("allow") {
                assert!(res.is_ok(), "パイプ入力は拒否されないべき: {res:?}");
            } else {
                let err = res.unwrap_err();
                assert_eq!(err.exit_code(), 2);
                assert_eq!(err.to_string(), SAME_INPUT_OUTPUT_ERR);
            }
            return;
        }

        let original = TempPathGuard(unique_temp_path("redir_io_src", "tlv"));
        let linked = TempPathGuard(unique_temp_path("redir_io_link", "tlv"));
        let other = TempPathGuard(unique_temp_path("redir_io_other", "tlv"));
        let payload = b"preserve-redirected-stdin";
        fs::write(&original.0, payload).unwrap();
        fs::hard_link(&original.0, &linked.0).unwrap();

        let src_str = original.0.to_string_lossy().into_owned();
        let link_str = linked.0.to_string_lossy().into_owned();
        let other_str = other.0.to_string_lossy().into_owned();

        let src_id = path_file_identity(&src_str);
        assert!(src_id.is_some());
        assert_eq!(src_id, path_file_identity(&link_str));
        assert!(path_file_identity(&std::env::temp_dir().to_string_lossy()).is_none());
        assert!(path_file_identity(&other_str).is_none());

        assert!(is_same_file_with_stdin_id("-", &src_str, src_id));
        assert!(is_same_file_with_stdin_id("-", &link_str, src_id));
        assert!(!is_same_file_with_stdin_id("-", &other_str, src_id));
        assert!(!is_same_file_with_stdin_id("-", &src_str, None));
        assert!(!is_same_file_with_stdin_id("-", "-", src_id));

        let exe = std::env::current_exe().unwrap();
        let test_name =
            "tests::rejects_redirected_stdin_matching_output_and_skips_non_regular_identity";
        for out_path in [&src_str, &link_str] {
            let stdin_file = File::open(&original.0).unwrap();
            let output = std::process::Command::new(&exe)
                .args(["--exact", test_name])
                .env(SUBPROCESS_VAR, out_path)
                .env(SUBPROCESS_EXPECT_VAR, "reject")
                .stdin(stdin_file)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "サブプロセス検証に失敗: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(fs::read(&original.0).unwrap(), payload);
        }

        let pipe_output = std::process::Command::new(&exe)
            .args(["--exact", test_name])
            .env(SUBPROCESS_VAR, &src_str)
            .env(SUBPROCESS_EXPECT_VAR, "allow")
            .stdin(std::process::Stdio::piped())
            .output()
            .unwrap();
        assert!(
            pipe_output.status.success(),
            "パイプ標準入力の検証に失敗: stdout={} stderr={}",
            String::from_utf8_lossy(&pipe_output.stdout),
            String::from_utf8_lossy(&pipe_output.stderr)
        );
    }

    // 未使用のローカル TCP ポート番号を割り当てる
    fn alloc_free_port() -> u16 {
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        port
    }

    // サーバ接続後に INIT 要求まで完了した TCP ストリームを返す
    fn connect_and_init_raw(addr: &str) -> TcpStream {
        let mut last_err = None;
        for _ in 0..50 {
            match TcpStream::connect(addr) {
                Ok(mut stream) => {
                    stream
                        .set_read_timeout(Some(Duration::from_millis(500)))
                        .unwrap();
                    stream
                        .set_write_timeout(Some(Duration::from_millis(500)))
                        .unwrap();
                    let init_req = VcasFrame {
                        cmd: VcasCmd::InitReq,
                        status: VcasStatus::Ok,
                        payload: Vec::new(),
                    };
                    write_frame(&mut stream, &init_req).unwrap();
                    let init_res = read_frame(&mut stream).unwrap();
                    assert_eq!(init_res.cmd, VcasCmd::InitRes);
                    assert_eq!(init_res.status, VcasStatus::Ok);
                    return stream;
                }
                Err(err) => {
                    last_err = Some(err);
                    thread::sleep(Duration::from_millis(20));
                }
            }
        }
        panic!("vCAS サーバへ接続できません: addr={addr} err={last_err:?}");
    }

    // 要求フレームを送信して応答フレームを受信する
    fn exchange_raw(stream: &mut TcpStream, cmd: VcasCmd, payload: Vec<u8>) -> VcasFrame {
        let req = VcasFrame {
            cmd,
            status: VcasStatus::Ok,
            payload,
        };
        write_frame(stream, &req).unwrap();
        read_frame(stream).unwrap()
    }

    // テスト中断時に子プロセスを確実に回収するガード
    struct ChildKillGuard(Option<Child>);

    impl Drop for ChildKillGuard {
        fn drop(&mut self) {
            if let Some(mut child) = self.0.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    #[test]
    fn rejects_conflicting_encode_flags() {
        let cases: &[(&[&str], &str)] = &[
            (
                &[
                    "b61tool",
                    "encode",
                    "--no-vcas",
                    "--vcas",
                    "127.0.0.1:19991",
                ],
                ENCODE_NO_VCAS_WITH_VCAS_ERR,
            ),
            (
                &[
                    "b61tool",
                    "encode",
                    "--external-cas",
                    "127.0.0.1:19991",
                    "--vcas",
                    "127.0.0.1:19992",
                ],
                ENCODE_EXTERNAL_CAS_WITH_VCAS_ERR,
            ),
            (
                &[
                    "b61tool",
                    "encode",
                    "--set-free-ca-mode",
                    "--no-rewrite-tables",
                ],
                ENCODE_FREE_CA_WITH_NO_REWRITE_ERR,
            ),
        ];

        for (argv, expected_msg) in cases {
            let cli = Cli::try_parse_from(*argv).unwrap();
            let cancel = Arc::new(AtomicBool::new(false));
            let err = dispatch_cli(cli, cancel).unwrap_err();
            assert_eq!(err.exit_code(), 2);
            assert_eq!(err.to_string(), *expected_msg);
        }

        let default_cli = Cli::try_parse_from(["b61tool", "encode", "--no-vcas"]).unwrap();
        match default_cli.command {
            Some(Commands::Encode(args)) => {
                assert!(args.vcas.is_none());
                assert!(validate_encode_args(&args).is_ok());
            }
            _ => panic!("encode サブコマンドとして解析されるべき"),
        }
    }

    #[test]
    fn validates_standalone_vcas_role_options() {
        let cases: &[(&[&str], &str)] = &[
            (
                &[
                    "b61tool",
                    "--vcas-server",
                    "--decode-only",
                    "--vcas-encode",
                    "127.0.0.1:19062",
                ],
                STANDALONE_ROLE_CONFLICT_ERR,
            ),
            (
                &["b61tool", "--decode-only"],
                STANDALONE_ROLE_WITHOUT_SERVER_ERR,
            ),
            (
                &["b61tool", "--vcas-encode", "127.0.0.1:19062"],
                STANDALONE_ROLE_WITHOUT_SERVER_ERR,
            ),
        ];

        for (argv, expected_msg) in cases {
            let cli = Cli::try_parse_from(*argv).unwrap();
            let cancel = Arc::new(AtomicBool::new(false));
            let err = dispatch_cli(cli, cancel).unwrap_err();
            assert_eq!(err.exit_code(), 2);
            assert_eq!(err.to_string(), *expected_msg);
        }
    }

    #[test]
    fn standalone_vcas_decode_only_rejects_gen_commands() {
        let _env_lock = ENV_TEST_MUTEX.lock().unwrap();
        let port = alloc_free_port();
        let addr = format!("127.0.0.1:{port}");
        let cli = Cli::try_parse_from([
            "b61tool",
            "--vcas-server",
            "--decode-only",
            "--vcas",
            &addr,
            "--master-key",
            "11111111111111111111111111111111",
            "--service",
            "999:1:allow",
            "--strict-key",
        ])
        .unwrap();

        let cancel = Arc::new(AtomicBool::new(false));
        let server_cancel = Arc::clone(&cancel);
        let handle = thread::spawn(move || dispatch_cli(cli, server_cancel));

        let mut stream = connect_and_init_raw(&addr);

        let gen_emm = exchange_raw(
            &mut stream,
            VcasCmd::GenEmmReq,
            arib_b61_tools::vcas_proto::encode_gen_emm_req_payload(0),
        );
        assert_eq!(gen_emm.cmd, VcasCmd::GenEmmRes);
        assert_eq!(gen_emm.status, VcasStatus::UnsupportedCmd);
        assert!(gen_emm.payload.is_empty());

        let gen_ecm = exchange_raw(
            &mut stream,
            VcasCmd::GenEcmReq,
            arib_b61_tools::vcas_proto::encode_gen_ecm_req_payload(999, 0),
        );
        assert_eq!(gen_ecm.cmd, VcasCmd::GenEcmRes);
        assert_eq!(gen_ecm.status, VcasStatus::UnsupportedCmd);
        assert!(gen_ecm.payload.is_empty());

        drop(stream);
        cancel.store(true, Ordering::Release);
        handle.join().unwrap().unwrap();
    }

    #[test]
    fn standalone_vcas_encode_port_separates_roles_and_shares_state() {
        let _env_lock = ENV_TEST_MUTEX.lock().unwrap();
        let decode_port = alloc_free_port();
        let encode_port = alloc_free_port();
        let decode_addr = format!("127.0.0.1:{decode_port}");
        let encode_addr = format!("127.0.0.1:{encode_port}");
        let cli = Cli::try_parse_from([
            "b61tool",
            "--vcas-server",
            "--vcas",
            &decode_addr,
            "--vcas-encode",
            &encode_addr,
            "--master-key",
            "22222222222222222222222222222222",
            "--service",
            "999:1:allow",
            "--strict-key",
        ])
        .unwrap();

        let cancel = Arc::new(AtomicBool::new(false));
        let server_cancel = Arc::clone(&cancel);
        let handle = thread::spawn(move || dispatch_cli(cli, server_cancel));

        let mut enc_stream = connect_and_init_raw(&encode_addr);
        let mut dec_stream = connect_and_init_raw(&decode_addr);

        let rej_emm = exchange_raw(&mut enc_stream, VcasCmd::EmmReq, vec![0u8; 8]);
        assert_eq!(rej_emm.cmd, VcasCmd::EmmRes);
        assert_eq!(rej_emm.status, VcasStatus::UnsupportedCmd);
        assert!(rej_emm.payload.is_empty());

        let rej_ecm = exchange_raw(
            &mut enc_stream,
            VcasCmd::EcmReq,
            999u16.to_be_bytes().to_vec(),
        );
        assert_eq!(rej_ecm.cmd, VcasCmd::EcmRes);
        assert_eq!(rej_ecm.status, VcasStatus::UnsupportedCmd);
        assert!(rej_ecm.payload.is_empty());

        let rej_gen_emm = exchange_raw(
            &mut dec_stream,
            VcasCmd::GenEmmReq,
            arib_b61_tools::vcas_proto::encode_gen_emm_req_payload(0),
        );
        assert_eq!(rej_gen_emm.cmd, VcasCmd::GenEmmRes);
        assert_eq!(rej_gen_emm.status, VcasStatus::UnsupportedCmd);
        assert!(rej_gen_emm.payload.is_empty());

        let gen_ecm_payload = arib_b61_tools::vcas_proto::encode_gen_ecm_req_payload(999, 0);

        let rej_gen_ecm =
            exchange_raw(&mut dec_stream, VcasCmd::GenEcmReq, gen_ecm_payload.clone());
        assert_eq!(rej_gen_ecm.cmd, VcasCmd::GenEcmRes);
        assert_eq!(rej_gen_ecm.status, VcasStatus::UnsupportedCmd);
        assert!(rej_gen_ecm.payload.is_empty());

        let gen_emm = exchange_raw(
            &mut enc_stream,
            VcasCmd::GenEmmReq,
            arib_b61_tools::vcas_proto::encode_gen_emm_req_payload(0),
        );
        assert_eq!(gen_emm.cmd, VcasCmd::GenEmmRes);
        assert_eq!(gen_emm.status, VcasStatus::Ok);
        let emm_sections =
            arib_b61_tools::vcas_proto::decode_gen_emm_res_payload(&gen_emm.payload).unwrap();
        assert!(!emm_sections.is_empty());

        let gen_ecm = exchange_raw(&mut enc_stream, VcasCmd::GenEcmReq, gen_ecm_payload);
        assert_eq!(gen_ecm.cmd, VcasCmd::GenEcmRes);
        assert_eq!(gen_ecm.status, VcasStatus::Ok);
        let ecm_res_data =
            arib_b61_tools::vcas_proto::decode_gen_ecm_res_payload(&gen_ecm.payload).unwrap();
        assert!(!ecm_res_data.ecm_bytes.is_empty());

        let emm_res = exchange_raw(&mut dec_stream, VcasCmd::EmmReq, emm_sections[0].clone());
        assert_eq!(emm_res.cmd, VcasCmd::EmmRes);
        assert_eq!(emm_res.status, VcasStatus::Ok);

        let mut ecm_req_payload = Vec::with_capacity(2 + ecm_res_data.ecm_bytes.len());
        ecm_req_payload.extend_from_slice(&999u16.to_be_bytes());
        ecm_req_payload.extend_from_slice(&ecm_res_data.ecm_bytes);
        let ecm_res = exchange_raw(&mut dec_stream, VcasCmd::EcmReq, ecm_req_payload);
        assert_eq!(ecm_res.cmd, VcasCmd::EcmRes);
        assert_eq!(ecm_res.status, VcasStatus::Ok);
        assert_eq!(&ecm_res.payload[0..16], &ecm_res_data.ks_odd);
        assert_eq!(&ecm_res.payload[16..32], &ecm_res_data.ks_even);

        drop(enc_stream);
        drop(dec_stream);
        cancel.store(true, Ordering::Release);
        handle.join().unwrap().unwrap();
    }

    #[test]
    fn embedded_encode_and_decode_vcas_servers_reject_gen_commands() {
        const MODE_VAR: &str = "B61_TEST_ROLE_SUBPROC_MODE";
        const ADDR_VAR: &str = "B61_TEST_ROLE_SUBPROC_ADDR";
        if let (Ok(mode), Ok(addr)) = (std::env::var(MODE_VAR), std::env::var(ADDR_VAR)) {
            let argv = match mode.as_str() {
                "encode" => vec![
                    "b61tool",
                    "encode",
                    "--vcas",
                    &addr,
                    "--master-key",
                    "33333333333333333333333333333333",
                    "--strict-key",
                    "--input",
                    "-",
                    "--output",
                    "-",
                ],
                "decode" => vec![
                    "b61tool",
                    "decode",
                    "--vcas-server",
                    "--vcas",
                    &addr,
                    "--master-key",
                    "33333333333333333333333333333333",
                    "--strict-key",
                    "--input",
                    "-",
                    "--output",
                    "-",
                ],
                other => panic!("未知のテストモード: {other}"),
            };
            let cli = Cli::try_parse_from(argv).unwrap();
            let cancel = Arc::new(AtomicBool::new(false));
            let _ = dispatch_cli(cli, cancel);
            return;
        }

        let _env_lock = ENV_TEST_MUTEX.lock().unwrap();
        let exe = std::env::current_exe().unwrap();
        let test_name = "tests::embedded_encode_and_decode_vcas_servers_reject_gen_commands";
        for mode in ["encode", "decode"] {
            let port = alloc_free_port();
            let addr = format!("127.0.0.1:{port}");
            let mut guard = ChildKillGuard(Some(
                Command::new(&exe)
                    .args(["--exact", test_name])
                    .env(MODE_VAR, mode)
                    .env(ADDR_VAR, &addr)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .unwrap(),
            ));

            let mut stream = connect_and_init_raw(&addr);

            let gen_emm = exchange_raw(
                &mut stream,
                VcasCmd::GenEmmReq,
                arib_b61_tools::vcas_proto::encode_gen_emm_req_payload(0),
            );
            assert_eq!(gen_emm.cmd, VcasCmd::GenEmmRes, "mode={mode}");
            assert_eq!(gen_emm.status, VcasStatus::UnsupportedCmd, "mode={mode}");
            assert!(gen_emm.payload.is_empty(), "mode={mode}");

            let gen_ecm = exchange_raw(
                &mut stream,
                VcasCmd::GenEcmReq,
                arib_b61_tools::vcas_proto::encode_gen_ecm_req_payload(999, 0),
            );
            assert_eq!(gen_ecm.cmd, VcasCmd::GenEcmRes, "mode={mode}");
            assert_eq!(gen_ecm.status, VcasStatus::UnsupportedCmd, "mode={mode}");
            assert!(gen_ecm.payload.is_empty(), "mode={mode}");

            drop(stream);
            if let Some(mut child) = guard.0.take() {
                drop(child.stdin.take());
                let status = child.wait().unwrap();
                assert!(status.success(), "mode={mode} status={status}");
            }
        }
    }
}
