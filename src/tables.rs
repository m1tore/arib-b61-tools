use std::collections::HashMap;
use std::fmt;

use crate::crc32::{crc32_mpeg2, verify_crc32_mpeg2};

/// PLT用MMTPパケットPID
pub const PID_PLT: u16 = 0x0000;

/// CAT用MMTPパケットPID
pub const PID_CAT: u16 = 0x0001;

/// MH-EIT用MMTPパケットPID
pub const PID_MH_EIT: u16 = 0x8000;

/// MH-SDT用MMTPパケットPID
pub const PID_MH_SDT: u16 = 0x8004;

/// PAメッセージ識別子
pub const MSG_ID_PA: u16 = 0x0000;

/// M2セクションメッセージ識別子
pub const MSG_ID_M2_SECTION: u16 = 0x8000;

/// CAメッセージ識別子
pub const MSG_ID_CA: u16 = 0x8001;

/// PLTテーブル識別子
pub const TABLE_ID_PLT: u8 = 0x80;

/// MPTテーブル識別子
pub const TABLE_ID_MPT: u8 = 0x20;

/// CATテーブル識別子
pub const TABLE_ID_CAT: u8 = 0x86;

/// ECMテーブル識別子
pub const TABLE_ID_ECM: u8 = 0x82;

/// EMMテーブル識別子
pub const TABLE_ID_EMM: u8 = 0x84;

/// MH-SDT自ストリーム用テーブル識別子
pub const TABLE_ID_MH_SDT_ACTUAL: u8 = 0x9F;

/// MH-SDT他ストリーム用テーブル識別子
pub const TABLE_ID_MH_SDT_OTHER: u8 = 0xA0;

/// アクセス制御記述子タグ
pub const DESC_TAG_ACCESS_CONTROL: u16 = 0x8004;

/// スクランブラ記述子タグ
pub const DESC_TAG_SCRAMBLER: u16 = 0x8005;

/// メッセージ認証方式記述子タグ
pub const DESC_TAG_MSG_AUTH: u16 = 0x8006;

/// MH-CA契約情報記述子タグ
pub const DESC_TAG_MH_CA_CONTRACT_INFO: u16 = 0x8041;

/// スクランブラ記述子におけるMMTP層種別ビット値
pub const SCRAMBLER_LAYER_MMTP: u8 = 0b01;

/// スクランブラ記述子におけるIP層種別ビット値
pub const SCRAMBLER_LAYER_IP: u8 = 0b10;

/// スクランブラ記述子におけるMMTP層指定および予約ビット値
pub const SCRAMBLER_LAYER_MMTP_BYTE: u8 = 0x7F;

/// スクランブラ記述子におけるAES-128暗号方式識別子
pub const SCRAMBLER_SYSTEM_AES128: u8 = 0x01;

/// スクランブラ記述子におけるCamellia-128暗号方式識別子
pub const SCRAMBLER_SYSTEM_CAMELLIA128: u8 = 0x02;

/// アセット記述子で非スクランブルを示す予約PID
pub const UNSCRAMBLED_ASSET_MARKER_PID: u16 = 0xFFFF;

// 同一データフローMMTPロケーション種別
const LOCATION_TYPE_SAME_FLOW: u8 = 0x00;

// SIフラグメント再組み立てのPIDあたり最大許容サイズ 256KiB
const MAX_SI_MESSAGE_LEN: usize = 256 * 1024;

// SIフラグメント再組み立ての全PID合計最大バッファサイズ 1MiB
const MAX_SI_TOTAL_BUFFER_LEN: usize = 1024 * 1024;

// SIフラグメント再組み立ての同時保持最大PIDエントリ数
const MAX_SI_BUFFERS: usize = 256;

// CATテーブル長の最大値
const MAX_CAT_TABLE_LEN: usize = 4095;

// M2セクション長の最大値
const MAX_M2_SECTION_LEN: usize = 4093;

// MH-EITテーブル識別子の下限
const TABLE_ID_MH_EIT_MIN: u8 = 0x8B;

// MH-EITテーブル識別子の上限
const TABLE_ID_MH_EIT_MAX: u8 = 0x9B;

// SIフラグメント種別 非分割
const SI_FRAG_COMPLETE: u8 = 0b00;

// SIフラグメント種別 先頭
const SI_FRAG_FIRST: u8 = 0b01;

// SIフラグメント種別 中間
const SI_FRAG_MIDDLE: u8 = 0b10;

// SIフラグメント種別 末尾
const SI_FRAG_LAST: u8 = 0b11;

/// 制御テーブルの解析および書き換えで発生するエラー
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TableError {
    /// データ長が不足し途中で切れている
    Truncated(&'static str),
    /// メッセージ識別子が期待値と一致しない
    InvalidMessageId {
        /// 期待されたメッセージ識別子
        expected: u16,
        /// 実際に観測されたメッセージ識別子
        actual: u16,
    },
    /// テーブル識別子が期待値と一致しない
    InvalidTableId {
        /// 期待されたテーブル識別子の説明
        expected: &'static str,
        /// 実際に観測されたテーブル識別子
        actual: u8,
    },
    /// ヘッダ記載長と実データ長が一致しない
    LengthMismatch {
        /// 対象フィールド名
        field: &'static str,
        /// 期待されたバイト長
        expected: usize,
        /// 実際のバイト長
        actual: usize,
    },
    /// テーブルまたはセクション長が許容上限を超えている
    LengthOverflow {
        /// 対象フィールド名
        field: &'static str,
        /// 実際のバイト長
        actual: usize,
        /// 許容される最大バイト長
        max: usize,
    },
    /// 未対応の制御テーブル形式が指定された
    UnsupportedFormat(&'static str),
    /// M2 セクション構文指示子が 1 ではない
    InvalidSectionSyntax,
    /// M2 セクションの MPEG-2 CRC-32 検証に失敗した
    CrcMismatch,
    /// 記述子の長さと構成が不正である
    InvalidDescriptor(&'static str),
}

impl fmt::Display for TableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated(ctx) => write!(f, "制御テーブルデータが途中で切れています: {ctx}"),
            Self::InvalidMessageId { expected, actual } => {
                write!(
                    f,
                    "メッセージ識別子が不正です 期待値 0x{expected:04X} 実際値 0x{actual:04X}"
                )
            }
            Self::InvalidTableId { expected, actual } => {
                write!(
                    f,
                    "テーブル識別子が不正です 期待値 {expected} 実際値 0x{actual:02X}"
                )
            }
            Self::LengthMismatch {
                field,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "{field} の長さが一致しません 期待値 {expected} バイト 実際値 {actual} バイト"
                )
            }
            Self::LengthOverflow { field, actual, max } => {
                write!(
                    f,
                    "{field} の長さ {actual} バイトが上限 {max} バイトを超えています"
                )
            }
            Self::UnsupportedFormat(reason) => {
                write!(f, "未対応の制御テーブル形式です: {reason}")
            }
            Self::InvalidSectionSyntax => {
                write!(f, "M2セクションのsection_syntax_indicatorが1ではありません")
            }
            Self::CrcMismatch => write!(f, "M2セクションのCRC-32検証に失敗しました"),
            Self::InvalidDescriptor(reason) => write!(f, "記述子の形式が不正です: {reason}"),
        }
    }
}

impl std::error::Error for TableError {}

/// MMT一般位置情報
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MmtLocation {
    /// 同一IPデータフロー内のMMTPパケットPID
    SameFlowPid(u16),
    /// 別IPv4 UDPデータフロー
    Ipv4Udp {
        /// 送信元IPv4アドレス
        src: [u8; 4],
        /// 宛先IPv4アドレス
        dst: [u8; 4],
        /// 宛先UDPポート番号
        dst_port: u16,
        /// 対象MMTPパケットPID
        packet_id: u16,
    },
    /// 別IPv6 UDPデータフロー
    Ipv6Udp {
        /// 送信元IPv6アドレス
        src: [u8; 16],
        /// 宛先IPv6アドレス
        dst: [u8; 16],
        /// 宛先UDPポート番号
        dst_port: u16,
        /// 対象MMTPパケットPID
        packet_id: u16,
    },
    /// その他の位置情報種別
    Other {
        /// location_type値
        location_type: u8,
    },
}

impl MmtLocation {
    /// 同一フローまたは別UDPフローのMMTPパケットPIDを返す
    pub fn packet_id(&self) -> Option<u16> {
        match *self {
            Self::SameFlowPid(pid) => Some(pid),
            Self::Ipv4Udp { packet_id, .. } | Self::Ipv6Udp { packet_id, .. } => Some(packet_id),
            Self::Other { .. } => None,
        }
    }

    /// 同一IPデータフローの場合のみMMTPパケットPIDを返す
    pub fn same_flow_pid(&self) -> Option<u16> {
        match *self {
            Self::SameFlowPid(pid) => Some(pid),
            _ => None,
        }
    }
}

/// アクセス制御記述子0x8004の解析結果
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaDescriptor {
    /// CAS識別子
    pub ca_system_id: u16,
    /// ECMまたはEMMのMMT一般位置情報
    pub location: MmtLocation,
}

/// スクランブラ記述子0x8005の解析結果
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScramblingDescriptor {
    /// スクランブル層種別
    pub layer_type: u8,
    /// 暗号方式識別子
    pub encryption_algorithm_id: u8,
}

/// メッセージ認証方式記述子0x8006の解析結果
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageAuthDescriptor {
    /// メッセージ認証アルゴリズム識別子
    pub mac_algorithm_id: u8,
    /// 後続の生バイト列
    pub extra: Vec<u8>,
}

/// CAメッセージ格納CATの解析結果
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCat {
    /// CATテーブルのバージョン番号
    pub version_number: u8,
    /// 全アクセス制御記述子0x8004一覧
    pub ca_entries: Vec<CaDescriptor>,
    /// 先頭スクランブラ記述子0x8005
    pub scrambling_desc: Option<ScramblingDescriptor>,
    /// 先頭メッセージ認証方式記述子0x8006
    pub mac_desc: Option<MessageAuthDescriptor>,
}

/// MPT内アセットの解析結果
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAsset {
    /// アセットのMMT一般位置情報
    pub location: MmtLocation,
    /// 同一フローまたは別UDPフローから抽出したMMTPパケットPID
    pub packet_id: Option<u16>,
    /// アセット記述子ループ内の全アクセス制御記述子0x8004
    pub ca_descriptors: Vec<CaDescriptor>,
}

/// MPTの解析結果
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMpt {
    /// MPTテーブルのバージョン番号
    pub version: u8,
    /// 対象パッケージのサービスID
    pub service_id: u16,
    /// MPTに含まれる全アセットの同一フローMMTP PID一覧
    pub asset_pids: Vec<u16>,
    /// 先頭アクセス制御記述子から抽出したECMのPID
    pub ecm_pid: Option<u16>,
    /// 先頭アクセス制御記述子から抽出したCA_system_ID
    pub ca_system_id: Option<u16>,
    /// MPT記述子ループ内の全CA_system_IDと同一フローECM PIDの組
    pub ca_descriptors: Vec<(u16, u16)>,
    /// MPT記述子ループ内の全アクセス制御記述子0x8004
    pub mpt_ca_descriptors: Vec<CaDescriptor>,
    /// MPT記述子ループ内の先頭スクランブラ記述子0x8005
    pub mpt_scrambling_desc: Option<ScramblingDescriptor>,
    /// MPT記述子ループ内の先頭メッセージ認証方式記述子0x8006
    pub mpt_mac_desc: Option<MessageAuthDescriptor>,
    /// 全アセットの詳細解析結果
    pub assets: Vec<ParsedAsset>,
    /// 非スクランブル対象として除外指定されたアセットPID一覧
    pub excluded_asset_pids: Vec<u16>,
}

/// M2セクションメッセージの解析結果
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedM2Section<'a> {
    /// M2 セクションのテーブル識別子
    pub table_id: u8,
    /// テーブル固有の拡張識別子
    pub table_id_ext: u16,
    /// 5 ビットのセクションバージョン番号
    pub version_number: u8,
    /// カレントネクスト指示子フラグ
    pub current_next_indicator: bool,
    /// セクション番号
    pub section_number: u8,
    /// 最終セクション番号
    pub last_section_number: u8,
    /// ヘッダと末尾 CRC-32 を除いたセクション本体スライス
    pub body: &'a [u8],
}

// PIDごとのSIフラグメント連結バッファ
#[derive(Debug, Clone)]
struct SiFragmentBuffer {
    data: Vec<u8>,
    last_frag_counter: u8,
    last_updated_seq: u64,
}

/// MMTPのSIペイロードをCIDとPID単位で再組み立てする構造体
#[derive(Debug, Clone)]
pub struct SiReassembler {
    buffers: HashMap<(u16, u16), SiFragmentBuffer>,
    total_buffered_bytes: usize,
    max_total_bytes: usize,
    next_seq: u64,
}

impl Default for SiReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl SiReassembler {
    /// 既定の1MiB全体上限で空のSI再組み立て器を生成する
    pub fn new() -> Self {
        Self::with_max_total_bytes(MAX_SI_TOTAL_BUFFER_LEN)
    }

    /// 全CIDとPID合計バッファ上限を指定して空のSI再組み立て器を生成する
    pub fn with_max_total_bytes(max_total_bytes: usize) -> Self {
        Self {
            buffers: HashMap::new(),
            total_buffered_bytes: 0,
            max_total_bytes,
            next_seq: 0,
        }
    }

    // 指定CIDとPIDの未完了バッファを削除して総バイト数を減算する
    fn remove_buffer(&mut self, key: (u16, u16)) -> Option<SiFragmentBuffer> {
        let removed = self.buffers.remove(&key)?;
        self.total_buffered_bytes = self.total_buffered_bytes.saturating_sub(removed.data.len());
        Some(removed)
    }

    // 対象キー以外で最も更新時刻の古い未完了バッファを1件破棄する
    fn evict_oldest_except(&mut self, keep_key: Option<(u16, u16)>) -> bool {
        let oldest_key = self
            .buffers
            .iter()
            .filter(|(&key, _)| Some(key) != keep_key)
            .min_by_key(|(_, buf)| buf.last_updated_seq)
            .map(|(&key, _)| key);
        if let Some(key) = oldest_key {
            self.remove_buffer(key);
            true
        } else {
            false
        }
    }

    // 集約フラグA=1のSIペイロードを複数メッセージへ展開する
    fn unpack_aggregated_si(chunk: &[u8], h_flag: bool) -> Vec<Vec<u8>> {
        let mut messages = Vec::new();
        let mut cur = 0usize;
        while cur < chunk.len() {
            let (msg_len, hdr_len) = if h_flag {
                if cur + 2 > chunk.len() {
                    break;
                }
                (
                    usize::from(u16::from_be_bytes([chunk[cur], chunk[cur + 1]])),
                    2,
                )
            } else {
                if cur + 4 > chunk.len() {
                    break;
                }
                (
                    u32::from_be_bytes([chunk[cur], chunk[cur + 1], chunk[cur + 2], chunk[cur + 3]])
                        as usize,
                    4,
                )
            };
            cur += hdr_len;
            if msg_len == 0 {
                break;
            }
            let Some(end) = cur.checked_add(msg_len) else {
                break;
            };
            if end > chunk.len() {
                break;
            }
            if msg_len <= MAX_SI_MESSAGE_LEN {
                messages.push(chunk[cur..end].to_vec());
            }
            cur = end;
        }
        messages
    }

    /// CIDとPID指定でSIペイロードを投入し完了した全SIメッセージを返す
    pub fn push_for_context(
        &mut self,
        cid: u16,
        packet_id: u16,
        mmtp_payload: &[u8],
    ) -> Vec<Vec<u8>> {
        if mmtp_payload.len() < 2 {
            return Vec::new();
        }
        let key = (cid, packet_id);
        let f_i = mmtp_payload[0] >> 6;
        let h_flag = (mmtp_payload[0] & 0x02) != 0;
        let a_flag = (mmtp_payload[0] & 0x01) != 0;
        let frag_counter = mmtp_payload[1];
        let chunk = &mmtp_payload[2..];

        if a_flag && f_i != SI_FRAG_COMPLETE {
            self.remove_buffer(key);
            return Vec::new();
        }

        match f_i {
            SI_FRAG_COMPLETE => {
                self.remove_buffer(key);
                if a_flag {
                    return Self::unpack_aggregated_si(chunk, h_flag);
                }
                if chunk.len() > MAX_SI_MESSAGE_LEN {
                    return Vec::new();
                }
                vec![chunk.to_vec()]
            }
            SI_FRAG_FIRST => {
                self.remove_buffer(key);
                if chunk.len() > MAX_SI_MESSAGE_LEN || chunk.len() > self.max_total_bytes {
                    return Vec::new();
                }
                while self.buffers.len() >= MAX_SI_BUFFERS
                    || self.total_buffered_bytes.saturating_add(chunk.len()) > self.max_total_bytes
                {
                    if !self.evict_oldest_except(None) {
                        return Vec::new();
                    }
                }
                let seq = self.next_seq;
                self.next_seq = self.next_seq.wrapping_add(1);
                self.total_buffered_bytes += chunk.len();
                self.buffers.insert(
                    key,
                    SiFragmentBuffer {
                        data: chunk.to_vec(),
                        last_frag_counter: frag_counter,
                        last_updated_seq: seq,
                    },
                );
                Vec::new()
            }
            SI_FRAG_MIDDLE => {
                let Some((cur_len, last_counter)) = self
                    .buffers
                    .get(&key)
                    .map(|buf| (buf.data.len(), buf.last_frag_counter))
                else {
                    return Vec::new();
                };
                let counter_bad = if last_counter > 0 {
                    frag_counter != last_counter - 1
                } else {
                    frag_counter != 0
                };
                let new_len = cur_len.saturating_add(chunk.len());
                if counter_bad || new_len > MAX_SI_MESSAGE_LEN || new_len > self.max_total_bytes {
                    self.remove_buffer(key);
                    return Vec::new();
                }
                while self.total_buffered_bytes.saturating_add(chunk.len()) > self.max_total_bytes {
                    if !self.evict_oldest_except(Some(key)) {
                        self.remove_buffer(key);
                        return Vec::new();
                    }
                }
                let seq = self.next_seq;
                self.next_seq = self.next_seq.wrapping_add(1);
                if let Some(buf) = self.buffers.get_mut(&key) {
                    buf.data.extend_from_slice(chunk);
                    buf.last_frag_counter = frag_counter;
                    buf.last_updated_seq = seq;
                    self.total_buffered_bytes += chunk.len();
                }
                Vec::new()
            }
            SI_FRAG_LAST => {
                let Some(mut buf) = self.remove_buffer(key) else {
                    return Vec::new();
                };
                if frag_counter != 0 {
                    return Vec::new();
                }
                if buf.last_frag_counter > 0 && frag_counter != buf.last_frag_counter - 1 {
                    return Vec::new();
                }
                if buf.data.len().saturating_add(chunk.len()) > MAX_SI_MESSAGE_LEN {
                    return Vec::new();
                }
                buf.data.extend_from_slice(chunk);
                vec![buf.data]
            }
            _ => Vec::new(),
        }
    }

    /// 既定CID 0で2バイトSIヘッダ付きMMTPペイロードを投入し先頭完了メッセージを返す
    pub fn push_si_payload(&mut self, packet_id: u16, mmtp_payload: &[u8]) -> Option<Vec<u8>> {
        self.push_for_context(0, packet_id, mmtp_payload)
            .into_iter()
            .next()
    }
}

// ARIB STD-B60のタグ範囲規則に従い記述子長フィールドのバイト幅を返す
fn descriptor_length_width(tag: u16) -> usize {
    match tag {
        0x0000..=0x3FFF | 0x8000..=0xEFFF => 1,
        0x4000..=0x6FFF | 0xF000..=0xFFFF => 2,
        0x7000..=0x7FFF => 4,
    }
}

// バッファの指定位置からMMT-SI記述子を1件読み取りタグと本体スライスと次位置を返す
fn read_descriptor(buf: &[u8], offset: usize) -> Result<(u16, &[u8], usize), TableError> {
    if offset + 2 > buf.len() {
        return Err(TableError::InvalidDescriptor("記述子タグが不足しています"));
    }
    let tag = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
    let len_width = descriptor_length_width(tag);
    let len_end = offset + 2 + len_width;
    if len_end > buf.len() {
        return Err(TableError::InvalidDescriptor("記述子長が不足しています"));
    }
    let body_len = match len_width {
        1 => usize::from(buf[offset + 2]),
        2 => usize::from(u16::from_be_bytes([buf[offset + 2], buf[offset + 3]])),
        4 => u32::from_be_bytes([
            buf[offset + 2],
            buf[offset + 3],
            buf[offset + 4],
            buf[offset + 5],
        ]) as usize,
        _ => unreachable!(),
    };
    let body_end = len_end
        .checked_add(body_len)
        .ok_or(TableError::InvalidDescriptor(
            "記述子長がオーバーフローしました",
        ))?;
    if body_end > buf.len() {
        return Err(TableError::InvalidDescriptor("記述子本体が不足しています"));
    }
    Ok((tag, &buf[len_end..body_end], body_end))
}

/// 同一データフローMMTP用のアクセス制御記述子0x8004を生成する
pub fn build_access_control_descriptor(ca_system_id: u16, packet_id: u16) -> Vec<u8> {
    let ca = ca_system_id.to_be_bytes();
    let pid = packet_id.to_be_bytes();
    vec![
        (DESC_TAG_ACCESS_CONTROL >> 8) as u8,
        (DESC_TAG_ACCESS_CONTROL & 0xFF) as u8,
        0x05,
        ca[0],
        ca[1],
        LOCATION_TYPE_SAME_FLOW,
        pid[0],
        pid[1],
    ]
}

/// 指定暗号方式識別子でMMTP層スクランブラ記述子0x8005を生成する
pub fn build_scrambler_descriptor_with_scheme(cipher_scheme_id: u8) -> Vec<u8> {
    vec![
        (DESC_TAG_SCRAMBLER >> 8) as u8,
        (DESC_TAG_SCRAMBLER & 0xFF) as u8,
        0x02,
        SCRAMBLER_LAYER_MMTP_BYTE,
        cipher_scheme_id,
    ]
}

/// MMTP層AES-128用のスクランブラ記述子0x8005を生成する
pub fn build_scrambler_descriptor() -> Vec<u8> {
    build_scrambler_descriptor_with_scheme(SCRAMBLER_SYSTEM_AES128)
}

/// MH-CA契約情報記述子0x8041の最小8バイト表現を生成する
pub fn build_mh_ca_contract_info_descriptor(ca_system_id: u16) -> Vec<u8> {
    let [hi, lo] = ca_system_id.to_be_bytes();
    vec![
        (DESC_TAG_MH_CA_CONTRACT_INFO >> 8) as u8,
        (DESC_TAG_MH_CA_CONTRACT_INFO & 0xFF) as u8,
        0x05,
        hi,
        lo,
        0x10,
        0x00,
        0x00,
    ]
}

/// MMT_general_location_infoを読み進め解析済み位置情報と次位置を返す
pub fn parse_mmt_general_location_info(
    buf: &[u8],
    offset: usize,
) -> Result<(MmtLocation, usize), TableError> {
    if offset >= buf.len() {
        return Err(TableError::Truncated("MMT_general_location_info"));
    }
    let location_type = buf[offset];
    match location_type {
        LOCATION_TYPE_SAME_FLOW => {
            if offset + 3 > buf.len() {
                return Err(TableError::Truncated("location_type 0x00のpacket_id"));
            }
            let pid = u16::from_be_bytes([buf[offset + 1], buf[offset + 2]]);
            Ok((MmtLocation::SameFlowPid(pid), offset + 3))
        }
        0x01 => {
            if offset + 13 > buf.len() {
                return Err(TableError::Truncated("location_type 0x01"));
            }
            let src = [
                buf[offset + 1],
                buf[offset + 2],
                buf[offset + 3],
                buf[offset + 4],
            ];
            let dst = [
                buf[offset + 5],
                buf[offset + 6],
                buf[offset + 7],
                buf[offset + 8],
            ];
            let dst_port = u16::from_be_bytes([buf[offset + 9], buf[offset + 10]]);
            let packet_id = u16::from_be_bytes([buf[offset + 11], buf[offset + 12]]);
            Ok((
                MmtLocation::Ipv4Udp {
                    src,
                    dst,
                    dst_port,
                    packet_id,
                },
                offset + 13,
            ))
        }
        0x02 => {
            if offset + 37 > buf.len() {
                return Err(TableError::Truncated("location_type 0x02"));
            }
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&buf[offset + 1..offset + 17]);
            dst.copy_from_slice(&buf[offset + 17..offset + 33]);
            let dst_port = u16::from_be_bytes([buf[offset + 33], buf[offset + 34]]);
            let packet_id = u16::from_be_bytes([buf[offset + 35], buf[offset + 36]]);
            Ok((
                MmtLocation::Ipv6Udp {
                    src,
                    dst,
                    dst_port,
                    packet_id,
                },
                offset + 37,
            ))
        }
        0x03 => {
            if offset + 7 > buf.len() {
                return Err(TableError::Truncated("location_type 0x03"));
            }
            Ok((MmtLocation::Other { location_type }, offset + 7))
        }
        0x04 => {
            if offset + 37 > buf.len() {
                return Err(TableError::Truncated("location_type 0x04"));
            }
            Ok((MmtLocation::Other { location_type }, offset + 37))
        }
        0x05 => {
            if offset + 2 > buf.len() {
                return Err(TableError::Truncated("location_type 0x05のURL長"));
            }
            let url_len = usize::from(buf[offset + 1]);
            if offset + 2 + url_len > buf.len() {
                return Err(TableError::Truncated("location_type 0x05のURL本体"));
            }
            Ok((MmtLocation::Other { location_type }, offset + 2 + url_len))
        }
        0x06 | 0x0C => Ok((MmtLocation::Other { location_type }, offset + 1)),
        0x07 => {
            if offset + 3 > buf.len() {
                return Err(TableError::Truncated("location_type 0x07"));
            }
            Ok((MmtLocation::Other { location_type }, offset + 3))
        }
        0x08 | 0x0A => {
            if offset + 11 > buf.len() {
                return Err(TableError::Truncated("location_type 0x08または0x0A"));
            }
            Ok((MmtLocation::Other { location_type }, offset + 11))
        }
        0x09 | 0x0B => {
            if offset + 35 > buf.len() {
                return Err(TableError::Truncated("location_type 0x09または0x0B"));
            }
            Ok((MmtLocation::Other { location_type }, offset + 35))
        }
        _ => Err(TableError::UnsupportedFormat(
            "未知のMMT_general_location_info種別です",
        )),
    }
}

// アクセス制御記述子0x8004本体からCA_system_IDと位置情報を抽出する
fn parse_access_control_descriptor_body(body: &[u8]) -> Result<CaDescriptor, TableError> {
    if body.len() < 3 {
        return Err(TableError::InvalidDescriptor(
            "アクセス制御記述子本体が3バイト未満です",
        ));
    }
    let ca_system_id = u16::from_be_bytes([body[0], body[1]]);
    let (location, _) = parse_mmt_general_location_info(body, 2)?;
    Ok(CaDescriptor {
        ca_system_id,
        location,
    })
}

// スクランブラ記述子0x8005本体から層種別と暗号方式識別子を抽出する
fn parse_scrambling_descriptor_body(body: &[u8]) -> Result<ScramblingDescriptor, TableError> {
    if body.len() < 2 {
        return Err(TableError::InvalidDescriptor(
            "スクランブラ記述子本体が2バイト未満です",
        ));
    }
    Ok(ScramblingDescriptor {
        layer_type: body[0] >> 6,
        encryption_algorithm_id: body[1],
    })
}

// メッセージ認証方式記述子0x8006本体からアルゴリズム識別子と追加バイト列を抽出する
fn parse_message_auth_descriptor_body(body: &[u8]) -> Result<MessageAuthDescriptor, TableError> {
    if body.is_empty() {
        return Err(TableError::InvalidDescriptor(
            "メッセージ認証方式記述子本体が空です",
        ));
    }
    Ok(MessageAuthDescriptor {
        mac_algorithm_id: body[0],
        extra: body[1..].to_vec(),
    })
}

// PAメッセージ内の1テーブル要素
struct PaTableEntry<'a> {
    table_id: u8,
    version: u8,
    body: &'a [u8],
}

// 解析済みPAメッセージ構造
struct ParsedPaMessage<'a> {
    pa_version: u8,
    has_directory: bool,
    tables: Vec<PaTableEntry<'a>>,
}

// ARIB STD-B60 Table 7-1のPAメッセージを解析し単一互換形式とディレクトリ形式の両方を展開する
fn parse_pa_message(si_msg: &[u8]) -> Result<ParsedPaMessage<'_>, TableError> {
    if si_msg.len() < 8 {
        return Err(TableError::Truncated("PAメッセージヘッダ"));
    }
    let msg_id = u16::from_be_bytes([si_msg[0], si_msg[1]]);
    if msg_id != MSG_ID_PA {
        return Err(TableError::InvalidMessageId {
            expected: MSG_ID_PA,
            actual: msg_id,
        });
    }
    let pa_version = si_msg[2];
    let pa_len = u32::from_be_bytes([si_msg[3], si_msg[4], si_msg[5], si_msg[6]]) as usize;
    let expected_total = 7usize
        .checked_add(pa_len)
        .ok_or(TableError::LengthOverflow {
            field: "PAメッセージ長",
            actual: pa_len,
            max: usize::MAX,
        })?;
    if expected_total != si_msg.len() {
        return Err(TableError::LengthMismatch {
            field: "PAメッセージ長",
            expected: expected_total,
            actual: si_msg.len(),
        });
    }

    let number_of_tables = usize::from(si_msg[7]);
    if number_of_tables == 0 {
        if si_msg.len() < 12 {
            return Err(TableError::Truncated("PA内単一テーブルヘッダ"));
        }
        let table_id = si_msg[8];
        let version = si_msg[9];
        let table_len = usize::from(u16::from_be_bytes([si_msg[10], si_msg[11]]));
        if 12 + table_len != si_msg.len() {
            return Err(TableError::LengthMismatch {
                field: "PA内テーブル長",
                expected: 12 + table_len,
                actual: si_msg.len(),
            });
        }
        return Ok(ParsedPaMessage {
            pa_version,
            has_directory: false,
            tables: vec![PaTableEntry {
                table_id,
                version,
                body: &si_msg[12..],
            }],
        });
    }

    let dir_bytes = number_of_tables * 4;
    let payload_start = 8 + dir_bytes;
    if payload_start > si_msg.len() {
        return Err(TableError::Truncated("PAテーブルディレクトリ"));
    }

    let mut tables = Vec::with_capacity(number_of_tables);
    let mut cur = payload_start;
    for idx in 0..number_of_tables {
        let dir_off = 8 + idx * 4;
        let dir_table_id = si_msg[dir_off];
        let dir_version = si_msg[dir_off + 1];
        let dir_table_len = usize::from(u16::from_be_bytes([
            si_msg[dir_off + 2],
            si_msg[dir_off + 3],
        ]));
        if dir_table_len < 4 {
            return Err(TableError::Truncated("PAディレクトリ指定のテーブルヘッダ"));
        }
        let table_end = cur
            .checked_add(dir_table_len)
            .ok_or(TableError::LengthOverflow {
                field: "PAディレクトリ内テーブル長",
                actual: dir_table_len,
                max: usize::MAX,
            })?;
        if table_end > si_msg.len() {
            return Err(TableError::Truncated("PAディレクトリ指定のテーブル本体"));
        }

        let raw = &si_msg[cur..table_end];
        if raw[0] != dir_table_id {
            return Err(TableError::InvalidTableId {
                expected: "PAディレクトリ指定テーブルID",
                actual: raw[0],
            });
        }
        if raw[1] != dir_version {
            return Err(TableError::UnsupportedFormat(
                "PAディレクトリとテーブルヘッダのversionが一致しません",
            ));
        }
        let inner_len = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
        if 4 + inner_len != dir_table_len {
            return Err(TableError::LengthMismatch {
                field: "PAディレクトリ内テーブル長",
                expected: 4 + inner_len,
                actual: dir_table_len,
            });
        }

        tables.push(PaTableEntry {
            table_id: dir_table_id,
            version: dir_version,
            body: &raw[4..],
        });
        cur = table_end;
    }

    if cur != si_msg.len() {
        return Err(TableError::LengthMismatch {
            field: "PAメッセージペイロード長",
            expected: cur,
            actual: si_msg.len(),
        });
    }

    Ok(ParsedPaMessage {
        pa_version,
        has_directory: true,
        tables,
    })
}

// PAメッセージから指定テーブルIDの最初のエントリを抽出する
fn find_pa_table<'a>(
    si_msg: &'a [u8],
    expected_table_id: u8,
    expected_table_name: &'static str,
) -> Result<(u8, u8, &'a [u8]), TableError> {
    let pa = parse_pa_message(si_msg)?;
    if let Some(entry) = pa.tables.iter().find(|t| t.table_id == expected_table_id) {
        return Ok((pa.pa_version, entry.version, entry.body));
    }
    let actual = pa.tables.first().map_or(0, |t| t.table_id);
    Err(TableError::InvalidTableId {
        expected: expected_table_name,
        actual,
    })
}

/// PAメッセージ内のPLTからservice_idとMPTのPID組一覧を抽出する
pub fn parse_pa_plt(si_msg: &[u8]) -> Result<Vec<(u16, u16)>, TableError> {
    let (_, _, body) = find_pa_table(si_msg, TABLE_ID_PLT, "PLT 0x80")?;
    if body.is_empty() {
        return Err(TableError::Truncated("PLTのnum_of_package"));
    }
    let num_of_package = usize::from(body[0]);
    let mut cur = 1usize;
    let mut entries = Vec::with_capacity(num_of_package);

    for _ in 0..num_of_package {
        if cur >= body.len() {
            return Err(TableError::Truncated("PLTのMMT_package_id_length"));
        }
        let pkg_id_len = usize::from(body[cur]);
        cur += 1;
        if cur + pkg_id_len > body.len() {
            return Err(TableError::Truncated("PLTのMMT_package_id"));
        }
        let pkg_id_bytes = &body[cur..cur + pkg_id_len];
        cur += pkg_id_len;

        let (loc, next_cur) = parse_mmt_general_location_info(body, cur)?;
        cur = next_cur;

        if pkg_id_len == 2 {
            if let Some(mpt_pid) = loc.same_flow_pid() {
                let service_id = u16::from_be_bytes([pkg_id_bytes[0], pkg_id_bytes[1]]);
                entries.push((service_id, mpt_pid));
            }
        }
    }

    if cur >= body.len() {
        return Err(TableError::Truncated("PLTのnum_of_ip_delivery"));
    }
    let num_of_ip_delivery = usize::from(body[cur]);
    cur += 1;

    for _ in 0..num_of_ip_delivery {
        if cur + 5 > body.len() {
            return Err(TableError::Truncated("PLTのip_deliveryヘッダ"));
        }
        cur += 4;
        let location_type = body[cur];
        cur += 1;
        match location_type {
            0x01 => {
                if cur + 10 > body.len() {
                    return Err(TableError::Truncated("PLTのip_delivery IPv4ロケーション"));
                }
                cur += 10;
            }
            0x02 => {
                if cur + 34 > body.len() {
                    return Err(TableError::Truncated("PLTのip_delivery IPv6ロケーション"));
                }
                cur += 34;
            }
            0x05 => {
                if cur >= body.len() {
                    return Err(TableError::Truncated("PLTのip_delivery URL長"));
                }
                let url_len = usize::from(body[cur]);
                cur += 1;
                if cur + url_len > body.len() {
                    return Err(TableError::Truncated("PLTのip_delivery URL本体"));
                }
                cur += url_len;
            }
            _ => {
                return Err(TableError::UnsupportedFormat(
                    "未知のPLT ip_delivery location_typeです",
                ));
            }
        }

        if cur + 2 > body.len() {
            return Err(TableError::Truncated("PLTのip_delivery記述子長"));
        }
        let desc_loop_len = usize::from(u16::from_be_bytes([body[cur], body[cur + 1]]));
        cur += 2;
        let desc_end = cur + desc_loop_len;
        if desc_end > body.len() {
            return Err(TableError::Truncated("PLTのip_delivery記述子領域"));
        }
        let mut d_cur = cur;
        while d_cur < desc_end {
            let (_, _, next_d) = read_descriptor(&body[..desc_end], d_cur)?;
            d_cur = next_d;
        }
        cur = desc_end;
    }

    if cur != body.len() {
        return Err(TableError::LengthMismatch {
            field: "PLT本体長",
            expected: cur,
            actual: body.len(),
        });
    }

    Ok(entries)
}

// MPT内1アセットの固定部およびロケーション部を解析して位置情報一覧と記述子長位置を返す
fn parse_mpt_asset_prefix(
    body: &[u8],
    start: usize,
) -> Result<(Vec<MmtLocation>, usize), TableError> {
    let mut cur = start;
    if cur >= body.len() {
        return Err(TableError::Truncated("MPTアセットのidentifier_type"));
    }
    let identifier_type = body[cur];
    cur += 1;
    if identifier_type != 0x00 {
        return Err(TableError::UnsupportedFormat(
            "未対応のMPTアセットidentifier_typeです",
        ));
    }
    if cur + 5 > body.len() {
        return Err(TableError::Truncated("MPTアセットのasset_idヘッダ"));
    }
    cur += 4;
    let asset_id_len = usize::from(body[cur]);
    cur += 1;
    if cur + asset_id_len + 4 + 1 > body.len() {
        return Err(TableError::Truncated(
            "MPTアセットのasset_typeおよびクロック情報",
        ));
    }
    cur += asset_id_len;
    cur += 4;
    let clock_relation_flag = body[cur] & 0x01;
    cur += 1;
    if clock_relation_flag == 1 {
        if cur + 2 > body.len() {
            return Err(TableError::Truncated("MPTアセットのクロック関連付け情報"));
        }
        let timescale_flag = body[cur + 1] & 0x01;
        cur += 2;
        if timescale_flag == 1 {
            if cur + 4 > body.len() {
                return Err(TableError::Truncated("MPTアセットのasset_timescale"));
            }
            cur += 4;
        }
    }

    if cur >= body.len() {
        return Err(TableError::Truncated("MPTアセットのlocation_count"));
    }
    let location_count = usize::from(body[cur]);
    cur += 1;
    let mut locations = Vec::with_capacity(location_count);
    for _ in 0..location_count {
        let (loc, next_cur) = parse_mmt_general_location_info(body, cur)?;
        locations.push(loc);
        cur = next_cur;
    }

    Ok((locations, cur))
}

// 単一MPTテーブル本体を解析してParsedMptを返す
fn parse_mpt_entry(mpt_version: u8, body: &[u8]) -> Result<ParsedMpt, TableError> {
    if body.len() < 2 {
        return Err(TableError::Truncated("MPTのパッケージ識別子ヘッダ"));
    }
    let pkg_id_len = usize::from(body[1]);
    if pkg_id_len != 2 {
        return Err(TableError::UnsupportedFormat(
            "MPTのMMT_package_id_lengthが2ではありません",
        ));
    }
    if 2 + pkg_id_len + 2 > body.len() {
        return Err(TableError::Truncated("MPT記述子長"));
    }
    let service_id = u16::from_be_bytes([body[2], body[3]]);
    let mpt_desc_len = usize::from(u16::from_be_bytes([body[4], body[5]]));
    let mpt_desc_start = 6usize;
    let mpt_desc_end = mpt_desc_start + mpt_desc_len;
    if mpt_desc_end >= body.len() {
        return Err(TableError::Truncated("MPT記述子領域またはnumber_of_assets"));
    }

    let mut mpt_ca_descriptors = Vec::new();
    let mut ca_descriptors = Vec::new();
    let mut mpt_scrambling_desc = None;
    let mut mpt_mac_desc = None;
    let mut d_cur = mpt_desc_start;
    while d_cur < mpt_desc_end {
        let (tag, desc_body, next_d) = read_descriptor(&body[..mpt_desc_end], d_cur)?;
        match tag {
            DESC_TAG_ACCESS_CONTROL => {
                let ca_desc = parse_access_control_descriptor_body(desc_body)?;
                if let Some(pid) = ca_desc.location.same_flow_pid() {
                    ca_descriptors.push((ca_desc.ca_system_id, pid));
                }
                mpt_ca_descriptors.push(ca_desc);
            }
            DESC_TAG_SCRAMBLER => {
                if mpt_scrambling_desc.is_none() {
                    mpt_scrambling_desc = Some(parse_scrambling_descriptor_body(desc_body)?);
                }
            }
            DESC_TAG_MSG_AUTH if mpt_mac_desc.is_none() => {
                mpt_mac_desc = Some(parse_message_auth_descriptor_body(desc_body)?);
            }
            _ => {}
        }
        d_cur = next_d;
    }
    let (ca_system_id, ecm_pid) = match ca_descriptors.first().copied() {
        Some((ca_id, pid)) => (Some(ca_id), Some(pid)),
        None => (None, None),
    };

    let num_assets = usize::from(body[mpt_desc_end]);
    let mut cur = mpt_desc_end + 1;
    let mut asset_pids = Vec::new();
    let mut excluded_asset_pids = Vec::new();
    let mut assets = Vec::new();

    for _ in 0..num_assets {
        let (locations, desc_len_pos) = parse_mpt_asset_prefix(body, cur)?;
        if desc_len_pos + 2 > body.len() {
            return Err(TableError::Truncated("MPTアセット記述子長"));
        }
        let asset_desc_len = usize::from(u16::from_be_bytes([
            body[desc_len_pos],
            body[desc_len_pos + 1],
        ]));
        let asset_desc_start = desc_len_pos + 2;
        let asset_desc_end = asset_desc_start + asset_desc_len;
        if asset_desc_end > body.len() {
            return Err(TableError::Truncated("MPTアセット記述子領域"));
        }

        let mut asset_ca_descriptors = Vec::new();
        let mut is_excluded = false;
        let mut ad_cur = asset_desc_start;
        while ad_cur < asset_desc_end {
            let (tag, desc_body, next_ad) = read_descriptor(&body[..asset_desc_end], ad_cur)?;
            if tag == DESC_TAG_ACCESS_CONTROL {
                let ca_desc = parse_access_control_descriptor_body(desc_body)?;
                if ca_desc.location.same_flow_pid() == Some(UNSCRAMBLED_ASSET_MARKER_PID) {
                    is_excluded = true;
                }
                asset_ca_descriptors.push(ca_desc);
            }
            ad_cur = next_ad;
        }

        for loc in locations {
            let pid_opt = loc.packet_id();
            if let Some(pid) = loc.same_flow_pid() {
                asset_pids.push(pid);
                if is_excluded && !excluded_asset_pids.contains(&pid) {
                    excluded_asset_pids.push(pid);
                }
            }
            assets.push(ParsedAsset {
                location: loc,
                packet_id: pid_opt,
                ca_descriptors: asset_ca_descriptors.clone(),
            });
        }

        cur = asset_desc_end;
    }

    if cur != body.len() {
        return Err(TableError::LengthMismatch {
            field: "MPT本体長",
            expected: cur,
            actual: body.len(),
        });
    }

    Ok(ParsedMpt {
        version: mpt_version,
        service_id,
        asset_pids,
        ecm_pid,
        ca_system_id,
        ca_descriptors,
        mpt_ca_descriptors,
        mpt_scrambling_desc,
        mpt_mac_desc,
        assets,
        excluded_asset_pids,
    })
}

/// PAメッセージ内の全MPTを解析して一覧を返す
pub fn parse_pa_mpts(pa_msg: &[u8]) -> Vec<ParsedMpt> {
    let Ok(pa) = parse_pa_message(pa_msg) else {
        return Vec::new();
    };
    let mut mpts = Vec::new();
    for entry in pa.tables {
        if entry.table_id == TABLE_ID_MPT {
            if let Ok(parsed) = parse_mpt_entry(entry.version, entry.body) {
                mpts.push(parsed);
            }
        }
    }
    mpts
}

/// PAメッセージ内の先頭MPTを解析してサービス情報とアセットPIDとCA情報を返す
pub fn parse_pa_mpt(si_msg: &[u8]) -> Result<ParsedMpt, TableError> {
    let (_, mpt_version, body) = find_pa_table(si_msg, TABLE_ID_MPT, "MPT 0x20")?;
    parse_mpt_entry(mpt_version, body)
}

// 記述子ループから指定タグ群を除去したバイト列を返す
fn filter_descriptors(desc_slice: &[u8], remove_tags: &[u16]) -> Result<Vec<u8>, TableError> {
    let mut out = Vec::with_capacity(desc_slice.len());
    let mut cur = 0usize;
    while cur < desc_slice.len() {
        let (tag, _, next_cur) = read_descriptor(desc_slice, cur)?;
        if !remove_tags.contains(&tag) {
            out.extend_from_slice(&desc_slice[cur..next_cur]);
        }
        cur = next_cur;
    }
    Ok(out)
}

// 他CA_system_IDの0x8004と非対象記述子を保持しつつ自CA_system_IDの0x8004と指定タグを除去する
fn filter_descriptors_except_other_ca(
    desc_slice: &[u8],
    target_ca_system_id: u16,
    remove_tags: &[u16],
) -> Result<Vec<u8>, TableError> {
    let mut out = Vec::with_capacity(desc_slice.len());
    let mut cur = 0usize;
    while cur < desc_slice.len() {
        let (tag, desc_body, next_cur) = read_descriptor(desc_slice, cur)?;
        let should_drop = if tag == DESC_TAG_ACCESS_CONTROL {
            desc_body.len() >= 2
                && u16::from_be_bytes([desc_body[0], desc_body[1]]) == target_ca_system_id
        } else {
            remove_tags.contains(&tag)
        };
        if !should_drop {
            out.extend_from_slice(&desc_slice[cur..next_cur]);
        }
        cur = next_cur;
    }
    Ok(out)
}

/// 記述子ループから0x8004と0x8005と0x8006を除去したバイト列を返す
pub fn strip_ca_descriptors(desc_slice: &[u8]) -> Result<Vec<u8>, TableError> {
    filter_descriptors(
        desc_slice,
        &[
            DESC_TAG_ACCESS_CONTROL,
            DESC_TAG_SCRAMBLER,
            DESC_TAG_MSG_AUTH,
        ],
    )
}

// 単一互換形式またはテーブルディレクトリ形式でPAメッセージを構築する
fn build_pa_message(
    pa_version: u8,
    has_directory: bool,
    tables: &[(u8, u8, &[u8])],
) -> Result<Vec<u8>, TableError> {
    if !has_directory {
        let &(table_id, table_ver, table_body) = tables.first().ok_or(
            TableError::UnsupportedFormat("PAメッセージにテーブルが含まれていません"),
        )?;
        if table_body.len() > usize::from(u16::MAX) {
            return Err(TableError::LengthOverflow {
                field: "PAテーブル長",
                actual: table_body.len(),
                max: usize::from(u16::MAX),
            });
        }
        let pa_len = 1 + 4 + table_body.len();
        let mut out = Vec::with_capacity(7 + pa_len);
        out.extend_from_slice(&MSG_ID_PA.to_be_bytes());
        out.push(pa_version);
        out.extend_from_slice(&(pa_len as u32).to_be_bytes());
        out.push(0x00);
        out.push(table_id);
        out.push(table_ver);
        out.extend_from_slice(&(table_body.len() as u16).to_be_bytes());
        out.extend_from_slice(table_body);
        return Ok(out);
    }

    if tables.is_empty() || tables.len() > usize::from(u8::MAX) {
        return Err(TableError::LengthOverflow {
            field: "PAテーブル数",
            actual: tables.len(),
            max: usize::from(u8::MAX),
        });
    }

    let mut payload_total = 0usize;
    for &(_, _, body) in tables {
        let full_len = 4usize
            .checked_add(body.len())
            .ok_or(TableError::LengthOverflow {
                field: "PAディレクトリ内テーブル長",
                actual: usize::MAX,
                max: usize::from(u16::MAX),
            })?;
        if full_len > usize::from(u16::MAX) {
            return Err(TableError::LengthOverflow {
                field: "PAディレクトリ内テーブル長",
                actual: full_len,
                max: usize::from(u16::MAX),
            });
        }
        payload_total = payload_total
            .checked_add(full_len)
            .ok_or(TableError::LengthOverflow {
                field: "PAメッセージ長",
                actual: usize::MAX,
                max: u32::MAX as usize,
            })?;
    }

    let pa_len = 1usize
        .checked_add(tables.len() * 4)
        .and_then(|v| v.checked_add(payload_total))
        .ok_or(TableError::LengthOverflow {
            field: "PAメッセージ長",
            actual: usize::MAX,
            max: u32::MAX as usize,
        })?;
    if pa_len > u32::MAX as usize {
        return Err(TableError::LengthOverflow {
            field: "PAメッセージ長",
            actual: pa_len,
            max: u32::MAX as usize,
        });
    }

    let mut out = Vec::with_capacity(7 + pa_len);
    out.extend_from_slice(&MSG_ID_PA.to_be_bytes());
    out.push(pa_version);
    out.extend_from_slice(&(pa_len as u32).to_be_bytes());
    out.push(tables.len() as u8);

    for &(table_id, table_ver, body) in tables {
        let full_len = (4 + body.len()) as u16;
        out.push(table_id);
        out.push(table_ver);
        out.extend_from_slice(&full_len.to_be_bytes());
    }
    for &(table_id, table_ver, body) in tables {
        out.push(table_id);
        out.push(table_ver);
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend_from_slice(body);
    }

    Ok(out)
}

// MPT本体へ自CAの0x8004と指定暗号方式の0x8005を統合し除外アセットに0xFFFFを付与する
fn rewrite_mpt_body_add_ca(
    body: &[u8],
    ca_system_id: u16,
    ecm_pid: u16,
    excluded_pids: &[u16],
    cipher_scheme_id: u8,
) -> Result<Vec<u8>, TableError> {
    if body.len() < 2 {
        return Err(TableError::Truncated("MPTのパッケージ識別子ヘッダ"));
    }
    let pkg_id_len = usize::from(body[1]);
    let mpt_desc_len_pos = 2 + pkg_id_len;
    if mpt_desc_len_pos + 2 > body.len() {
        return Err(TableError::Truncated("MPT記述子長"));
    }
    let mpt_desc_len = usize::from(u16::from_be_bytes([
        body[mpt_desc_len_pos],
        body[mpt_desc_len_pos + 1],
    ]));
    let mpt_desc_start = mpt_desc_len_pos + 2;
    let mpt_desc_end = mpt_desc_start + mpt_desc_len;
    if mpt_desc_end >= body.len() {
        return Err(TableError::Truncated("MPT記述子領域またはnumber_of_assets"));
    }

    let mut new_mpt_descs = filter_descriptors_except_other_ca(
        &body[mpt_desc_start..mpt_desc_end],
        ca_system_id,
        &[DESC_TAG_SCRAMBLER],
    )?;
    new_mpt_descs.extend_from_slice(&build_access_control_descriptor(ca_system_id, ecm_pid));
    new_mpt_descs.extend_from_slice(&build_scrambler_descriptor_with_scheme(cipher_scheme_id));
    if new_mpt_descs.len() > usize::from(u16::MAX) {
        return Err(TableError::LengthOverflow {
            field: "MPT記述子長",
            actual: new_mpt_descs.len(),
            max: usize::from(u16::MAX),
        });
    }

    let num_assets = usize::from(body[mpt_desc_end]);
    let mut new_body = Vec::with_capacity(body.len() + 32);
    new_body.extend_from_slice(&body[..mpt_desc_len_pos]);
    new_body.extend_from_slice(&(new_mpt_descs.len() as u16).to_be_bytes());
    new_body.extend_from_slice(&new_mpt_descs);
    new_body.push(body[mpt_desc_end]);

    let mut cur = mpt_desc_end + 1;
    for _ in 0..num_assets {
        let asset_start = cur;
        let (locations, desc_len_pos) = parse_mpt_asset_prefix(body, cur)?;
        if desc_len_pos + 2 > body.len() {
            return Err(TableError::Truncated("MPTアセット記述子長"));
        }
        let asset_desc_len = usize::from(u16::from_be_bytes([
            body[desc_len_pos],
            body[desc_len_pos + 1],
        ]));
        let asset_desc_start = desc_len_pos + 2;
        let asset_desc_end = asset_desc_start + asset_desc_len;
        if asset_desc_end > body.len() {
            return Err(TableError::Truncated("MPTアセット記述子領域"));
        }

        let is_excluded = locations
            .iter()
            .filter_map(MmtLocation::same_flow_pid)
            .any(|pid| excluded_pids.contains(&pid));
        let mut new_asset_descs = filter_descriptors_except_other_ca(
            &body[asset_desc_start..asset_desc_end],
            ca_system_id,
            &[],
        )?;
        if is_excluded {
            new_asset_descs.extend_from_slice(&build_access_control_descriptor(
                ca_system_id,
                UNSCRAMBLED_ASSET_MARKER_PID,
            ));
        }
        if new_asset_descs.len() > usize::from(u16::MAX) {
            return Err(TableError::LengthOverflow {
                field: "MPTアセット記述子長",
                actual: new_asset_descs.len(),
                max: usize::from(u16::MAX),
            });
        }

        new_body.extend_from_slice(&body[asset_start..desc_len_pos]);
        new_body.extend_from_slice(&(new_asset_descs.len() as u16).to_be_bytes());
        new_body.extend_from_slice(&new_asset_descs);
        cur = asset_desc_end;
    }

    if cur != body.len() {
        return Err(TableError::LengthMismatch {
            field: "MPT本体長",
            expected: cur,
            actual: body.len(),
        });
    }

    Ok(new_body)
}

// MPT本体から0x8004と0x8005と0x8006記述子を除去する
fn rewrite_mpt_body_strip_ca(body: &[u8]) -> Result<Vec<u8>, TableError> {
    if body.len() < 2 {
        return Err(TableError::Truncated("MPTのパッケージ識別子ヘッダ"));
    }
    let pkg_id_len = usize::from(body[1]);
    let mpt_desc_len_pos = 2 + pkg_id_len;
    if mpt_desc_len_pos + 2 > body.len() {
        return Err(TableError::Truncated("MPT記述子長"));
    }
    let mpt_desc_len = usize::from(u16::from_be_bytes([
        body[mpt_desc_len_pos],
        body[mpt_desc_len_pos + 1],
    ]));
    let mpt_desc_start = mpt_desc_len_pos + 2;
    let mpt_desc_end = mpt_desc_start + mpt_desc_len;
    if mpt_desc_end >= body.len() {
        return Err(TableError::Truncated("MPT記述子領域またはnumber_of_assets"));
    }

    let stripped_mpt_descs = strip_ca_descriptors(&body[mpt_desc_start..mpt_desc_end])?;

    let num_assets = usize::from(body[mpt_desc_end]);
    let mut new_body = Vec::with_capacity(body.len());
    new_body.extend_from_slice(&body[..mpt_desc_len_pos]);
    new_body.extend_from_slice(&(stripped_mpt_descs.len() as u16).to_be_bytes());
    new_body.extend_from_slice(&stripped_mpt_descs);
    new_body.push(body[mpt_desc_end]);

    let mut cur = mpt_desc_end + 1;
    for _ in 0..num_assets {
        let asset_start = cur;
        let (_, desc_len_pos) = parse_mpt_asset_prefix(body, cur)?;
        if desc_len_pos + 2 > body.len() {
            return Err(TableError::Truncated("MPTアセット記述子長"));
        }
        let asset_desc_len = usize::from(u16::from_be_bytes([
            body[desc_len_pos],
            body[desc_len_pos + 1],
        ]));
        let asset_desc_start = desc_len_pos + 2;
        let asset_desc_end = asset_desc_start + asset_desc_len;
        if asset_desc_end > body.len() {
            return Err(TableError::Truncated("MPTアセット記述子領域"));
        }

        let stripped_asset_descs = strip_ca_descriptors(&body[asset_desc_start..asset_desc_end])?;

        new_body.extend_from_slice(&body[asset_start..desc_len_pos]);
        new_body.extend_from_slice(&(stripped_asset_descs.len() as u16).to_be_bytes());
        new_body.extend_from_slice(&stripped_asset_descs);
        cur = asset_desc_end;
    }

    if cur != body.len() {
        return Err(TableError::LengthMismatch {
            field: "MPT本体長",
            expected: cur,
            actual: body.len(),
        });
    }

    Ok(new_body)
}

// MPT本体から2バイト長のservice_idを抽出する
fn read_mpt_service_id(body: &[u8]) -> Option<u16> {
    if body.len() >= 4 && body[1] == 2 {
        Some(u16::from_be_bytes([body[2], body[3]]))
    } else {
        None
    }
}

/// PAメッセージ内の先頭MPT記述子ループへ0x8004と0x8005を挿入し除外アセットに0xFFFFを付与する
pub fn rewrite_pa_mpt_add_ca(
    si_msg: &[u8],
    ca_system_id: u16,
    ecm_pid: u16,
    excluded_pids: &[u16],
    cipher_scheme_id: u8,
    bump_version: bool,
) -> Result<Vec<u8>, TableError> {
    rewrite_pa_mpt_add_ca_for_service(
        si_msg,
        None,
        ca_system_id,
        ecm_pid,
        excluded_pids,
        cipher_scheme_id,
        bump_version,
    )
}

/// PAメッセージ内の対象service_idまたは先頭MPTのみへ0x8004と0x8005を統合し他のMPTと他CAS記述子を保持する
pub fn rewrite_pa_mpt_add_ca_for_service(
    si_msg: &[u8],
    target_service_id: Option<u16>,
    ca_system_id: u16,
    ecm_pid: u16,
    excluded_pids: &[u16],
    cipher_scheme_id: u8,
    bump_version: bool,
) -> Result<Vec<u8>, TableError> {
    let pa = parse_pa_message(si_msg)?;
    let mut found_mpt = false;
    let mut rebuilt = Vec::with_capacity(pa.tables.len());

    for entry in &pa.tables {
        let should_rewrite = !found_mpt
            && entry.table_id == TABLE_ID_MPT
            && match target_service_id {
                None => true,
                Some(target) => read_mpt_service_id(entry.body) == Some(target),
            };
        if should_rewrite {
            found_mpt = true;
            let new_body = rewrite_mpt_body_add_ca(
                entry.body,
                ca_system_id,
                ecm_pid,
                excluded_pids,
                cipher_scheme_id,
            )?;
            let next_ver = if bump_version {
                entry.version.wrapping_add(1)
            } else {
                entry.version
            };
            rebuilt.push((entry.table_id, next_ver, new_body));
        } else {
            rebuilt.push((entry.table_id, entry.version, entry.body.to_vec()));
        }
    }

    if !found_mpt {
        let actual = pa.tables.first().map_or(0, |t| t.table_id);
        return Err(TableError::InvalidTableId {
            expected: "MPT 0x20",
            actual,
        });
    }

    let next_pa_ver = if bump_version {
        pa.pa_version.wrapping_add(1)
    } else {
        pa.pa_version
    };
    let table_refs: Vec<(u8, u8, &[u8])> = rebuilt
        .iter()
        .map(|(tid, ver, body)| (*tid, *ver, body.as_slice()))
        .collect();
    build_pa_message(next_pa_ver, pa.has_directory, &table_refs)
}

/// PAメッセージ内のMPT記述子ループおよび全アセット記述子ループから0x8004と0x8005と0x8006を除去しバージョンを更新する
pub fn rewrite_pa_mpt_strip_ca(si_msg: &[u8]) -> Result<Vec<u8>, TableError> {
    let pa = parse_pa_message(si_msg)?;
    let mut found_mpt = false;
    let mut any_changed = false;
    let mut rebuilt = Vec::with_capacity(pa.tables.len());

    for entry in &pa.tables {
        if entry.table_id == TABLE_ID_MPT {
            found_mpt = true;
            let new_body = rewrite_mpt_body_strip_ca(entry.body)?;
            let changed = new_body != entry.body;
            if changed {
                any_changed = true;
            }
            let next_ver = if changed {
                entry.version.wrapping_add(1)
            } else {
                entry.version
            };
            rebuilt.push((entry.table_id, next_ver, new_body));
        } else {
            rebuilt.push((entry.table_id, entry.version, entry.body.to_vec()));
        }
    }

    if !found_mpt {
        let actual = pa.tables.first().map_or(0, |t| t.table_id);
        return Err(TableError::InvalidTableId {
            expected: "MPT 0x20",
            actual,
        });
    }

    let next_pa_ver = if any_changed {
        pa.pa_version.wrapping_add(1)
    } else {
        pa.pa_version
    };
    let table_refs: Vec<(u8, u8, &[u8])> = rebuilt
        .iter()
        .map(|(tid, ver, body)| (*tid, *ver, body.as_slice()))
        .collect();
    build_pa_message(next_pa_ver, pa.has_directory, &table_refs)
}

// CAT記述子バイト列からCAメッセージ格納のCATを構築する
fn assemble_ca_cat(
    msg_version: u8,
    cat_version: u8,
    descriptors: &[u8],
) -> Result<Vec<u8>, TableError> {
    if descriptors.len() > MAX_CAT_TABLE_LEN {
        return Err(TableError::LengthOverflow {
            field: "CATテーブル長",
            actual: descriptors.len(),
            max: MAX_CAT_TABLE_LEN,
        });
    }

    let msg_len = (4 + descriptors.len()) as u16;
    let mut out = Vec::with_capacity(5 + usize::from(msg_len));
    out.extend_from_slice(&MSG_ID_CA.to_be_bytes());
    out.push(msg_version);
    out.extend_from_slice(&msg_len.to_be_bytes());
    out.push(TABLE_ID_CAT);
    out.push(cat_version);
    out.extend_from_slice(&(descriptors.len() as u16).to_be_bytes());
    out.extend_from_slice(descriptors);
    Ok(out)
}

/// 指定暗号方式識別子でCAメッセージ格納のCATを生成する
pub fn build_ca_cat(
    version: u8,
    ca_system_id: u16,
    emm_pid: u16,
    cipher_scheme_id: u8,
) -> Result<Vec<u8>, TableError> {
    let mut descriptors = Vec::with_capacity(13);
    descriptors.extend_from_slice(&build_access_control_descriptor(ca_system_id, emm_pid));
    descriptors.extend_from_slice(&build_scrambler_descriptor_with_scheme(cipher_scheme_id));
    assemble_ca_cat(version, version, &descriptors)
}

// CAメッセージ格納CATヘッダを検証しバージョンと記述子領域を返す
fn validate_ca_cat_message(si_msg: &[u8]) -> Result<(u8, u8, &[u8]), TableError> {
    if si_msg.len() < 9 {
        return Err(TableError::Truncated("CAメッセージおよびCATヘッダ"));
    }
    let msg_id = u16::from_be_bytes([si_msg[0], si_msg[1]]);
    if msg_id != MSG_ID_CA {
        return Err(TableError::InvalidMessageId {
            expected: MSG_ID_CA,
            actual: msg_id,
        });
    }
    let msg_len = usize::from(u16::from_be_bytes([si_msg[3], si_msg[4]]));
    if 5 + msg_len != si_msg.len() {
        return Err(TableError::LengthMismatch {
            field: "CAメッセージ長",
            expected: 5 + msg_len,
            actual: si_msg.len(),
        });
    }
    let table_id = si_msg[5];
    if table_id != TABLE_ID_CAT {
        return Err(TableError::InvalidTableId {
            expected: "CAT 0x86",
            actual: table_id,
        });
    }
    let cat_len = usize::from(u16::from_be_bytes([si_msg[7], si_msg[8]]));
    if cat_len > MAX_CAT_TABLE_LEN {
        return Err(TableError::LengthOverflow {
            field: "CATテーブル長",
            actual: cat_len,
            max: MAX_CAT_TABLE_LEN,
        });
    }
    if 4 + cat_len != msg_len {
        return Err(TableError::LengthMismatch {
            field: "CATテーブル長",
            expected: 4 + cat_len,
            actual: msg_len,
        });
    }
    Ok((si_msg[2], si_msg[6], &si_msg[9..9 + cat_len]))
}

/// 既存CATの他CA_system_IDと非CA記述子を保持しつつ自CA記述子と暗号方式を更新してバージョンを上げる
pub fn rewrite_ca_cat_merge(
    existing_cat: &[u8],
    ca_system_id: u16,
    emm_pid: u16,
    cipher_scheme_id: u8,
) -> Result<Vec<u8>, TableError> {
    let (msg_ver, cat_ver, desc_slice) = validate_ca_cat_message(existing_cat)?;
    let mut new_descs =
        filter_descriptors_except_other_ca(desc_slice, ca_system_id, &[DESC_TAG_SCRAMBLER])?;
    new_descs.extend_from_slice(&build_access_control_descriptor(ca_system_id, emm_pid));
    new_descs.extend_from_slice(&build_scrambler_descriptor_with_scheme(cipher_scheme_id));
    let next_msg_ver = msg_ver.wrapping_add(1) & 0x1F;
    let next_cat_ver = cat_ver.wrapping_add(1) & 0x1F;
    assemble_ca_cat(next_msg_ver, next_cat_ver, &new_descs)
}

/// CAメッセージ格納のCATを詳細解析しバージョンと記述子群を返す
pub fn parse_ca_cat_detail(si_msg: &[u8]) -> Result<ParsedCat, TableError> {
    let (_, cat_ver, desc_slice) = validate_ca_cat_message(si_msg)?;
    let mut cur = 0usize;
    let mut ca_entries = Vec::new();
    let mut scrambling_desc = None;
    let mut mac_desc = None;
    while cur < desc_slice.len() {
        let (tag, desc_body, next_cur) = read_descriptor(desc_slice, cur)?;
        match tag {
            DESC_TAG_ACCESS_CONTROL => {
                ca_entries.push(parse_access_control_descriptor_body(desc_body)?);
            }
            DESC_TAG_SCRAMBLER => {
                if scrambling_desc.is_none() {
                    scrambling_desc = Some(parse_scrambling_descriptor_body(desc_body)?);
                }
            }
            DESC_TAG_MSG_AUTH if mac_desc.is_none() => {
                mac_desc = Some(parse_message_auth_descriptor_body(desc_body)?);
            }
            _ => {}
        }
        cur = next_cur;
    }

    Ok(ParsedCat {
        version_number: cat_ver,
        ca_entries,
        scrambling_desc,
        mac_desc,
    })
}

/// CAメッセージ格納のCATを解析し全0x8004記述子からCA_system_IDと同一フローEMM PID一覧を返す
pub fn parse_ca_cat_all(si_msg: &[u8]) -> Result<Vec<(u16, u16)>, TableError> {
    let detail = parse_ca_cat_detail(si_msg)?;
    Ok(detail
        .ca_entries
        .into_iter()
        .filter_map(|entry| {
            entry
                .location
                .same_flow_pid()
                .map(|pid| (entry.ca_system_id, pid))
        })
        .collect())
}

/// CAメッセージ格納のCATを解析し先頭0x8004記述子からCA_system_IDとEMMのPIDを返す
pub fn parse_ca_cat(si_msg: &[u8]) -> Result<Option<(u16, u16)>, TableError> {
    Ok(parse_ca_cat_all(si_msg)?.into_iter().next())
}

// 任意のヘッダフラグを保持してCRC-32付きM2セクションメッセージを生成する
fn build_m2_section_message_full(
    table_id: u8,
    table_id_ext: u16,
    version_number: u8,
    current_next_indicator: bool,
    section_number: u8,
    last_section_number: u8,
    body: &[u8],
) -> Result<Vec<u8>, TableError> {
    let section_len = 5usize
        .checked_add(body.len())
        .and_then(|v| v.checked_add(4))
        .ok_or(TableError::LengthOverflow {
            field: "M2セクション長",
            actual: usize::MAX,
            max: MAX_M2_SECTION_LEN,
        })?;
    if section_len > MAX_M2_SECTION_LEN {
        return Err(TableError::LengthOverflow {
            field: "M2セクション長",
            actual: section_len,
            max: MAX_M2_SECTION_LEN,
        });
    }

    let ver = version_number & 0x1F;
    let total_section_len = 3 + section_len;
    let mut out = Vec::with_capacity(5 + total_section_len);
    out.extend_from_slice(&MSG_ID_M2_SECTION.to_be_bytes());
    out.push(ver);
    out.extend_from_slice(&(total_section_len as u16).to_be_bytes());

    let sec_start = out.len();
    out.push(table_id);
    out.extend_from_slice(&(0xF000u16 | (section_len as u16 & 0x0FFF)).to_be_bytes());
    out.extend_from_slice(&table_id_ext.to_be_bytes());
    out.push(0xC0 | (ver << 1) | u8::from(current_next_indicator));
    out.push(section_number);
    out.push(last_section_number);
    out.extend_from_slice(body);

    let crc = crc32_mpeg2(&out[sec_start..]);
    out.extend_from_slice(&crc.to_be_bytes());
    Ok(out)
}

/// CRC-32付きM2セクションメッセージを生成する
pub fn build_m2_section_message(
    table_id: u8,
    table_id_ext: u16,
    version_number: u8,
    body: &[u8],
) -> Result<Vec<u8>, TableError> {
    build_m2_section_message_full(
        table_id,
        table_id_ext,
        version_number,
        true,
        0x00,
        0x00,
        body,
    )
}

/// M2セクションメッセージを厳格検証して解析結果を返す
pub fn parse_m2_section_message(si_msg: &[u8]) -> Result<ParsedM2Section<'_>, TableError> {
    if si_msg.len() < 5 {
        return Err(TableError::Truncated("M2セクションメッセージヘッダ"));
    }
    let msg_id = u16::from_be_bytes([si_msg[0], si_msg[1]]);
    if msg_id != MSG_ID_M2_SECTION {
        return Err(TableError::InvalidMessageId {
            expected: MSG_ID_M2_SECTION,
            actual: msg_id,
        });
    }
    let msg_len = usize::from(u16::from_be_bytes([si_msg[3], si_msg[4]]));
    if 5 + msg_len != si_msg.len() {
        return Err(TableError::LengthMismatch {
            field: "M2セクションメッセージ長",
            expected: 5 + msg_len,
            actual: si_msg.len(),
        });
    }

    let sec = &si_msg[5..];
    if sec.len() < 12 {
        return Err(TableError::Truncated("M2拡張セクションヘッダまたはCRC"));
    }
    if (sec[1] & 0x80) == 0 {
        return Err(TableError::InvalidSectionSyntax);
    }
    let sec_len = usize::from(u16::from_be_bytes([sec[1], sec[2]]) & 0x0FFF);
    if sec_len < 9 {
        return Err(TableError::Truncated("M2セクション長が最小長未満です"));
    }
    if sec_len > MAX_M2_SECTION_LEN {
        return Err(TableError::LengthOverflow {
            field: "M2セクション長",
            actual: sec_len,
            max: MAX_M2_SECTION_LEN,
        });
    }
    if 3 + sec_len != sec.len() {
        return Err(TableError::LengthMismatch {
            field: "M2セクション長",
            expected: 3 + sec_len,
            actual: sec.len(),
        });
    }
    if !verify_crc32_mpeg2(sec) {
        return Err(TableError::CrcMismatch);
    }

    let table_id = sec[0];
    let table_id_ext = u16::from_be_bytes([sec[3], sec[4]]);
    let version_number = (sec[5] >> 1) & 0x1F;
    let current_next_indicator = (sec[5] & 0x01) != 0;
    let section_number = sec[6];
    let last_section_number = sec[7];
    let body = &sec[8..sec.len() - 4];

    Ok(ParsedM2Section {
        table_id,
        table_id_ext,
        version_number,
        current_next_indicator,
        section_number,
        last_section_number,
        body,
    })
}

/// MH-SDTの全サービスエントリのfree_CA_modeを書き換えてCRC-32を再計算する
pub fn rewrite_mh_sdt_free_ca_mode(
    si_msg: &[u8],
    free_ca_mode: bool,
) -> Result<Vec<u8>, TableError> {
    let parsed = parse_m2_section_message(si_msg)?;
    if parsed.table_id != TABLE_ID_MH_SDT_ACTUAL && parsed.table_id != TABLE_ID_MH_SDT_OTHER {
        return Err(TableError::InvalidTableId {
            expected: "MH-SDT 0x9Fまたは0xA0",
            actual: parsed.table_id,
        });
    }

    let mut out = si_msg.to_vec();
    let sec = &mut out[5..];
    if sec.len() < 15 {
        return Err(TableError::Truncated("MH-SDTセクションヘッダ"));
    }

    let loop_end = sec.len() - 4;
    let mut entry = 11usize;
    while entry < loop_end {
        if entry + 5 > loop_end {
            return Err(TableError::Truncated("MH-SDTサービスエントリヘッダ"));
        }
        let desc_len = usize::from(u16::from_be_bytes([sec[entry + 3], sec[entry + 4]]) & 0x0FFF);
        if entry + 5 + desc_len > loop_end {
            return Err(TableError::Truncated("MH-SDTサービス記述子領域"));
        }
        if free_ca_mode {
            sec[entry + 3] |= 0x10;
        } else {
            sec[entry + 3] &= !0x10;
        }
        entry += 5 + desc_len;
    }

    let crc = crc32_mpeg2(&sec[..loop_end]);
    sec[loop_end..].copy_from_slice(&crc.to_be_bytes());
    Ok(out)
}

/// MH-EITの全イベントエントリのfree_CA_modeを書き換えてCRC-32を再計算する
pub fn rewrite_mh_eit_free_ca_mode(
    si_msg: &[u8],
    free_ca_mode: bool,
) -> Result<Vec<u8>, TableError> {
    let parsed = parse_m2_section_message(si_msg)?;
    if !(TABLE_ID_MH_EIT_MIN..=TABLE_ID_MH_EIT_MAX).contains(&parsed.table_id) {
        return Err(TableError::InvalidTableId {
            expected: "MH-EIT 0x8B..=0x9B",
            actual: parsed.table_id,
        });
    }

    let mut out = si_msg.to_vec();
    let sec = &mut out[5..];
    if sec.len() < 18 {
        return Err(TableError::Truncated("MH-EITセクションヘッダ"));
    }

    let loop_end = sec.len() - 4;
    let mut ev = 14usize;
    while ev < loop_end {
        if ev + 12 > loop_end {
            return Err(TableError::Truncated("MH-EITイベントエントリヘッダ"));
        }
        let desc_len = usize::from(u16::from_be_bytes([sec[ev + 10], sec[ev + 11]]) & 0x0FFF);
        if ev + 12 + desc_len > loop_end {
            return Err(TableError::Truncated("MH-EITイベント記述子領域"));
        }
        if free_ca_mode {
            sec[ev + 10] |= 0x10;
        } else {
            sec[ev + 10] &= !0x10;
        }
        ev += 12 + desc_len;
    }

    let crc = crc32_mpeg2(&sec[..loop_end]);
    sec[loop_end..].copy_from_slice(&crc.to_be_bytes());
    Ok(out)
}

/// MH-SDT自ストリームの対象service_idのみfree_CA_modeと0x8041を更新し変更時のみ返す
pub fn rewrite_mh_sdt_for_service(
    m2_msg: &[u8],
    target_service_id: u16,
    ca_system_id: u16,
    set_free_ca: bool,
    manage_contract_info: bool,
) -> Option<Vec<u8>> {
    let parsed = parse_m2_section_message(m2_msg).ok()?;
    if parsed.table_id != TABLE_ID_MH_SDT_ACTUAL {
        return None;
    }
    if parsed.body.len() < 3 {
        return None;
    }

    let mut new_body = Vec::with_capacity(parsed.body.len() + 8);
    new_body.extend_from_slice(&parsed.body[..3]);

    let mut changed = false;
    let mut entry = 3usize;
    while entry < parsed.body.len() {
        if entry + 5 > parsed.body.len() {
            return None;
        }
        let service_id = u16::from_be_bytes([parsed.body[entry], parsed.body[entry + 1]]);
        let flags_byte = parsed.body[entry + 2];
        let orig_status_len = u16::from_be_bytes([parsed.body[entry + 3], parsed.body[entry + 4]]);
        let desc_len = usize::from(orig_status_len & 0x0FFF);
        let desc_start = entry + 5;
        let desc_end = desc_start + desc_len;
        if desc_end > parsed.body.len() {
            return None;
        }

        if service_id != target_service_id {
            new_body.extend_from_slice(&parsed.body[entry..desc_end]);
            entry = desc_end;
            continue;
        }

        let orig_free_ca = (orig_status_len & 0x1000) != 0;
        if orig_free_ca != set_free_ca {
            changed = true;
        }

        let desc_slice = &parsed.body[desc_start..desc_end];
        let new_descs = if manage_contract_info {
            let mut has_target_contract = false;
            let mut d_cur = 0usize;
            while d_cur < desc_slice.len() {
                let (tag, desc_body, next_d) = read_descriptor(desc_slice, d_cur).ok()?;
                if tag == DESC_TAG_MH_CA_CONTRACT_INFO
                    && desc_body.len() >= 2
                    && u16::from_be_bytes([desc_body[0], desc_body[1]]) == ca_system_id
                {
                    has_target_contract = true;
                }
                d_cur = next_d;
            }
            if set_free_ca && !has_target_contract {
                let mut rebuilt = Vec::with_capacity(desc_slice.len() + 8);
                rebuilt.extend_from_slice(desc_slice);
                rebuilt.extend_from_slice(&build_mh_ca_contract_info_descriptor(ca_system_id));
                changed = true;
                rebuilt
            } else if !set_free_ca && has_target_contract {
                let mut rebuilt = Vec::with_capacity(desc_slice.len());
                let mut d_cur = 0usize;
                while d_cur < desc_slice.len() {
                    let (tag, desc_body, next_d) = read_descriptor(desc_slice, d_cur).ok()?;
                    let is_target_contract = tag == DESC_TAG_MH_CA_CONTRACT_INFO
                        && desc_body.len() >= 2
                        && u16::from_be_bytes([desc_body[0], desc_body[1]]) == ca_system_id;
                    if !is_target_contract {
                        rebuilt.extend_from_slice(&desc_slice[d_cur..next_d]);
                    }
                    d_cur = next_d;
                }
                changed = true;
                rebuilt
            } else {
                desc_slice.to_vec()
            }
        } else {
            desc_slice.to_vec()
        };

        if new_descs.len() > 0x0FFF {
            return None;
        }
        let new_status_len = (orig_status_len & 0xE000)
            | if set_free_ca { 0x1000 } else { 0x0000 }
            | (new_descs.len() as u16 & 0x0FFF);
        new_body.extend_from_slice(&service_id.to_be_bytes());
        new_body.push(flags_byte);
        new_body.extend_from_slice(&new_status_len.to_be_bytes());
        new_body.extend_from_slice(&new_descs);
        entry = desc_end;
    }

    if !changed {
        return None;
    }

    let next_ver = parsed.version_number.wrapping_add(1) & 0x1F;
    build_m2_section_message_full(
        parsed.table_id,
        parsed.table_id_ext,
        next_ver,
        parsed.current_next_indicator,
        parsed.section_number,
        parsed.last_section_number,
        &new_body,
    )
    .ok()
}

/// MH-EITの対象service_idセクションのみイベントのfree_CA_modeを更新し変更時のみ返す
pub fn rewrite_mh_eit_for_service(
    m2_msg: &[u8],
    target_service_id: u16,
    set_free_ca: bool,
) -> Option<Vec<u8>> {
    let parsed = parse_m2_section_message(m2_msg).ok()?;
    if !(TABLE_ID_MH_EIT_MIN..=TABLE_ID_MH_EIT_MAX).contains(&parsed.table_id) {
        return None;
    }
    if parsed.table_id_ext != target_service_id {
        return None;
    }
    if parsed.body.len() < 6 {
        return None;
    }

    let mut out = m2_msg.to_vec();
    let sec = &mut out[5..];
    if sec.len() < 18 {
        return None;
    }

    let loop_end = sec.len() - 4;
    let mut changed = false;
    let mut ev = 14usize;
    while ev < loop_end {
        if ev + 12 > loop_end {
            return None;
        }
        let desc_len = usize::from(u16::from_be_bytes([sec[ev + 10], sec[ev + 11]]) & 0x0FFF);
        if ev + 12 + desc_len > loop_end {
            return None;
        }
        let was_set = (sec[ev + 10] & 0x10) != 0;
        if was_set != set_free_ca {
            if set_free_ca {
                sec[ev + 10] |= 0x10;
            } else {
                sec[ev + 10] &= !0x10;
            }
            changed = true;
        }
        ev += 12 + desc_len;
    }

    if !changed {
        return None;
    }

    let next_ver = parsed.version_number.wrapping_add(1) & 0x1F;
    out[2] = next_ver;
    let sec = &mut out[5..];
    sec[5] = (sec[5] & 0xC1) | (next_ver << 1);
    let crc = crc32_mpeg2(&sec[..loop_end]);
    sec[loop_end..].copy_from_slice(&crc.to_be_bytes());
    Some(out)
}

#[cfg(test)]
pub(crate) mod test_fixtures {
    use super::*;

    // テスト用チャンネル識別子群を保持する構造体
    #[derive(Debug, Clone, Copy)]
    pub(crate) struct TestChannel {
        pub service_id: u16,
        pub mpt_pid: u16,
        pub video_pid: u16,
        pub audio_pid: u16,
    }

    // テスト用の既定チャンネル設定を返す
    pub(crate) fn default_test_channel() -> TestChannel {
        TestChannel {
            service_id: 999,
            mpt_pid: 0x0010,
            video_pid: 0x0100,
            audio_pid: 0x0101,
        }
    }

    // テスト用単一互換 PA 形式の PLT メッセージを生成する
    pub(crate) fn build_test_pa_plt(ch: &TestChannel, version: u8) -> Vec<u8> {
        let mut body = Vec::new();
        body.push(1);
        body.push(2);
        body.extend_from_slice(&ch.service_id.to_be_bytes());
        body.push(LOCATION_TYPE_SAME_FLOW);
        body.extend_from_slice(&ch.mpt_pid.to_be_bytes());
        body.push(0);
        build_pa_message(version, false, &[(TABLE_ID_PLT, version, &body)]).unwrap()
    }

    // テスト用単一互換 PA 形式の MPT メッセージを生成する
    pub(crate) fn build_test_pa_mpt(ch: &TestChannel, version: u8) -> Vec<u8> {
        let mut body = Vec::new();
        body.push(0x00);
        body.push(2);
        body.extend_from_slice(&ch.service_id.to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes());
        body.push(2);

        for (pid, asset_id, asset_type) in [
            (ch.video_pid, b"vid0", b"hev1"),
            (ch.audio_pid, b"aud0", b"mp4a"),
        ] {
            body.push(0x00);
            body.extend_from_slice(&0u32.to_be_bytes());
            body.push(asset_id.len() as u8);
            body.extend_from_slice(asset_id);
            body.extend_from_slice(asset_type);
            body.push(0x00);
            body.push(1);
            body.push(LOCATION_TYPE_SAME_FLOW);
            body.extend_from_slice(&pid.to_be_bytes());
            body.extend_from_slice(&0u16.to_be_bytes());
        }

        build_pa_message(version, false, &[(TABLE_ID_MPT, version, &body)]).unwrap()
    }

    // テスト用 MH-SDT メッセージを生成する
    pub(crate) fn build_test_mh_sdt_message(ch: &TestChannel, version: u8) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&0x0004u16.to_be_bytes());
        body.push(0xFF);
        body.extend_from_slice(&ch.service_id.to_be_bytes());
        body.push(0xFF);
        body.extend_from_slice(&0x8000u16.to_be_bytes());
        build_m2_section_message(TABLE_ID_MH_SDT_ACTUAL, 0x4010, version, &body).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mmtp::MmtpSignalingPacketizer;
    use test_fixtures::{
        build_test_mh_sdt_message, build_test_pa_mpt, build_test_pa_plt, default_test_channel,
    };

    // 合成MH-EITセクションメッセージを構築するテスト補助関数
    fn build_test_mh_eit_message(
        table_id: u8,
        service_id: u16,
        events: &[(u16, &[u8])],
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&0x4010u16.to_be_bytes());
        body.extend_from_slice(&0x0004u16.to_be_bytes());
        body.push(0x00);
        body.push(table_id);

        for &(event_id, descs) in events {
            body.extend_from_slice(&event_id.to_be_bytes());
            body.extend_from_slice(&[0xF0, 0x12, 0x12, 0x00, 0x00]);
            body.extend_from_slice(&[0x00, 0x30, 0x00]);
            let status_and_len = (4u16 << 13) | (descs.len() as u16 & 0x0FFF);
            body.extend_from_slice(&status_and_len.to_be_bytes());
            body.extend_from_slice(descs);
        }

        build_m2_section_message(table_id, service_id, 3, &body).unwrap()
    }

    #[test]
    fn descriptors_match_arib_b60_b61_exact_bytes() {
        let ac = build_access_control_descriptor(0x0005, 0x0110);
        assert_eq!(ac, vec![0x80, 0x04, 0x05, 0x00, 0x05, 0x00, 0x01, 0x10]);

        let scr = build_scrambler_descriptor();
        assert_eq!(scr, vec![0x80, 0x05, 0x02, 0x7F, 0x01]);
    }

    #[test]
    fn read_descriptor_handles_all_tag_length_widths() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0x00, 0x01, 0x02, 0xAA, 0xBB]);
        buf.extend_from_slice(&[0x80, 0x05, 0x02, 0x7F, 0x01]);
        buf.extend_from_slice(&[0xF0, 0x01, 0x00, 0x03, 0x11, 0x22, 0x33]);
        buf.extend_from_slice(&[0x70, 0x01, 0x00, 0x00, 0x00, 0x02, 0xDE, 0xAD]);

        let (t1, b1, c1) = read_descriptor(&buf, 0).unwrap();
        assert_eq!((t1, b1), (0x0001, &[0xAA, 0xBB][..]));
        let (t2, b2, c2) = read_descriptor(&buf, c1).unwrap();
        assert_eq!((t2, b2), (0x8005, &[0x7F, 0x01][..]));
        let (t3, b3, c3) = read_descriptor(&buf, c2).unwrap();
        assert_eq!((t3, b3), (0xF001, &[0x11, 0x22, 0x33][..]));
        let (t4, b4, c4) = read_descriptor(&buf, c3).unwrap();
        assert_eq!((t4, b4), (0x7001, &[0xDE, 0xAD][..]));
        assert_eq!(c4, buf.len());
    }

    #[test]
    fn parse_pa_plt_extracts_service_and_mpt_pid() {
        let ch = default_test_channel();
        let plt = build_test_pa_plt(&ch, 2);

        let parsed = parse_pa_plt(&plt).unwrap();
        assert_eq!(parsed, vec![(ch.service_id, ch.mpt_pid)]);
    }

    #[test]
    fn mpt_add_ca_and_strip_ca_roundtrip_exactly() {
        let ch = default_test_channel();
        let orig = build_test_pa_mpt(&ch, 5);

        let before = parse_pa_mpt(&orig).unwrap();
        assert_eq!(before.version, 5);
        assert_eq!(before.service_id, ch.service_id);
        assert_eq!(before.asset_pids, vec![ch.video_pid, ch.audio_pid]);
        assert_eq!(before.ecm_pid, None);
        assert_eq!(before.ca_system_id, None);
        assert!(before.excluded_asset_pids.is_empty());

        let with_ca = rewrite_pa_mpt_add_ca(
            &orig,
            0x0005,
            0x0110,
            &[ch.audio_pid],
            SCRAMBLER_SYSTEM_AES128,
            false,
        )
        .unwrap();
        let after = parse_pa_mpt(&with_ca).unwrap();
        assert_eq!(after.version, 5);
        assert_eq!(after.service_id, ch.service_id);
        assert_eq!(after.asset_pids, vec![ch.video_pid, ch.audio_pid]);
        assert_eq!(after.ecm_pid, Some(0x0110));
        assert_eq!(after.ca_system_id, Some(0x0005));
        assert_eq!(after.excluded_asset_pids, vec![ch.audio_pid]);

        // 二重挿入しても0x8004と0x8005が重複せず置換されることを検証する
        let replaced = rewrite_pa_mpt_add_ca(
            &with_ca,
            0x0005,
            0x0120,
            &[ch.video_pid],
            SCRAMBLER_SYSTEM_CAMELLIA128,
            true,
        )
        .unwrap();
        let after_replace = parse_pa_mpt(&replaced).unwrap();
        assert_eq!(after_replace.version, 6);
        assert_eq!(replaced[2], 6);
        assert_eq!(replaced[9], 6);
        assert_eq!(after_replace.ecm_pid, Some(0x0120));
        assert_eq!(
            after_replace.mpt_scrambling_desc,
            Some(ScramblingDescriptor {
                layer_type: SCRAMBLER_LAYER_MMTP,
                encryption_algorithm_id: SCRAMBLER_SYSTEM_CAMELLIA128,
            })
        );
        assert_eq!(after_replace.excluded_asset_pids, vec![ch.video_pid]);

        // 0x8004および0x8005除去後はバージョンが1進み本体が元と一致することを検証する
        let stripped = rewrite_pa_mpt_strip_ca(&with_ca).unwrap();
        assert_eq!(stripped[2], 6);
        assert_eq!(stripped[9], 6);
        assert_eq!(&stripped[12..], &orig[12..]);
    }

    #[test]
    fn ca_cat_build_and_parse_roundtrip() {
        let cat = build_ca_cat(7, 0x0005, 0x0111, SCRAMBLER_SYSTEM_AES128).unwrap();
        assert_eq!(u16::from_be_bytes([cat[0], cat[1]]), MSG_ID_CA);
        assert_eq!(cat[2], 7);
        assert_eq!(u16::from_be_bytes([cat[3], cat[4]]), 17);
        assert_eq!(cat[5], TABLE_ID_CAT);
        assert_eq!(cat[6], 7);
        assert_eq!(u16::from_be_bytes([cat[7], cat[8]]), 13);
        assert_eq!(cat.len(), 22);

        let parsed = parse_ca_cat(&cat).unwrap();
        assert_eq!(parsed, Some((0x0005, 0x0111)));

        // 0x8006が混入していないことも確認する
        let mut cur = 9usize;
        let mut tags = Vec::new();
        while cur < cat.len() {
            let (tag, _, next_cur) = read_descriptor(&cat, cur).unwrap();
            tags.push(tag);
            cur = next_cur;
        }
        assert_eq!(tags, vec![DESC_TAG_ACCESS_CONTROL, DESC_TAG_SCRAMBLER]);
    }

    #[test]
    fn m2_section_build_parse_and_detect_tampering() {
        let payload = [0x01, 0x02, 0x03, 0xAA, 0xBB, 0xCC];
        let msg = build_m2_section_message(TABLE_ID_ECM, 0x0001, 0x15, &payload).unwrap();
        let parsed = parse_m2_section_message(&msg).unwrap();
        assert_eq!(parsed.table_id, TABLE_ID_ECM);
        assert_eq!(parsed.table_id_ext, 0x0001);
        assert_eq!(parsed.version_number, 0x15);
        assert!(parsed.current_next_indicator);
        assert_eq!(parsed.section_number, 0);
        assert_eq!(parsed.last_section_number, 0);
        assert_eq!(parsed.body, &payload);

        // 本体改ざんでCRCエラーになることを検証する
        let mut tampered = msg.clone();
        tampered[13] ^= 0x01;
        assert_eq!(
            parse_m2_section_message(&tampered),
            Err(TableError::CrcMismatch)
        );

        // section_syntax_indicator=0を拒否することを検証する
        let mut bad_syntax = msg;
        bad_syntax[6] &= 0x7F;
        assert_eq!(
            parse_m2_section_message(&bad_syntax),
            Err(TableError::InvalidSectionSyntax)
        );
    }

    #[test]
    fn mh_sdt_free_ca_mode_roundtrip_and_crc_validation() {
        let ch = default_test_channel();
        let orig = build_test_mh_sdt_message(&ch, 4);

        assert_eq!(orig[19] & 0x10, 0);
        let scrambled = rewrite_mh_sdt_free_ca_mode(&orig, true).unwrap();
        assert_eq!(scrambled[19] & 0x10, 0x10);
        assert!(parse_m2_section_message(&scrambled).is_ok());

        let cleared = rewrite_mh_sdt_free_ca_mode(&scrambled, false).unwrap();
        assert_eq!(cleared, orig);
        assert!(parse_m2_section_message(&cleared).is_ok());
    }

    #[test]
    fn mh_eit_free_ca_mode_handles_zero_and_multiple_events() {
        // 0件イベントセクションの往復検証
        let empty_eit = build_test_mh_eit_message(0x8C, 0x0065, &[]);
        let empty_on = rewrite_mh_eit_free_ca_mode(&empty_eit, true).unwrap();
        assert_eq!(empty_on, empty_eit);
        assert!(parse_m2_section_message(&empty_on).is_ok());

        // 複数イベントセクションの往復検証
        let d1 = [0x80, 0x12, 0x02, 0x8F, 0xFF];
        let d2 = [0x80, 0x12, 0x02, 0x10, 0xFF, 0x80, 0x11, 0x02, 0x00, 0x00];
        let multi_eit = build_test_mh_eit_message(0x8D, 0x0065, &[(1, &d1), (2, &d2)]);
        let multi_on = rewrite_mh_eit_free_ca_mode(&multi_eit, true).unwrap();
        assert!(parse_m2_section_message(&multi_on).is_ok());

        let sec = &multi_on[5..];
        let ev1 = 14usize;
        assert_eq!(sec[ev1 + 10] & 0x10, 0x10);
        let ev1_len = usize::from(u16::from_be_bytes([sec[ev1 + 10], sec[ev1 + 11]]) & 0x0FFF);
        let ev2 = ev1 + 12 + ev1_len;
        assert_eq!(sec[ev2 + 10] & 0x10, 0x10);

        let multi_off = rewrite_mh_eit_free_ca_mode(&multi_on, false).unwrap();
        assert_eq!(multi_off, multi_eit);
    }

    #[test]
    fn si_reassembler_handles_complete_fragmented_drop_and_limit() {
        let mut reasm = SiReassembler::new();

        // 非分割SIペイロード
        let unfrag = [0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF];
        assert_eq!(
            reasm.push_si_payload(0x0010, &unfrag),
            Some(vec![0xDE, 0xAD, 0xBE, 0xEF])
        );

        // MmtpSignalingPacketizerで3分割したSIメッセージの再組み立て
        let mut packetizer = MmtpSignalingPacketizer::with_max_payload_len(40);
        let original_msg: Vec<u8> = (0u8..90).collect();
        let pkts = packetizer
            .packetize_signaling(0x8000, 0x1122_3344, true, &original_msg)
            .unwrap();
        assert!(pkts.len() >= 3);

        let mut reassembled = None;
        for pkt in &pkts {
            // MMTP基本ヘッダ12B以降のSIペイロードを投入する
            let res = reasm.push_si_payload(0x8000, &pkt[12..]);
            if res.is_some() {
                reassembled = res;
            }
        }
        assert_eq!(reassembled, Some(original_msg));

        // 中間フラグメント欠落時は完了せず破棄されることを検証する
        assert_eq!(reasm.push_si_payload(0x0020, &[0x40, 0x02, 1, 2]), None);
        assert_eq!(reasm.push_si_payload(0x0020, &[0xC0, 0x00, 5, 6]), None);

        // 最大長256KB超過時は破棄されることを検証する
        let big_chunk = vec![0xAA; 150 * 1024];
        let mut f1 = vec![0x40, 0x01];
        f1.extend_from_slice(&big_chunk);
        let mut f2 = vec![0xC0, 0x00];
        f2.extend_from_slice(&big_chunk);
        assert_eq!(reasm.push_si_payload(0x0030, &f1), None);
        assert_eq!(reasm.push_si_payload(0x0030, &f2), None);

        // 複数PIDの同時フラグメント再組み立てが干渉しないことを検証する
        assert_eq!(
            reasm.push_si_payload(0x0100, &[0x40, 0x01, 0x11, 0x12]),
            None
        );
        assert_eq!(
            reasm.push_si_payload(0x0200, &[0x40, 0x01, 0x21, 0x22]),
            None
        );
        assert_eq!(
            reasm.push_si_payload(0x0100, &[0xC0, 0x00, 0x13]),
            Some(vec![0x11, 0x12, 0x13])
        );
        assert_eq!(
            reasm.push_si_payload(0x0200, &[0xC0, 0x00, 0x23]),
            Some(vec![0x21, 0x22, 0x23])
        );
    }

    #[test]
    fn mpt_preserves_existing_non_ca_descriptors_and_wraps_version() {
        let ch = default_test_channel();
        let base = build_test_pa_mpt(&ch, 0xFF);

        // 2バイト長記述子0xF005をMPT記述子ループへ先行挿入したMPTを作成する
        let custom_desc = [0xF0, 0x05, 0x00, 0x02, 0xCA, 0xFE];
        let mut custom_body = Vec::new();
        custom_body.extend_from_slice(&base[12..16]);
        custom_body.extend_from_slice(&(custom_desc.len() as u16).to_be_bytes());
        custom_body.extend_from_slice(&custom_desc);
        custom_body.extend_from_slice(&base[18..]);
        let with_custom =
            build_pa_message(0xFF, false, &[(TABLE_ID_MPT, 0xFF, &custom_body)]).unwrap();

        let with_ca = rewrite_pa_mpt_add_ca(
            &with_custom,
            0x0005,
            0x0110,
            &[],
            SCRAMBLER_SYSTEM_AES128,
            true,
        )
        .unwrap();
        let parsed = parse_pa_mpt(&with_ca).unwrap();
        assert_eq!(parsed.version, 0x00);
        assert_eq!(with_ca[2], 0x00);
        assert_eq!(parsed.ecm_pid, Some(0x0110));

        // 除去後はカスタム記述子のみが元のまま残ることを検証する
        let stripped = rewrite_pa_mpt_strip_ca(&with_ca).unwrap();
        assert_eq!(&stripped[12..], &with_custom[12..]);
    }

    #[test]
    fn error_cases_are_rejected_cleanly() {
        // 0x8004なしのCATはNoneを返す
        let scr = build_scrambler_descriptor();
        let mut cat_no_ac = Vec::new();
        cat_no_ac.extend_from_slice(&MSG_ID_CA.to_be_bytes());
        cat_no_ac.push(1);
        cat_no_ac.extend_from_slice(&((4 + scr.len()) as u16).to_be_bytes());
        cat_no_ac.push(TABLE_ID_CAT);
        cat_no_ac.push(1);
        cat_no_ac.extend_from_slice(&(scr.len() as u16).to_be_bytes());
        cat_no_ac.extend_from_slice(&scr);
        assert_eq!(parse_ca_cat(&cat_no_ac), Ok(None));

        // 4093バイト超過のM2セクション生成はエラー
        let huge = vec![0u8; MAX_M2_SECTION_LEN];
        assert!(matches!(
            build_m2_section_message(TABLE_ID_ECM, 1, 0, &huge),
            Err(TableError::LengthOverflow { .. })
        ));

        // 不正なテーブルIDでのMH-SDTおよびMH-EIT書き換えはエラー
        let ecm_msg = build_m2_section_message(TABLE_ID_ECM, 1, 0, &[1, 2, 3, 4]).unwrap();
        assert!(matches!(
            rewrite_mh_sdt_free_ca_mode(&ecm_msg, true),
            Err(TableError::InvalidTableId { .. })
        ));
        assert!(matches!(
            rewrite_mh_eit_free_ca_mode(&ecm_msg, true),
            Err(TableError::InvalidTableId { .. })
        ));

        // 複数サービスを持つMH-SDT他ストリーム0xA0の往復検証
        let mut sdt_body = Vec::new();
        sdt_body.extend_from_slice(&0x0004u16.to_be_bytes());
        sdt_body.push(0xFF);
        for svc_id in [0x0065u16, 0x0066u16] {
            sdt_body.extend_from_slice(&svc_id.to_be_bytes());
            sdt_body.push(0xFF);
            sdt_body.extend_from_slice(&0x8000u16.to_be_bytes());
        }
        let sdt_other =
            build_m2_section_message(TABLE_ID_MH_SDT_OTHER, 0x4010, 2, &sdt_body).unwrap();
        let sdt_on = rewrite_mh_sdt_free_ca_mode(&sdt_other, true).unwrap();
        assert_eq!(sdt_on[5 + 11 + 3] & 0x10, 0x10);
        assert_eq!(sdt_on[5 + 16 + 3] & 0x10, 0x10);
        assert!(parse_m2_section_message(&sdt_on).is_ok());
        assert_eq!(
            rewrite_mh_sdt_free_ca_mode(&sdt_on, false).unwrap(),
            sdt_other
        );
    }

    #[test]
    fn si_reassembler_enforces_total_memory_cap_and_zero_last_counter() {
        // 全体上限超過時に古い未完了PIDバッファが破棄され最新PID群が継続完了できることを検証する
        let mut reasm = SiReassembler::with_max_total_bytes(10);
        assert_eq!(
            reasm.push_si_payload(0x0101, &[0x40, 0x01, 1, 2, 3, 4, 5]),
            None
        );
        assert_eq!(
            reasm.push_si_payload(0x0102, &[0x40, 0x01, 6, 7, 8, 9, 10]),
            None
        );
        assert_eq!(reasm.total_buffered_bytes, 10);

        // 3つ目のPID追加で最も古い0x0101が追い出され総バイト数が上限内に保たれる
        assert_eq!(
            reasm.push_si_payload(0x0103, &[0x40, 0x01, 11, 12, 13, 14]),
            None
        );
        assert!(reasm.total_buffered_bytes <= 10);
        assert_eq!(reasm.push_si_payload(0x0101, &[0xC0, 0x00, 99]), None);
        assert_eq!(
            reasm.push_si_payload(0x0102, &[0xC0, 0x00, 20]),
            Some(vec![6, 7, 8, 9, 10, 20])
        );
        assert_eq!(
            reasm.push_si_payload(0x0103, &[0xC0, 0x00, 21]),
            Some(vec![11, 12, 13, 14, 21])
        );
        assert_eq!(reasm.total_buffered_bytes, 0);

        // LASTフラグメントでfrag_counterが0以外の場合は拒否されることを検証する
        let mut reasm_last = SiReassembler::new();
        assert_eq!(
            reasm_last.push_si_payload(0x0201, &[0x40, 0x02, 1, 2]),
            None
        );
        assert_eq!(
            reasm_last.push_si_payload(0x0201, &[0xC0, 0x01, 3, 4]),
            None
        );

        assert_eq!(
            reasm_last.push_si_payload(0x0202, &[0x40, 0x00, 1, 2]),
            None
        );
        assert_eq!(
            reasm_last.push_si_payload(0x0202, &[0xC0, 0x01, 3, 4]),
            None
        );
    }

    #[test]
    fn si_reassembler_rejects_nonzero_middle_after_zero_and_caps_buffer_count() {
        let mut reasm = SiReassembler::new();

        // FIRST(1) -> MIDDLE(0) -> MIDDLE(99) -> LAST(0) は不正カウンタとして破棄される
        assert_eq!(reasm.push_si_payload(0x0301, &[0x40, 0x01, 1]), None);
        assert_eq!(reasm.push_si_payload(0x0301, &[0x80, 0x00, 2]), None);
        assert_eq!(reasm.push_si_payload(0x0301, &[0x80, 99, 3]), None);
        assert_eq!(reasm.push_si_payload(0x0301, &[0xC0, 0x00, 4]), None);

        // FIRST(0) -> MIDDLE(0) -> LAST(0) は寛容挙動として受理される
        assert_eq!(reasm.push_si_payload(0x0302, &[0x40, 0x00, 1]), None);
        assert_eq!(reasm.push_si_payload(0x0302, &[0x80, 0x00, 2]), None);
        assert_eq!(
            reasm.push_si_payload(0x0302, &[0xC0, 0x00, 3]),
            Some(vec![1, 2, 3])
        );

        // 空 FIRST フラグメントを上限超投入してもエントリ数が MAX_SI_BUFFERS を超えない
        let mut reasm_cap = SiReassembler::new();
        for pid in 0..(MAX_SI_BUFFERS as u16 + 64) {
            assert_eq!(reasm_cap.push_si_payload(pid, &[0x40, 0x01]), None);
            assert!(reasm_cap.buffers.len() <= MAX_SI_BUFFERS);
        }
        assert_eq!(reasm_cap.buffers.len(), MAX_SI_BUFFERS);
    }

    #[test]
    fn pa_table_directory_supports_multiple_tables_and_preserves_siblings() {
        let ch = default_test_channel();

        let plt_single = build_test_pa_plt(&ch, 3);
        let mpt_single = build_test_pa_mpt(&ch, 7);
        let plt_body = &plt_single[12..];
        let mpt_body = &mpt_single[12..];
        let extra_body = [0xDE, 0xAD, 0xBE, 0xEF, 0x01];

        let pa_multi = build_pa_message(
            4,
            true,
            &[
                (TABLE_ID_PLT, 3, plt_body),
                (TABLE_ID_MPT, 7, mpt_body),
                (0x81, 2, &extra_body),
            ],
        )
        .unwrap();

        assert_eq!(pa_multi[7], 3);
        assert_eq!(
            parse_pa_plt(&pa_multi).unwrap(),
            vec![(ch.service_id, ch.mpt_pid)]
        );

        let parsed_before = parse_pa_mpt(&pa_multi).unwrap();
        assert_eq!(parsed_before.version, 7);
        assert_eq!(parsed_before.service_id, ch.service_id);
        assert_eq!(parsed_before.ecm_pid, None);

        let with_ca = rewrite_pa_mpt_add_ca(
            &pa_multi,
            0x0005,
            0x0110,
            &[ch.audio_pid],
            SCRAMBLER_SYSTEM_AES128,
            true,
        )
        .unwrap();
        assert_eq!(with_ca[2], 5);
        assert_eq!(with_ca[7], 3);

        // 兄弟テーブルPLTとカスタムテーブル0x81が破損せず保持されることを検証する
        assert_eq!(
            parse_pa_plt(&with_ca).unwrap(),
            vec![(ch.service_id, ch.mpt_pid)]
        );
        let parsed_after = parse_pa_mpt(&with_ca).unwrap();
        assert_eq!(parsed_after.version, 8);
        assert_eq!(parsed_after.ecm_pid, Some(0x0110));
        assert_eq!(parsed_after.excluded_asset_pids, vec![ch.audio_pid]);

        let parsed_pa = parse_pa_message(&with_ca).unwrap();
        assert_eq!(parsed_pa.tables.len(), 3);
        assert_eq!(parsed_pa.tables[0].table_id, TABLE_ID_PLT);
        assert_eq!(parsed_pa.tables[0].version, 3);
        assert_eq!(parsed_pa.tables[2].table_id, 0x81);
        assert_eq!(parsed_pa.tables[2].version, 2);
        assert_eq!(parsed_pa.tables[2].body, &extra_body);

        // 除去後にMPTとPAバージョンが1進み本体が一致することを検証する
        let with_ca_same_ver = rewrite_pa_mpt_add_ca(
            &pa_multi,
            0x0005,
            0x0110,
            &[ch.audio_pid],
            SCRAMBLER_SYSTEM_AES128,
            false,
        )
        .unwrap();
        let stripped = rewrite_pa_mpt_strip_ca(&with_ca_same_ver).unwrap();
        let parsed_stripped = parse_pa_message(&stripped).unwrap();
        assert_eq!(parsed_stripped.pa_version, 5);
        assert_eq!(parsed_stripped.tables[0].version, 3);
        assert_eq!(parsed_stripped.tables[0].body, plt_body);
        assert_eq!(parsed_stripped.tables[1].version, 8);
        assert_eq!(parsed_stripped.tables[1].body, mpt_body);
        assert_eq!(parsed_stripped.tables[2].version, 2);
        assert_eq!(parsed_stripped.tables[2].body, &extra_body);
    }

    #[test]
    fn parse_pa_plt_validates_declared_ip_delivery_entries() {
        let ch = default_test_channel();
        let valid_plt = build_test_pa_plt(&ch, 1);

        // num_of_ip_delivery=1なのに後続エントリがないPLTは拒否される
        let mut truncated_body = valid_plt[12..].to_vec();
        let last_idx = truncated_body.len() - 1;
        truncated_body[last_idx] = 1;
        let truncated_plt =
            build_pa_message(1, false, &[(TABLE_ID_PLT, 1, &truncated_body)]).unwrap();
        assert!(matches!(
            parse_pa_plt(&truncated_plt),
            Err(TableError::Truncated(_))
        ));

        // 宣言通りのIPv4およびURLのip_deliveryエントリが揃っているPLTは受理される
        let mut full_body = truncated_body;
        full_body[last_idx] = 2;
        // IPv4配送エントリ transport_file_id 4B + type 0x01 + IPv4 10B + desc_len 0
        full_body.extend_from_slice(&0x0000_0001u32.to_be_bytes());
        full_body.push(0x01);
        full_body.extend_from_slice(&[192, 0, 2, 1, 239, 1, 2, 3, 0x1F, 0x90]);
        full_body.extend_from_slice(&0x0000u16.to_be_bytes());
        // URL配送エントリ transport_file_id 4B + type 0x05 + URL + 1件記述子
        full_body.extend_from_slice(&0x0000_0002u32.to_be_bytes());
        full_body.push(0x05);
        let url = b"https://example.invalid/a";
        full_body.push(url.len() as u8);
        full_body.extend_from_slice(url);
        let desc = [0x80, 0x05, 0x02, 0x7F, 0x01];
        full_body.extend_from_slice(&(desc.len() as u16).to_be_bytes());
        full_body.extend_from_slice(&desc);

        let full_plt = build_pa_message(1, false, &[(TABLE_ID_PLT, 1, &full_body)]).unwrap();
        assert_eq!(
            parse_pa_plt(&full_plt).unwrap(),
            vec![(ch.service_id, ch.mpt_pid)]
        );
    }

    #[test]
    fn parses_multiple_access_control_descriptors_in_cat_and_mpt() {
        // 複数の0x8004記述子を持つCATから全ペアを取得しparse_ca_catが先頭要素を返すことを検証する
        let mut cat_descs = Vec::new();
        cat_descs.extend_from_slice(&build_access_control_descriptor(0x0005, 0x0111));
        cat_descs.extend_from_slice(&build_scrambler_descriptor());
        cat_descs.extend_from_slice(&build_access_control_descriptor(0xFFFE, 0x0211));
        let mut cat = Vec::new();
        cat.extend_from_slice(&MSG_ID_CA.to_be_bytes());
        cat.push(3);
        cat.extend_from_slice(&((4 + cat_descs.len()) as u16).to_be_bytes());
        cat.push(TABLE_ID_CAT);
        cat.push(3);
        cat.extend_from_slice(&(cat_descs.len() as u16).to_be_bytes());
        cat.extend_from_slice(&cat_descs);

        assert_eq!(
            parse_ca_cat_all(&cat).unwrap(),
            vec![(0x0005, 0x0111), (0xFFFE, 0x0211)]
        );
        assert_eq!(parse_ca_cat(&cat).unwrap(), Some((0x0005, 0x0111)));

        // 複数の0x8004記述子を持つMPTから全ペアを取得し先頭要素が互換フィールドへ格納されることを検証する
        let ch = default_test_channel();
        let base = build_test_pa_mpt(&ch, 9);
        let mut mpt_descs = Vec::new();
        mpt_descs.extend_from_slice(&build_access_control_descriptor(0x0005, 0x0110));
        mpt_descs.extend_from_slice(&build_scrambler_descriptor());
        mpt_descs.extend_from_slice(&build_access_control_descriptor(0xFFFE, 0x0210));
        let mut mpt_body = Vec::new();
        mpt_body.extend_from_slice(&base[12..16]);
        mpt_body.extend_from_slice(&(mpt_descs.len() as u16).to_be_bytes());
        mpt_body.extend_from_slice(&mpt_descs);
        mpt_body.extend_from_slice(&base[18..]);
        let multi_mpt = build_pa_message(9, false, &[(TABLE_ID_MPT, 9, &mpt_body)]).unwrap();

        let parsed = parse_pa_mpt(&multi_mpt).unwrap();
        assert_eq!(parsed.ca_system_id, Some(0x0005));
        assert_eq!(parsed.ecm_pid, Some(0x0110));
        assert_eq!(
            parsed.ca_descriptors,
            vec![(0x0005, 0x0110), (0xFFFE, 0x0210)]
        );
    }

    #[test]
    fn rewrite_pa_mpt_add_ca_only_modifies_target_or_first_mpt_in_directory() {
        use super::test_fixtures::TestChannel;

        let ch1 = TestChannel {
            service_id: 101,
            mpt_pid: 0x0010,
            video_pid: 0x0100,
            audio_pid: 0x0101,
        };
        let ch2 = TestChannel {
            service_id: 102,
            mpt_pid: 0x0011,
            video_pid: 0x0200,
            audio_pid: 0x0201,
        };
        let mpt1_body = build_test_pa_mpt(&ch1, 2)[12..].to_vec();
        let mpt2_body = build_test_pa_mpt(&ch2, 3)[12..].to_vec();
        let pa_two_mpts = build_pa_message(
            1,
            true,
            &[(TABLE_ID_MPT, 2, &mpt1_body), (TABLE_ID_MPT, 3, &mpt2_body)],
        )
        .unwrap();

        // 既定関数は先頭 MPT のみ書き換え後続 MPT を無変更で保持する
        let first_only = rewrite_pa_mpt_add_ca(
            &pa_two_mpts,
            0x0005,
            0x0110,
            &[ch1.audio_pid],
            SCRAMBLER_SYSTEM_AES128,
            true,
        )
        .unwrap();
        let parsed_first = parse_pa_message(&first_only).unwrap();
        assert_eq!(parsed_first.tables.len(), 2);
        assert_eq!(parsed_first.tables[0].version, 3);
        assert_ne!(parsed_first.tables[0].body, mpt1_body.as_slice());
        assert_eq!(parsed_first.tables[1].version, 3);
        assert_eq!(parsed_first.tables[1].body, mpt2_body.as_slice());

        // service_id 指定時は一致する MPT のみ書き換え他方の MPT を無変更で保持する
        let second_only = rewrite_pa_mpt_add_ca_for_service(
            &pa_two_mpts,
            Some(ch2.service_id),
            0x0005,
            0x0120,
            &[],
            SCRAMBLER_SYSTEM_CAMELLIA128,
            true,
        )
        .unwrap();
        let parsed_second = parse_pa_message(&second_only).unwrap();
        assert_eq!(parsed_second.tables.len(), 2);
        assert_eq!(parsed_second.tables[0].version, 2);
        assert_eq!(parsed_second.tables[0].body, mpt1_body.as_slice());
        assert_eq!(parsed_second.tables[1].version, 4);
        assert_ne!(parsed_second.tables[1].body, mpt2_body.as_slice());

        // 存在しない service_id 指定時はエラーを返す
        assert!(matches!(
            rewrite_pa_mpt_add_ca_for_service(
                &pa_two_mpts,
                Some(999),
                0x0005,
                0x0120,
                &[],
                SCRAMBLER_SYSTEM_AES128,
                false,
            ),
            Err(TableError::InvalidTableId { .. })
        ));
    }

    #[test]
    fn si_reassembler_unpacks_aggregated_messages_and_isolates_cids() {
        let mut reasm = SiReassembler::new();

        // A=1 H=1 16ビット長プレフィックスによる複数メッセージ集約
        let m1 = [0xAA, 0xBB, 0xCC];
        let m2 = [0x11, 0x22, 0x33, 0x44];
        let mut agg16 = vec![0x03, 0x00];
        agg16.extend_from_slice(&(m1.len() as u16).to_be_bytes());
        agg16.extend_from_slice(&m1);
        agg16.extend_from_slice(&(m2.len() as u16).to_be_bytes());
        agg16.extend_from_slice(&m2);
        assert_eq!(
            reasm.push_for_context(1, 0x0010, &agg16),
            vec![m1.to_vec(), m2.to_vec()]
        );

        // A=1 H=0 32ビット長プレフィックスによる複数メッセージ集約
        let mut agg32 = vec![0x01, 0x00];
        agg32.extend_from_slice(&(m1.len() as u32).to_be_bytes());
        agg32.extend_from_slice(&m1);
        agg32.extend_from_slice(&(m2.len() as u32).to_be_bytes());
        agg32.extend_from_slice(&m2);
        assert_eq!(
            reasm.push_for_context(2, 0x0010, &agg32),
            vec![m1.to_vec(), m2.to_vec()]
        );

        // 末尾が途中で切れた集約ペイロードでは正常な先頭メッセージのみ返す
        let mut trunc_agg = vec![0x03, 0x00];
        trunc_agg.extend_from_slice(&(m1.len() as u16).to_be_bytes());
        trunc_agg.extend_from_slice(&m1);
        trunc_agg.extend_from_slice(&10u16.to_be_bytes());
        trunc_agg.extend_from_slice(&[0xDE, 0xAD]);
        assert_eq!(
            reasm.push_for_context(1, 0x0010, &trunc_agg),
            vec![m1.to_vec()]
        );

        // 異なるCIDの同一PIDフラグメントが互いに干渉しないことを検証する
        assert!(reasm
            .push_for_context(10, 0x0020, &[0x40, 0x01, 0xA1, 0xA2])
            .is_empty());
        assert!(reasm
            .push_for_context(20, 0x0020, &[0x40, 0x01, 0xB1, 0xB2])
            .is_empty());
        assert_eq!(
            reasm.push_for_context(10, 0x0020, &[0xC0, 0x00, 0xA3]),
            vec![vec![0xA1, 0xA2, 0xA3]]
        );
        assert_eq!(
            reasm.push_for_context(20, 0x0020, &[0xC0, 0x00, 0xB3]),
            vec![vec![0xB1, 0xB2, 0xB3]]
        );
    }

    #[test]
    fn parses_mmt_general_location_info_variants() {
        // 0x00 同一フローPID
        let (loc0, next0) = parse_mmt_general_location_info(&[0x00, 0x01, 0x23], 0).unwrap();
        assert_eq!(loc0, MmtLocation::SameFlowPid(0x0123));
        assert_eq!(next0, 3);

        // 0x01 IPv4 UDP
        let mut b1 = vec![0x01];
        b1.extend_from_slice(&[192, 0, 2, 1, 239, 0, 0, 1]);
        b1.extend_from_slice(&5000u16.to_be_bytes());
        b1.extend_from_slice(&0x0200u16.to_be_bytes());
        let (loc1, next1) = parse_mmt_general_location_info(&b1, 0).unwrap();
        assert_eq!(
            loc1,
            MmtLocation::Ipv4Udp {
                src: [192, 0, 2, 1],
                dst: [239, 0, 0, 1],
                dst_port: 5000,
                packet_id: 0x0200,
            }
        );
        assert_eq!(loc1.packet_id(), Some(0x0200));
        assert_eq!(loc1.same_flow_pid(), None);
        assert_eq!(next1, 13);

        // 0x02 IPv6 UDP
        let src6 = [0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst6 = [0xFF, 0x38, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let mut b2 = vec![0x02];
        b2.extend_from_slice(&src6);
        b2.extend_from_slice(&dst6);
        b2.extend_from_slice(&6000u16.to_be_bytes());
        b2.extend_from_slice(&0x0300u16.to_be_bytes());
        let (loc2, next2) = parse_mmt_general_location_info(&b2, 0).unwrap();
        assert_eq!(
            loc2,
            MmtLocation::Ipv6Udp {
                src: src6,
                dst: dst6,
                dst_port: 6000,
                packet_id: 0x0300,
            }
        );
        assert_eq!(loc2.packet_id(), Some(0x0300));
        assert_eq!(next2, 37);

        // 0x06 Other
        let (loc6, next6) = parse_mmt_general_location_info(&[0x06], 0).unwrap();
        assert_eq!(
            loc6,
            MmtLocation::Other {
                location_type: 0x06
            }
        );
        assert_eq!(loc6.packet_id(), None);
        assert_eq!(next6, 1);
    }

    #[test]
    fn parses_scrambling_and_mac_descriptors_and_strips_0x8006() {
        let mut descs = Vec::new();
        descs.extend_from_slice(&build_access_control_descriptor(0xFFFE, 0x0111));
        descs.extend_from_slice(&build_scrambler_descriptor_with_scheme(
            SCRAMBLER_SYSTEM_CAMELLIA128,
        ));
        descs.extend_from_slice(&[0x80, 0x06, 0x03, 0x01, 0xAA, 0xBB]);
        let custom_desc = [0xF0, 0x05, 0x00, 0x02, 0x12, 0x34];
        descs.extend_from_slice(&custom_desc);

        // CAT側で0x8005と0x8006を解析する
        let cat = assemble_ca_cat(31, 31, &descs).unwrap();
        let detail = parse_ca_cat_detail(&cat).unwrap();
        assert_eq!(detail.version_number, 31);
        assert_eq!(
            detail.scrambling_desc,
            Some(ScramblingDescriptor {
                layer_type: SCRAMBLER_LAYER_MMTP,
                encryption_algorithm_id: SCRAMBLER_SYSTEM_CAMELLIA128,
            })
        );
        assert_eq!(
            detail.mac_desc,
            Some(MessageAuthDescriptor {
                mac_algorithm_id: 0x01,
                extra: vec![0xAA, 0xBB],
            })
        );

        // strip_ca_descriptorsが0x8004と0x8005と0x8006を除去し非CA記述子を残す
        assert_eq!(strip_ca_descriptors(&descs).unwrap(), custom_desc);

        // MPT側で0x8005と0x8006を解析しstripで全除去とバージョン更新が行われる
        let ch = default_test_channel();
        let base = build_test_pa_mpt(&ch, 4);
        let mut mpt_body = Vec::new();
        mpt_body.extend_from_slice(&base[12..16]);
        mpt_body.extend_from_slice(&(descs.len() as u16).to_be_bytes());
        mpt_body.extend_from_slice(&descs);
        mpt_body.extend_from_slice(&base[18..]);
        let pa_mpt = build_pa_message(4, false, &[(TABLE_ID_MPT, 4, &mpt_body)]).unwrap();

        let parsed = parse_pa_mpt(&pa_mpt).unwrap();
        assert_eq!(
            parsed.mpt_scrambling_desc,
            Some(ScramblingDescriptor {
                layer_type: SCRAMBLER_LAYER_MMTP,
                encryption_algorithm_id: SCRAMBLER_SYSTEM_CAMELLIA128,
            })
        );
        assert_eq!(
            parsed.mpt_mac_desc,
            Some(MessageAuthDescriptor {
                mac_algorithm_id: 0x01,
                extra: vec![0xAA, 0xBB],
            })
        );

        let stripped = rewrite_pa_mpt_strip_ca(&pa_mpt).unwrap();
        let parsed_after = parse_pa_mpt(&stripped).unwrap();
        assert_eq!(parsed_after.version, 5);
        assert_eq!(parsed_after.mpt_scrambling_desc, None);
        assert_eq!(parsed_after.mpt_mac_desc, None);
        assert!(parsed_after.mpt_ca_descriptors.is_empty());
    }

    #[test]
    fn cat_merge_preserves_other_ca_and_non_ca_descriptors() {
        let mut orig_descs = Vec::new();
        orig_descs.extend_from_slice(&build_access_control_descriptor(0x0005, 0x0200));
        let mac_desc = [0x80, 0x06, 0x01, 0x02];
        orig_descs.extend_from_slice(&mac_desc);
        orig_descs.extend_from_slice(&build_access_control_descriptor(0xFFFE, 0x0111));
        orig_descs.extend_from_slice(&build_scrambler_descriptor_with_scheme(
            SCRAMBLER_SYSTEM_AES128,
        ));
        let existing_cat = assemble_ca_cat(31, 31, &orig_descs).unwrap();

        let merged =
            rewrite_ca_cat_merge(&existing_cat, 0xFFFE, 0x0155, SCRAMBLER_SYSTEM_CAMELLIA128)
                .unwrap();
        let detail = parse_ca_cat_detail(&merged).unwrap();
        assert_eq!(detail.version_number, 0);
        assert_eq!(
            detail.ca_entries,
            vec![
                CaDescriptor {
                    ca_system_id: 0x0005,
                    location: MmtLocation::SameFlowPid(0x0200),
                },
                CaDescriptor {
                    ca_system_id: 0xFFFE,
                    location: MmtLocation::SameFlowPid(0x0155),
                },
            ]
        );
        assert_eq!(
            detail.scrambling_desc,
            Some(ScramblingDescriptor {
                layer_type: SCRAMBLER_LAYER_MMTP,
                encryption_algorithm_id: SCRAMBLER_SYSTEM_CAMELLIA128,
            })
        );
        assert_eq!(
            detail.mac_desc,
            Some(MessageAuthDescriptor {
                mac_algorithm_id: 0x02,
                extra: Vec::new(),
            })
        );
    }

    #[test]
    fn parse_pa_mpts_reads_all_mpts_and_asset_level_0x8004() {
        use super::test_fixtures::TestChannel;

        let ch1 = TestChannel {
            service_id: 101,
            mpt_pid: 0x0010,
            video_pid: 0x0100,
            audio_pid: 0x0101,
        };
        let ch2 = TestChannel {
            service_id: 102,
            mpt_pid: 0x0011,
            video_pid: 0x0200,
            audio_pid: 0x0201,
        };

        // ch1のMPTへ他CA 0x0005と自CA 0xFFFEのアセット単位0x8004(0xFFFF)を設定する
        let base1 = build_test_pa_mpt(&ch1, 2);
        let mut mpt1_body = Vec::new();
        mpt1_body.extend_from_slice(&base1[12..16]);
        let mpt_desc = build_access_control_descriptor(0x0005, 0x0300);
        mpt1_body.extend_from_slice(&(mpt_desc.len() as u16).to_be_bytes());
        mpt1_body.extend_from_slice(&mpt_desc);
        mpt1_body.push(2);
        // 映像アセット 個別ECM PID
        mpt1_body.push(0x00);
        mpt1_body.extend_from_slice(&0u32.to_be_bytes());
        mpt1_body.push(4);
        mpt1_body.extend_from_slice(b"vid0");
        mpt1_body.extend_from_slice(b"hev1");
        mpt1_body.push(0x00);
        mpt1_body.push(1);
        mpt1_body.push(LOCATION_TYPE_SAME_FLOW);
        mpt1_body.extend_from_slice(&ch1.video_pid.to_be_bytes());
        let vid_ac = build_access_control_descriptor(0xFFFE, 0x0110);
        mpt1_body.extend_from_slice(&(vid_ac.len() as u16).to_be_bytes());
        mpt1_body.extend_from_slice(&vid_ac);
        // 音声アセット 0xFFFEを0xFFFFで除外
        mpt1_body.push(0x00);
        mpt1_body.extend_from_slice(&0u32.to_be_bytes());
        mpt1_body.push(4);
        mpt1_body.extend_from_slice(b"aud0");
        mpt1_body.extend_from_slice(b"mp4a");
        mpt1_body.push(0x00);
        mpt1_body.push(1);
        mpt1_body.push(LOCATION_TYPE_SAME_FLOW);
        mpt1_body.extend_from_slice(&ch1.audio_pid.to_be_bytes());
        let aud_ac = build_access_control_descriptor(0xFFFE, UNSCRAMBLED_ASSET_MARKER_PID);
        mpt1_body.extend_from_slice(&(aud_ac.len() as u16).to_be_bytes());
        mpt1_body.extend_from_slice(&aud_ac);

        let mpt2_body = build_test_pa_mpt(&ch2, 3)[12..].to_vec();
        let pa_two_mpts = build_pa_message(
            1,
            true,
            &[(TABLE_ID_MPT, 2, &mpt1_body), (TABLE_ID_MPT, 3, &mpt2_body)],
        )
        .unwrap();

        let mpts = parse_pa_mpts(&pa_two_mpts);
        assert_eq!(mpts.len(), 2);
        assert_eq!(mpts[0].service_id, 101);
        assert_eq!(mpts[0].assets.len(), 2);
        assert_eq!(mpts[0].assets[0].packet_id, Some(ch1.video_pid));
        assert_eq!(
            mpts[0].assets[0].ca_descriptors,
            vec![CaDescriptor {
                ca_system_id: 0xFFFE,
                location: MmtLocation::SameFlowPid(0x0110),
            }]
        );
        assert_eq!(
            mpts[0].assets[1].ca_descriptors,
            vec![CaDescriptor {
                ca_system_id: 0xFFFE,
                location: MmtLocation::SameFlowPid(UNSCRAMBLED_ASSET_MARKER_PID),
            }]
        );
        assert_eq!(mpts[1].service_id, 102);

        // rewrite_pa_mpt_add_ca_for_serviceが他CAS 0x0005の0x8004を保持することを検証する
        let rewritten = rewrite_pa_mpt_add_ca_for_service(
            &pa_two_mpts,
            Some(101),
            0xFFFE,
            0x0115,
            &[ch1.audio_pid],
            SCRAMBLER_SYSTEM_CAMELLIA128,
            true,
        )
        .unwrap();
        let mpts_after = parse_pa_mpts(&rewritten);
        assert_eq!(mpts_after[0].version, 3);
        assert_eq!(
            mpts_after[0].ca_descriptors,
            vec![(0x0005, 0x0300), (0xFFFE, 0x0115)]
        );
        assert_eq!(mpts_after[1].version, 3);
    }

    #[test]
    fn mh_sdt_for_service_scopes_target_and_manages_0x8041() {
        let desc = build_mh_ca_contract_info_descriptor(0xFFFE);
        assert_eq!(desc, vec![0x80, 0x41, 0x05, 0xFF, 0xFE, 0x10, 0x00, 0x00]);

        let mut body = Vec::new();
        body.extend_from_slice(&0x0004u16.to_be_bytes());
        body.push(0xFF);
        for svc_id in [101u16, 102u16] {
            body.extend_from_slice(&svc_id.to_be_bytes());
            body.push(0xFF);
            body.extend_from_slice(&0x8000u16.to_be_bytes());
        }
        let sdt_actual =
            build_m2_section_message(TABLE_ID_MH_SDT_ACTUAL, 0x4010, 31, &body).unwrap();

        // 0xA0他ストリームは変更しない
        let sdt_other = build_m2_section_message(TABLE_ID_MH_SDT_OTHER, 0x4010, 31, &body).unwrap();
        assert_eq!(
            rewrite_mh_sdt_for_service(&sdt_other, 101, 0xFFFE, true, true),
            None
        );

        // 101のみfree_CA_mode=1と0x8041を付与し102は無変更のままバージョン更新
        let on = rewrite_mh_sdt_for_service(&sdt_actual, 101, 0xFFFE, true, true).unwrap();
        let parsed_on = parse_m2_section_message(&on).unwrap();
        assert_eq!(parsed_on.version_number, 0);
        let svc1_status = u16::from_be_bytes([parsed_on.body[6], parsed_on.body[7]]);
        assert_ne!(svc1_status & 0x1000, 0);
        let svc1_desc_len = usize::from(svc1_status & 0x0FFF);
        assert_eq!(&parsed_on.body[8..8 + svc1_desc_len], desc.as_slice());
        let svc2_off = 8 + svc1_desc_len;
        let svc2_status =
            u16::from_be_bytes([parsed_on.body[svc2_off + 3], parsed_on.body[svc2_off + 4]]);
        assert_eq!(svc2_status & 0x1000, 0);
        assert_eq!(svc2_status & 0x0FFF, 0);

        // 同一状態での再呼び出しはNoneを返す
        assert_eq!(
            rewrite_mh_sdt_for_service(&on, 101, 0xFFFE, true, true),
            None
        );

        // 解除時は0x8041を除去しfree_CA_mode=0に戻しバージョン更新
        let off = rewrite_mh_sdt_for_service(&on, 101, 0xFFFE, false, true).unwrap();
        let parsed_off = parse_m2_section_message(&off).unwrap();
        assert_eq!(parsed_off.version_number, 1);
        assert_eq!(parsed_off.body, body.as_slice());
    }

    #[test]
    fn mh_eit_for_service_only_modifies_target_service_section() {
        let d1 = [0x80, 0x12, 0x02, 0x8F, 0xFF];
        let eit_101 = build_test_mh_eit_message(0x8B, 101, &[(1, &d1)]);
        let eit_102 = build_test_mh_eit_message(0x8B, 102, &[(2, &d1)]);

        // 非対象サービスはNone
        assert_eq!(rewrite_mh_eit_for_service(&eit_102, 101, true), None);

        // 対象サービスは更新しバージョンとCRCを更新
        let on = rewrite_mh_eit_for_service(&eit_101, 101, true).unwrap();
        let parsed_on = parse_m2_section_message(&on).unwrap();
        assert_eq!(parsed_on.version_number, 4);
        assert_ne!(on[5 + 14 + 10] & 0x10, 0);

        // 同一状態ではNone
        assert_eq!(rewrite_mh_eit_for_service(&on, 101, true), None);

        // 解除時はbitをクリアしバージョン更新
        let off = rewrite_mh_eit_for_service(&on, 101, false).unwrap();
        let parsed_off = parse_m2_section_message(&off).unwrap();
        assert_eq!(parsed_off.version_number, 5);
        assert_eq!(off[5 + 14 + 10] & 0x10, 0);
    }
}
