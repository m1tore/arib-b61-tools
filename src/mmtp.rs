use std::collections::HashMap;
use std::fmt;

/// MMTP パケット基本ヘッダの固定長バイト数
pub const MMTP_BASE_HEADER_LEN: usize = 12;
/// MPU ペイロードを示す MMTP ペイロード種別
pub const MMTP_PAYLOAD_TYPE_MPU: u8 = 0x00;
/// 制御信号メッセージを示す MMTP ペイロード種別
pub const MMTP_PAYLOAD_TYPE_SI: u8 = 0x02;
/// MPU ペイロード先頭の非暗号化ヘッダ長
pub const MPU_CLEAR_HEADER_LEN: usize = 8;
/// MMTP シグナリングペイロードヘッダのバイト長
pub const SI_HEADER_LEN: usize = 2;
/// マルチタイプ拡張ヘッダを示す拡張種別値
pub const MMTP_EXT_TYPE_MULTI: u16 = 0x0000;
/// スクランブル制御情報を格納する拡張ヘッダ種別値
pub const MMTP_HDR_EXT_SCRAMBLE: u16 = 0x0001;
/// SI パケタイザが用いる既定の最大 MMTP ペイロード長
pub const DEFAULT_MAX_SI_PAYLOAD_LEN: usize = 1_400;

const MAX_FRAGMENT_COUNT: usize = 256;
const FRAG_COMPLETE: u8 = 0b00;
const FRAG_FIRST: u8 = 0b01;
const FRAG_MIDDLE: u8 = 0b10;
const FRAG_LAST: u8 = 0b11;
const HDR_EXT_END_FLAG_MASK: u16 = 0x8000;
const HDR_EXT_TYPE_MASK: u16 = 0x7FFF;
const SCRAMBLE_RESERVED_BITS: u8 = 0xE0;
const SCRAMBLE_CONTROL_MASK: u8 = 0x18;
const SCRAMBLE_HAS_ID_MASK: u8 = 0x04;
const SCRAMBLE_HAS_MAC_MASK: u8 = 0x02;
const SCRAMBLE_HAS_IV_MASK: u8 = 0x01;
const MMTP_FLAG_PACKET_COUNTER: u8 = 0x20;
const MMTP_FLAG_EXTENSION: u8 = 0x02;
const MMTP_FLAG_RAP: u8 = 0x01;

/// MMTP スクランブル制御ビットを表す列挙型
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScrambleControl {
    /// 非スクランブル状態
    Clear = 0b00,
    /// 規格予約値
    Reserved = 0b01,
    /// 偶数パリティ鍵でスクランブル済み
    Even = 0b10,
    /// 奇数パリティ鍵でスクランブル済み
    Odd = 0b11,
}

impl ScrambleControl {
    /// 下位 2 ビットからスクランブル制御値を生成する
    pub fn from_bits(bits: u8) -> Self {
        match bits & 0b11 {
            0b00 => Self::Clear,
            0b01 => Self::Reserved,
            0b10 => Self::Even,
            0b11 => Self::Odd,
            _ => unreachable!(),
        }
    }

    /// スクランブル制御値を 2 ビット表現へ変換する
    pub fn as_bits(self) -> u8 {
        self as u8
    }
}

/// スクランブル拡張ヘッダの解析結果
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScrambleExtInfo {
    /// 2 ビットのスクランブル制御状態
    pub control: ScrambleControl,
    /// スクランブルサブシステム識別子が存在する場合の値
    pub scrambling_subsystem_id: Option<u8>,
    /// メッセージ認証制御フラグの有効状態
    pub message_authentication_control: bool,
    /// MAC ペイロード長が存在する場合のバイト長
    pub mac_payload_length: Option<u16>,
    /// 明示的 IV が格納されている場合の 16 バイト値
    pub explicit_iv: Option<[u8; 16]>,
    /// スクランブル拡張ヘッダ先頭フラグバイトの生値
    pub raw_flags: u8,
    /// パケット先頭からのフラグバイト位置オフセット
    pub flags_byte_offset: usize,
}

impl ScrambleExtInfo {
    /// 格納されている 16 バイトの明示 SICV を返す
    pub fn sicv(&self) -> Option<[u8; 16]> {
        self.explicit_iv
    }
}

/// 解析済みの MMTP 基本ヘッダおよび拡張ヘッダ位置情報
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MmtpHeader {
    /// MMTP プロトコルバージョン
    pub version: u8,
    /// packet_counter フィールドの有無を示すフラグ
    pub packet_counter_flag: bool,
    /// 2 ビットの FEC 種別フィールド
    pub fec_type: u8,
    /// 拡張ヘッダの有無を示すフラグ
    pub extension_flag: bool,
    /// ランダムアクセスポイントを示すフラグ
    pub rap_flag: bool,
    /// 6 ビットのペイロード種別値
    pub payload_type: u8,
    /// 16 ビットの MMTP パケット識別子
    pub packet_id: u16,
    /// 32 ビットの短縮 NTP タイムスタンプ
    pub timestamp: u32,
    /// 32 ビットのパケットシーケンス番号
    pub packet_sequence_number: u32,
    /// packet_counter_flag 有効時の 32 ビットパケットカウンタ
    pub packet_counter: Option<u32>,
    /// 基本ヘッダ直後の拡張ヘッダ開始位置オフセット
    pub ext_offset: usize,
    /// MMTP ペイロード本体の開始位置オフセット
    pub payload_offset: usize,
}

/// MMTP パケットの解析および生成エラー
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MmtpError {
    /// MMTP 基本ヘッダの長さが不足している
    TruncatedHeader,
    /// 未対応の MMTP バージョン番号である
    UnsupportedVersion(u8),
    /// MMTP 拡張ヘッダの長さが不足または不整合である
    TruncatedExtension,
    /// スクランブル拡張ヘッダの形式が不正である
    MalformedScrambleExtension,
    /// シグナリング用ペイロードが空である
    EmptyPayload,
    /// フラグメント分割数が許容上限を超えている
    TooManyFragments,
}

impl fmt::Display for MmtpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedHeader => write!(f, "MMTP 基本ヘッダの長さが不足しています"),
            Self::UnsupportedVersion(version) => {
                write!(f, "未対応の MMTP バージョンです: {}", version)
            }
            Self::TruncatedExtension => write!(f, "MMTP 拡張ヘッダの長さが不足しています"),
            Self::MalformedScrambleExtension => {
                write!(f, "MMTP スクランブル拡張ヘッダの形式が不正です")
            }
            Self::EmptyPayload => write!(f, "MMTP ペイロードが空です"),
            Self::TooManyFragments => write!(f, "MMTP フラグメント数が上限を超えています"),
        }
    }
}

impl std::error::Error for MmtpError {}

// マルチタイプ拡張ヘッダ内の個別エントリ
#[derive(Debug, Clone, Copy)]
struct MultiExtEntry<'a> {
    hdr_ext_type: u16,
    body: &'a [u8],
    body_start: usize,
}

/// MMTP パケットの基本ヘッダと拡張ヘッダ境界を解析する
pub fn parse_mmtp_header(packet: &[u8]) -> Result<MmtpHeader, MmtpError> {
    if packet.len() < MMTP_BASE_HEADER_LEN {
        return Err(MmtpError::TruncatedHeader);
    }

    let b0 = packet[0];
    let b1 = packet[1];
    let version = (b0 >> 6) & 0x03;
    if version != 0 {
        return Err(MmtpError::UnsupportedVersion(version));
    }
    let packet_counter_flag = (b0 & MMTP_FLAG_PACKET_COUNTER) != 0;
    let fec_type = (b0 >> 3) & 0x03;
    let extension_flag = (b0 & MMTP_FLAG_EXTENSION) != 0;
    let rap_flag = (b0 & MMTP_FLAG_RAP) != 0;
    let payload_type = b1 & 0x3F;
    let packet_id = u16::from_be_bytes([packet[2], packet[3]]);
    let timestamp = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
    let packet_sequence_number = u32::from_be_bytes([packet[8], packet[9], packet[10], packet[11]]);

    let (packet_counter, ext_offset) = if packet_counter_flag {
        if packet.len() < MMTP_BASE_HEADER_LEN + 4 {
            return Err(MmtpError::TruncatedHeader);
        }
        let counter = u32::from_be_bytes([packet[12], packet[13], packet[14], packet[15]]);
        (Some(counter), MMTP_BASE_HEADER_LEN + 4)
    } else {
        (None, MMTP_BASE_HEADER_LEN)
    };

    let payload_offset = if extension_flag {
        if packet.len() < ext_offset + 4 {
            return Err(MmtpError::TruncatedExtension);
        }
        let ext_len = u16::from_be_bytes([packet[ext_offset + 2], packet[ext_offset + 3]]) as usize;
        let end = ext_offset
            .checked_add(4)
            .and_then(|v| v.checked_add(ext_len))
            .ok_or(MmtpError::TruncatedExtension)?;
        if end > packet.len() {
            return Err(MmtpError::TruncatedExtension);
        }
        end
    } else {
        ext_offset
    };

    Ok(MmtpHeader {
        version,
        packet_counter_flag,
        fec_type,
        extension_flag,
        rap_flag,
        payload_type,
        packet_id,
        timestamp,
        packet_sequence_number,
        packet_counter,
        ext_offset,
        payload_offset,
    })
}

/// マルチタイプ拡張ヘッダ内のスクランブル拡張情報を解析する
pub fn parse_scramble_extension(
    packet: &[u8],
    header: &MmtpHeader,
) -> Result<Option<ScrambleExtInfo>, MmtpError> {
    if !header.extension_flag {
        return Ok(None);
    }

    let (ext_type, ext_end) = validate_extension_bounds(packet, header)?;
    if ext_type != MMTP_EXT_TYPE_MULTI {
        return Ok(None);
    }

    let entries = parse_multi_ext_entries(packet, header.ext_offset + 4, ext_end)?;
    for entry in entries {
        if entry.hdr_ext_type != MMTP_HDR_EXT_SCRAMBLE {
            continue;
        }
        return parse_scramble_body(entry.body, entry.body_start).map(Some);
    }

    Ok(None)
}

/// MPU ペイロード内の暗号化および復号対象バイト範囲を算出する
pub fn mpu_encryption_range(
    mmtp_bytes: &[u8],
    payload_offset: usize,
    mac_payload_length: Option<usize>,
) -> Option<std::ops::Range<usize>> {
    let payload = mmtp_bytes.get(payload_offset..)?;
    if payload.len() < MPU_CLEAR_HEADER_LEN {
        return None;
    }
    let declared_len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
    let declared_end = payload_offset
        .checked_add(2)
        .and_then(|v| v.checked_add(declared_len))?;
    let mut end = declared_end.min(mmtp_bytes.len());
    if let Some(mac_len) = mac_payload_length {
        let mac_end = payload_offset.checked_add(mac_len)?;
        end = end.min(mac_end);
    }
    let start = payload_offset.checked_add(MPU_CLEAR_HEADER_LEN)?;
    if start > end {
        return None;
    }
    Some(start..end)
}

/// スクランブル拡張ヘッダを新規挿入または更新して新しいパケットを返す
pub fn upsert_scramble_extension(
    packet: &[u8],
    header: &MmtpHeader,
    control: ScrambleControl,
    explicit_iv: Option<[u8; 16]>,
) -> Result<(Vec<u8>, usize), MmtpError> {
    upsert_scramble_extension_with_subsystem(packet, header, control, None, explicit_iv)
}

/// サブシステム識別子付きでスクランブル拡張ヘッダを挿入または更新する
pub fn upsert_scramble_extension_with_subsystem(
    packet: &[u8],
    header: &MmtpHeader,
    control: ScrambleControl,
    subsystem_id: Option<u8>,
    explicit_iv: Option<[u8; 16]>,
) -> Result<(Vec<u8>, usize), MmtpError> {
    validate_header_bounds(packet, header)?;

    let new_body = build_scramble_body(control, subsystem_id, explicit_iv);

    if !header.extension_flag {
        let ext_len = 4 + new_body.len();
        let tail = &packet[header.payload_offset..];
        let mut out = Vec::with_capacity(header.ext_offset + 4 + ext_len + tail.len());
        out.extend_from_slice(&packet[..header.ext_offset]);
        out[0] |= MMTP_FLAG_EXTENSION;
        out.extend_from_slice(&MMTP_EXT_TYPE_MULTI.to_be_bytes());
        out.extend_from_slice(&(ext_len as u16).to_be_bytes());
        out.extend_from_slice(&(HDR_EXT_END_FLAG_MASK | MMTP_HDR_EXT_SCRAMBLE).to_be_bytes());
        out.extend_from_slice(&(new_body.len() as u16).to_be_bytes());
        out.extend_from_slice(&new_body);
        let new_payload_offset = out.len();
        out.extend_from_slice(tail);
        return Ok((out, new_payload_offset));
    }

    let (ext_type, ext_end) = validate_extension_bounds(packet, header)?;
    if ext_type != MMTP_EXT_TYPE_MULTI {
        if (ext_type & HDR_EXT_END_FLAG_MASK) != 0 {
            return Err(MmtpError::MalformedScrambleExtension);
        }
        let existing_body = &packet[header.ext_offset + 4..ext_end];
        let entries = [
            (ext_type & HDR_EXT_TYPE_MASK, existing_body),
            (MMTP_HDR_EXT_SCRAMBLE, new_body.as_slice()),
        ];
        return rebuild_packet_with_multi_ext(packet, header, &entries);
    }

    let entries = parse_multi_ext_entries(packet, header.ext_offset + 4, ext_end)?;
    let mut updated_entries: Vec<(u16, &[u8])> = Vec::with_capacity(entries.len() + 1);
    let mut replaced = false;

    for entry in entries {
        if entry.hdr_ext_type == MMTP_HDR_EXT_SCRAMBLE {
            if !replaced {
                updated_entries.push((MMTP_HDR_EXT_SCRAMBLE, &new_body));
                replaced = true;
            }
        } else {
            updated_entries.push((entry.hdr_ext_type, entry.body));
        }
    }

    if !replaced {
        updated_entries.push((MMTP_HDR_EXT_SCRAMBLE, &new_body));
    }

    rebuild_packet_with_multi_ext(packet, header, &updated_entries)
}

/// スクランブル拡張ヘッダの制御ビットのみをパケット長不変でクリアする
pub fn clear_scramble_control_in_place(
    packet: &mut [u8],
    header: &MmtpHeader,
) -> Result<bool, MmtpError> {
    let Some(info) = parse_scramble_extension(packet, header)? else {
        return Ok(false);
    };
    packet[info.flags_byte_offset] &= !SCRAMBLE_CONTROL_MASK;
    Ok(true)
}

/// スクランブル拡張ヘッダを除去して新しいパケットとペイロード開始位置を返す
pub fn remove_scramble_extension(
    packet: &[u8],
    header: &MmtpHeader,
) -> Result<(Vec<u8>, usize), MmtpError> {
    validate_header_bounds(packet, header)?;

    if !header.extension_flag {
        return Ok((packet.to_vec(), header.payload_offset));
    }

    let (ext_type, ext_end) = validate_extension_bounds(packet, header)?;
    if ext_type != MMTP_EXT_TYPE_MULTI {
        return Ok((packet.to_vec(), header.payload_offset));
    }

    let entries = parse_multi_ext_entries(packet, header.ext_offset + 4, ext_end)?;
    let mut remaining: Vec<(u16, &[u8])> = Vec::with_capacity(entries.len());
    let mut removed = false;

    for entry in entries {
        if entry.hdr_ext_type == MMTP_HDR_EXT_SCRAMBLE {
            removed = true;
        } else {
            remaining.push((entry.hdr_ext_type, entry.body));
        }
    }

    if !removed {
        return Ok((packet.to_vec(), header.payload_offset));
    }

    if remaining.is_empty() {
        let tail = &packet[header.payload_offset..];
        let mut out = Vec::with_capacity(header.ext_offset + tail.len());
        out.extend_from_slice(&packet[..header.ext_offset]);
        out[0] &= !MMTP_FLAG_EXTENSION;
        out.extend_from_slice(tail);
        return Ok((out, header.ext_offset));
    }

    rebuild_packet_with_multi_ext(packet, header, &remaining)
}

/// MMT-SI メッセージを MMTP パケット列へ分割生成するパケタイザ
#[derive(Debug, Clone)]
pub struct MmtpSignalingPacketizer {
    seq_by_context_pid: HashMap<(u16, u16), u32>,
    max_payload_len: usize,
}

impl Default for MmtpSignalingPacketizer {
    fn default() -> Self {
        Self::new()
    }
}

impl MmtpSignalingPacketizer {
    /// 既定の最大 SI ペイロード長でパケタイザを作成する
    pub fn new() -> Self {
        Self {
            seq_by_context_pid: HashMap::new(),
            max_payload_len: DEFAULT_MAX_SI_PAYLOAD_LEN,
        }
    }

    /// 任意の最大 SI ペイロード長を指定してパケタイザを作成する
    pub fn with_max_payload_len(max_payload_len: usize) -> Self {
        Self {
            seq_by_context_pid: HashMap::new(),
            max_payload_len: max_payload_len.max(SI_HEADER_LEN + 1),
        }
    }

    /// 観測済みパケットの SN を記録して後続の採番が逆行しないよう進める
    pub fn observe_sequence_number(&mut self, cid: u16, pid: u16, seq: u32) {
        let next_candidate = seq.wrapping_add(1);
        match self.seq_by_context_pid.get_mut(&(cid, pid)) {
            Some(entry) => {
                if (next_candidate.wrapping_sub(*entry) as i32) > 0 {
                    *entry = next_candidate;
                }
            }
            None => {
                self.seq_by_context_pid.insert((cid, pid), next_candidate);
            }
        }
    }

    /// コンテキストと PID の組ごとに単調増加するパケット SN を払い出す
    pub fn next_sequence_number_for_context(&mut self, cid: u16, pid: u16) -> u32 {
        let entry = self.seq_by_context_pid.entry((cid, pid)).or_insert(0);
        let current = *entry;
        *entry = current.wrapping_add(1);
        current
    }

    /// PID ごとに単調増加するパケット SN を払い出す
    pub fn next_sequence_number(&mut self, packet_id: u16) -> u32 {
        self.next_sequence_number_for_context(0, packet_id)
    }

    /// コンテキストと PID を指定し最大ペイロード長で SI メッセージを分割生成する
    pub fn packetize_for_context(
        &mut self,
        cid: u16,
        pid: u16,
        msg: &[u8],
        max_payload_len: usize,
    ) -> Vec<Vec<u8>> {
        self.packetize_inner(
            cid,
            pid,
            0,
            true,
            msg,
            max_payload_len.max(SI_HEADER_LEN + 1),
        )
        .unwrap_or_default()
    }

    /// コンテキストと PID を指定して SI メッセージを MMTP パケット列へ分割する
    pub fn packetize_signaling_for_context(
        &mut self,
        cid: u16,
        pid: u16,
        timestamp_ntp_short: u32,
        rap_flag: bool,
        message: &[u8],
    ) -> Result<Vec<Vec<u8>>, MmtpError> {
        self.packetize_inner(
            cid,
            pid,
            timestamp_ntp_short,
            rap_flag,
            message,
            self.max_payload_len,
        )
    }

    /// SI メッセージを 1 つ以上の MMTP シグナリングパケットへ分割する
    pub fn packetize_signaling(
        &mut self,
        packet_id: u16,
        timestamp_ntp_short: u32,
        rap_flag: bool,
        message: &[u8],
    ) -> Result<Vec<Vec<u8>>, MmtpError> {
        self.packetize_signaling_for_context(0, packet_id, timestamp_ntp_short, rap_flag, message)
    }

    fn packetize_inner(
        &mut self,
        cid: u16,
        packet_id: u16,
        timestamp_ntp_short: u32,
        rap_flag: bool,
        message: &[u8],
        max_payload_len: usize,
    ) -> Result<Vec<Vec<u8>>, MmtpError> {
        if message.is_empty() {
            return Err(MmtpError::EmptyPayload);
        }

        let max_chunk = max_payload_len - SI_HEADER_LEN;
        let frag_count = message.len().div_ceil(max_chunk);
        if frag_count > MAX_FRAGMENT_COUNT {
            return Err(MmtpError::TooManyFragments);
        }

        let mut packets = Vec::with_capacity(frag_count);
        for (idx, chunk) in message.chunks(max_chunk).enumerate() {
            let (f_i, frag_counter, is_first) = fragment_state(idx, frag_count);
            let pkt_rap = if is_first { rap_flag } else { false };
            let seq = self.next_sequence_number_for_context(cid, packet_id);

            let mut pkt = Vec::with_capacity(MMTP_BASE_HEADER_LEN + SI_HEADER_LEN + chunk.len());
            pkt.push(if pkt_rap { MMTP_FLAG_RAP } else { 0x00 });
            pkt.push(MMTP_PAYLOAD_TYPE_SI & 0x3F);
            pkt.extend_from_slice(&packet_id.to_be_bytes());
            pkt.extend_from_slice(&timestamp_ntp_short.to_be_bytes());
            pkt.extend_from_slice(&seq.to_be_bytes());
            pkt.push((f_i & 0x03) << 6);
            pkt.push(frag_counter);
            pkt.extend_from_slice(chunk);
            packets.push(pkt);
        }

        Ok(packets)
    }
}

// ヘッダオフセットがパケット範囲内であることを検証する
fn validate_header_bounds(packet: &[u8], header: &MmtpHeader) -> Result<(), MmtpError> {
    let min_ext_offset = if header.packet_counter_flag {
        MMTP_BASE_HEADER_LEN + 4
    } else {
        MMTP_BASE_HEADER_LEN
    };
    if packet.len() < min_ext_offset
        || header.ext_offset < min_ext_offset
        || header.ext_offset > packet.len()
    {
        return Err(MmtpError::TruncatedHeader);
    }
    if header.payload_offset < header.ext_offset || header.payload_offset > packet.len() {
        return Err(MmtpError::TruncatedExtension);
    }
    Ok(())
}

// 拡張ヘッダの種別と終端オフセットを検証して返す
fn validate_extension_bounds(
    packet: &[u8],
    header: &MmtpHeader,
) -> Result<(u16, usize), MmtpError> {
    validate_header_bounds(packet, header)?;
    if header.ext_offset + 4 > header.payload_offset {
        return Err(MmtpError::TruncatedExtension);
    }
    let ext_type = u16::from_be_bytes([packet[header.ext_offset], packet[header.ext_offset + 1]]);
    let ext_len =
        u16::from_be_bytes([packet[header.ext_offset + 2], packet[header.ext_offset + 3]]) as usize;
    let ext_end = header
        .ext_offset
        .checked_add(4)
        .and_then(|v| v.checked_add(ext_len))
        .ok_or(MmtpError::TruncatedExtension)?;
    if ext_end > packet.len() || ext_end != header.payload_offset {
        return Err(MmtpError::TruncatedExtension);
    }
    Ok((ext_type, ext_end))
}

// マルチタイプ拡張ヘッダ内の各要素を順に走査する
fn parse_multi_ext_entries(
    packet: &[u8],
    start: usize,
    ext_end: usize,
) -> Result<Vec<MultiExtEntry<'_>>, MmtpError> {
    let mut entries = Vec::new();
    let mut pos = start;
    let mut saw_end_flag = false;

    while pos < ext_end {
        if pos + 4 > ext_end {
            return Err(MmtpError::TruncatedExtension);
        }
        let raw_type = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let end_flag = (raw_type & HDR_EXT_END_FLAG_MASK) != 0;
        let hdr_ext_type = raw_type & HDR_EXT_TYPE_MASK;
        let body_len = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]) as usize;
        let body_start = pos + 4;
        let body_end = body_start
            .checked_add(body_len)
            .ok_or(MmtpError::TruncatedExtension)?;
        if body_end > ext_end {
            return Err(MmtpError::TruncatedExtension);
        }

        entries.push(MultiExtEntry {
            hdr_ext_type,
            body: &packet[body_start..body_end],
            body_start,
        });
        pos = body_end;
        if end_flag {
            if pos != ext_end {
                return Err(MmtpError::TruncatedExtension);
            }
            saw_end_flag = true;
            break;
        }
    }

    if !entries.is_empty() && !saw_end_flag {
        return Err(MmtpError::TruncatedExtension);
    }

    Ok(entries)
}

// スクランブル拡張ヘッダ本体を ARIB STD-B61 仕様に従い解析する
fn parse_scramble_body(
    body: &[u8],
    flags_byte_offset: usize,
) -> Result<ScrambleExtInfo, MmtpError> {
    if body.is_empty() {
        return Err(MmtpError::MalformedScrambleExtension);
    }

    let raw_flags = body[0];
    let control = ScrambleControl::from_bits((raw_flags & SCRAMBLE_CONTROL_MASK) >> 3);
    let has_id = (raw_flags & SCRAMBLE_HAS_ID_MASK) != 0;
    let has_mac = (raw_flags & SCRAMBLE_HAS_MAC_MASK) != 0;
    let has_iv = (raw_flags & SCRAMBLE_HAS_IV_MASK) != 0;

    let mut cursor = 1usize;

    let scrambling_subsystem_id = if has_id {
        if cursor + 1 > body.len() {
            return Err(MmtpError::MalformedScrambleExtension);
        }
        let id = body[cursor];
        cursor += 1;
        Some(id)
    } else {
        None
    };

    let mac_payload_length = if has_mac {
        if cursor + 2 > body.len() {
            return Err(MmtpError::MalformedScrambleExtension);
        }
        let len = u16::from_be_bytes([body[cursor], body[cursor + 1]]);
        cursor += 2;
        Some(len)
    } else {
        None
    };

    let explicit_iv = if has_iv {
        if cursor + 16 > body.len() {
            return Err(MmtpError::MalformedScrambleExtension);
        }
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&body[cursor..cursor + 16]);
        cursor += 16;
        Some(iv)
    } else {
        None
    };

    if cursor != body.len() {
        return Err(MmtpError::MalformedScrambleExtension);
    }

    Ok(ScrambleExtInfo {
        control,
        scrambling_subsystem_id,
        message_authentication_control: has_mac,
        mac_payload_length,
        explicit_iv,
        raw_flags,
        flags_byte_offset,
    })
}

// スクランブル拡張ヘッダの本体バイト列を構築する
fn build_scramble_body(
    control: ScrambleControl,
    subsystem_id: Option<u8>,
    explicit_iv: Option<[u8; 16]>,
) -> Vec<u8> {
    let mut flags = SCRAMBLE_RESERVED_BITS | ((control.as_bits() & 0b11) << 3);
    let mut cap = 1usize;
    if subsystem_id.is_some() {
        flags |= SCRAMBLE_HAS_ID_MASK;
        cap += 1;
    }
    if explicit_iv.is_some() {
        flags |= SCRAMBLE_HAS_IV_MASK;
        cap += 16;
    }

    let mut body = Vec::with_capacity(cap);
    body.push(flags);
    if let Some(id) = subsystem_id {
        body.push(id);
    }
    if let Some(iv) = explicit_iv {
        body.extend_from_slice(&iv);
    }
    body
}

// マルチタイプ拡張エントリ列から新しい MMTP パケットを再構築する
fn rebuild_packet_with_multi_ext(
    packet: &[u8],
    header: &MmtpHeader,
    entries: &[(u16, &[u8])],
) -> Result<(Vec<u8>, usize), MmtpError> {
    let mut ext_len = 0usize;
    for (_, body) in entries {
        if body.len() > u16::MAX as usize {
            return Err(MmtpError::MalformedScrambleExtension);
        }
        ext_len = ext_len
            .checked_add(4 + body.len())
            .ok_or(MmtpError::MalformedScrambleExtension)?;
    }
    if ext_len > u16::MAX as usize {
        return Err(MmtpError::MalformedScrambleExtension);
    }

    let tail = &packet[header.payload_offset..];
    let mut out = Vec::with_capacity(header.ext_offset + 4 + ext_len + tail.len());
    out.extend_from_slice(&packet[..header.ext_offset]);
    out[0] |= MMTP_FLAG_EXTENSION;
    out.extend_from_slice(&MMTP_EXT_TYPE_MULTI.to_be_bytes());
    out.extend_from_slice(&(ext_len as u16).to_be_bytes());

    let last_idx = entries.len().saturating_sub(1);
    for (idx, (hdr_ext_type, body)) in entries.iter().enumerate() {
        let end_bit = if idx == last_idx {
            HDR_EXT_END_FLAG_MASK
        } else {
            0x0000
        };
        let raw_type = (hdr_ext_type & HDR_EXT_TYPE_MASK) | end_bit;
        out.extend_from_slice(&raw_type.to_be_bytes());
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend_from_slice(body);
    }

    let new_payload_offset = out.len();
    out.extend_from_slice(tail);
    Ok((out, new_payload_offset))
}

// フラグメント分割指標と残りカウンタおよび先頭フラグを算出する
fn fragment_state(index: usize, total: usize) -> (u8, u8, bool) {
    if total == 1 {
        (FRAG_COMPLETE, 0, true)
    } else if index == 0 {
        (FRAG_FIRST, (total - 1) as u8, true)
    } else if index + 1 == total {
        (FRAG_LAST, 0, false)
    } else {
        (FRAG_MIDDLE, (total - 1 - index) as u8, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_base_packet(
        c_flag: bool,
        x_flag: bool,
        rap_flag: bool,
        payload_type: u8,
        packet_id: u16,
        ext_bytes: &[u8],
        payload: &[u8],
    ) -> Vec<u8> {
        let mut pkt = Vec::new();
        let mut b0 = 0u8;
        if c_flag {
            b0 |= MMTP_FLAG_PACKET_COUNTER;
        }
        if x_flag {
            b0 |= MMTP_FLAG_EXTENSION;
        }
        if rap_flag {
            b0 |= MMTP_FLAG_RAP;
        }
        pkt.push(b0);
        pkt.push(payload_type & 0x3F);
        pkt.extend_from_slice(&packet_id.to_be_bytes());
        pkt.extend_from_slice(&0x1122_3344u32.to_be_bytes());
        pkt.extend_from_slice(&0x5566_7788u32.to_be_bytes());
        if c_flag {
            pkt.extend_from_slice(&0x99AA_BBCCu32.to_be_bytes());
        }
        if x_flag {
            pkt.extend_from_slice(ext_bytes);
        }
        pkt.extend_from_slice(payload);
        pkt
    }

    fn build_multi_ext_block(entries: &[(u16, &[u8])]) -> Vec<u8> {
        let ext_len: usize = entries.iter().map(|(_, body)| 4 + body.len()).sum();
        let mut block = Vec::with_capacity(4 + ext_len);
        block.extend_from_slice(&MMTP_EXT_TYPE_MULTI.to_be_bytes());
        block.extend_from_slice(&(ext_len as u16).to_be_bytes());
        let last_idx = entries.len().saturating_sub(1);
        for (idx, (ext_type, body)) in entries.iter().enumerate() {
            let raw_type = (ext_type & HDR_EXT_TYPE_MASK)
                | if idx == last_idx {
                    HDR_EXT_END_FLAG_MASK
                } else {
                    0
                };
            block.extend_from_slice(&raw_type.to_be_bytes());
            block.extend_from_slice(&(body.len() as u16).to_be_bytes());
            block.extend_from_slice(body);
        }
        block
    }

    #[test]
    fn parses_header_with_c0_and_c1() {
        let payload = [0x00, 0x0A, 0x28, 0x00, 0x00, 0x00, 0x00, 0x01, 0xDE, 0xAD];

        let pkt_c0 = make_base_packet(
            false,
            false,
            true,
            MMTP_PAYLOAD_TYPE_MPU,
            0x0100,
            &[],
            &payload,
        );
        let hdr0 = parse_mmtp_header(&pkt_c0).expect("C=0 ヘッダ解析に成功すること");
        assert_eq!(hdr0.version, 0);
        assert!(!hdr0.packet_counter_flag);
        assert_eq!(hdr0.fec_type, 0);
        assert!(!hdr0.extension_flag);
        assert!(hdr0.rap_flag);
        assert_eq!(hdr0.payload_type, MMTP_PAYLOAD_TYPE_MPU);
        assert_eq!(hdr0.packet_id, 0x0100);
        assert_eq!(hdr0.timestamp, 0x1122_3344);
        assert_eq!(hdr0.packet_sequence_number, 0x5566_7788);
        assert_eq!(hdr0.packet_counter, None);
        assert_eq!(hdr0.ext_offset, 12);
        assert_eq!(hdr0.payload_offset, 12);
        assert_eq!(&pkt_c0[hdr0.payload_offset..], &payload);

        let pkt_c1 = make_base_packet(
            true,
            false,
            false,
            MMTP_PAYLOAD_TYPE_MPU,
            0x0101,
            &[],
            &payload,
        );
        let hdr1 = parse_mmtp_header(&pkt_c1).expect("C=1 ヘッダ解析に成功すること");
        assert!(hdr1.packet_counter_flag);
        assert!(!hdr1.rap_flag);
        assert_eq!(hdr1.packet_id, 0x0101);
        assert_eq!(hdr1.packet_counter, Some(0x99AA_BBCC));
        assert_eq!(hdr1.ext_offset, 16);
        assert_eq!(hdr1.payload_offset, 16);
        assert_eq!(&pkt_c1[hdr1.payload_offset..], &payload);

        let mut pkt_bits = pkt_c0.clone();
        pkt_bits[0] = (0b10 << 6) | (0b11 << 3) | 0x04 | MMTP_FLAG_RAP;
        assert_eq!(
            parse_mmtp_header(&pkt_bits),
            Err(MmtpError::UnsupportedVersion(2))
        );

        pkt_bits[0] = (0b11 << 3) | 0x04 | MMTP_FLAG_RAP;
        let hdr_bits = parse_mmtp_header(&pkt_bits).unwrap();
        assert_eq!(hdr_bits.version, 0);
        assert_eq!(hdr_bits.fec_type, 3);
        assert!(!hdr_bits.packet_counter_flag);
        assert!(!hdr_bits.extension_flag);
        assert!(hdr_bits.rap_flag);
    }

    #[test]
    fn rejects_truncated_header_and_extension() {
        assert_eq!(
            parse_mmtp_header(&[0u8; 11]),
            Err(MmtpError::TruncatedHeader)
        );

        let mut c1_short = [0u8; 15];
        c1_short[0] = MMTP_FLAG_PACKET_COUNTER;
        assert_eq!(
            parse_mmtp_header(&c1_short),
            Err(MmtpError::TruncatedHeader)
        );

        let mut x1_short = [0u8; 15];
        x1_short[0] = MMTP_FLAG_EXTENSION;
        assert_eq!(
            parse_mmtp_header(&x1_short),
            Err(MmtpError::TruncatedExtension)
        );

        let mut x1_overflow = vec![0u8; 18];
        x1_overflow[0] = MMTP_FLAG_EXTENSION;
        x1_overflow[14] = 0x00;
        x1_overflow[15] = 0x05;
        assert_eq!(
            parse_mmtp_header(&x1_overflow),
            Err(MmtpError::TruncatedExtension)
        );
    }

    #[test]
    fn upserts_new_scramble_extension_for_even_odd_and_explicit_iv() {
        let mpu_payload = [
            0x00, 0x0A, 0x28, 0x00, 0x00, 0x00, 0x00, 0x07, 0xAA, 0xBB, 0xCC, 0xDD,
        ];
        let orig = make_base_packet(
            false,
            false,
            true,
            MMTP_PAYLOAD_TYPE_MPU,
            0x0100,
            &[],
            &mpu_payload,
        );
        let orig_hdr = parse_mmtp_header(&orig).unwrap();

        let (even_pkt, even_off) =
            upsert_scramble_extension(&orig, &orig_hdr, ScrambleControl::Even, None).unwrap();
        assert_eq!(even_off, 12 + 4 + 4 + 1);
        assert_eq!(even_pkt[0] & MMTP_FLAG_EXTENSION, MMTP_FLAG_EXTENSION);
        assert_eq!(&even_pkt[even_off..], &mpu_payload);
        let even_hdr = parse_mmtp_header(&even_pkt).unwrap();
        assert_eq!(even_hdr.payload_offset, even_off);
        let even_info = parse_scramble_extension(&even_pkt, &even_hdr)
            .unwrap()
            .unwrap();
        assert_eq!(even_info.control, ScrambleControl::Even);
        assert_eq!(even_info.raw_flags, 0xF0);
        assert_eq!(even_info.explicit_iv, None);
        assert_eq!(even_info.flags_byte_offset, 20);

        let iv = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
            0x0F, 0x10,
        ];
        let (odd_iv_pkt, odd_iv_off) =
            upsert_scramble_extension(&orig, &orig_hdr, ScrambleControl::Odd, Some(iv)).unwrap();
        assert_eq!(odd_iv_off, 12 + 4 + 4 + 17);
        assert_eq!(&odd_iv_pkt[odd_iv_off..], &mpu_payload);
        let odd_iv_hdr = parse_mmtp_header(&odd_iv_pkt).unwrap();
        let odd_iv_info = parse_scramble_extension(&odd_iv_pkt, &odd_iv_hdr)
            .unwrap()
            .unwrap();
        assert_eq!(odd_iv_info.control, ScrambleControl::Odd);
        assert_eq!(odd_iv_info.raw_flags, 0xF9);
        assert_eq!(odd_iv_info.explicit_iv, Some(iv));
        assert_eq!(odd_iv_info.sicv(), Some(iv));
    }

    #[test]
    fn preserves_coexisting_extensions_and_end_flag_order() {
        let payload = [0x00, 0x06, 0x28, 0x00, 0x00, 0x00, 0x00, 0x01];
        let ext0002_body = [0xDE, 0xAD, 0xBE];
        let ext_block = build_multi_ext_block(&[(0x0002, &ext0002_body)]);
        let orig = make_base_packet(
            true,
            true,
            false,
            MMTP_PAYLOAD_TYPE_MPU,
            0x0200,
            &ext_block,
            &payload,
        );
        let orig_hdr = parse_mmtp_header(&orig).unwrap();

        assert_eq!(parse_scramble_extension(&orig, &orig_hdr).unwrap(), None);

        let (with_scram, new_off) =
            upsert_scramble_extension(&orig, &orig_hdr, ScrambleControl::Even, None).unwrap();
        let scram_hdr = parse_mmtp_header(&with_scram).unwrap();
        assert_eq!(scram_hdr.payload_offset, new_off);
        assert_eq!(&with_scram[new_off..], &payload);

        // 先行要素 0x0002 は end_flag=0 で末尾要素 0x0001 のみ end_flag=1 になる
        let ext_start = scram_hdr.ext_offset + 4;
        assert_eq!(
            u16::from_be_bytes([with_scram[ext_start], with_scram[ext_start + 1]]),
            0x0002
        );
        assert_eq!(&with_scram[ext_start + 4..ext_start + 7], &ext0002_body);
        let second_start = ext_start + 7;
        assert_eq!(
            u16::from_be_bytes([with_scram[second_start], with_scram[second_start + 1]]),
            0x8001
        );

        let info = parse_scramble_extension(&with_scram, &scram_hdr)
            .unwrap()
            .unwrap();
        assert_eq!(info.control, ScrambleControl::Even);
        assert_eq!(info.raw_flags, 0xF0);

        // 同長更新はパケット長を変えずに制御ビットを上書きする
        let (updated, updated_off) =
            upsert_scramble_extension(&with_scram, &scram_hdr, ScrambleControl::Odd, None).unwrap();
        assert_eq!(updated.len(), with_scram.len());
        assert_eq!(updated_off, new_off);
        let updated_hdr = parse_mmtp_header(&updated).unwrap();
        let updated_info = parse_scramble_extension(&updated, &updated_hdr)
            .unwrap()
            .unwrap();
        assert_eq!(updated_info.control, ScrambleControl::Odd);
        assert_eq!(updated_info.raw_flags, 0xF8);

        // 0x0001 を除去すると 0x0002 が end_flag=1 に戻り元のパケットと完全一致する
        let (stripped, stripped_off) = remove_scramble_extension(&updated, &updated_hdr).unwrap();
        assert_eq!(stripped, orig);
        assert_eq!(stripped_off, orig_hdr.payload_offset);
    }

    #[test]
    fn parses_all_combinations_of_id_mac_and_iv_flags() {
        let expected_id = 0x5Au8;
        let expected_mac = 0x04D2u16;
        let expected_iv = [0xA5u8; 16];

        for mask in 0u8..8u8 {
            let has_id = (mask & SCRAMBLE_HAS_ID_MASK) != 0;
            let has_mac = (mask & SCRAMBLE_HAS_MAC_MASK) != 0;
            let has_iv = (mask & SCRAMBLE_HAS_IV_MASK) != 0;

            let flags = (ScrambleControl::Odd.as_bits() << 3) | mask;
            let mut body = vec![flags];
            if has_id {
                body.push(expected_id);
            }
            if has_mac {
                body.extend_from_slice(&expected_mac.to_be_bytes());
            }
            if has_iv {
                body.extend_from_slice(&expected_iv);
            }

            let ext_block = build_multi_ext_block(&[(MMTP_HDR_EXT_SCRAMBLE, &body)]);
            let pkt = make_base_packet(
                false,
                true,
                false,
                MMTP_PAYLOAD_TYPE_MPU,
                0x0100,
                &ext_block,
                &[1, 2, 3],
            );
            let hdr = parse_mmtp_header(&pkt).unwrap();
            let info = parse_scramble_extension(&pkt, &hdr).unwrap().unwrap();

            assert_eq!(info.control, ScrambleControl::Odd);
            assert_eq!(info.raw_flags, flags);
            assert_eq!(
                info.scrambling_subsystem_id,
                if has_id { Some(expected_id) } else { None }
            );
            assert_eq!(info.message_authentication_control, has_mac);
            assert_eq!(
                info.mac_payload_length,
                if has_mac { Some(expected_mac) } else { None }
            );
            assert_eq!(
                info.explicit_iv,
                if has_iv { Some(expected_iv) } else { None }
            );

            // 余剰バイトが含まれる場合は MalformedScrambleExtension を返す
            let mut extra_body = body.clone();
            extra_body.push(0xEE);
            let extra_ext = build_multi_ext_block(&[(MMTP_HDR_EXT_SCRAMBLE, &extra_body)]);
            let extra_pkt = make_base_packet(
                false,
                true,
                false,
                MMTP_PAYLOAD_TYPE_MPU,
                0x0100,
                &extra_ext,
                &[1],
            );
            let extra_hdr = parse_mmtp_header(&extra_pkt).unwrap();
            assert_eq!(
                parse_scramble_extension(&extra_pkt, &extra_hdr),
                Err(MmtpError::MalformedScrambleExtension)
            );

            // 1 バイトでも不足すれば MalformedScrambleExtension を返す
            if body.len() > 1 {
                let short_body = &body[..body.len() - 1];
                let short_ext = build_multi_ext_block(&[(MMTP_HDR_EXT_SCRAMBLE, short_body)]);
                let short_pkt = make_base_packet(
                    false,
                    true,
                    false,
                    MMTP_PAYLOAD_TYPE_MPU,
                    0x0100,
                    &short_ext,
                    &[1],
                );
                let short_hdr = parse_mmtp_header(&short_pkt).unwrap();
                assert_eq!(
                    parse_scramble_extension(&short_pkt, &short_hdr),
                    Err(MmtpError::MalformedScrambleExtension)
                );
            }
        }

        // 空の 0x0001 本体は不正として拒否する
        let empty_ext = build_multi_ext_block(&[(MMTP_HDR_EXT_SCRAMBLE, &[])]);
        let empty_pkt = make_base_packet(
            false,
            true,
            false,
            MMTP_PAYLOAD_TYPE_MPU,
            0x0100,
            &empty_ext,
            &[],
        );
        let empty_hdr = parse_mmtp_header(&empty_pkt).unwrap();
        assert_eq!(
            parse_scramble_extension(&empty_pkt, &empty_hdr),
            Err(MmtpError::MalformedScrambleExtension)
        );
    }

    #[test]
    fn clears_scramble_control_in_place_without_changing_length() {
        let iv = [0x33u8; 16];
        let payload = [0x00, 0x08, 0x28, 0x00, 0x00, 0x00, 0x00, 0x02, 0xEE, 0xFF];
        let orig = make_base_packet(
            false,
            false,
            false,
            MMTP_PAYLOAD_TYPE_MPU,
            0x0100,
            &[],
            &payload,
        );
        let orig_hdr = parse_mmtp_header(&orig).unwrap();

        let mut no_ext_pkt = orig.clone();
        assert!(!clear_scramble_control_in_place(&mut no_ext_pkt, &orig_hdr).unwrap());

        let (mut pkt, _) =
            upsert_scramble_extension(&orig, &orig_hdr, ScrambleControl::Odd, Some(iv)).unwrap();
        let orig_len = pkt.len();
        let hdr = parse_mmtp_header(&pkt).unwrap();

        assert!(clear_scramble_control_in_place(&mut pkt, &hdr).unwrap());
        assert_eq!(pkt.len(), orig_len);

        let cleared_info = parse_scramble_extension(&pkt, &hdr).unwrap().unwrap();
        assert_eq!(cleared_info.control, ScrambleControl::Clear);
        assert_eq!(cleared_info.raw_flags, 0xE1);
        assert_eq!(cleared_info.explicit_iv, Some(iv));
    }

    #[test]
    fn roundtrips_insert_and_remove_scramble_extension_to_x0() {
        let payload = [0x00, 0x06, 0x28, 0x00, 0x00, 0x00, 0x00, 0x09];
        let orig = make_base_packet(
            false,
            false,
            true,
            MMTP_PAYLOAD_TYPE_MPU,
            0x0100,
            &[],
            &payload,
        );
        let orig_hdr = parse_mmtp_header(&orig).unwrap();

        let (with_scram, _) =
            upsert_scramble_extension(&orig, &orig_hdr, ScrambleControl::Even, None).unwrap();
        let scram_hdr = parse_mmtp_header(&with_scram).unwrap();
        assert!(scram_hdr.extension_flag);

        let (restored, restored_off) = remove_scramble_extension(&with_scram, &scram_hdr).unwrap();
        assert_eq!(restored, orig);
        assert_eq!(restored_off, orig_hdr.payload_offset);
        let restored_hdr = parse_mmtp_header(&restored).unwrap();
        assert!(!restored_hdr.extension_flag);
    }

    #[test]
    fn packetizes_signaling_single_and_fragmented() {
        let mut single_pktz = MmtpSignalingPacketizer::new();
        assert_eq!(
            single_pktz.packetize_signaling(0x0000, 0x1000, true, &[]),
            Err(MmtpError::EmptyPayload)
        );

        let small_msg = [0x80, 0x00, 0x01, 0x02, 0x03];
        let pkts = single_pktz
            .packetize_signaling(0x0000, 0xAABB_CCDD, true, &small_msg)
            .unwrap();
        assert_eq!(pkts.len(), 1);
        let hdr = parse_mmtp_header(&pkts[0]).unwrap();
        assert_eq!(hdr.version, 0);
        assert!(!hdr.packet_counter_flag);
        assert_eq!(hdr.fec_type, 0);
        assert!(!hdr.extension_flag);
        assert!(hdr.rap_flag);
        assert_eq!(hdr.payload_type, MMTP_PAYLOAD_TYPE_SI);
        assert_eq!(hdr.packet_id, 0x0000);
        assert_eq!(hdr.timestamp, 0xAABB_CCDD);
        assert_eq!(hdr.packet_sequence_number, 0);
        assert_eq!(pkts[0][12], 0x00);
        assert_eq!(pkts[0][13], 0x00);
        assert_eq!(&pkts[0][14..], &small_msg);

        // 2 番目の送信では PID 0x0000 の SN が 1 に進み別 PID は 0 から始まる
        assert_eq!(single_pktz.next_sequence_number(0x0000), 1);
        assert_eq!(single_pktz.next_sequence_number(0x8004), 0);

        let mut frag_pktz = MmtpSignalingPacketizer::with_max_payload_len(12);
        let msg: Vec<u8> = (0u8..25).collect();
        let frag_pkts = frag_pktz
            .packetize_signaling(0x8000, 0x0102_0304, true, &msg)
            .unwrap();
        assert_eq!(frag_pkts.len(), 3);

        let mut reassembled = Vec::new();
        for (idx, pkt) in frag_pkts.iter().enumerate() {
            let h = parse_mmtp_header(pkt).unwrap();
            assert_eq!(h.payload_type, MMTP_PAYLOAD_TYPE_SI);
            assert_eq!(h.packet_sequence_number, idx as u32);
            assert_eq!(h.rap_flag, idx == 0);
            let f_i = pkt[12] >> 6;
            let frag_counter = pkt[13];
            match idx {
                0 => {
                    assert_eq!(f_i, FRAG_FIRST);
                    assert_eq!(frag_counter, 2);
                }
                1 => {
                    assert_eq!(f_i, FRAG_MIDDLE);
                    assert_eq!(frag_counter, 1);
                }
                2 => {
                    assert_eq!(f_i, FRAG_LAST);
                    assert_eq!(frag_counter, 0);
                }
                _ => unreachable!(),
            }
            reassembled.extend_from_slice(&pkt[14..]);
        }
        assert_eq!(reassembled, msg);

        // 256 フラグメントを超える場合は TooManyFragments を返す
        let too_large = vec![0xAAu8; 10 * 256 + 1];
        assert_eq!(
            frag_pktz.packetize_signaling(0x8000, 0, false, &too_large),
            Err(MmtpError::TooManyFragments)
        );
    }

    #[test]
    fn rejects_conflicting_multi_ext_boundaries_and_handles_preceding_scramble_resize() {
        // hdr_ext_end_flag が 1 の要素の後に余剰データがあればエラーを返す
        let mut ext_block = Vec::new();
        ext_block.extend_from_slice(&MMTP_EXT_TYPE_MULTI.to_be_bytes());
        ext_block.extend_from_slice(&11u16.to_be_bytes());
        ext_block.extend_from_slice(&0x8002u16.to_be_bytes());
        ext_block.extend_from_slice(&2u16.to_be_bytes());
        ext_block.extend_from_slice(&[0x11, 0x22]);
        ext_block.extend_from_slice(&0x8001u16.to_be_bytes());
        ext_block.extend_from_slice(&1u16.to_be_bytes());
        ext_block.push(0x18);

        let pkt_extra = make_base_packet(
            false,
            true,
            false,
            MMTP_PAYLOAD_TYPE_MPU,
            0x0100,
            &ext_block,
            &[0x99],
        );
        let hdr_extra = parse_mmtp_header(&pkt_extra).unwrap();
        assert_eq!(
            parse_scramble_extension(&pkt_extra, &hdr_extra),
            Err(MmtpError::TruncatedExtension)
        );

        // 非空のマルチタイプ拡張で hdr_ext_end_flag が 1 の要素が無い場合はエラーを返す
        let mut ext_no_end = Vec::new();
        ext_no_end.extend_from_slice(&MMTP_EXT_TYPE_MULTI.to_be_bytes());
        ext_no_end.extend_from_slice(&5u16.to_be_bytes());
        ext_no_end.extend_from_slice(&0x0001u16.to_be_bytes());
        ext_no_end.extend_from_slice(&1u16.to_be_bytes());
        ext_no_end.push(0x10);

        let pkt_no_end = make_base_packet(
            false,
            true,
            false,
            MMTP_PAYLOAD_TYPE_MPU,
            0x0100,
            &ext_no_end,
            &[0x99],
        );
        let hdr_no_end = parse_mmtp_header(&pkt_no_end).unwrap();
        assert_eq!(
            parse_scramble_extension(&pkt_no_end, &hdr_no_end),
            Err(MmtpError::TruncatedExtension)
        );

        // 先頭 0x0001 に 0x0002 が続く構成で IV 追加更新と除去が正しく動くことを確認する
        let payload = [0x00, 0x06, 0x28, 0x00, 0x00, 0x00, 0x00, 0x05];
        let ext_before =
            build_multi_ext_block(&[(MMTP_HDR_EXT_SCRAMBLE, &[0xF8]), (0x0002, &[0xCA, 0xFE])]);
        let mut pkt = make_base_packet(
            false,
            true,
            false,
            MMTP_PAYLOAD_TYPE_MPU,
            0x0100,
            &ext_before,
            &payload,
        );
        let hdr = parse_mmtp_header(&pkt).unwrap();

        let info = parse_scramble_extension(&pkt, &hdr).unwrap().unwrap();
        assert_eq!(info.control, ScrambleControl::Odd);
        assert_eq!(info.raw_flags, 0xF8);

        assert!(clear_scramble_control_in_place(&mut pkt, &hdr).unwrap());
        let cleared = parse_scramble_extension(&pkt, &hdr).unwrap().unwrap();
        assert_eq!(cleared.control, ScrambleControl::Clear);
        assert_eq!(cleared.raw_flags, 0xE0);

        let iv = [0x77u8; 16];
        let (resized, resized_off) =
            upsert_scramble_extension(&pkt, &hdr, ScrambleControl::Clear, Some(iv)).unwrap();
        assert_eq!(&resized[resized_off..], &payload);
        let resized_hdr = parse_mmtp_header(&resized).unwrap();
        let resized_info = parse_scramble_extension(&resized, &resized_hdr)
            .unwrap()
            .unwrap();
        assert_eq!(resized_info.control, ScrambleControl::Clear);
        assert_eq!(resized_info.raw_flags, 0xE1);
        assert_eq!(resized_info.explicit_iv, Some(iv));

        let (stripped, stripped_off) = remove_scramble_extension(&resized, &resized_hdr).unwrap();
        let expected_ext = build_multi_ext_block(&[(0x0002, &[0xCA, 0xFE])]);
        let expected = make_base_packet(
            false,
            true,
            false,
            MMTP_PAYLOAD_TYPE_MPU,
            0x0100,
            &expected_ext,
            &payload,
        );
        assert_eq!(stripped, expected);
        assert_eq!(
            stripped_off,
            parse_mmtp_header(&expected).unwrap().payload_offset
        );
    }

    #[test]
    fn rejects_ext_offset_inside_mmtp_base_header() {
        let pkt_c0 = make_base_packet(
            false,
            false,
            false,
            MMTP_PAYLOAD_TYPE_MPU,
            0x0100,
            &[],
            &[0xAA],
        );
        let mut bad_hdr_c0 = parse_mmtp_header(&pkt_c0).unwrap();
        bad_hdr_c0.ext_offset = 0;
        bad_hdr_c0.payload_offset = 0;
        assert_eq!(
            upsert_scramble_extension(&pkt_c0, &bad_hdr_c0, ScrambleControl::Even, None),
            Err(MmtpError::TruncatedHeader)
        );
        assert_eq!(
            remove_scramble_extension(&pkt_c0, &bad_hdr_c0),
            Err(MmtpError::TruncatedHeader)
        );

        let pkt_c1 = make_base_packet(
            true,
            false,
            false,
            MMTP_PAYLOAD_TYPE_MPU,
            0x0100,
            &[],
            &[0xAA],
        );
        let mut bad_hdr_c1 = parse_mmtp_header(&pkt_c1).unwrap();
        bad_hdr_c1.ext_offset = 12;
        bad_hdr_c1.payload_offset = 12;
        assert_eq!(
            upsert_scramble_extension(&pkt_c1, &bad_hdr_c1, ScrambleControl::Odd, None),
            Err(MmtpError::TruncatedHeader)
        );
    }

    #[test]
    fn wraps_single_non_multi_extension_and_writes_subsystem_id() {
        let payload = [0x00, 0x0A, 0x28, 0x00, 0x00, 0x00, 0x00, 0x01, 0xAA, 0xBB];
        let mut single_ext = Vec::new();
        single_ext.extend_from_slice(&0x0002u16.to_be_bytes());
        single_ext.extend_from_slice(&3u16.to_be_bytes());
        single_ext.extend_from_slice(&[0xDE, 0xAD, 0xBE]);

        let orig = make_base_packet(
            false,
            true,
            false,
            MMTP_PAYLOAD_TYPE_MPU,
            0x0100,
            &single_ext,
            &payload,
        );
        let orig_hdr = parse_mmtp_header(&orig).unwrap();

        let (wrapped, new_off) = upsert_scramble_extension_with_subsystem(
            &orig,
            &orig_hdr,
            ScrambleControl::Even,
            Some(0x02),
            None,
        )
        .unwrap();
        let hdr = parse_mmtp_header(&wrapped).unwrap();
        assert_eq!(hdr.payload_offset, new_off);
        assert_eq!(&wrapped[new_off..], &payload);

        let outer_type = u16::from_be_bytes([wrapped[hdr.ext_offset], wrapped[hdr.ext_offset + 1]]);
        assert_eq!(outer_type, MMTP_EXT_TYPE_MULTI);
        let first_type =
            u16::from_be_bytes([wrapped[hdr.ext_offset + 4], wrapped[hdr.ext_offset + 5]]);
        assert_eq!(first_type, 0x0002);

        let info = parse_scramble_extension(&wrapped, &hdr).unwrap().unwrap();
        assert_eq!(info.control, ScrambleControl::Even);
        assert_eq!(info.raw_flags, 0xF4);
        assert_eq!(info.scrambling_subsystem_id, Some(0x02));
        assert!(!info.message_authentication_control);
    }

    #[test]
    fn computes_mpu_encryption_range_respecting_lengths() {
        let mut pkt = vec![0u8; 12];
        // MPU payload_length はヘッダ後 6B とデータ 6B の合計 12B
        pkt.extend_from_slice(&12u16.to_be_bytes());
        pkt.extend_from_slice(&[0x28, 0x00, 0x00, 0x00, 0x00, 0x01]);
        pkt.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        // 末尾に MAC 4B を付加
        pkt.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);

        assert_eq!(mpu_encryption_range(&pkt, 12, None), Some(20..26));
        assert_eq!(mpu_encryption_range(&pkt, 12, Some(11)), Some(20..23));
        assert_eq!(mpu_encryption_range(&pkt, 12, Some(16)), Some(20..26));
        assert_eq!(mpu_encryption_range(&pkt, 12, Some(7)), None);
        assert_eq!(mpu_encryption_range(&pkt[..19], 12, None), None);
    }

    #[test]
    fn packetizer_tracks_sequence_numbers_per_context_and_pid() {
        let mut pktz = MmtpSignalingPacketizer::new();
        pktz.observe_sequence_number(1, 0x0000, 10);
        pktz.observe_sequence_number(1, 0x0000, 5);
        pktz.observe_sequence_number(2, 0x0000, u32::MAX);

        let p1 = pktz.packetize_for_context(1, 0x0000, &[0x80, 0x00, 0x01], 1_400);
        let p2 = pktz.packetize_for_context(2, 0x0000, &[0x80, 0x00, 0x02], 1_400);
        assert_eq!(p1.len(), 1);
        assert_eq!(p2.len(), 1);
        assert_eq!(
            parse_mmtp_header(&p1[0]).unwrap().packet_sequence_number,
            11
        );
        assert_eq!(parse_mmtp_header(&p2[0]).unwrap().packet_sequence_number, 0);
        assert_eq!(DEFAULT_MAX_SI_PAYLOAD_LEN, 1_400);
    }
}
