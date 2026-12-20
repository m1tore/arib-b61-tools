use std::error::Error;
use std::fmt;
use std::io::{Read, Write};

use zeroize::Zeroize;

/// vCAS RPC フレームの先頭マジックバイト
pub const VCAS_MAGIC: u8 = 0xB6;

/// vCAS RPC プロトコルバージョン
pub const VCAS_PROTO_VERSION: u8 = 0x02;

/// vCAS RPC 固定ヘッダ長
pub const VCAS_HEADER_LEN: usize = 6;

/// vCAS RPC ペイロード最大長
pub const VCAS_MAX_PAYLOAD_LEN: usize = 4096;

/// vCAS RPC サーバのデフォルト待ち受けアドレス
pub const DEFAULT_VCAS_ADDR: &str = "127.0.0.1:19061";

/// INIT 応答ペイロードの固定長
const INIT_RES_PAYLOAD_LEN: usize = 8;

/// ECM 応答ペイロードの固定長
const ECM_RES_PAYLOAD_LEN: usize = 32;

/// 送信側 ECM 生成要求ペイロードの固定長
const GEN_ECM_REQ_PAYLOAD_LEN: usize = 10;

/// 送信側 ECM 生成応答ペイロードの固定ヘッダ長
const GEN_ECM_RES_HEADER_LEN: usize = 36;

/// 送信側 EMM 生成要求ペイロードの固定長
const GEN_EMM_REQ_PAYLOAD_LEN: usize = 8;

/// ECM 復号要求ペイロードのサービス ID ヘッダ長
const ECM_REQ_SID_LEN: usize = 2;

/// 送信側 EMM 生成応答ペイロードのセクション数ヘッダ長
const GEN_EMM_RES_COUNT_LEN: usize = 2;

/// 送信側 EMM 生成応答ペイロードの各セクション長ヘッダ長
const GEN_EMM_RES_ITEM_LEN: usize = 2;

/// vCAS RPC コマンド種別
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum VcasCmd {
    /// クライアント初期化要求
    InitReq = 0x01,
    /// ECM 復号要求
    EcmReq = 0x02,
    /// EMM 処理要求
    EmmReq = 0x03,
    /// 送信側 ECM 生成要求
    GenEcmReq = 0x04,
    /// 送信側 EMM 生成要求
    GenEmmReq = 0x05,
    /// クライアント初期化応答
    InitRes = 0x81,
    /// ECM 復号応答
    EcmRes = 0x82,
    /// EMM 処理応答
    EmmRes = 0x83,
    /// 送信側 ECM 生成応答
    GenEcmRes = 0x84,
    /// 送信側 EMM 生成応答
    GenEmmRes = 0x85,
}

impl VcasCmd {
    /// バイト値から vCAS コマンドへ変換する
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x01 => Some(Self::InitReq),
            0x02 => Some(Self::EcmReq),
            0x03 => Some(Self::EmmReq),
            0x04 => Some(Self::GenEcmReq),
            0x05 => Some(Self::GenEmmReq),
            0x81 => Some(Self::InitRes),
            0x82 => Some(Self::EcmRes),
            0x83 => Some(Self::EmmRes),
            0x84 => Some(Self::GenEcmRes),
            0x85 => Some(Self::GenEmmRes),
            _ => None,
        }
    }

    /// vCAS コマンドをバイト値へ変換する
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// vCAS RPC 応答ステータス
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum VcasStatus {
    /// 処理が正常に完了した
    Ok = 0x00,
    /// 自モジュール宛てではないため無視された
    IgnoredNotAddressed = 0x01,
    /// メッセージ認証または復号検証に失敗した
    AuthFailed = 0x02,
    /// 指定されたワーク鍵 ID が未登録である
    UnknownWorkKey = 0x03,
    /// 要求ペイロードの長さまたは形式が不正である
    InvalidPayload = 0x04,
    /// 受信したコマンド種別が未対応である
    UnsupportedCmd = 0x05,
    /// 指定されたサービスの視聴または利用権限がない
    NotEntitled = 0x06,
    /// サーバ内部のロック障害または予期しないエラーが発生した
    InternalError = 0xFF,
}

impl VcasStatus {
    /// バイト値から vCAS ステータスへ変換する
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x00 => Some(Self::Ok),
            0x01 => Some(Self::IgnoredNotAddressed),
            0x02 => Some(Self::AuthFailed),
            0x03 => Some(Self::UnknownWorkKey),
            0x04 => Some(Self::InvalidPayload),
            0x05 => Some(Self::UnsupportedCmd),
            0x06 => Some(Self::NotEntitled),
            0xFF => Some(Self::InternalError),
            _ => None,
        }
    }

    /// vCAS ステータスをバイト値へ変換する
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// マスク済みペイロード長を表示するための補助型
struct RedactedPayloadLen(usize);

impl fmt::Debug for RedactedPayloadLen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<redacted {} bytes>", self.0)
    }
}

/// vCAS RPC 送受信フレーム
#[derive(Clone, PartialEq, Eq)]
pub struct VcasFrame {
    /// RPC コマンド種別
    pub cmd: VcasCmd,
    /// 応答ステータスコード
    pub status: VcasStatus,
    /// コマンド固有のペイロードバイト列
    pub payload: Vec<u8>,
}

impl fmt::Debug for VcasFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug_struct = f.debug_struct("VcasFrame");
        debug_struct.field("cmd", &self.cmd);
        debug_struct.field("status", &self.status);
        if matches!(
            self.cmd,
            VcasCmd::EcmRes | VcasCmd::GenEcmReq | VcasCmd::GenEcmRes
        ) {
            debug_struct.field("payload", &RedactedPayloadLen(self.payload.len()));
        } else {
            debug_struct.field("payload", &self.payload);
        }
        debug_struct.finish()
    }
}

/// vCAS RPC プロトコルエラー
#[derive(Debug)]
pub enum VcasProtoError {
    /// ストリームの入出力エラー
    Io(std::io::Error),
    /// フレーム先頭のマジックバイトが不正である
    InvalidMagic(u8),
    /// 未対応のプロトコルバージョンが指定された
    UnsupportedVersion(u8),
    /// 未知のコマンド値が指定された
    UnknownCommand(u8),
    /// 期待された種別と異なる既知のコマンドを受信した
    UnexpectedCommand {
        /// 期待したコマンド種別
        expected: VcasCmd,
        /// 実際に受信したコマンド種別
        actual: VcasCmd,
    },
    /// 未知のステータス値が指定された
    UnknownStatus(u8),
    /// ペイロード長がフレーム上限を超えている
    PayloadTooLarge {
        /// 実際のペイロード長
        len: usize,
        /// 許容される最大ペイロード長
        max: usize,
    },
    /// ペイロード長が期待された長さと一致しない
    InvalidPayloadLen {
        /// 期待されたペイロード長
        expected: usize,
        /// 実際のペイロード長
        actual: usize,
    },
}

impl fmt::Display for VcasProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "vCAS RPC の入出力エラーが発生しました: {err}"),
            Self::InvalidMagic(magic) => {
                write!(f, "vCAS マジックバイトが不正です: 0x{magic:02X}")
            }
            Self::UnsupportedVersion(version) => {
                write!(f, "未対応の vCAS プロトコルバージョンです: 0x{version:02X}")
            }
            Self::UnknownCommand(cmd) => write!(f, "未知の vCAS コマンドです: 0x{cmd:02X}"),
            Self::UnexpectedCommand { expected, actual } => {
                write!(
                    f,
                    "期待しない vCAS コマンドを受信しました: 期待値 {expected:?}, 実際 {actual:?}"
                )
            }
            Self::UnknownStatus(status) => write!(f, "未知の vCAS ステータスです: 0x{status:02X}"),
            Self::PayloadTooLarge { len, max } => {
                write!(f, "vCAS ペイロード長 {len} が上限 {max} を超えています")
            }
            Self::InvalidPayloadLen { expected, actual } => {
                write!(
                    f,
                    "vCAS ペイロード長が不正です: 期待値 {expected}, 実際 {actual}"
                )
            }
        }
    }
}

impl Error for VcasProtoError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for VcasProtoError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// vCAS フレームを 6 バイトヘッダ付きバイト列へエンコードする
pub fn encode_frame(frame: &VcasFrame) -> Result<Vec<u8>, VcasProtoError> {
    let payload_len = frame.payload.len();
    if payload_len > VCAS_MAX_PAYLOAD_LEN {
        return Err(VcasProtoError::PayloadTooLarge {
            len: payload_len,
            max: VCAS_MAX_PAYLOAD_LEN,
        });
    }

    let [len_hi, len_lo] = (payload_len as u16).to_be_bytes();
    let header = [
        VCAS_MAGIC,
        VCAS_PROTO_VERSION,
        frame.cmd.as_u8(),
        frame.status.as_u8(),
        len_hi,
        len_lo,
    ];

    let mut encoded = Vec::with_capacity(VCAS_HEADER_LEN + payload_len);
    encoded.extend_from_slice(&header);
    encoded.extend_from_slice(&frame.payload);
    Ok(encoded)
}

/// vCAS フレームをストリームへ書き出す
pub fn write_frame<W: Write>(writer: &mut W, frame: &VcasFrame) -> Result<(), VcasProtoError> {
    let mut encoded = encode_frame(frame)?;
    let write_result = writer.write_all(&encoded);
    encoded.zeroize();
    write_result?;
    Ok(())
}

/// 固定長ヘッダを検証してコマンド種別とステータスとペイロード長を返す
pub fn parse_frame_header(
    header: &[u8; VCAS_HEADER_LEN],
) -> Result<(VcasCmd, VcasStatus, usize), VcasProtoError> {
    if header[0] != VCAS_MAGIC {
        return Err(VcasProtoError::InvalidMagic(header[0]));
    }
    if header[1] != VCAS_PROTO_VERSION {
        return Err(VcasProtoError::UnsupportedVersion(header[1]));
    }

    let cmd = VcasCmd::from_u8(header[2]).ok_or(VcasProtoError::UnknownCommand(header[2]))?;
    let status = VcasStatus::from_u8(header[3]).ok_or(VcasProtoError::UnknownStatus(header[3]))?;
    let payload_len = u16::from_be_bytes([header[4], header[5]]) as usize;
    if payload_len > VCAS_MAX_PAYLOAD_LEN {
        return Err(VcasProtoError::PayloadTooLarge {
            len: payload_len,
            max: VCAS_MAX_PAYLOAD_LEN,
        });
    }

    Ok((cmd, status, payload_len))
}

/// ストリームから vCAS フレームを 1 件読み取る
pub fn read_frame<R: Read>(reader: &mut R) -> Result<VcasFrame, VcasProtoError> {
    let mut header = [0u8; VCAS_HEADER_LEN];
    reader.read_exact(&mut header)?;

    let (cmd, status, payload_len) = parse_frame_header(&header)?;

    let mut payload = vec![0u8; payload_len];
    if let Err(err) = reader.read_exact(&mut payload) {
        payload.zeroize();
        return Err(err.into());
    }

    Ok(VcasFrame {
        cmd,
        status,
        payload,
    })
}

/// INIT 応答ペイロードをビッグエンディアン形式で生成する
pub fn encode_init_res_payload(ca_system_id: u16, cas_module_id: [u8; 6]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(INIT_RES_PAYLOAD_LEN);
    payload.extend_from_slice(&ca_system_id.to_be_bytes());
    payload.extend_from_slice(&cas_module_id);
    payload
}

/// INIT 応答ペイロードから CA システム ID と CAS モジュール ID を復元する
pub fn decode_init_res_payload(payload: &[u8]) -> Result<(u16, [u8; 6]), VcasProtoError> {
    if payload.len() != INIT_RES_PAYLOAD_LEN {
        return Err(VcasProtoError::InvalidPayloadLen {
            expected: INIT_RES_PAYLOAD_LEN,
            actual: payload.len(),
        });
    }

    let ca_system_id = u16::from_be_bytes([payload[0], payload[1]]);
    let mut cas_module_id = [0u8; 6];
    cas_module_id.copy_from_slice(&payload[2..INIT_RES_PAYLOAD_LEN]);
    Ok((ca_system_id, cas_module_id))
}

/// ECM 応答ペイロードへ Odd 鍵と Even 鍵を連結して格納する
pub fn encode_ecm_res_payload(ks_odd: &[u8; 16], ks_even: &[u8; 16]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(ECM_RES_PAYLOAD_LEN);
    payload.extend_from_slice(ks_odd);
    payload.extend_from_slice(ks_even);
    payload
}

/// ECM 応答ペイロードから Odd 鍵と Even 鍵を取り出す
pub fn decode_ecm_res_payload(payload: &[u8]) -> Result<([u8; 16], [u8; 16]), VcasProtoError> {
    if payload.len() != ECM_RES_PAYLOAD_LEN {
        return Err(VcasProtoError::InvalidPayloadLen {
            expected: ECM_RES_PAYLOAD_LEN,
            actual: payload.len(),
        });
    }

    let mut ks_odd = [0u8; 16];
    let mut ks_even = [0u8; 16];
    ks_odd.copy_from_slice(&payload[0..16]);
    ks_even.copy_from_slice(&payload[16..ECM_RES_PAYLOAD_LEN]);
    Ok((ks_odd, ks_even))
}

/// ECM 復号要求ペイロードへサービス ID と ECM 本体を格納する
pub fn encode_ecm_req_payload(service_id: u16, ecm_body: &[u8]) -> Result<Vec<u8>, VcasProtoError> {
    let total_len = ECM_REQ_SID_LEN.saturating_add(ecm_body.len());
    if total_len > VCAS_MAX_PAYLOAD_LEN {
        return Err(VcasProtoError::PayloadTooLarge {
            len: total_len,
            max: VCAS_MAX_PAYLOAD_LEN,
        });
    }
    let mut payload = Vec::with_capacity(total_len);
    payload.extend_from_slice(&service_id.to_be_bytes());
    payload.extend_from_slice(ecm_body);
    Ok(payload)
}

/// ECM 復号要求ペイロードからサービス ID と ECM 本体を取り出す
pub fn decode_ecm_req_payload(payload: &[u8]) -> Result<(u16, &[u8]), VcasProtoError> {
    if payload.len() < ECM_REQ_SID_LEN {
        return Err(VcasProtoError::InvalidPayloadLen {
            expected: ECM_REQ_SID_LEN,
            actual: payload.len(),
        });
    }
    let service_id = u16::from_be_bytes([payload[0], payload[1]]);
    Ok((service_id, &payload[ECM_REQ_SID_LEN..]))
}

/// 送信側 ECM 生成応答の復号済みペイロード
#[derive(Clone, PartialEq, Eq)]
pub struct GenEcmResPayload {
    /// ECM セクションのバージョン番号
    pub ecm_version: u8,
    /// 奇数パリティ Ks が現在アクティブかどうか
    pub is_odd_active: bool,
    /// 偶数パリティスクランブル鍵バイト列
    pub ks_even: [u8; 16],
    /// 奇数パリティスクランブル鍵バイト列
    pub ks_odd: [u8; 16],
    /// 生成された ECM ペイロード本体
    pub ecm_bytes: Vec<u8>,
}

impl fmt::Debug for GenEcmResPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GenEcmResPayload")
            .field("ecm_version", &self.ecm_version)
            .field("is_odd_active", &self.is_odd_active)
            .field("ks_even", &"<redacted>")
            .field("ks_odd", &"<redacted>")
            .field("ecm_len", &self.ecm_bytes.len())
            .finish()
    }
}

/// 送信側 ECM 生成要求ペイロードへサービス ID と経過ミリ秒を格納する
pub fn encode_gen_ecm_req_payload(service_id: u16, elapsed_ms: u64) -> Vec<u8> {
    let mut payload = Vec::with_capacity(GEN_ECM_REQ_PAYLOAD_LEN);
    payload.extend_from_slice(&service_id.to_be_bytes());
    payload.extend_from_slice(&elapsed_ms.to_be_bytes());
    payload
}

/// 送信側 ECM 生成要求ペイロードからサービス ID と経過ミリ秒を取り出す
pub fn decode_gen_ecm_req_payload(payload: &[u8]) -> Result<(u16, u64), VcasProtoError> {
    if payload.len() != GEN_ECM_REQ_PAYLOAD_LEN {
        return Err(VcasProtoError::InvalidPayloadLen {
            expected: GEN_ECM_REQ_PAYLOAD_LEN,
            actual: payload.len(),
        });
    }

    let service_id = u16::from_be_bytes([payload[0], payload[1]]);
    let elapsed_ms = u64::from_be_bytes([
        payload[2], payload[3], payload[4], payload[5], payload[6], payload[7], payload[8],
        payload[9],
    ]);
    Ok((service_id, elapsed_ms))
}

/// 送信側 ECM 生成応答ペイロードへ版数とパリティと鍵ペアと ECM 本体を格納する
pub fn encode_gen_ecm_res_payload(
    ecm_version: u8,
    is_odd_active: bool,
    ks_even: &[u8; 16],
    ks_odd: &[u8; 16],
    ecm_bytes: &[u8],
) -> Result<Vec<u8>, VcasProtoError> {
    let ecm_len = u16::try_from(ecm_bytes.len()).map_err(|_| VcasProtoError::PayloadTooLarge {
        len: GEN_ECM_RES_HEADER_LEN.saturating_add(ecm_bytes.len()),
        max: VCAS_MAX_PAYLOAD_LEN,
    })?;
    let total_len = GEN_ECM_RES_HEADER_LEN.saturating_add(ecm_bytes.len());
    if total_len > VCAS_MAX_PAYLOAD_LEN {
        return Err(VcasProtoError::PayloadTooLarge {
            len: total_len,
            max: VCAS_MAX_PAYLOAD_LEN,
        });
    }

    let mut payload = Vec::with_capacity(total_len);
    payload.push(ecm_version);
    payload.push(u8::from(is_odd_active));
    payload.extend_from_slice(ks_even);
    payload.extend_from_slice(ks_odd);
    payload.extend_from_slice(&ecm_len.to_be_bytes());
    payload.extend_from_slice(ecm_bytes);
    Ok(payload)
}

/// 送信側 ECM 生成応答ペイロードを検証して構造体へ復元する
pub fn decode_gen_ecm_res_payload(payload: &[u8]) -> Result<GenEcmResPayload, VcasProtoError> {
    if payload.len() < GEN_ECM_RES_HEADER_LEN {
        return Err(VcasProtoError::InvalidPayloadLen {
            expected: GEN_ECM_RES_HEADER_LEN,
            actual: payload.len(),
        });
    }

    let ecm_version = payload[0];
    let is_odd_active = payload[1] != 0;
    let mut ks_even = [0u8; 16];
    let mut ks_odd = [0u8; 16];
    ks_even.copy_from_slice(&payload[2..18]);
    ks_odd.copy_from_slice(&payload[18..34]);
    let ecm_len = u16::from_be_bytes([payload[34], payload[35]]) as usize;
    let expected_len = GEN_ECM_RES_HEADER_LEN.saturating_add(ecm_len);
    if payload.len() != expected_len {
        ks_even.zeroize();
        ks_odd.zeroize();
        return Err(VcasProtoError::InvalidPayloadLen {
            expected: expected_len,
            actual: payload.len(),
        });
    }

    Ok(GenEcmResPayload {
        ecm_version,
        is_odd_active,
        ks_even,
        ks_odd,
        ecm_bytes: payload[GEN_ECM_RES_HEADER_LEN..].to_vec(),
    })
}

/// 送信側 EMM 生成要求ペイロードへ経過ミリ秒を格納する
pub fn encode_gen_emm_req_payload(elapsed_ms: u64) -> Vec<u8> {
    elapsed_ms.to_be_bytes().to_vec()
}

/// 送信側 EMM 生成要求ペイロードから経過ミリ秒を取り出す
pub fn decode_gen_emm_req_payload(payload: &[u8]) -> Result<u64, VcasProtoError> {
    if payload.len() != GEN_EMM_REQ_PAYLOAD_LEN {
        return Err(VcasProtoError::InvalidPayloadLen {
            expected: GEN_EMM_REQ_PAYLOAD_LEN,
            actual: payload.len(),
        });
    }
    Ok(u64::from_be_bytes([
        payload[0], payload[1], payload[2], payload[3], payload[4], payload[5], payload[6],
        payload[7],
    ]))
}

/// 送信側 EMM 生成応答ペイロードへ複数セクション本体を格納する
pub fn encode_gen_emm_res_payload(sections: &[Vec<u8>]) -> Result<Vec<u8>, VcasProtoError> {
    let section_count =
        u16::try_from(sections.len()).map_err(|_| VcasProtoError::PayloadTooLarge {
            len: usize::MAX,
            max: VCAS_MAX_PAYLOAD_LEN,
        })?;
    let mut total_len = GEN_EMM_RES_COUNT_LEN;
    for sec in sections {
        let _ = u16::try_from(sec.len()).map_err(|_| VcasProtoError::PayloadTooLarge {
            len: total_len.saturating_add(sec.len()),
            max: VCAS_MAX_PAYLOAD_LEN,
        })?;
        total_len = total_len
            .saturating_add(GEN_EMM_RES_ITEM_LEN)
            .saturating_add(sec.len());
        if total_len > VCAS_MAX_PAYLOAD_LEN {
            return Err(VcasProtoError::PayloadTooLarge {
                len: total_len,
                max: VCAS_MAX_PAYLOAD_LEN,
            });
        }
    }

    let mut payload = Vec::with_capacity(total_len);
    payload.extend_from_slice(&section_count.to_be_bytes());
    for sec in sections {
        payload.extend_from_slice(&(sec.len() as u16).to_be_bytes());
        payload.extend_from_slice(sec);
    }
    Ok(payload)
}

/// 送信側 EMM 生成応答ペイロードから複数セクション本体を取り出す
pub fn decode_gen_emm_res_payload(payload: &[u8]) -> Result<Vec<Vec<u8>>, VcasProtoError> {
    if payload.len() < GEN_EMM_RES_COUNT_LEN {
        return Err(VcasProtoError::InvalidPayloadLen {
            expected: GEN_EMM_RES_COUNT_LEN,
            actual: payload.len(),
        });
    }

    let section_count = u16::from_be_bytes([payload[0], payload[1]]) as usize;
    let mut offset = GEN_EMM_RES_COUNT_LEN;
    let mut sections = Vec::with_capacity(section_count);
    for _ in 0..section_count {
        if payload.len() - offset < GEN_EMM_RES_ITEM_LEN {
            return Err(VcasProtoError::InvalidPayloadLen {
                expected: offset.saturating_add(GEN_EMM_RES_ITEM_LEN),
                actual: payload.len(),
            });
        }
        let sec_len = u16::from_be_bytes([payload[offset], payload[offset + 1]]) as usize;
        offset += GEN_EMM_RES_ITEM_LEN;
        if payload.len() - offset < sec_len {
            return Err(VcasProtoError::InvalidPayloadLen {
                expected: offset.saturating_add(sec_len),
                actual: payload.len(),
            });
        }
        sections.push(payload[offset..offset + sec_len].to_vec());
        offset += sec_len;
    }

    if offset != payload.len() {
        return Err(VcasProtoError::InvalidPayloadLen {
            expected: offset,
            actual: payload.len(),
        });
    }
    Ok(sections)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Cursor, ErrorKind};

    /// 1 バイトずつ返すテスト用チャンクリーダ
    struct OneByteReader<'a> {
        data: &'a [u8],
        pos: usize,
    }

    impl<'a> OneByteReader<'a> {
        fn new(data: &'a [u8]) -> Self {
            Self { data, pos: 0 }
        }
    }

    impl Read for OneByteReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() || self.pos >= self.data.len() {
                return Ok(0);
            }
            buf[0] = self.data[self.pos];
            self.pos += 1;
            Ok(1)
        }
    }

    #[test]
    fn cmd_and_status_u8_roundtrip() {
        let all_cmds = [
            (VcasCmd::InitReq, 0x01),
            (VcasCmd::EcmReq, 0x02),
            (VcasCmd::EmmReq, 0x03),
            (VcasCmd::GenEcmReq, 0x04),
            (VcasCmd::GenEmmReq, 0x05),
            (VcasCmd::InitRes, 0x81),
            (VcasCmd::EcmRes, 0x82),
            (VcasCmd::EmmRes, 0x83),
            (VcasCmd::GenEcmRes, 0x84),
            (VcasCmd::GenEmmRes, 0x85),
        ];
        for (cmd, raw) in all_cmds {
            assert_eq!(cmd.as_u8(), raw);
            assert_eq!(VcasCmd::from_u8(raw), Some(cmd));
        }
        assert_eq!(VcasCmd::from_u8(0x00), None);
        assert_eq!(VcasCmd::from_u8(0x06), None);
        assert_eq!(VcasCmd::from_u8(0x80), None);
        assert_eq!(VcasCmd::from_u8(0x86), None);
        assert_eq!(VcasCmd::from_u8(0xFF), None);

        let all_statuses = [
            (VcasStatus::Ok, 0x00),
            (VcasStatus::IgnoredNotAddressed, 0x01),
            (VcasStatus::AuthFailed, 0x02),
            (VcasStatus::UnknownWorkKey, 0x03),
            (VcasStatus::InvalidPayload, 0x04),
            (VcasStatus::UnsupportedCmd, 0x05),
            (VcasStatus::NotEntitled, 0x06),
            (VcasStatus::InternalError, 0xFF),
        ];
        for (status, raw) in all_statuses {
            assert_eq!(status.as_u8(), raw);
            assert_eq!(VcasStatus::from_u8(raw), Some(status));
        }
        assert_eq!(VcasStatus::from_u8(0x07), None);
        assert_eq!(VcasStatus::from_u8(0xFE), None);
    }

    #[test]
    fn roundtrip_all_cmds_and_statuses() {
        let cmds = [
            VcasCmd::InitReq,
            VcasCmd::EcmReq,
            VcasCmd::EmmReq,
            VcasCmd::GenEcmReq,
            VcasCmd::GenEmmReq,
            VcasCmd::InitRes,
            VcasCmd::EcmRes,
            VcasCmd::EmmRes,
            VcasCmd::GenEcmRes,
            VcasCmd::GenEmmRes,
        ];
        let statuses = [
            VcasStatus::Ok,
            VcasStatus::IgnoredNotAddressed,
            VcasStatus::AuthFailed,
            VcasStatus::UnknownWorkKey,
            VcasStatus::InvalidPayload,
            VcasStatus::UnsupportedCmd,
            VcasStatus::NotEntitled,
            VcasStatus::InternalError,
        ];

        let mut stream = Vec::new();
        let mut expected_frames = Vec::new();
        for (idx, &cmd) in cmds.iter().enumerate() {
            for (s_idx, &status) in statuses.iter().enumerate() {
                let payload = match (idx + s_idx) % 3 {
                    0 => Vec::new(),
                    1 => vec![0xA5, idx as u8, s_idx as u8],
                    _ => vec![0x5A; 32],
                };
                let frame = VcasFrame {
                    cmd,
                    status,
                    payload,
                };
                let encoded = encode_frame(&frame).expect("encode_frame must succeed");
                assert_eq!(encoded[0], VCAS_MAGIC);
                assert_eq!(encoded[1], VCAS_PROTO_VERSION);
                assert_eq!(encoded[2], cmd.as_u8());
                assert_eq!(encoded[3], status.as_u8());
                assert_eq!(
                    u16::from_be_bytes([encoded[4], encoded[5]]) as usize,
                    frame.payload.len()
                );
                assert_eq!(&encoded[VCAS_HEADER_LEN..], frame.payload.as_slice());

                write_frame(&mut stream, &frame).expect("write_frame must succeed");
                expected_frames.push(frame);
            }
        }

        let mut cursor = Cursor::new(&stream);
        for expected in &expected_frames {
            let decoded = read_frame(&mut cursor).expect("read_frame must succeed");
            assert_eq!(&decoded, expected);
        }

        let mut chunked = OneByteReader::new(&stream);
        for expected in &expected_frames {
            let decoded = read_frame(&mut chunked).expect("chunked read_frame must succeed");
            assert_eq!(&decoded, expected);
        }
    }

    #[test]
    fn roundtrip_max_payload_len() {
        let frame = VcasFrame {
            cmd: VcasCmd::EcmReq,
            status: VcasStatus::Ok,
            payload: vec![0x42; VCAS_MAX_PAYLOAD_LEN],
        };
        let mut buf = Vec::new();
        write_frame(&mut buf, &frame).expect("max payload must encode");
        let decoded = read_frame(&mut Cursor::new(&buf)).expect("max payload must decode");
        assert_eq!(decoded, frame);
    }

    #[test]
    fn reject_invalid_header_fields() {
        let invalid_magic = [0x00, VCAS_PROTO_VERSION, 0x01, 0x00, 0x00, 0x00];
        assert!(matches!(
            read_frame(&mut Cursor::new(invalid_magic)),
            Err(VcasProtoError::InvalidMagic(0x00))
        ));

        let invalid_version = [VCAS_MAGIC, 0x01, 0x01, 0x00, 0x00, 0x00];
        assert!(matches!(
            read_frame(&mut Cursor::new(invalid_version)),
            Err(VcasProtoError::UnsupportedVersion(0x01))
        ));

        let unknown_cmd = [VCAS_MAGIC, VCAS_PROTO_VERSION, 0x7F, 0x00, 0x00, 0x00];
        assert!(matches!(
            read_frame(&mut Cursor::new(unknown_cmd)),
            Err(VcasProtoError::UnknownCommand(0x7F))
        ));

        let unknown_status = [VCAS_MAGIC, VCAS_PROTO_VERSION, 0x01, 0x77, 0x00, 0x00];
        assert!(matches!(
            read_frame(&mut Cursor::new(unknown_status)),
            Err(VcasProtoError::UnknownStatus(0x77))
        ));
    }

    #[test]
    fn reject_payload_too_large() {
        let oversized = VcasFrame {
            cmd: VcasCmd::EmmReq,
            status: VcasStatus::Ok,
            payload: vec![0x11; VCAS_MAX_PAYLOAD_LEN + 1],
        };
        assert!(matches!(
            encode_frame(&oversized),
            Err(VcasProtoError::PayloadTooLarge {
                len,
                max: VCAS_MAX_PAYLOAD_LEN
            }) if len == VCAS_MAX_PAYLOAD_LEN + 1
        ));

        let mut sink = Vec::new();
        assert!(matches!(
            write_frame(&mut sink, &oversized),
            Err(VcasProtoError::PayloadTooLarge {
                len,
                max: VCAS_MAX_PAYLOAD_LEN
            }) if len == VCAS_MAX_PAYLOAD_LEN + 1
        ));
        assert!(sink.is_empty());

        let [len_hi, len_lo] = ((VCAS_MAX_PAYLOAD_LEN + 1) as u16).to_be_bytes();
        let oversized_header = [
            VCAS_MAGIC,
            VCAS_PROTO_VERSION,
            VcasCmd::EmmReq.as_u8(),
            VcasStatus::Ok.as_u8(),
            len_hi,
            len_lo,
        ];
        assert!(matches!(
            read_frame(&mut Cursor::new(oversized_header)),
            Err(VcasProtoError::PayloadTooLarge {
                len,
                max: VCAS_MAX_PAYLOAD_LEN
            }) if len == VCAS_MAX_PAYLOAD_LEN + 1
        ));
    }

    #[test]
    fn reject_truncated_eof() {
        let empty: [u8; 0] = [];
        let err = read_frame(&mut Cursor::new(empty)).expect_err("empty stream must fail");
        assert!(matches!(
            err,
            VcasProtoError::Io(ref io_err) if io_err.kind() == ErrorKind::UnexpectedEof
        ));

        let short_header = [VCAS_MAGIC, VCAS_PROTO_VERSION, 0x01];
        let err = read_frame(&mut Cursor::new(short_header)).expect_err("short header must fail");
        assert!(matches!(
            err,
            VcasProtoError::Io(ref io_err) if io_err.kind() == ErrorKind::UnexpectedEof
        ));

        let truncated_payload = [
            VCAS_MAGIC,
            VCAS_PROTO_VERSION,
            VcasCmd::EcmReq.as_u8(),
            VcasStatus::Ok.as_u8(),
            0x00,
            0x10,
            0xAA,
            0xBB,
            0xCC,
        ];
        let err = read_frame(&mut Cursor::new(truncated_payload))
            .expect_err("truncated payload must fail");
        assert!(matches!(
            err,
            VcasProtoError::Io(ref io_err) if io_err.kind() == ErrorKind::UnexpectedEof
        ));
    }

    #[test]
    fn init_and_ecm_res_payload_roundtrip_and_length_validation() {
        let ca_system_id = 0x0005u16;
        let cas_module_id = [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB];
        let init_payload = encode_init_res_payload(ca_system_id, cas_module_id);
        assert_eq!(
            init_payload,
            vec![0x00, 0x05, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB]
        );
        let decoded_init =
            decode_init_res_payload(&init_payload).expect("valid INIT response payload");
        assert_eq!(decoded_init, (ca_system_id, cas_module_id));

        assert!(matches!(
            decode_init_res_payload(&[0u8; 7]),
            Err(VcasProtoError::InvalidPayloadLen {
                expected: 8,
                actual: 7
            })
        ));
        assert!(matches!(
            decode_init_res_payload(&[0u8; 9]),
            Err(VcasProtoError::InvalidPayloadLen {
                expected: 8,
                actual: 9
            })
        ));

        let ks_odd = [
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D,
            0x1E, 0x1F,
        ];
        let ks_even = [
            0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D,
            0x2E, 0x2F,
        ];
        let ecm_payload = encode_ecm_res_payload(&ks_odd, &ks_even);
        assert_eq!(ecm_payload.len(), 32);
        assert_eq!(&ecm_payload[0..16], &ks_odd);
        assert_eq!(&ecm_payload[16..32], &ks_even);

        let (dec_odd, dec_even) =
            decode_ecm_res_payload(&ecm_payload).expect("valid ECM response payload");
        assert_eq!(dec_odd, ks_odd);
        assert_eq!(dec_even, ks_even);

        assert!(matches!(
            decode_ecm_res_payload(&[0u8; 31]),
            Err(VcasProtoError::InvalidPayloadLen {
                expected: 32,
                actual: 31
            })
        ));
        assert!(matches!(
            decode_ecm_res_payload(&[0u8; 33]),
            Err(VcasProtoError::InvalidPayloadLen {
                expected: 32,
                actual: 33
            })
        ));
    }

    #[test]
    fn debug_redacts_ecm_res_key_bytes() {
        let ks_odd = [0xDE; 16];
        let ks_even = [0xAD; 16];
        let frame = VcasFrame {
            cmd: VcasCmd::EcmRes,
            status: VcasStatus::Ok,
            payload: encode_ecm_res_payload(&ks_odd, &ks_even),
        };

        let compact = format!("{frame:?}");
        let pretty = format!("{frame:#?}");
        for output in [&compact, &pretty] {
            assert!(output.contains("<redacted 32 bytes>"), "output: {output}");
            assert!(
                !output.contains("222"),
                "output leaked odd key byte: {output}"
            );
            assert!(
                !output.contains("173"),
                "output leaked even key byte: {output}"
            );
            assert!(
                !output.contains("DE"),
                "output leaked hex odd key: {output}"
            );
            assert!(
                !output.contains("AD"),
                "output leaked hex even key: {output}"
            );
        }

        let init_frame = VcasFrame {
            cmd: VcasCmd::InitRes,
            status: VcasStatus::Ok,
            payload: vec![0x00, 0x05, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06],
        };
        let init_debug = format!("{init_frame:?}");
        assert!(!init_debug.contains("<redacted"));
        assert!(init_debug.contains("[0, 5, 1, 2, 3, 4, 5, 6]"));

        let gen_ecm_frame = VcasFrame {
            cmd: VcasCmd::GenEcmRes,
            status: VcasStatus::Ok,
            payload: encode_gen_ecm_res_payload(3, true, &ks_even, &ks_odd, &[0xAA; 4]).unwrap(),
        };
        let gen_ecm_debug = format!("{gen_ecm_frame:?}");
        assert!(gen_ecm_debug.contains("<redacted 40 bytes>"));
        assert!(!gen_ecm_debug.contains("222"));
        assert!(!gen_ecm_debug.contains("173"));
    }

    #[test]
    fn service_aware_payload_roundtrip_and_validation() {
        let ecm_body = vec![0xAA, 0xBB, 0xCC];
        let ecm_req = encode_ecm_req_payload(0x0123, &ecm_body).unwrap();
        assert_eq!(ecm_req, vec![0x01, 0x23, 0xAA, 0xBB, 0xCC]);
        assert_eq!(
            decode_ecm_req_payload(&ecm_req).unwrap(),
            (0x0123, ecm_body.as_slice())
        );
        assert_eq!(
            decode_ecm_req_payload(&[0x00, 0x65]).unwrap(),
            (101, [].as_slice())
        );
        assert!(matches!(
            decode_ecm_req_payload(&[0x00]),
            Err(VcasProtoError::InvalidPayloadLen {
                expected: 2,
                actual: 1
            })
        ));
        let max_ecm_body = vec![0x42; VCAS_MAX_PAYLOAD_LEN - 2];
        assert!(encode_ecm_req_payload(1, &max_ecm_body).is_ok());
        let too_large_ecm_body = vec![0x42; VCAS_MAX_PAYLOAD_LEN - 1];
        assert!(matches!(
            encode_ecm_req_payload(1, &too_large_ecm_body),
            Err(VcasProtoError::PayloadTooLarge {
                len,
                max: VCAS_MAX_PAYLOAD_LEN
            }) if len == VCAS_MAX_PAYLOAD_LEN + 1
        ));

        let elapsed = 0x1234_5678_9ABC_DEF0u64;
        let gen_ecm = encode_gen_ecm_req_payload(0x03E7, elapsed);
        assert_eq!(gen_ecm.len(), 10);
        assert_eq!(
            decode_gen_ecm_req_payload(&gen_ecm).unwrap(),
            (0x03E7, elapsed)
        );
        assert!(matches!(
            decode_gen_ecm_req_payload(&[0u8; 9]),
            Err(VcasProtoError::InvalidPayloadLen {
                expected: 10,
                actual: 9
            })
        ));

        let ks_even = [0x22; 16];
        let ks_odd = [0x11; 16];
        let ecm_raw = vec![0x01, 0x02, 0x03, 0x04];
        let gen_ecm_res = encode_gen_ecm_res_payload(7, true, &ks_even, &ks_odd, &ecm_raw).unwrap();
        let dec_ecm_res = decode_gen_ecm_res_payload(&gen_ecm_res).unwrap();
        assert_eq!(dec_ecm_res.ecm_version, 7);
        assert!(dec_ecm_res.is_odd_active);
        assert_eq!(dec_ecm_res.ks_even, ks_even);
        assert_eq!(dec_ecm_res.ks_odd, ks_odd);
        assert_eq!(dec_ecm_res.ecm_bytes, ecm_raw);
        let dbg_ecm_res = format!("{dec_ecm_res:?}");
        assert!(dbg_ecm_res.contains("<redacted>"));
        assert!(!dbg_ecm_res.contains("34"));
        assert!(decode_gen_ecm_res_payload(&gen_ecm_res[..gen_ecm_res.len() - 1]).is_err());

        let gen_emm_req = encode_gen_emm_req_payload(elapsed);
        assert_eq!(gen_emm_req.len(), 8);
        assert_eq!(decode_gen_emm_req_payload(&gen_emm_req).unwrap(), elapsed);
        assert!(matches!(
            decode_gen_emm_req_payload(&[7; 7]),
            Err(VcasProtoError::InvalidPayloadLen {
                expected: 8,
                actual: 7
            })
        ));

        let sections = vec![vec![0x10, 0x20, 0x30], vec![0x40, 0x50]];
        let gen_emm_res = encode_gen_emm_res_payload(&sections).unwrap();
        assert_eq!(decode_gen_emm_res_payload(&gen_emm_res).unwrap(), sections);
        assert_eq!(
            decode_gen_emm_res_payload(&[0x00, 0x00]).unwrap(),
            Vec::<Vec<u8>>::new()
        );
        assert!(decode_gen_emm_res_payload(&[]).is_err());
        assert!(decode_gen_emm_res_payload(&[0x00, 0x01, 0x00, 0x02, 0xAA]).is_err());
        let mut with_trailing = gen_emm_res.clone();
        with_trailing.push(0xFF);
        assert!(decode_gen_emm_res_payload(&with_trailing).is_err());
    }

    #[test]
    fn error_display_and_source() {
        let io_err = VcasProtoError::from(io::Error::new(ErrorKind::BrokenPipe, "closed"));
        assert!(io_err.source().is_some());
        assert!(io_err.to_string().contains("closed"));

        let proto_err = VcasProtoError::InvalidMagic(0x99);
        assert!(proto_err.source().is_none());
        assert!(proto_err.to_string().contains("0x99"));

        let unexpected_err = VcasProtoError::UnexpectedCommand {
            expected: VcasCmd::EcmRes,
            actual: VcasCmd::EmmRes,
        };
        assert!(unexpected_err.source().is_none());
        let unexpected_msg = unexpected_err.to_string();
        assert!(unexpected_msg.contains("EcmRes"));
        assert!(unexpected_msg.contains("EmmRes"));
        assert_eq!(DEFAULT_VCAS_ADDR, "127.0.0.1:19061");
    }

    #[test]
    fn parse_frame_header_valid_and_invalid() {
        let valid = [
            VCAS_MAGIC,
            VCAS_PROTO_VERSION,
            VcasCmd::EcmRes.as_u8(),
            VcasStatus::Ok.as_u8(),
            0x00,
            0x20,
        ];
        assert_eq!(
            parse_frame_header(&valid).unwrap(),
            (VcasCmd::EcmRes, VcasStatus::Ok, 32)
        );

        let bad_magic = [
            0x00,
            VCAS_PROTO_VERSION,
            VcasCmd::InitReq.as_u8(),
            VcasStatus::Ok.as_u8(),
            0x00,
            0x00,
        ];
        assert!(matches!(
            parse_frame_header(&bad_magic),
            Err(VcasProtoError::InvalidMagic(0x00))
        ));
    }
}
