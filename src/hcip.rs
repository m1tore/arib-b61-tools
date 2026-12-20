use std::collections::HashMap;
use std::fmt;

use crate::tlv::MAX_TLV_PAYLOAD_LEN;

/// HCIP 基本ヘッダの固定長バイト数
pub const HCIP_HEADER_LEN: usize = 3;
/// IPv4 部分ヘッダ圧縮を示す HCIP ヘッダ種別
pub const HCIP_TYPE_IPV4_PARTIAL: u8 = 0x20;
/// IPv4 識別子のみの圧縮を示す HCIP ヘッダ種別
pub const HCIP_TYPE_IPV4_ID: u8 = 0x21;
/// IPv6 および UDP 部分ヘッダ圧縮を示す HCIP ヘッダ種別
pub const HCIP_TYPE_IPV6_UDP_PARTIAL: u8 = 0x60;
/// フルヘッダ省略の圧縮形式を示す HCIP ヘッダ種別
pub const HCIP_TYPE_COMPRESSED: u8 = 0x61;
/// IPv6 および UDP 部分ヘッダの追加長バイト数
pub const HCIP_IPV6_UDP_PARTIAL_LEN: usize = 42;
/// コンテキスト未観測時に用いる既定の CID
pub const DEFAULT_CONTEXT_ID: u16 = 0;

const HCIP_IPV4_PARTIAL_LEN: usize = 20;
const HCIP_IPV4_ID_LEN: usize = 2;
const HCIP_CONTEXT_ID_MASK: u16 = 0x0FFF;

/// HCIP ヘッダ解析および再構築時に発生するエラー
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HcipError {
    /// HCIP ヘッダが途中で切れている
    TruncatedHeader,
    /// 未対応の HCIP ヘッダ種別が指定された
    UnsupportedHeaderType(u8),
    /// 部分 IP または UDP ヘッダの必須フィールドが不正である
    InvalidIpHeader(&'static str),
    /// 再構築後の TLV ペイロード長が上限を超えている
    PayloadTooLarge {
        /// 算出されたペイロード長
        len: usize,
        /// 許容される最大ペイロード長
        max: usize,
    },
}

impl fmt::Display for HcipError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedHeader => write!(f, "HCIP ヘッダが途中で切れています"),
            Self::UnsupportedHeaderType(header_type) => {
                write!(f, "未対応の HCIP ヘッダ種別です: 0x{:02X}", header_type)
            }
            Self::InvalidIpHeader(reason) => {
                write!(f, "HCIP 内の IP または UDP ヘッダが不正です: {}", reason)
            }
            Self::PayloadTooLarge { len, max } => {
                write!(
                    f,
                    "HCIP TLV ペイロード長 {} バイトが上限 {} バイトを超えています",
                    len, max
                )
            }
        }
    }
}

impl std::error::Error for HcipError {}

/// 解析済み HCIP ヘッダ情報を保持する構造体
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HcipHeaderInfo {
    /// 12 ビットの HCIP コンテキスト ID
    pub context_id: u16,
    /// 4 ビットの HCIP シーケンス番号
    pub sequence_number: u8,
    /// 圧縮形式を示す HCIP ヘッダ種別バイト
    pub header_type: u8,
    /// TLV ペイロード先頭からの MMTP パケット開始位置
    pub mmtp_offset: usize,
}

/// フルヘッダから抽出した IP および UDP フロー情報
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HcipFlowHeader {
    /// IPv4 および UDP の 20 バイト部分ヘッダ
    Ipv4 {
        /// 生の 20 バイト部分ヘッダ
        raw: [u8; 20],
        /// 送信元 IPv4 アドレス
        src: [u8; 4],
        /// 宛先 IPv4 アドレス
        dst: [u8; 4],
        /// 送信元 UDP ポート番号
        src_port: u16,
        /// 宛先 UDP ポート番号
        dst_port: u16,
    },
    /// IPv6 および UDP の 42 バイト部分ヘッダ
    Ipv6 {
        /// 生の 42 バイト部分ヘッダ
        raw: [u8; 42],
        /// 送信元 IPv6 アドレス
        src: [u8; 16],
        /// 宛先 IPv6 アドレス
        dst: [u8; 16],
        /// 送信元 UDP ポート番号
        src_port: u16,
        /// 宛先 UDP ポート番号
        dst_port: u16,
    },
}

// 0x60 の 42 バイト部分ヘッダを検証してフロー情報へ変換する
fn parse_ipv6_udp_partial(hdr: &[u8]) -> Result<HcipFlowHeader, HcipError> {
    if hdr.len() != HCIP_IPV6_UDP_PARTIAL_LEN {
        return Err(HcipError::TruncatedHeader);
    }
    if (hdr[0] >> 4) != 6 {
        return Err(HcipError::InvalidIpHeader(
            "IPv6 バージョンが 6 ではありません",
        ));
    }
    if hdr[4] != 0x11 {
        return Err(HcipError::InvalidIpHeader(
            "IPv6 次ヘッダが UDP ではありません",
        ));
    }
    let mut raw = [0u8; 42];
    raw.copy_from_slice(hdr);
    let mut src = [0u8; 16];
    src.copy_from_slice(&hdr[6..22]);
    let mut dst = [0u8; 16];
    dst.copy_from_slice(&hdr[22..38]);
    let src_port = u16::from_be_bytes([hdr[38], hdr[39]]);
    let dst_port = u16::from_be_bytes([hdr[40], hdr[41]]);
    Ok(HcipFlowHeader::Ipv6 {
        raw,
        src,
        dst,
        src_port,
        dst_port,
    })
}

// 0x20 の 20 バイト部分ヘッダを検証してフロー情報へ変換する
fn parse_ipv4_udp_partial(hdr: &[u8]) -> Result<HcipFlowHeader, HcipError> {
    if hdr.len() != HCIP_IPV4_PARTIAL_LEN {
        return Err(HcipError::TruncatedHeader);
    }
    if hdr[0] != 0x45 {
        return Err(HcipError::InvalidIpHeader(
            "IPv4 バージョンまたは IHL が 0x45 ではありません",
        ));
    }
    if hdr[7] != 0x11 {
        return Err(HcipError::InvalidIpHeader(
            "IPv4 プロトコルが UDP ではありません",
        ));
    }
    let mut raw = [0u8; 20];
    raw.copy_from_slice(hdr);
    let mut src = [0u8; 4];
    src.copy_from_slice(&hdr[8..12]);
    let mut dst = [0u8; 4];
    dst.copy_from_slice(&hdr[12..16]);
    let src_port = u16::from_be_bytes([hdr[16], hdr[17]]);
    let dst_port = u16::from_be_bytes([hdr[18], hdr[19]]);
    Ok(HcipFlowHeader::Ipv4 {
        raw,
        src,
        dst,
        src_port,
        dst_port,
    })
}

/// 解析済み HCIP ヘッダがフルヘッダ種別であればフロー情報を抽出する
pub fn parse_flow_header(
    info: &HcipHeaderInfo,
    tlv_payload: &[u8],
) -> Result<Option<HcipFlowHeader>, HcipError> {
    if info.mmtp_offset > tlv_payload.len() || info.mmtp_offset < HCIP_HEADER_LEN {
        return Err(HcipError::TruncatedHeader);
    }
    let hdr = &tlv_payload[HCIP_HEADER_LEN..info.mmtp_offset];
    match info.header_type {
        HCIP_TYPE_IPV6_UDP_PARTIAL => parse_ipv6_udp_partial(hdr).map(Some),
        HCIP_TYPE_IPV4_PARTIAL => parse_ipv4_udp_partial(hdr).map(Some),
        HCIP_TYPE_COMPRESSED | HCIP_TYPE_IPV4_ID => Ok(None),
        other => Err(HcipError::UnsupportedHeaderType(other)),
    }
}

/// TLV ペイロード先頭の HCIP ヘッダを解析し MMTP 開始オフセットを算出する
pub fn parse_hcip(tlv_payload: &[u8]) -> Result<HcipHeaderInfo, HcipError> {
    if tlv_payload.len() < HCIP_HEADER_LEN {
        return Err(HcipError::TruncatedHeader);
    }

    let context_id = ((tlv_payload[0] as u16) << 4) | ((tlv_payload[1] as u16) >> 4);
    let sequence_number = tlv_payload[1] & 0x0F;
    let header_type = tlv_payload[2];

    let mmtp_offset = match header_type {
        HCIP_TYPE_IPV6_UDP_PARTIAL => HCIP_HEADER_LEN + HCIP_IPV6_UDP_PARTIAL_LEN,
        HCIP_TYPE_COMPRESSED => HCIP_HEADER_LEN,
        HCIP_TYPE_IPV4_PARTIAL => HCIP_HEADER_LEN + HCIP_IPV4_PARTIAL_LEN,
        HCIP_TYPE_IPV4_ID => HCIP_HEADER_LEN + HCIP_IPV4_ID_LEN,
        other => return Err(HcipError::UnsupportedHeaderType(other)),
    };

    if tlv_payload.len() < mmtp_offset {
        return Err(HcipError::TruncatedHeader);
    }

    let info = HcipHeaderInfo {
        context_id,
        sequence_number,
        header_type,
        mmtp_offset,
    };
    let _ = parse_flow_header(&info, tlv_payload)?;
    Ok(info)
}

/// 既存 HCIP ヘッダを保持したまま SN と MMTP ペイロードを差し替える
pub fn rebuild_hcip_payload(
    original_tlv_payload: &[u8],
    info: &HcipHeaderInfo,
    new_sn: u8,
    new_mmtp: &[u8],
) -> Result<Vec<u8>, HcipError> {
    if info.mmtp_offset < HCIP_HEADER_LEN || original_tlv_payload.len() < info.mmtp_offset {
        return Err(HcipError::TruncatedHeader);
    }

    let total_len = info.mmtp_offset.saturating_add(new_mmtp.len());
    if total_len > MAX_TLV_PAYLOAD_LEN {
        return Err(HcipError::PayloadTooLarge {
            len: total_len,
            max: MAX_TLV_PAYLOAD_LEN,
        });
    }

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&original_tlv_payload[..info.mmtp_offset]);
    out[1] = (out[1] & 0xF0) | (new_sn & 0x0F);
    out.extend_from_slice(new_mmtp);
    Ok(out)
}

/// 圧縮形式 0x61 の HCIP ヘッダで MMTP パケットをラップする
pub fn build_compressed_hcip_payload(
    context_id: u16,
    sequence_number: u8,
    mmtp: &[u8],
) -> Result<Vec<u8>, HcipError> {
    let total_len = HCIP_HEADER_LEN.saturating_add(mmtp.len());
    if total_len > MAX_TLV_PAYLOAD_LEN {
        return Err(HcipError::PayloadTooLarge {
            len: total_len,
            max: MAX_TLV_PAYLOAD_LEN,
        });
    }

    let cid = context_id & HCIP_CONTEXT_ID_MASK;
    let mut out = Vec::with_capacity(total_len);
    out.push((cid >> 4) as u8);
    out.push((((cid & 0x0F) as u8) << 4) | (sequence_number & 0x0F));
    out.push(HCIP_TYPE_COMPRESSED);
    out.extend_from_slice(mmtp);
    Ok(out)
}

/// コンテキストのフロー情報に応じて 0x60/0x61 または 0x20/0x21 の HCIP ペイロードを構築する
pub fn build_hcip_payload_for_context(
    cid: u16,
    full_header: bool,
    flow: Option<&HcipFlowHeader>,
    ipv4_id: u16,
    mmtp_bytes: &[u8],
) -> Result<Vec<u8>, HcipError> {
    let (header_type, extra): (u8, &[u8]) = match (flow, full_header) {
        (Some(HcipFlowHeader::Ipv6 { raw, .. }), true) => (HCIP_TYPE_IPV6_UDP_PARTIAL, raw),
        (Some(HcipFlowHeader::Ipv4 { raw, .. }), true) => (HCIP_TYPE_IPV4_PARTIAL, raw),
        (Some(HcipFlowHeader::Ipv4 { .. }), false) => (HCIP_TYPE_IPV4_ID, &[]),
        _ => (HCIP_TYPE_COMPRESSED, &[]),
    };

    let id_len = if header_type == HCIP_TYPE_IPV4_ID {
        HCIP_IPV4_ID_LEN
    } else {
        0
    };
    let total_len = HCIP_HEADER_LEN
        .saturating_add(extra.len())
        .saturating_add(id_len)
        .saturating_add(mmtp_bytes.len());
    if total_len > MAX_TLV_PAYLOAD_LEN {
        return Err(HcipError::PayloadTooLarge {
            len: total_len,
            max: MAX_TLV_PAYLOAD_LEN,
        });
    }

    let masked_cid = cid & HCIP_CONTEXT_ID_MASK;
    let mut out = Vec::with_capacity(total_len);
    out.push((masked_cid >> 4) as u8);
    out.push(((masked_cid & 0x0F) as u8) << 4);
    out.push(header_type);
    if !extra.is_empty() {
        out.extend_from_slice(extra);
    } else if id_len > 0 {
        out.extend_from_slice(&ipv4_id.to_be_bytes());
    }
    out.extend_from_slice(mmtp_bytes);
    Ok(out)
}

/// ストリームから観測した HCIP コンテキストとフルヘッダ情報をキャッシュする
#[derive(Debug, Default, Clone)]
pub struct HcipContextCache {
    primary_cid: Option<u16>,
    full_headers: HashMap<u16, HcipFlowHeader>,
}

impl HcipContextCache {
    /// 空の HCIP コンテキストキャッシュを生成する
    pub fn new() -> Self {
        Self::default()
    }

    /// 解析済み HCIP ヘッダと生ペイロードを観測しコンテキスト情報を記録する
    pub fn observe(&mut self, info: &HcipHeaderInfo, tlv_payload: &[u8]) {
        if self.primary_cid.is_none() {
            self.primary_cid = Some(info.context_id);
        }

        if let Ok(Some(flow)) = parse_flow_header(info, tlv_payload) {
            self.full_headers.insert(info.context_id, flow);
        }
    }

    /// 最初に観測した CID を返し未観測時は DEFAULT_CONTEXT_ID を返す
    pub fn primary_context_id(&self) -> u16 {
        self.primary_cid.unwrap_or(DEFAULT_CONTEXT_ID)
    }

    /// 指定 CID のフルヘッダを観測済みかどうかを返す
    pub fn has_full_header(&self, cid: u16) -> bool {
        self.full_headers.contains_key(&cid)
    }

    /// 指定 CID に対応するフロー情報を返す
    pub fn get_flow(&self, cid: u16) -> Option<&HcipFlowHeader> {
        self.full_headers.get(&cid)
    }

    /// IPv6 フロー情報から一致する最小の CID を検索し src_port が 0 なら任意一致とする
    pub fn find_cid_by_ipv6_flow(
        &self,
        src: &[u8; 16],
        dst: &[u8; 16],
        src_port: u16,
        dst_port: u16,
    ) -> Option<u16> {
        self.full_headers
            .iter()
            .filter_map(|(&cid, flow)| match flow {
                HcipFlowHeader::Ipv6 {
                    src: f_src,
                    dst: f_dst,
                    src_port: f_src_port,
                    dst_port: f_dst_port,
                    ..
                } if f_src == src
                    && f_dst == dst
                    && (src_port == 0 || *f_src_port == src_port)
                    && *f_dst_port == dst_port =>
                {
                    Some(cid)
                }
                _ => None,
            })
            .min()
    }

    /// IPv4 フロー情報から一致する最小の CID を検索し src_port が 0 なら任意一致とする
    pub fn find_cid_by_ipv4_flow(
        &self,
        src: &[u8; 4],
        dst: &[u8; 4],
        src_port: u16,
        dst_port: u16,
    ) -> Option<u16> {
        self.full_headers
            .iter()
            .filter_map(|(&cid, flow)| match flow {
                HcipFlowHeader::Ipv4 {
                    src: f_src,
                    dst: f_dst,
                    src_port: f_src_port,
                    dst_port: f_dst_port,
                    ..
                } if f_src == src
                    && f_dst == dst
                    && (src_port == 0 || *f_src_port == src_port)
                    && *f_dst_port == dst_port =>
                {
                    Some(cid)
                }
                _ => None,
            })
            .min()
    }
}

/// CID ごとに 4 ビット SN を 0 から 15 で単調増加させる再採番器
#[derive(Debug, Default, Clone)]
pub struct HcipSequenceRewriter {
    next_by_cid: HashMap<u16, u8>,
}

impl HcipSequenceRewriter {
    /// 空の HCIP シーケンス番号再採番器を生成する
    pub fn new() -> Self {
        Self::default()
    }

    /// 指定 CID の次の SN を払い出し 0 から 15 の範囲で循環更新する
    pub fn next_sn(&mut self, context_id: u16) -> u8 {
        let entry = self.next_by_cid.entry(context_id).or_insert(0);
        let current = *entry;
        *entry = (current + 1) & 0x0F;
        current
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_ipv6_partial_header(
        src: [u8; 16],
        dst: [u8; 16],
        src_port: u16,
        dst_port: u16,
    ) -> [u8; 42] {
        let mut hdr = [0u8; 42];
        hdr[0] = 0x60;
        hdr[4] = 0x11;
        hdr[5] = 64;
        hdr[6..22].copy_from_slice(&src);
        hdr[22..38].copy_from_slice(&dst);
        hdr[38..40].copy_from_slice(&src_port.to_be_bytes());
        hdr[40..42].copy_from_slice(&dst_port.to_be_bytes());
        hdr
    }

    fn make_ipv4_partial_header(
        src: [u8; 4],
        dst: [u8; 4],
        src_port: u16,
        dst_port: u16,
    ) -> [u8; 20] {
        let mut hdr = [0u8; 20];
        hdr[0] = 0x45;
        hdr[6] = 64;
        hdr[7] = 0x11;
        hdr[8..12].copy_from_slice(&src);
        hdr[12..16].copy_from_slice(&dst);
        hdr[16..18].copy_from_slice(&src_port.to_be_bytes());
        hdr[18..20].copy_from_slice(&dst_port.to_be_bytes());
        hdr
    }

    fn make_hcip_payload(
        cid: u16,
        sn: u8,
        header_type: u8,
        extra_len: usize,
        mmtp: &[u8],
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(HCIP_HEADER_LEN + extra_len + mmtp.len());
        buf.push((cid >> 4) as u8);
        buf.push((((cid & 0x0F) as u8) << 4) | (sn & 0x0F));
        buf.push(header_type);
        match (header_type, extra_len) {
            (HCIP_TYPE_IPV6_UDP_PARTIAL, HCIP_IPV6_UDP_PARTIAL_LEN) => {
                let src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
                let dst = [0xff, 0x1e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10];
                buf.extend_from_slice(&make_ipv6_partial_header(src, dst, 40000, 50000));
            }
            (HCIP_TYPE_IPV4_PARTIAL, HCIP_IPV4_PARTIAL_LEN) => {
                buf.extend_from_slice(&make_ipv4_partial_header(
                    [192, 0, 2, 1],
                    [239, 0, 0, 1],
                    40001,
                    50001,
                ));
            }
            _ => {
                for i in 0..extra_len {
                    buf.push((i as u8).wrapping_add(1));
                }
            }
        }
        buf.extend_from_slice(mmtp);
        buf
    }

    #[test]
    fn parses_all_supported_hcip_header_types() {
        let mmtp = [0x40, 0x02, 0x00, 0x10];

        let p60 = make_hcip_payload(0x123, 0x0A, HCIP_TYPE_IPV6_UDP_PARTIAL, 42, &mmtp);
        let info60 = parse_hcip(&p60).unwrap();
        assert_eq!(info60.context_id, 0x123);
        assert_eq!(info60.sequence_number, 0x0A);
        assert_eq!(info60.header_type, HCIP_TYPE_IPV6_UDP_PARTIAL);
        assert_eq!(info60.mmtp_offset, 45);
        assert_eq!(&p60[info60.mmtp_offset..], &mmtp);

        let p61 = make_hcip_payload(0x005, 0x0F, HCIP_TYPE_COMPRESSED, 0, &mmtp);
        let info61 = parse_hcip(&p61).unwrap();
        assert_eq!(info61.context_id, 0x005);
        assert_eq!(info61.sequence_number, 0x0F);
        assert_eq!(info61.header_type, HCIP_TYPE_COMPRESSED);
        assert_eq!(info61.mmtp_offset, 3);
        assert_eq!(&p61[info61.mmtp_offset..], &mmtp);

        let p20 = make_hcip_payload(0xABC, 0x03, HCIP_TYPE_IPV4_PARTIAL, 20, &mmtp);
        let info20 = parse_hcip(&p20).unwrap();
        assert_eq!(info20.context_id, 0xABC);
        assert_eq!(info20.sequence_number, 0x03);
        assert_eq!(info20.header_type, HCIP_TYPE_IPV4_PARTIAL);
        assert_eq!(info20.mmtp_offset, 23);
        assert_eq!(&p20[info20.mmtp_offset..], &mmtp);

        let p21 = make_hcip_payload(0xFFF, 0x00, HCIP_TYPE_IPV4_ID, 2, &mmtp);
        let info21 = parse_hcip(&p21).unwrap();
        assert_eq!(info21.context_id, 0xFFF);
        assert_eq!(info21.sequence_number, 0x00);
        assert_eq!(info21.header_type, HCIP_TYPE_IPV4_ID);
        assert_eq!(info21.mmtp_offset, 5);
        assert_eq!(&p21[info21.mmtp_offset..], &mmtp);
    }

    #[test]
    fn rejects_truncated_and_unknown_hcip_headers() {
        assert_eq!(parse_hcip(&[]), Err(HcipError::TruncatedHeader));
        assert_eq!(parse_hcip(&[0x00, 0x01]), Err(HcipError::TruncatedHeader));

        let short60 = make_hcip_payload(0, 0, HCIP_TYPE_IPV6_UDP_PARTIAL, 41, &[]);
        assert_eq!(parse_hcip(&short60), Err(HcipError::TruncatedHeader));

        let short20 = make_hcip_payload(0, 0, HCIP_TYPE_IPV4_PARTIAL, 19, &[]);
        assert_eq!(parse_hcip(&short20), Err(HcipError::TruncatedHeader));

        let short21 = make_hcip_payload(0, 0, HCIP_TYPE_IPV4_ID, 1, &[]);
        assert_eq!(parse_hcip(&short21), Err(HcipError::TruncatedHeader));

        assert_eq!(
            parse_hcip(&[0x00, 0x00, 0x99]),
            Err(HcipError::UnsupportedHeaderType(0x99))
        );
    }

    #[test]
    fn rebuilds_payload_preserving_header_and_updating_sn() {
        let orig_mmtp = [0x01, 0x02];
        let orig = make_hcip_payload(0x345, 0x02, HCIP_TYPE_IPV6_UDP_PARTIAL, 42, &orig_mmtp);
        let info = parse_hcip(&orig).unwrap();

        let new_mmtp = [0xAA, 0xBB, 0xCC, 0xDD];
        let rebuilt = rebuild_hcip_payload(&orig, &info, 0x1D, &new_mmtp).unwrap();
        let reparsed = parse_hcip(&rebuilt).unwrap();

        assert_eq!(reparsed.context_id, 0x345);
        assert_eq!(reparsed.sequence_number, 0x0D);
        assert_eq!(reparsed.header_type, HCIP_TYPE_IPV6_UDP_PARTIAL);
        assert_eq!(reparsed.mmtp_offset, 45);
        assert_eq!(&rebuilt[3..45], &orig[3..45]);
        assert_eq!(&rebuilt[45..], &new_mmtp);
    }

    #[test]
    fn builds_compressed_payload_and_rejects_oversized() {
        let mmtp = [0x11, 0x22, 0x33];
        let built = build_compressed_hcip_payload(0x234, 0x1E, &mmtp).unwrap();
        let info = parse_hcip(&built).unwrap();
        assert_eq!(info.context_id, 0x234);
        assert_eq!(info.sequence_number, 0x0E);
        assert_eq!(info.header_type, HCIP_TYPE_COMPRESSED);
        assert_eq!(info.mmtp_offset, 3);
        assert_eq!(&built[3..], &mmtp);

        let max_compressed_mmtp = vec![0x00; MAX_TLV_PAYLOAD_LEN - HCIP_HEADER_LEN];
        assert!(build_compressed_hcip_payload(0, 0, &max_compressed_mmtp).is_ok());

        let too_large_compressed = vec![0x00; MAX_TLV_PAYLOAD_LEN - HCIP_HEADER_LEN + 1];
        assert_eq!(
            build_compressed_hcip_payload(0, 0, &too_large_compressed),
            Err(HcipError::PayloadTooLarge {
                len: MAX_TLV_PAYLOAD_LEN + 1,
                max: MAX_TLV_PAYLOAD_LEN
            })
        );

        let full_orig = make_hcip_payload(0, 0, HCIP_TYPE_IPV6_UDP_PARTIAL, 42, &[]);
        let full_info = parse_hcip(&full_orig).unwrap();
        let too_large_rebuild = vec![0x00; MAX_TLV_PAYLOAD_LEN - 45 + 1];
        assert_eq!(
            rebuild_hcip_payload(&full_orig, &full_info, 1, &too_large_rebuild),
            Err(HcipError::PayloadTooLarge {
                len: MAX_TLV_PAYLOAD_LEN + 1,
                max: MAX_TLV_PAYLOAD_LEN
            })
        );
    }

    #[test]
    fn tracks_context_cache_and_rewrites_sequence_with_wrap() {
        let mut cache = HcipContextCache::new();
        assert_eq!(cache.primary_context_id(), DEFAULT_CONTEXT_ID);
        assert!(!cache.has_full_header(0));

        let comp = make_hcip_payload(7, 1, HCIP_TYPE_COMPRESSED, 0, &[0x01]);
        let comp_info = parse_hcip(&comp).unwrap();
        cache.observe(&comp_info, &comp);
        assert_eq!(cache.primary_context_id(), 7);
        assert!(!cache.has_full_header(7));

        let full = make_hcip_payload(7, 2, HCIP_TYPE_IPV6_UDP_PARTIAL, 42, &[0x01]);
        let full_info = parse_hcip(&full).unwrap();
        cache.observe(&full_info, &full);
        assert_eq!(cache.primary_context_id(), 7);
        assert!(cache.has_full_header(7));

        let full_v4 = make_hcip_payload(9, 0, HCIP_TYPE_IPV4_PARTIAL, 20, &[0x01]);
        let full_v4_info = parse_hcip(&full_v4).unwrap();
        cache.observe(&full_v4_info, &full_v4);
        assert_eq!(cache.primary_context_id(), 7);
        assert!(cache.has_full_header(9));

        let mut rewriter = HcipSequenceRewriter::new();
        let seq_cid7: Vec<u8> = (0..20).map(|_| rewriter.next_sn(7)).collect();
        let expected: Vec<u8> = (0..20).map(|i| (i % 16) as u8).collect();
        assert_eq!(seq_cid7, expected);
        assert_eq!(rewriter.next_sn(9), 0);
        assert_eq!(rewriter.next_sn(9), 1);
    }

    #[test]
    fn validates_ipv6_and_ipv4_partial_headers_and_rejects_invalid_fields() {
        let mut bad_v6_ver = make_hcip_payload(1, 0, HCIP_TYPE_IPV6_UDP_PARTIAL, 42, &[]);
        bad_v6_ver[3] = 0x40;
        assert!(matches!(
            parse_hcip(&bad_v6_ver),
            Err(HcipError::InvalidIpHeader(_))
        ));

        let mut bad_v6_proto = make_hcip_payload(1, 0, HCIP_TYPE_IPV6_UDP_PARTIAL, 42, &[]);
        bad_v6_proto[3 + 4] = 0x06;
        assert!(matches!(
            parse_hcip(&bad_v6_proto),
            Err(HcipError::InvalidIpHeader(_))
        ));

        let mut bad_v4_ihl = make_hcip_payload(2, 0, HCIP_TYPE_IPV4_PARTIAL, 20, &[]);
        bad_v4_ihl[3] = 0x46;
        assert!(matches!(
            parse_hcip(&bad_v4_ihl),
            Err(HcipError::InvalidIpHeader(_))
        ));

        let mut bad_v4_proto = make_hcip_payload(2, 0, HCIP_TYPE_IPV4_PARTIAL, 20, &[]);
        bad_v4_proto[3 + 7] = 0x06;
        assert!(matches!(
            parse_hcip(&bad_v4_proto),
            Err(HcipError::InvalidIpHeader(_))
        ));
    }

    #[test]
    fn looks_up_flows_and_builds_context_specific_payloads() {
        let v6_src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let v6_dst = [0xff, 0x1e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10];
        let v6_raw = make_ipv6_partial_header(v6_src, v6_dst, 40000, 50000);
        let mut v6_pkt = vec![0x00, 0x70, HCIP_TYPE_IPV6_UDP_PARTIAL];
        v6_pkt.extend_from_slice(&v6_raw);
        let v6_info = parse_hcip(&v6_pkt).unwrap();

        let v4_src = [192, 0, 2, 1];
        let v4_dst = [239, 0, 0, 1];
        let v4_raw = make_ipv4_partial_header(v4_src, v4_dst, 40001, 50001);
        let mut v4_pkt = vec![0x00, 0x90, HCIP_TYPE_IPV4_PARTIAL];
        v4_pkt.extend_from_slice(&v4_raw);
        let v4_info = parse_hcip(&v4_pkt).unwrap();

        let mut cache = HcipContextCache::new();
        cache.observe(&v6_info, &v6_pkt);
        cache.observe(&v4_info, &v4_pkt);

        assert_eq!(
            cache.find_cid_by_ipv6_flow(&v6_src, &v6_dst, 40000, 50000),
            Some(7)
        );
        assert_eq!(
            cache.find_cid_by_ipv6_flow(&v6_src, &v6_dst, 0, 50000),
            Some(7)
        );
        assert_eq!(
            cache.find_cid_by_ipv6_flow(&v6_src, &v6_dst, 12345, 50000),
            None
        );
        assert_eq!(
            cache.find_cid_by_ipv4_flow(&v4_src, &v4_dst, 40001, 50001),
            Some(9)
        );
        assert_eq!(
            cache.find_cid_by_ipv4_flow(&v4_src, &v4_dst, 0, 50001),
            Some(9)
        );

        let mmtp = [0x01, 0x02, 0x03];
        let v6_flow = cache.get_flow(7).unwrap();
        let built_60 = build_hcip_payload_for_context(7, true, Some(v6_flow), 0, &mmtp).unwrap();
        assert_eq!(built_60[2], HCIP_TYPE_IPV6_UDP_PARTIAL);
        assert_eq!(&built_60[3..45], &v6_raw);
        assert_eq!(&built_60[45..], &mmtp);

        let built_61 = build_hcip_payload_for_context(7, false, Some(v6_flow), 0, &mmtp).unwrap();
        assert_eq!(built_61[2], HCIP_TYPE_COMPRESSED);
        assert_eq!(&built_61[3..], &mmtp);

        let v4_flow = cache.get_flow(9).unwrap();
        let built_20 =
            build_hcip_payload_for_context(9, true, Some(v4_flow), 0x1234, &mmtp).unwrap();
        assert_eq!(built_20[2], HCIP_TYPE_IPV4_PARTIAL);
        assert_eq!(&built_20[3..23], &v4_raw);
        assert_eq!(&built_20[23..], &mmtp);

        let built_21 =
            build_hcip_payload_for_context(9, false, Some(v4_flow), 0x1234, &mmtp).unwrap();
        assert_eq!(built_21[2], HCIP_TYPE_IPV4_ID);
        assert_eq!(&built_21[3..5], &0x1234u16.to_be_bytes());
        assert_eq!(&built_21[5..], &mmtp);

        let built_none = build_hcip_payload_for_context(3, true, None, 0, &mmtp).unwrap();
        assert_eq!(built_none[2], HCIP_TYPE_COMPRESSED);
        assert_eq!(&built_none[3..], &mmtp);
    }
}
