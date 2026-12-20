use std::collections::VecDeque;
use std::fmt;
use std::io::{self, BufReader, Read, Write};

/// TLV パケット先頭の同期バイト
pub const TLV_SYNC_BYTE: u8 = 0x7F;
/// TLV パケット固定ヘッダのバイト長
pub const TLV_HEADER_LEN: usize = 4;
/// TLV ペイロード長の最大値
pub const MAX_TLV_PAYLOAD_LEN: usize = u16::MAX as usize;

/// ARIB STD-B60 TLV パケット種別を表す列挙型
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlvPacketType {
    /// IPv4 パケット
    Ipv4,
    /// IPv6 パケット
    Ipv6,
    /// ヘッダ圧縮 IP パケット
    Hcip,
    /// 伝送制御信号パケット
    Signaling,
    /// ヌルパケット
    Null,
    /// 未定義または未知のパケット種別値
    Unknown(u8),
}

impl TlvPacketType {
    /// 1 バイトの種別値から TLV パケット種別へ変換する
    pub fn from_u8(value: u8) -> Self {
        match value {
            0x01 => Self::Ipv4,
            0x02 => Self::Ipv6,
            0x03 => Self::Hcip,
            0xFE => Self::Signaling,
            0xFF => Self::Null,
            other => Self::Unknown(other),
        }
    }

    /// TLV パケット種別を 1 バイトのワイヤ値へ変換する
    pub fn as_u8(self) -> u8 {
        match self {
            Self::Ipv4 => 0x01,
            Self::Ipv6 => 0x02,
            Self::Hcip => 0x03,
            Self::Signaling => 0xFE,
            Self::Null => 0xFF,
            Self::Unknown(value) => value,
        }
    }

    /// 既知の TLV パケット種別かどうかを返す
    pub fn is_known(self) -> bool {
        !matches!(self, Self::Unknown(_))
    }
}

/// 1 個の TLV パケットを表す構造体
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlvPacket {
    /// TLV パケットの種別
    pub packet_type: TlvPacketType,
    /// TLV ペイロードのバイト列
    pub payload: Vec<u8>,
}

/// TLV 読み書き時に発生するエラー
#[derive(Debug)]
pub enum TlvError {
    /// 下位ストリームでの入出力エラー
    Io(io::Error),
    /// ペイロード長が TLV の上限を超えている
    PayloadTooLarge {
        /// 実際のペイロード長
        len: usize,
        /// 許容される最大ペイロード長
        max: usize,
    },
    /// パケットのヘッダまたはペイロードが途中で切れている
    TruncatedPacket {
        /// 期待されたバイト長
        expected: usize,
        /// 実際に読み取れたバイト長
        actual: usize,
    },
}

impl fmt::Display for TlvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "TLV 入出力エラー: {}", err),
            Self::PayloadTooLarge { len, max } => {
                write!(
                    f,
                    "TLV ペイロード長 {} バイトが上限 {} バイトを超えています",
                    len, max
                )
            }
            Self::TruncatedPacket { expected, actual } => {
                write!(
                    f,
                    "TLV パケットが途中で切れています: 期待値 {} バイト 実際値 {} バイト",
                    expected, actual
                )
            }
        }
    }
}

impl std::error::Error for TlvError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::PayloadTooLarge { .. } | Self::TruncatedPacket { .. } => None,
        }
    }
}

impl From<io::Error> for TlvError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// 任意チャンク入力から TLV パケットを順次読み出すリーダ
pub struct TlvStreamReader<R: Read> {
    reader: BufReader<R>,
    lookahead: VecDeque<u8>,
    in_sync: bool,
    resync_bytes_skipped: u64,
}

impl<R: Read> TlvStreamReader<R> {
    /// 指定したリーダから TLV ストリームリーダを構築する
    pub fn new(reader: R) -> Self {
        Self {
            reader: BufReader::new(reader),
            lookahead: VecDeque::new(),
            in_sync: true,
            resync_bytes_skipped: 0,
        }
    }

    /// 次の TLV パケットを 1 件読み出し EOF 境界で None を返す
    pub fn next_packet(&mut self) -> Result<Option<TlvPacket>, TlvError> {
        if self.in_sync {
            let mut sync = [0u8; 1];
            let read_len = self.read_exact_or_eof(&mut sync)?;
            if read_len == 0 {
                return Ok(None);
            }
            if sync[0] == TLV_SYNC_BYTE {
                let mut header_rest = [0u8; TLV_HEADER_LEN - 1];
                let rest_read = self.read_exact_or_eof(&mut header_rest)?;
                if rest_read < header_rest.len() {
                    return Err(TlvError::TruncatedPacket {
                        expected: TLV_HEADER_LEN,
                        actual: 1 + rest_read,
                    });
                }

                let packet_type = TlvPacketType::from_u8(header_rest[0]);
                let payload_len = u16::from_be_bytes([header_rest[1], header_rest[2]]) as usize;
                let mut payload = vec![0u8; payload_len];
                let payload_read = self.read_exact_or_eof(&mut payload)?;
                if payload_read < payload_len {
                    return Err(TlvError::TruncatedPacket {
                        expected: payload_len,
                        actual: payload_read,
                    });
                }

                return Ok(Some(TlvPacket {
                    packet_type,
                    payload,
                }));
            }

            self.in_sync = false;
            self.resync_bytes_skipped += 1;
        }

        self.resync_next_packet()
    }

    // 同期喪失時に既知種別と次パケット連続性を検証して再同期する
    fn resync_next_packet(&mut self) -> Result<Option<TlvPacket>, TlvError> {
        loop {
            if !self.fill_lookahead(1)? {
                return Ok(None);
            }
            if self.lookahead[0] != TLV_SYNC_BYTE {
                self.lookahead.pop_front();
                self.resync_bytes_skipped += 1;
                continue;
            }

            self.fill_lookahead(TLV_HEADER_LEN)?;
            if self.lookahead.len() < TLV_HEADER_LEN {
                self.resync_bytes_skipped += self.lookahead.len() as u64;
                self.lookahead.clear();
                return Ok(None);
            }

            let packet_type = TlvPacketType::from_u8(self.lookahead[1]);
            if !packet_type.is_known() {
                self.lookahead.pop_front();
                self.resync_bytes_skipped += 1;
                continue;
            }

            let payload_len = u16::from_be_bytes([self.lookahead[2], self.lookahead[3]]) as usize;
            let total_len = TLV_HEADER_LEN + payload_len;
            self.fill_lookahead(total_len + 2)?;
            if self.lookahead.len() < total_len {
                self.lookahead.pop_front();
                self.resync_bytes_skipped += 1;
                continue;
            }

            let next_ok = self.lookahead.len() == total_len
                || (self.lookahead.len() >= total_len + 2
                    && self.lookahead[total_len] == TLV_SYNC_BYTE
                    && TlvPacketType::from_u8(self.lookahead[total_len + 1]).is_known());
            if !next_ok {
                self.lookahead.pop_front();
                self.resync_bytes_skipped += 1;
                continue;
            }

            self.lookahead.drain(..TLV_HEADER_LEN);
            let payload: Vec<u8> = self.lookahead.drain(..payload_len).collect();
            self.in_sync = true;
            return Ok(Some(TlvPacket {
                packet_type,
                payload,
            }));
        }
    }

    // 先読みバッファを指定バイト数以上または EOF まで補充する
    fn fill_lookahead(&mut self, target_len: usize) -> Result<bool, io::Error> {
        let mut scratch = [0u8; 4096];
        while self.lookahead.len() < target_len {
            let need = (target_len - self.lookahead.len()).min(scratch.len());
            match self.reader.read(&mut scratch[..need]) {
                Ok(0) => return Ok(false),
                Ok(n) => self.lookahead.extend(&scratch[..n]),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
        Ok(true)
    }

    /// 同期復帰時に読み飛ばした総バイト数を返す
    pub fn resync_bytes_skipped(&self) -> u64 {
        self.resync_bytes_skipped
    }

    // 先読み残余を優先しつつバッファが埋まるか EOF に達するまで読み込む
    fn read_exact_or_eof(&mut self, buf: &mut [u8]) -> Result<usize, io::Error> {
        let mut total = 0usize;
        while total < buf.len() {
            if let Some(byte) = self.lookahead.pop_front() {
                buf[total] = byte;
                total += 1;
                continue;
            }
            match self.reader.read(&mut buf[total..]) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
        Ok(total)
    }
}

/// 4 バイトの TLV ヘッダをエンコードする
pub fn encode_tlv_header(
    packet_type: TlvPacketType,
    payload_len: usize,
) -> Result<[u8; TLV_HEADER_LEN], TlvError> {
    if payload_len > MAX_TLV_PAYLOAD_LEN {
        return Err(TlvError::PayloadTooLarge {
            len: payload_len,
            max: MAX_TLV_PAYLOAD_LEN,
        });
    }
    let len_bytes = (payload_len as u16).to_be_bytes();
    Ok([
        TLV_SYNC_BYTE,
        packet_type.as_u8(),
        len_bytes[0],
        len_bytes[1],
    ])
}

/// ヘッダとペイロードを結合した完全な TLV パケットを生成する
pub fn encode_tlv_packet(packet_type: TlvPacketType, payload: &[u8]) -> Result<Vec<u8>, TlvError> {
    let header = encode_tlv_header(packet_type, payload.len())?;
    let mut out = Vec::with_capacity(TLV_HEADER_LEN + payload.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(payload);
    Ok(out)
}

/// TLV パケットを指定したライタへ書き出す
pub fn write_tlv_packet<W: Write>(
    writer: &mut W,
    packet_type: TlvPacketType,
    payload: &[u8],
) -> Result<(), TlvError> {
    let header = encode_tlv_header(packet_type, payload.len())?;
    writer.write_all(&header)?;
    writer.write_all(payload)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // 指定バイト数ずつ返しつつ任意回数 Interrupted を挟むテスト用リーダ
    struct ChunkedReader<'a> {
        data: &'a [u8],
        pos: usize,
        chunk_size: usize,
        interrupt_every: usize,
        calls: usize,
    }

    impl<'a> ChunkedReader<'a> {
        fn new(data: &'a [u8], chunk_size: usize, interrupt_every: usize) -> Self {
            Self {
                data,
                pos: 0,
                chunk_size,
                interrupt_every,
                calls: 0,
            }
        }
    }

    impl Read for ChunkedReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.calls += 1;
            if self.interrupt_every > 0 && self.calls % self.interrupt_every == 0 {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "interrupted"));
            }
            if self.pos >= self.data.len() {
                return Ok(0);
            }
            let take = (self.data.len() - self.pos)
                .min(self.chunk_size)
                .min(buf.len());
            buf[..take].copy_from_slice(&self.data[self.pos..self.pos + take]);
            self.pos += take;
            Ok(take)
        }
    }

    #[test]
    fn packet_type_roundtrip_and_known_flag() {
        let known = [
            (0x01, TlvPacketType::Ipv4),
            (0x02, TlvPacketType::Ipv6),
            (0x03, TlvPacketType::Hcip),
            (0xFE, TlvPacketType::Signaling),
            (0xFF, TlvPacketType::Null),
        ];
        for (raw, expected) in known {
            let parsed = TlvPacketType::from_u8(raw);
            assert_eq!(parsed, expected);
            assert_eq!(parsed.as_u8(), raw);
            assert!(parsed.is_known());
        }

        let unknown = TlvPacketType::from_u8(0x42);
        assert_eq!(unknown, TlvPacketType::Unknown(0x42));
        assert_eq!(unknown.as_u8(), 0x42);
        assert!(!unknown.is_known());
    }

    #[test]
    fn reads_single_byte_split_stream_and_unknown_passthrough() {
        let mut wire = Vec::new();
        write_tlv_packet(&mut wire, TlvPacketType::Hcip, &[0x10, 0x20, 0x30]).unwrap();
        write_tlv_packet(&mut wire, TlvPacketType::Unknown(0x55), &[0xDE, 0xAD]).unwrap();
        write_tlv_packet(&mut wire, TlvPacketType::Null, &[]).unwrap();

        let mut reader = TlvStreamReader::new(ChunkedReader::new(&wire, 1, 3));

        let p1 = reader.next_packet().unwrap().unwrap();
        assert_eq!(p1.packet_type, TlvPacketType::Hcip);
        assert_eq!(p1.payload, vec![0x10, 0x20, 0x30]);

        let p2 = reader.next_packet().unwrap().unwrap();
        assert_eq!(p2.packet_type, TlvPacketType::Unknown(0x55));
        assert!(!p2.packet_type.is_known());
        assert_eq!(p2.payload, vec![0xDE, 0xAD]);

        let p3 = reader.next_packet().unwrap().unwrap();
        assert_eq!(p3.packet_type, TlvPacketType::Null);
        assert!(p3.payload.is_empty());

        assert!(reader.next_packet().unwrap().is_none());
        assert_eq!(reader.resync_bytes_skipped(), 0);
    }

    #[test]
    fn resyncs_after_leading_and_inter_packet_garbage() {
        let mut wire = vec![0x00, 0x11, 0x22, 0xAA];
        wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Signaling, &[0x99]).unwrap());
        wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &[0x77]).unwrap());
        wire.extend_from_slice(&[0x55, 0x66]);
        wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Ipv6, &[0x01, 0x02]).unwrap());

        let mut reader = TlvStreamReader::new(ChunkedReader::new(&wire, 2, 0));

        let p1 = reader.next_packet().unwrap().unwrap();
        assert_eq!(p1.packet_type, TlvPacketType::Signaling);
        assert_eq!(p1.payload, vec![0x99]);
        assert_eq!(reader.resync_bytes_skipped(), 4);

        let p2 = reader.next_packet().unwrap().unwrap();
        assert_eq!(p2.packet_type, TlvPacketType::Hcip);
        assert_eq!(p2.payload, vec![0x77]);
        assert_eq!(reader.resync_bytes_skipped(), 4);

        let p3 = reader.next_packet().unwrap().unwrap();
        assert_eq!(p3.packet_type, TlvPacketType::Ipv6);
        assert_eq!(p3.payload, vec![0x01, 0x02]);
        assert_eq!(reader.resync_bytes_skipped(), 6);

        assert!(reader.next_packet().unwrap().is_none());
    }

    #[test]
    fn resyncs_past_spurious_sync_bytes_in_garbage() {
        // 未知種別の偽同期と次境界不一致の偽同期を飛び越して正規2パケットで同期する
        let mut wire = vec![
            0x00,
            TLV_SYNC_BYTE,
            0x42,
            0x00,
            0x01,
            0xAA,
            TLV_SYNC_BYTE,
            0x03,
            0x00,
            0x02,
            0xBB,
            0xCC,
            0xDD,
        ];
        let garbage_len = wire.len() as u64;
        wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &[0x11]).unwrap());
        wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Signaling, &[0x22]).unwrap());
        wire.extend_from_slice(&[TLV_SYNC_BYTE, 0x03]);

        let mut reader = TlvStreamReader::new(ChunkedReader::new(&wire, 3, 0));

        let p1 = reader.next_packet().unwrap().unwrap();
        assert_eq!(p1.packet_type, TlvPacketType::Hcip);
        assert_eq!(p1.payload, vec![0x11]);
        assert_eq!(reader.resync_bytes_skipped(), garbage_len);

        let p2 = reader.next_packet().unwrap().unwrap();
        assert_eq!(p2.packet_type, TlvPacketType::Signaling);
        assert_eq!(p2.payload, vec![0x22]);

        // 先行同期確立後の末尾切断ヘッダは既存通り TruncatedPacket として検出する
        match reader.next_packet() {
            Err(TlvError::TruncatedPacket { expected, actual }) => {
                assert_eq!(expected, TLV_HEADER_LEN);
                assert_eq!(actual, 2);
            }
            other => panic!("expected truncated trailing header, got {:?}", other),
        }

        // 同期喪失中の末尾不完全ゴミは EOF として終了する
        let trailing_garbage = vec![0x10, 0x20, TLV_SYNC_BYTE, 0x03];
        let mut garbage_reader = TlvStreamReader::new(trailing_garbage.as_slice());
        assert!(garbage_reader.next_packet().unwrap().is_none());
        assert_eq!(garbage_reader.resync_bytes_skipped(), 4);
    }

    #[test]
    fn detects_truncated_header_and_truncated_payload() {
        let mut reader_sync_only = TlvStreamReader::new(&[TLV_SYNC_BYTE][..]);
        match reader_sync_only.next_packet() {
            Err(TlvError::TruncatedPacket { expected, actual }) => {
                assert_eq!(expected, TLV_HEADER_LEN);
                assert_eq!(actual, 1);
            }
            other => panic!("expected truncated header, got {:?}", other),
        }

        let mut reader_partial_hdr = TlvStreamReader::new(&[TLV_SYNC_BYTE, 0x03, 0x00][..]);
        match reader_partial_hdr.next_packet() {
            Err(TlvError::TruncatedPacket { expected, actual }) => {
                assert_eq!(expected, TLV_HEADER_LEN);
                assert_eq!(actual, 3);
            }
            other => panic!("expected truncated header, got {:?}", other),
        }

        let mut reader_partial_payload =
            TlvStreamReader::new(&[TLV_SYNC_BYTE, 0x03, 0x00, 0x05, 0xAA, 0xBB][..]);
        match reader_partial_payload.next_packet() {
            Err(TlvError::TruncatedPacket { expected, actual }) => {
                assert_eq!(expected, 5);
                assert_eq!(actual, 2);
            }
            other => panic!("expected truncated payload, got {:?}", other),
        }
    }

    #[test]
    fn handles_max_length_and_rejects_oversized_payload() {
        let max_payload = vec![0x5A; MAX_TLV_PAYLOAD_LEN];
        let encoded = encode_tlv_packet(TlvPacketType::Hcip, &max_payload).unwrap();
        assert_eq!(encoded.len(), TLV_HEADER_LEN + MAX_TLV_PAYLOAD_LEN);

        let mut reader = TlvStreamReader::new(encoded.as_slice());
        let decoded = reader.next_packet().unwrap().unwrap();
        assert_eq!(decoded.packet_type, TlvPacketType::Hcip);
        assert_eq!(decoded.payload.len(), MAX_TLV_PAYLOAD_LEN);

        let err = encode_tlv_header(TlvPacketType::Hcip, MAX_TLV_PAYLOAD_LEN + 1).unwrap_err();
        match err {
            TlvError::PayloadTooLarge { len, max } => {
                assert_eq!(len, MAX_TLV_PAYLOAD_LEN + 1);
                assert_eq!(max, MAX_TLV_PAYLOAD_LEN);
            }
            other => panic!("expected PayloadTooLarge, got {:?}", other),
        }
    }
}
