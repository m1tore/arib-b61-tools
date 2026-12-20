use std::collections::HashMap;
use std::io::{self, BufWriter, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::hcip::{
    build_hcip_payload_for_context, parse_hcip, rebuild_hcip_payload, HcipContextCache,
    HcipHeaderInfo, HcipSequenceRewriter,
};
use crate::mmtp::{parse_mmtp_header, MmtpHeader, MmtpSignalingPacketizer, SI_HEADER_LEN};
use crate::tlv::{write_tlv_packet, TlvError, TlvPacketType, MAX_TLV_PAYLOAD_LEN};

use super::PipelineError;

// 解析済み HCIP ペイロードと MMTP ヘッダの参照束
pub(super) struct HcipMmtpPacket<'a> {
    pub(super) tlv_payload: &'a [u8],
    pub(super) hcip_info: HcipHeaderInfo,
    pub(super) mmtp: &'a [u8],
    pub(super) header: MmtpHeader,
}

impl<'a> HcipMmtpPacket<'a> {
    // TLV ペイロードから HCIP ヘッダと MMTP ヘッダを解析する
    pub(super) fn parse(tlv_payload: &'a [u8]) -> Result<Self, PipelineError> {
        let hcip_info = parse_hcip(tlv_payload)?;
        let mmtp = &tlv_payload[hcip_info.mmtp_offset..];
        let header = parse_mmtp_header(mmtp)?;
        Ok(Self {
            tlv_payload,
            hcip_info,
            mmtp,
            header,
        })
    }

    // SI ペイロードが単一パケット非分割かどうかを判定する
    pub(super) fn is_unfragmented_si(&self) -> bool {
        is_unfragmented_si(self.mmtp, &self.header)
    }
}

// 1 パケット処理後のパイプライン進行結果
pub(super) enum PacketOutcome {
    Continue,
    Stop,
    Malformed(PipelineError),
}

impl PacketOutcome {
    // 継続フラグからパケット処理結果へ変換する
    pub(super) fn from_keep_going(keep_going: bool) -> Self {
        if keep_going {
            Self::Continue
        } else {
            Self::Stop
        }
    }
}

// 連続不正 HCIP および MMTP パケットの許容時間と到達状態を追跡する
pub(super) struct MalformedPacketTracker {
    timeout: Duration,
    streak_started_at: Option<Instant>,
    saw_valid_packet: bool,
    last_error: Option<PipelineError>,
}

impl MalformedPacketTracker {
    // 指定された許容タイムアウト時間で追跡器を初期化する
    pub(super) fn new(timeout: Duration) -> Self {
        Self {
            timeout,
            streak_started_at: None,
            saw_valid_packet: false,
            last_error: None,
        }
    }

    // 正常な HCIP および MMTP パケット受信を記録し連続不正計測をリセットする
    pub(super) fn record_valid(&mut self) {
        self.saw_valid_packet = true;
        self.streak_started_at = None;
        self.last_error = None;
    }

    // 不正パケットを記録し許容時間超過または即時タイムアウト時にエラーを返す
    pub(super) fn record_malformed(&mut self, err: PipelineError) -> Option<PipelineError> {
        if self.timeout.is_zero() {
            return Some(err);
        }
        let now = Instant::now();
        let start = *self.streak_started_at.get_or_insert(now);
        if now.duration_since(start) >= self.timeout {
            return Some(err);
        }
        self.last_error = Some(err);
        None
    }

    // 通常 EOF 到達時に有効パケットが一度も無く不正パケットのみだった場合エラーを返す
    pub(super) fn check_eof(self) -> Result<(), PipelineError> {
        if !self.saw_valid_packet {
            if let Some(err) = self.last_error {
                return Err(err);
            }
        }
        Ok(())
    }
}

// TLV 出力バッファと出力統計をまとめたライタ
pub(super) struct PacketWriter<W: Write> {
    out: BufWriter<W>,
    pub(super) tlv_packets_out: u64,
    pub(super) stopped_by_broken_pipe: bool,
}

impl<W: Write> PacketWriter<W> {
    // 出力ライタからパケットライタを生成する
    pub(super) fn new(writer: W) -> Self {
        Self {
            out: BufWriter::new(writer),
            tlv_packets_out: 0,
            stopped_by_broken_pipe: false,
        }
    }

    // BrokenPipe を正常停止として検出しつつ TLV パケットを書き出す
    pub(super) fn write_tlv_checked(
        &mut self,
        packet_type: TlvPacketType,
        payload: &[u8],
    ) -> Result<bool, PipelineError> {
        match write_tlv_packet(&mut self.out, packet_type, payload) {
            Ok(()) => {
                self.tlv_packets_out += 1;
                Ok(true)
            }
            Err(TlvError::Io(err)) if err.kind() == io::ErrorKind::BrokenPipe => {
                self.stopped_by_broken_pipe = true;
                Ok(false)
            }
            Err(err) => Err(PipelineError::Tlv(err)),
        }
    }

    // 元の HCIP ヘッダを保ちつつ SN を再採番して TLV 出力する
    pub(super) fn emit_rebuilt_hcip(
        &mut self,
        hcip: &HcipMmtpPacket<'_>,
        hcip_sn: &mut HcipSequenceRewriter,
        new_mmtp: &[u8],
    ) -> Result<bool, PipelineError> {
        let sn = hcip_sn.next_sn(hcip.hcip_info.context_id);
        let rebuilt = rebuild_hcip_payload(hcip.tlv_payload, &hcip.hcip_info, sn, new_mmtp)?;
        self.write_tlv_checked(TlvPacketType::Hcip, &rebuilt)
    }

    // MMTP パケット列をコンテキストのフロー形式に応じた HCIP 形式で TLV 出力する
    #[allow(clippy::too_many_arguments)]
    pub(super) fn emit_mmtp_packets_for_context(
        &mut self,
        cid: u16,
        first_full_header: bool,
        hcip_cache: &HcipContextCache,
        ipv4_id_by_cid: &mut HashMap<u16, u16>,
        hcip_sn: &mut HcipSequenceRewriter,
        mmtp_packets: &[Vec<u8>],
        mut emitted_counter: Option<&mut u64>,
    ) -> Result<bool, PipelineError> {
        let flow = hcip_cache.get_flow(cid);
        for (idx, pkt) in mmtp_packets.iter().enumerate() {
            let full = first_full_header && idx == 0;
            let ipv4_id = next_ipv4_id(ipv4_id_by_cid, cid);
            let mut hcip = build_hcip_payload_for_context(cid, full, flow, ipv4_id, pkt)?;
            let sn = hcip_sn.next_sn(cid);
            hcip[1] = (hcip[1] & 0xF0) | (sn & 0x0F);
            if !self.write_tlv_checked(TlvPacketType::Hcip, &hcip)? {
                return Ok(false);
            }
            if let Some(ref mut counter) = emitted_counter {
                **counter += 1;
            }
        }
        Ok(true)
    }

    // 書き換え済み SI メッセージを非分割維持またはコンテキスト別に再分割して出力する
    #[allow(clippy::too_many_arguments)]
    pub(super) fn emit_rewritten_si(
        &mut self,
        hcip: &HcipMmtpPacket<'_>,
        is_unfragmented: bool,
        rewritten_msg: &[u8],
        si_packetizer: &mut MmtpSignalingPacketizer,
        hcip_cache: &HcipContextCache,
        ipv4_id_by_cid: &mut HashMap<u16, u16>,
        hcip_sn: &mut HcipSequenceRewriter,
    ) -> Result<bool, PipelineError> {
        let single_mmtp_len = hcip.header.payload_offset + SI_HEADER_LEN + rewritten_msg.len();
        if is_unfragmented && hcip.hcip_info.mmtp_offset + single_mmtp_len <= MAX_TLV_PAYLOAD_LEN {
            let mut new_mmtp = Vec::with_capacity(single_mmtp_len);
            new_mmtp.extend_from_slice(&hcip.mmtp[..hcip.header.payload_offset + SI_HEADER_LEN]);
            new_mmtp.extend_from_slice(rewritten_msg);
            return self.emit_rebuilt_hcip(hcip, hcip_sn, &new_mmtp);
        }

        let cid = hcip.hcip_info.context_id;
        let packets = si_packetizer.packetize_signaling_for_context(
            cid,
            hcip.header.packet_id,
            hcip.header.timestamp,
            true,
            rewritten_msg,
        )?;
        self.emit_mmtp_packets_for_context(
            cid,
            false,
            hcip_cache,
            ipv4_id_by_cid,
            hcip_sn,
            &packets,
            None,
        )
    }

    // BrokenPipe を考慮して出力バッファをフラッシュする
    pub(super) fn flush(&mut self) -> Result<(), PipelineError> {
        if !self.stopped_by_broken_pipe {
            if let Err(err) = self.out.flush() {
                if err.kind() == io::ErrorKind::BrokenPipe {
                    self.stopped_by_broken_pipe = true;
                } else {
                    return Err(PipelineError::Io(err));
                }
            }
        }
        Ok(())
    }
}

// CID ごとに単調増加する IPv4 識別子を払い出す
pub(super) fn next_ipv4_id(ipv4_id_by_cid: &mut HashMap<u16, u16>, cid: u16) -> u16 {
    let entry = ipv4_id_by_cid.entry(cid).or_insert(0);
    let current = *entry;
    *entry = current.wrapping_add(1);
    current
}

// キャンセルフラグが立っているかどうかを返す
pub(super) fn is_cancelled(flag: &Option<Arc<AtomicBool>>) -> bool {
    flag.as_ref()
        .is_some_and(|cancel| cancel.load(Ordering::Acquire))
}

// SI ペイロードが単一パケット非分割かどうかを判定する
pub(super) fn is_unfragmented_si(mmtp: &[u8], hdr: &MmtpHeader) -> bool {
    mmtp.len() >= hdr.payload_offset + SI_HEADER_LEN && (mmtp[hdr.payload_offset] >> 6) == 0
}
