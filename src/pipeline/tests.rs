use super::*;
use std::collections::HashMap;
use std::error::Error;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::Duration;

use crate::cas::{
    build_part3_ecm_payload, build_part3_emm_payload, pack_emm_section_payloads, VcasState,
    EMM_MAX_SECTION_PAYLOAD,
};
use crate::crypto::{
    apply_aes_128_ctr_in_place, apply_ctr_in_place, build_implicit_iv, ScrambleCipher,
};
use crate::hcip::{
    build_compressed_hcip_payload, build_hcip_payload_for_context, parse_hcip, HcipFlowHeader,
    HcipSequenceRewriter, HCIP_TYPE_IPV4_ID, HCIP_TYPE_IPV4_PARTIAL, HCIP_TYPE_IPV6_UDP_PARTIAL,
};
use crate::keys_config::{
    resolve_keys_config_with_env, KeysConfigError, KeysOverrides, ResolvedKeysConfig,
};
use crate::mmtp::{
    parse_mmtp_header, parse_scramble_extension, upsert_scramble_extension,
    upsert_scramble_extension_with_subsystem, MmtpSignalingPacketizer, ScrambleControl,
    MMTP_PAYLOAD_TYPE_MPU, MPU_CLEAR_HEADER_LEN,
};
use crate::tables::test_fixtures::{
    build_test_mh_sdt_message, build_test_pa_mpt, build_test_pa_plt, default_test_channel,
};
use crate::tables::{
    build_ca_cat, build_m2_section_message, parse_m2_section_message, rewrite_pa_mpt_add_ca,
    SiReassembler, PID_CAT, PID_MH_EIT, PID_MH_SDT, PID_PLT, SCRAMBLER_SYSTEM_AES128,
    SCRAMBLER_SYSTEM_CAMELLIA128, TABLE_ID_ECM, TABLE_ID_EMM,
};
use crate::tlv::{encode_tlv_packet, TlvPacket, TlvPacketType, TlvStreamReader};
use crate::vcas_client::VcasClientError;
use crate::vcas_proto::VcasStatus;
use crate::vcas_server::VcasServerHandle;

// テスト用の合成 MH-EIT セクションメッセージを構築する
fn build_test_mh_eit_message(service_id: u16) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0x4010u16.to_be_bytes());
    body.extend_from_slice(&0x0004u16.to_be_bytes());
    body.push(0x00);
    body.push(0x8C);
    body.extend_from_slice(&0x0001u16.to_be_bytes());
    body.extend_from_slice(&[0xF0, 0x12, 0x12, 0x00, 0x00]);
    body.extend_from_slice(&[0x00, 0x30, 0x00]);
    body.extend_from_slice(&(4u16 << 13).to_be_bytes());
    build_m2_section_message(0x8C, service_id, 1, &body).unwrap()
}

// テスト用の合成 MPU MMTP パケットを生成する
fn make_mpu_mmtp_packet(pid: u16, timestamp: u32, seq: u32, payload_body: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(12 + MPU_CLEAR_HEADER_LEN + payload_body.len());
    pkt.push(0x01);
    pkt.push(MMTP_PAYLOAD_TYPE_MPU);
    pkt.extend_from_slice(&pid.to_be_bytes());
    pkt.extend_from_slice(&timestamp.to_be_bytes());
    pkt.extend_from_slice(&seq.to_be_bytes());
    let mpu_payload_len = (MPU_CLEAR_HEADER_LEN - 2 + payload_body.len()) as u16;
    pkt.extend_from_slice(&mpu_payload_len.to_be_bytes());
    pkt.extend_from_slice(&[0x28, 0x00, 0x00, 0x00, 0x00, 0x01]);
    pkt.extend_from_slice(payload_body);
    pkt
}

// 有効な IPv6/UDP 部分ヘッダを生成する
fn make_valid_ipv6_udp_partial(
    src: [u8; 16],
    dst: [u8; 16],
    src_port: u16,
    dst_port: u16,
) -> [u8; 42] {
    let mut hdr = [0u8; 42];
    hdr[0] = 0x60;
    hdr[4] = 0x11;
    hdr[6..22].copy_from_slice(&src);
    hdr[22..38].copy_from_slice(&dst);
    hdr[38..40].copy_from_slice(&src_port.to_be_bytes());
    hdr[40..42].copy_from_slice(&dst_port.to_be_bytes());
    hdr
}

// 有効な IPv4/UDP 部分ヘッダを生成する
fn make_valid_ipv4_udp_partial(
    src: [u8; 4],
    dst: [u8; 4],
    src_port: u16,
    dst_port: u16,
) -> [u8; 20] {
    let mut hdr = [0u8; 20];
    hdr[0] = 0x45;
    hdr[7] = 0x11;
    hdr[8..12].copy_from_slice(&src);
    hdr[12..16].copy_from_slice(&dst);
    hdr[16..18].copy_from_slice(&src_port.to_be_bytes());
    hdr[18..20].copy_from_slice(&dst_port.to_be_bytes());
    hdr
}

// IPv6/UDP 部分ヘッダ付き HCIP TLV ペイロードを生成する
fn wrap_full_hcip(cid: u16, sn: u8, mmtp: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(3 + 42 + mmtp.len());
    buf.push((cid >> 4) as u8);
    buf.push((((cid & 0x0F) as u8) << 4) | (sn & 0x0F));
    buf.push(HCIP_TYPE_IPV6_UDP_PARTIAL);
    let hdr = make_valid_ipv6_udp_partial([0x20; 16], [0xFF; 16], 10000, 12345);
    buf.extend_from_slice(&hdr);
    buf.extend_from_slice(mmtp);
    buf
}

// テスト用の既定鍵設定を解決する
fn default_test_keys() -> ResolvedKeysConfig {
    resolve_keys_config_with_env(&KeysOverrides::default(), |_| None).unwrap()
}

// PLT と MPT と MH-SDT と MH-EIT と MPU と非 HCIP を含む合成 TLV ストリームを生成する
fn build_synthetic_stream(mpu_count: usize, step_ticks: u32) -> (Vec<u8>, u16, u16, u16) {
    let ch = default_test_channel();

    let plt_msg = build_test_pa_plt(&ch, 1);
    let mpt_msg = build_test_pa_mpt(&ch, 1);
    let sdt_msg = build_test_mh_sdt_message(&ch, 1);
    let eit_msg = build_test_mh_eit_message(ch.service_id);

    let mut si_pkt = MmtpSignalingPacketizer::new();
    let mut sn_gen = HcipSequenceRewriter::new();
    let mut wire = Vec::new();
    let mut ts = 0x1000_0000u32;

    // 非 HCIP の NTP IPv6 と Null パケットを先頭へ配置する
    wire.extend_from_slice(
        &encode_tlv_packet(TlvPacketType::Ipv6, &[0x60, 0x00, 0xAA, 0xBB]).unwrap(),
    );
    wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Null, &[0xFF; 4]).unwrap());

    // PLT をフル HCIP ヘッダで配置する
    for pkt in si_pkt
        .packetize_signaling(PID_PLT, ts, true, &plt_msg)
        .unwrap()
    {
        let hcip = wrap_full_hcip(0, sn_gen.next_sn(0), &pkt);
        wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
    }

    // MPT を配置する
    for pkt in si_pkt
        .packetize_signaling(ch.mpt_pid, ts, true, &mpt_msg)
        .unwrap()
    {
        let hcip = build_compressed_hcip_payload(0, sn_gen.next_sn(0), &pkt).unwrap();
        wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
    }

    // MH-SDT と MH-EIT を配置する
    for pkt in si_pkt
        .packetize_signaling(PID_MH_SDT, ts, true, &sdt_msg)
        .unwrap()
    {
        let hcip = build_compressed_hcip_payload(0, sn_gen.next_sn(0), &pkt).unwrap();
        wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
    }
    for pkt in si_pkt
        .packetize_signaling(PID_MH_EIT, ts, true, &eit_msg)
        .unwrap()
    {
        let hcip = build_compressed_hcip_payload(0, sn_gen.next_sn(0), &pkt).unwrap();
        wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
    }

    // 映像と音声の MPU パケット列を配置する
    for i in 0..mpu_count {
        ts = ts.wrapping_add(step_ticks);
        let v_body: Vec<u8> = (0..32).map(|b| ((i * 7 + b) & 0xFF) as u8).collect();
        let v_pkt = make_mpu_mmtp_packet(ch.video_pid, ts, i as u32, &v_body);
        let v_hcip = build_compressed_hcip_payload(0, sn_gen.next_sn(0), &v_pkt).unwrap();
        wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &v_hcip).unwrap());

        let a_body: Vec<u8> = (0..24)
            .map(|b| ((i * 13 + b + 0x80) & 0xFF) as u8)
            .collect();
        let a_pkt = make_mpu_mmtp_packet(ch.audio_pid, ts, i as u32, &a_body);
        let a_hcip = build_compressed_hcip_payload(0, sn_gen.next_sn(0), &a_pkt).unwrap();
        wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &a_hcip).unwrap());
    }

    // 末尾に未知種別 TLV パケットを配置する
    wire.extend_from_slice(
        &encode_tlv_packet(TlvPacketType::Unknown(0x55), &[0x12, 0x34]).unwrap(),
    );

    (wire, ch.mpt_pid, ch.video_pid, ch.audio_pid)
}

// TLV ストリーム全体を読み出してパケット一覧を返す
fn read_all_tlv_packets(bytes: &[u8]) -> Vec<TlvPacket> {
    let mut reader = TlvStreamReader::new(bytes);
    let mut out = Vec::new();
    while let Some(pkt) = reader.next_packet().unwrap() {
        out.push(pkt);
    }
    out
}

// TLV パケット列の HCIP SN が CID ごとに 0 から 15 で連続していることを検証する
fn assert_contiguous_hcip_sn(packets: &[TlvPacket]) {
    let mut expected_by_cid: HashMap<u16, u8> = HashMap::new();
    for pkt in packets {
        if pkt.packet_type == TlvPacketType::Hcip {
            let info = parse_hcip(&pkt.payload).unwrap();
            let expected = expected_by_cid.entry(info.context_id).or_insert(0);
            assert_eq!(info.sequence_number, *expected);
            *expected = (*expected + 1) & 0x0F;
        }
    }
}

// 指定バイト数書き込み後に BrokenPipe を返すテスト用ライタ
struct BrokenPipeWriter {
    limit: usize,
    written: usize,
}

impl BrokenPipeWriter {
    fn new(limit: usize) -> Self {
        Self { limit, written: 0 }
    }
}

impl Write for BrokenPipeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.written >= self.limit {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"));
        }
        let take = (self.limit - self.written).min(buf.len());
        self.written += take;
        Ok(take)
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.written >= self.limit {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"));
        }
        Ok(())
    }
}

// チャンクごとに待機を挟んで読み出すテスト用リーダ
struct DelayedChunkReader {
    chunks: Vec<(Duration, Vec<u8>)>,
    index: usize,
    offset: usize,
    slept_for_current: bool,
}

impl DelayedChunkReader {
    fn new(chunks: Vec<(Duration, Vec<u8>)>) -> Self {
        Self {
            chunks,
            index: 0,
            offset: 0,
            slept_for_current: false,
        }
    }
}

impl Read for DelayedChunkReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.index < self.chunks.len() {
            let (delay, ref data) = self.chunks[self.index];
            if !self.slept_for_current {
                if !delay.is_zero() {
                    thread::sleep(delay);
                }
                self.slept_for_current = true;
            }
            if self.offset < data.len() {
                let take = (data.len() - self.offset).min(buf.len());
                buf[..take].copy_from_slice(&data[self.offset..self.offset + take]);
                self.offset += take;
                if self.offset >= data.len() {
                    self.index += 1;
                    self.offset = 0;
                    self.slept_for_current = false;
                }
                return Ok(take);
            }
            self.index += 1;
            self.offset = 0;
            self.slept_for_current = false;
        }
        Ok(0)
    }
}

#[test]
fn roundtrip_default_mode_with_key_rotation_and_explicit_iv() {
    for explicit_iv in [false, true] {
        let mut keys = default_test_keys();
        keys.key_interval_secs = 0.2;
        keys.work_key_interval_secs = 0.4;

        let mut state = VcasState::new(
            keys.ca_system_id,
            keys.cas_module_id,
            keys.broadcaster_id,
            keys.master_key.clone(),
        );
        state.register_service(default_test_channel().service_id, keys.broadcaster_id, true);
        let vcas_state = Arc::new(RwLock::new(state));
        let server_cancel = Arc::new(AtomicBool::new(false));
        let server = VcasServerHandle::spawn(
            "127.0.0.1:0",
            Arc::clone(&vcas_state),
            Arc::clone(&server_cancel),
        )
        .unwrap();

        // 1 ステップ 50ms 相当で 14 ステップ合計 700ms 進め Ks と Kw の両方を更新する
        let step_ticks = (50u32 << 16) / 1000;
        let (input_stream, _mpt_pid, video_pid, _audio_pid) =
            build_synthetic_stream(14, step_ticks);

        let mut enc_cfg = EncoderConfig::from_keys(keys.clone());
        enc_cfg.explicit_iv = explicit_iv;
        enc_cfg.ecm_interval_ms = 100;
        enc_cfg.cat_interval_ms = 250;
        enc_cfg.emm_interval_ms = 300;

        let mut encoder = EncoderPipeline::new(enc_cfg, Some(Arc::clone(&vcas_state))).unwrap();
        let mut encoded = Vec::new();
        let enc_stats = encoder.run(input_stream.as_slice(), &mut encoded).unwrap();

        assert!(enc_stats.mpu_packets_encrypted == 28);
        assert_eq!(enc_stats.mpu_packets_passthrough, 0);
        assert!(enc_stats.cat_packets_emitted >= 2);
        assert!(enc_stats.emm_packets_emitted >= 2);
        assert!(enc_stats.ecm_packets_emitted >= 4);
        assert_eq!(enc_stats.mpt_rewritten, 1);
        assert!(enc_stats.key_rotations >= 2);
        assert!(enc_stats.work_key_rotations >= 1);
        assert!(!enc_stats.stopped_by_broken_pipe);
        assert!(!enc_stats.stopped_by_cancel);

        let encoded_packets = read_all_tlv_packets(&encoded);
        assert_contiguous_hcip_sn(&encoded_packets);

        // エンコード済み MPU が平文と異なり拡張ヘッダ 0x0001 を持つことを確認する
        let mut encoded_video_lens = Vec::new();
        for pkt in &encoded_packets {
            if pkt.packet_type == TlvPacketType::Hcip {
                let hcip = parse_hcip(&pkt.payload).unwrap();
                let mmtp = &pkt.payload[hcip.mmtp_offset..];
                let hdr = parse_mmtp_header(mmtp).unwrap();
                if hdr.payload_type == MMTP_PAYLOAD_TYPE_MPU && hdr.packet_id == video_pid {
                    let ext = parse_scramble_extension(mmtp, &hdr).unwrap().unwrap();
                    assert!(matches!(
                        ext.control,
                        ScrambleControl::Even | ScrambleControl::Odd
                    ));
                    assert_eq!(ext.explicit_iv.is_some(), explicit_iv);
                    encoded_video_lens.push(mmtp.len());
                }
            }
        }
        assert_eq!(encoded_video_lens.len(), 14);

        // 既定モードのデコーダで TCP RPC 経由復号を実行する
        let dec_cfg = DecoderConfig::new(server.local_addr().to_string());
        let mut decoder = DecoderPipeline::new(dec_cfg);
        let mut decoded = Vec::new();
        let dec_stats = decoder.run(encoded.as_slice(), &mut decoded).unwrap();

        assert_eq!(dec_stats.mpu_packets_decrypted, 28);
        assert_eq!(dec_stats.mpu_packets_clear, 0);
        assert_eq!(dec_stats.mpu_dropped_missing_key, 0);
        assert!(dec_stats.emm_rpc_sent >= 2);
        assert!(dec_stats.ecm_rpc_sent >= 2);
        assert!(dec_stats.ecm_cache_hits >= 1);
        assert_eq!(dec_stats.vcas_rpc_errors, 0);
        assert_eq!(dec_stats.ca_packets_stripped, 0);

        let orig_packets = read_all_tlv_packets(&input_stream);
        let decoded_packets = read_all_tlv_packets(&decoded);
        assert_contiguous_hcip_sn(&decoded_packets);

        // 復号済み MPU が長さ不変かつ制御ビット 00 かつ平文完全一致であることを検証する
        let orig_mpu_payloads: Vec<(u16, Vec<u8>)> = orig_packets
            .iter()
            .filter_map(|p| {
                if p.packet_type != TlvPacketType::Hcip {
                    return None;
                }
                let h = parse_hcip(&p.payload).unwrap();
                let m = &p.payload[h.mmtp_offset..];
                let hdr = parse_mmtp_header(m).unwrap();
                (hdr.payload_type == MMTP_PAYLOAD_TYPE_MPU)
                    .then(|| (hdr.packet_id, m[hdr.payload_offset..].to_vec()))
            })
            .collect();

        let mut dec_mpu_payloads = Vec::new();
        let mut dec_video_lens = Vec::new();
        for p in &decoded_packets {
            if p.packet_type != TlvPacketType::Hcip {
                continue;
            }
            let h = parse_hcip(&p.payload).unwrap();
            let m = &p.payload[h.mmtp_offset..];
            let hdr = parse_mmtp_header(m).unwrap();
            if hdr.payload_type == MMTP_PAYLOAD_TYPE_MPU {
                let ext = parse_scramble_extension(m, &hdr).unwrap().unwrap();
                assert_eq!(ext.control, ScrambleControl::Clear);
                if hdr.packet_id == video_pid {
                    dec_video_lens.push(m.len());
                }
                dec_mpu_payloads.push((hdr.packet_id, m[hdr.payload_offset..].to_vec()));
            }
        }
        assert_eq!(dec_video_lens, encoded_video_lens);
        assert_eq!(dec_mpu_payloads, orig_mpu_payloads);

        server.stop_and_join();
    }
}

#[test]
fn roundtrip_strip_ca_restores_original_stream_and_handles_selective_pid() {
    let keys = default_test_keys();
    let mut state = VcasState::new(
        keys.ca_system_id,
        keys.cas_module_id,
        keys.broadcaster_id,
        keys.master_key.clone(),
    );
    state.register_service(default_test_channel().service_id, keys.broadcaster_id, true);
    let vcas_state = Arc::new(RwLock::new(state));
    let server_cancel = Arc::new(AtomicBool::new(false));
    let server = VcasServerHandle::spawn(
        "127.0.0.1:0",
        Arc::clone(&vcas_state),
        Arc::clone(&server_cancel),
    )
    .unwrap();

    let (input_stream, _mpt_pid, video_pid, _audio_pid) = build_synthetic_stream(6, 4096);

    let mut enc_cfg = EncoderConfig::from_keys(keys);
    enc_cfg.target_pids = Some(vec![video_pid]);
    enc_cfg.set_free_ca_mode = true;

    let mut encoder = EncoderPipeline::new(enc_cfg, Some(Arc::clone(&vcas_state))).unwrap();
    let mut encoded = Vec::new();
    let enc_stats = encoder.run(input_stream.as_slice(), &mut encoded).unwrap();

    assert_eq!(enc_stats.mpu_packets_encrypted, 6);
    assert_eq!(enc_stats.mpu_packets_passthrough, 6);
    assert_eq!(enc_stats.mpt_rewritten, 1);
    assert_eq!(enc_stats.sdt_eit_rewritten, 2);

    let mut dec_cfg = DecoderConfig::new(server.local_addr().to_string());
    dec_cfg.strip_ca = true;
    let mut decoder = DecoderPipeline::new(dec_cfg);
    let mut decoded = Vec::new();
    let dec_stats = decoder.run(encoded.as_slice(), &mut decoded).unwrap();

    assert_eq!(dec_stats.mpu_packets_decrypted, 6);
    assert_eq!(dec_stats.mpu_packets_clear, 6);
    assert_eq!(dec_stats.mpu_dropped_missing_key, 0);
    assert!(dec_stats.ca_packets_stripped >= 3);
    assert_eq!(dec_stats.vcas_rpc_errors, 0);

    // strip-ca 後は CA 要素が除去され MPU と非 HCIP が完全一致する
    let orig_pkts = read_all_tlv_packets(&input_stream);
    let dec_pkts = read_all_tlv_packets(&decoded);
    assert_contiguous_hcip_sn(&dec_pkts);
    let orig_mpus: Vec<(u16, Vec<u8>)> = orig_pkts
        .iter()
        .filter_map(|p| {
            if p.packet_type != TlvPacketType::Hcip {
                return None;
            }
            let h = parse_hcip(&p.payload).unwrap();
            let m = &p.payload[h.mmtp_offset..];
            let hdr = parse_mmtp_header(m).unwrap();
            (hdr.payload_type == MMTP_PAYLOAD_TYPE_MPU)
                .then(|| (hdr.packet_id, m[hdr.payload_offset..].to_vec()))
        })
        .collect();
    let dec_mpus: Vec<(u16, Vec<u8>)> = dec_pkts
        .iter()
        .filter_map(|p| {
            if p.packet_type != TlvPacketType::Hcip {
                return None;
            }
            let h = parse_hcip(&p.payload).unwrap();
            let m = &p.payload[h.mmtp_offset..];
            let hdr = parse_mmtp_header(m).unwrap();
            assert!(!hdr.extension_flag);
            assert!(parse_scramble_extension(m, &hdr).unwrap().is_none());
            (hdr.payload_type == MMTP_PAYLOAD_TYPE_MPU)
                .then(|| (hdr.packet_id, m[hdr.payload_offset..].to_vec()))
        })
        .collect();
    assert_eq!(dec_mpus, orig_mpus);

    // MH-SDT と MH-EIT の free_CA_mode が 0 に復元され 0x8041 が除去されていることを確認する
    let mut dec_reasm = SiReassembler::new();
    for p in &dec_pkts {
        if p.packet_type != TlvPacketType::Hcip {
            continue;
        }
        let h = parse_hcip(&p.payload).unwrap();
        let m = &p.payload[h.mmtp_offset..];
        let hdr = parse_mmtp_header(m).unwrap();
        if hdr.packet_id == PID_MH_SDT {
            for msg in
                dec_reasm.push_for_context(h.context_id, PID_MH_SDT, &m[hdr.payload_offset..])
            {
                let sec = parse_m2_section_message(&msg).unwrap();
                assert_eq!(sec.body[6] & 0x10, 0x00);
                assert!(!sec.body.windows(2).any(|w| w == [0x80, 0x41]));
            }
        } else if hdr.packet_id == PID_MH_EIT {
            for msg in
                dec_reasm.push_for_context(h.context_id, PID_MH_EIT, &m[hdr.payload_offset..])
            {
                let sec = parse_m2_section_message(&msg).unwrap();
                assert_eq!(sec.body[16] & 0x10, 0x00);
            }
        } else if hdr.packet_id == _mpt_pid {
            for msg in dec_reasm.push_for_context(h.context_id, _mpt_pid, &m[hdr.payload_offset..])
            {
                let parsed = crate::tables::parse_pa_mpt(&msg).unwrap();
                assert!(parsed.ca_descriptors.is_empty());
                assert!(parsed.mpt_scrambling_desc.is_none());
                assert!(parsed.mpt_mac_desc.is_none());
            }
        }
    }

    server.stop_and_join();
}

#[test]
fn fragmented_mh_sdt_rewrite_and_strip_ca_roundtrip() {
    let keys = default_test_keys();
    let mut state = VcasState::new(
        keys.ca_system_id,
        keys.cas_module_id,
        keys.broadcaster_id,
        keys.master_key.clone(),
    );
    state.register_service(default_test_channel().service_id, keys.broadcaster_id, true);
    let vcas_state = Arc::new(RwLock::new(state));
    let server_cancel = Arc::new(AtomicBool::new(false));
    let server = VcasServerHandle::spawn(
        "127.0.0.1:0",
        Arc::clone(&vcas_state),
        Arc::clone(&server_cancel),
    )
    .unwrap();

    let ch = default_test_channel();
    let plt_msg = build_test_pa_plt(&ch, 1);
    let mpt_msg = build_test_pa_mpt(&ch, 1);
    let sdt_msg = build_test_mh_sdt_message(&ch, 2);

    let mut sn_gen = HcipSequenceRewriter::new();
    let mut input = Vec::new();
    let mut si_pkt = MmtpSignalingPacketizer::new();
    for (pid, msg) in [(PID_PLT, &plt_msg), (ch.mpt_pid, &mpt_msg)] {
        for pkt in si_pkt
            .packetize_signaling(pid, 0x2000_0000, true, msg)
            .unwrap()
        {
            let hcip = build_compressed_hcip_payload(0, sn_gen.next_sn(0), &pkt).unwrap();
            input.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
        }
    }
    let mut frag_pkt = MmtpSignalingPacketizer::with_max_payload_len(12);
    let frags = frag_pkt
        .packetize_signaling(PID_MH_SDT, 0x2000_0000, true, &sdt_msg)
        .unwrap();
    assert!(frags.len() >= 3);
    for frag in &frags {
        let hcip = build_compressed_hcip_payload(0, sn_gen.next_sn(0), frag).unwrap();
        input.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
    }

    let mut enc_cfg = EncoderConfig::from_keys(keys);
    enc_cfg.set_free_ca_mode = true;
    let mut encoder = EncoderPipeline::new(enc_cfg, Some(Arc::clone(&vcas_state))).unwrap();
    let mut encoded = Vec::new();
    let enc_stats = encoder.run(input.as_slice(), &mut encoded).unwrap();
    assert_eq!(enc_stats.sdt_eit_rewritten, 1);

    // エンコード出力の MH-SDT で free_CA_mode=1 と 0x8041 付与を確認する
    let mut reasm = SiReassembler::new();
    let mut enc_sdt = None;
    for p in read_all_tlv_packets(&encoded) {
        if p.packet_type == TlvPacketType::Hcip {
            let h = parse_hcip(&p.payload).unwrap();
            let m = &p.payload[h.mmtp_offset..];
            let hdr = parse_mmtp_header(m).unwrap();
            if hdr.packet_id == PID_MH_SDT {
                if let Some(msg) = reasm.push_si_payload(PID_MH_SDT, &m[hdr.payload_offset..]) {
                    enc_sdt = Some(msg);
                }
            }
        }
    }
    let enc_sdt = enc_sdt.unwrap();
    let enc_sec = parse_m2_section_message(&enc_sdt).unwrap();
    assert_eq!(enc_sec.body[6] & 0x10, 0x10);
    assert!(enc_sec.body.windows(2).any(|w| w == [0x80, 0x41]));

    let mut dec_cfg = DecoderConfig::new(server.local_addr().to_string());
    dec_cfg.strip_ca = true;
    let mut decoder = DecoderPipeline::new(dec_cfg);
    let mut decoded = Vec::new();
    let _ = decoder.run(encoded.as_slice(), &mut decoded).unwrap();

    let mut dec_reasm = SiReassembler::new();
    let mut dec_sdt = None;
    for p in read_all_tlv_packets(&decoded) {
        if p.packet_type == TlvPacketType::Hcip {
            let h = parse_hcip(&p.payload).unwrap();
            let m = &p.payload[h.mmtp_offset..];
            let hdr = parse_mmtp_header(m).unwrap();
            if hdr.packet_id == PID_MH_SDT {
                if let Some(msg) = dec_reasm.push_si_payload(PID_MH_SDT, &m[hdr.payload_offset..]) {
                    dec_sdt = Some(msg);
                }
            }
        }
    }
    let dec_sdt = dec_sdt.unwrap();
    let dec_sec = parse_m2_section_message(&dec_sdt).unwrap();
    assert_eq!(dec_sec.body[6] & 0x10, 0x00);
    assert!(!dec_sec.body.windows(2).any(|w| w == [0x80, 0x41]));

    server.stop_and_join();
}

#[test]
fn drops_encrypted_mpu_when_key_is_missing_and_retries_ecm_on_error() {
    let keys = default_test_keys();
    // 異なるマスタ鍵を持つ vCAS サーバを立て EMM 認証失敗と ECM ワーク鍵未登録を再現する
    let wrong_km = crate::crypto::SecretKey128::new([0xEE; 16]);
    let mut wrong = VcasState::new(
        keys.ca_system_id,
        keys.cas_module_id,
        keys.broadcaster_id,
        wrong_km,
    );
    wrong.register_service(default_test_channel().service_id, keys.broadcaster_id, true);
    let wrong_state = Arc::new(RwLock::new(wrong));
    let server_cancel = Arc::new(AtomicBool::new(false));
    let server = VcasServerHandle::spawn(
        "127.0.0.1:0",
        Arc::clone(&wrong_state),
        Arc::clone(&server_cancel),
    )
    .unwrap();

    let (input_stream, _mpt_pid, video_pid, _audio_pid) = build_synthetic_stream(4, 20_000);
    let mut enc_cfg = EncoderConfig::from_keys(keys);
    enc_cfg.target_pids = Some(vec![video_pid]);
    enc_cfg.ecm_interval_ms = 200;

    let mut encoder = EncoderPipeline::new(enc_cfg, None).unwrap();
    let mut encoded = Vec::new();
    let _ = encoder.run(input_stream.as_slice(), &mut encoded).unwrap();

    let dec_cfg = DecoderConfig::new(server.local_addr().to_string());
    let mut decoder = DecoderPipeline::new(dec_cfg);
    let mut decoded = Vec::new();
    let dec_stats = decoder.run(encoded.as_slice(), &mut decoded).unwrap();

    assert_eq!(dec_stats.mpu_packets_decrypted, 0);
    assert_eq!(dec_stats.mpu_dropped_missing_key, 4);
    assert_eq!(dec_stats.mpu_packets_clear, 4);
    assert!(dec_stats.vcas_rpc_errors >= 2);
    assert_eq!(dec_stats.ecm_cache_hits, 0);

    let decoded_packets = read_all_tlv_packets(&decoded);
    assert_contiguous_hcip_sn(&decoded_packets);

    server.stop_and_join();
}

#[test]
fn detects_pid_conflicts_and_invalid_key_pids() {
    // ECM と EMM の重複 PID は Keys エラーになる
    let mut dup_keys = default_test_keys();
    dup_keys.ecm_pid = 0x0120;
    dup_keys.emm_pid = 0x0120;
    assert!(matches!(
        EncoderPipeline::new(EncoderConfig::from_keys(dup_keys), None),
        Err(PipelineError::Keys(KeysConfigError::DuplicateEcmEmmPid(
            0x0120
        )))
    ));

    // 予約帯域 PID は Keys エラーになる
    let mut reserved_keys = default_test_keys();
    reserved_keys.ecm_pid = PID_PLT;
    assert!(matches!(
        EncoderPipeline::new(EncoderConfig::from_keys(reserved_keys), None),
        Err(PipelineError::Keys(KeysConfigError::ReservedPid(PID_PLT)))
    ));

    // target_pids との衝突は new 時に PidConflict になる
    let keys = default_test_keys();
    let mut target_conflict = EncoderConfig::from_keys(keys.clone());
    target_conflict.target_pids = Some(vec![keys.ecm_pid]);
    assert!(matches!(
        EncoderPipeline::new(target_conflict, None),
        Err(PipelineError::PidConflict(_))
    ));

    // ストリーム内 MPT のアセット PID との衝突は run 時に PidConflict になる
    let (input_stream, mpt_pid, video_pid, _audio_pid) = build_synthetic_stream(2, 4096);
    let mut asset_conflict_keys = default_test_keys();
    asset_conflict_keys.ecm_pid = video_pid;
    let mut enc_asset =
        EncoderPipeline::new(EncoderConfig::from_keys(asset_conflict_keys), None).unwrap();
    let mut out = Vec::new();
    assert!(matches!(
        enc_asset.run(input_stream.as_slice(), &mut out),
        Err(PipelineError::PidConflict(_))
    ));

    // 予約帯域の MPT PID は Keys エラーになる
    let mut mpt_conflict_keys = default_test_keys();
    mpt_conflict_keys.emm_pid = mpt_pid;
    assert!(matches!(
        EncoderPipeline::new(EncoderConfig::from_keys(mpt_conflict_keys), None),
        Err(PipelineError::Keys(KeysConfigError::ReservedPid(pid))) if pid == mpt_pid
    ));
}

#[test]
fn stops_gracefully_on_broken_pipe_and_cancel_and_counts_resync() {
    let keys = default_test_keys();
    let mut state = VcasState::new(
        keys.ca_system_id,
        keys.cas_module_id,
        keys.broadcaster_id,
        keys.master_key.clone(),
    );
    state.register_service(default_test_channel().service_id, keys.broadcaster_id, true);
    let vcas_state = Arc::new(RwLock::new(state));
    let server_cancel = Arc::new(AtomicBool::new(false));
    let server = VcasServerHandle::spawn(
        "127.0.0.1:0",
        Arc::clone(&vcas_state),
        Arc::clone(&server_cancel),
    )
    .unwrap();

    let (base_stream, _, _, _) = build_synthetic_stream(120, 4096);
    let mut stream_with_garbage = vec![0x00, 0x11, 0x22, 0x33, 0x44];
    stream_with_garbage.extend_from_slice(&base_stream);

    // エンコーダの BrokenPipe 正常終了と resync バイト計測を確認する
    let mut encoder_bp = EncoderPipeline::new(
        EncoderConfig::from_keys(keys.clone()),
        Some(Arc::clone(&vcas_state)),
    )
    .unwrap();
    let bp_writer = BrokenPipeWriter::new(64);
    let enc_bp_stats = encoder_bp
        .run(stream_with_garbage.as_slice(), bp_writer)
        .unwrap();
    assert!(enc_bp_stats.stopped_by_broken_pipe);
    assert!(!enc_bp_stats.stopped_by_cancel);
    assert_eq!(enc_bp_stats.resync_bytes_skipped, 5);
    assert!(enc_bp_stats.tlv_packets_in < 240);

    // 正常エンコード出力でデコーダの BrokenPipe 正常終了を確認する
    let mut encoder_ok = EncoderPipeline::new(
        EncoderConfig::from_keys(keys.clone()),
        Some(Arc::clone(&vcas_state)),
    )
    .unwrap();
    let mut encoded = Vec::new();
    encoder_ok
        .run(base_stream.as_slice(), &mut encoded)
        .unwrap();

    let dec_cfg_bp = DecoderConfig::new(server.local_addr().to_string());
    let mut decoder_bp = DecoderPipeline::new(dec_cfg_bp);
    let dec_bp_stats = decoder_bp
        .run(encoded.as_slice(), BrokenPipeWriter::new(64))
        .unwrap();
    assert!(dec_bp_stats.stopped_by_broken_pipe);
    assert!(!dec_bp_stats.stopped_by_cancel);

    // キャンセルフラグによる即時停止を確認する
    let cancel_now = Arc::new(AtomicBool::new(true));
    let mut enc_cancel_cfg = EncoderConfig::from_keys(keys);
    enc_cancel_cfg.cancel_flag = Some(Arc::clone(&cancel_now));
    let mut encoder_cancel = EncoderPipeline::new(enc_cancel_cfg, None).unwrap();
    let mut dummy_out = Vec::new();
    let enc_cancel_stats = encoder_cancel
        .run(base_stream.as_slice(), &mut dummy_out)
        .unwrap();
    assert!(enc_cancel_stats.stopped_by_cancel);
    assert_eq!(enc_cancel_stats.tlv_packets_in, 0);

    let mut dec_cancel_cfg = DecoderConfig::new(server.local_addr().to_string());
    dec_cancel_cfg.cancel_flag = Some(cancel_now);
    let mut decoder_cancel = DecoderPipeline::new(dec_cancel_cfg);
    let dec_cancel_stats = decoder_cancel
        .run(encoded.as_slice(), &mut dummy_out)
        .unwrap();
    assert!(dec_cancel_stats.stopped_by_cancel);
    assert_eq!(dec_cancel_stats.tlv_packets_in, 0);

    server.stop_and_join();
}

#[test]
fn no_rewrite_tables_does_not_duplicate_fragmented_unparsable_mpt() {
    let ch = default_test_channel();
    let plt_msg = build_test_pa_plt(&ch, 1);
    let garbage: Vec<u8> = (0u8..40).collect();

    let mut sn_gen = HcipSequenceRewriter::new();
    let mut input = Vec::new();
    let mut plt_packetizer = MmtpSignalingPacketizer::new();
    for pkt in plt_packetizer
        .packetize_signaling(PID_PLT, 0x1000_0000, true, &plt_msg)
        .unwrap()
    {
        let hcip = build_compressed_hcip_payload(0, sn_gen.next_sn(0), &pkt).unwrap();
        input.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
    }
    let mut mpt_packetizer = MmtpSignalingPacketizer::with_max_payload_len(12);
    let frags = mpt_packetizer
        .packetize_signaling(ch.mpt_pid, 0x1000_0000, true, &garbage)
        .unwrap();
    assert!(frags.len() >= 3);
    for pkt in &frags {
        let hcip = build_compressed_hcip_payload(0, sn_gen.next_sn(0), pkt).unwrap();
        input.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
    }

    let mut enc_cfg = EncoderConfig::from_keys(default_test_keys());
    enc_cfg.no_rewrite_tables = true;
    let mut encoder = EncoderPipeline::new(enc_cfg, None).unwrap();
    let mut encoded = Vec::new();
    encoder.run(input.as_slice(), &mut encoded).unwrap();

    let mut mpt_packets = 0usize;
    for p in read_all_tlv_packets(&encoded) {
        let h = parse_hcip(&p.payload).unwrap();
        let hdr = parse_mmtp_header(&p.payload[h.mmtp_offset..]).unwrap();
        if hdr.packet_id == ch.mpt_pid {
            mpt_packets += 1;
        }
    }
    assert_eq!(mpt_packets, frags.len());
}

// 任意の section_number と last_section_number で M2 セクションメッセージを構築する
fn build_m2_section_with_num(
    table_id: u8,
    table_id_ext: u16,
    version_number: u8,
    section_number: u8,
    last_section_number: u8,
    body: &[u8],
) -> Vec<u8> {
    let mut msg = build_m2_section_message(table_id, table_id_ext, version_number, body).unwrap();
    let sec = &mut msg[5..];
    sec[6] = section_number;
    sec[7] = last_section_number;
    let body_end = sec.len() - 4;
    let crc = crate::crc32::crc32_mpeg2(&sec[..body_end]);
    sec[body_end..].copy_from_slice(&crc.to_be_bytes());
    msg
}

// 指定 Ks で暗号化したテスト用 MPU MMTP パケットを生成する
fn make_encrypted_mpu_mmtp(
    pid: u16,
    ts: u32,
    seq: u32,
    control: ScrambleControl,
    ks: &crate::crypto::SecretKey128,
    payload_body: &[u8],
) -> Vec<u8> {
    let clear = make_mpu_mmtp_packet(pid, ts, seq, payload_body);
    let hdr = parse_mmtp_header(&clear).unwrap();
    let (mut enc, off) = upsert_scramble_extension(&clear, &hdr, control, None).unwrap();
    let iv = build_implicit_iv(pid, seq);
    apply_aes_128_ctr_in_place(ks, &iv, &mut enc[off + MPU_CLEAR_HEADER_LEN..]);
    enc
}

#[test]
fn ecm_failure_clears_stale_keys_and_recovers_after_vcas_restart() {
    let keys = default_test_keys();
    let ch = default_test_channel();

    let plt_msg = build_test_pa_plt(&ch, 1);
    let mpt_orig = build_test_pa_mpt(&ch, 1);
    let mpt_ca = rewrite_pa_mpt_add_ca(
        &mpt_orig,
        keys.ca_system_id,
        keys.ecm_pid,
        &[],
        SCRAMBLER_SYSTEM_AES128,
        false,
    )
    .unwrap();
    let cat_msg =
        build_ca_cat(0, keys.ca_system_id, keys.emm_pid, SCRAMBLER_SYSTEM_AES128).unwrap();

    let kw1 = crate::crypto::SecretKey128::new([0x31; 16]);
    let ks1_odd = crate::crypto::SecretKey128::new([0x41; 16]);
    let ks1_even = crate::crypto::SecretKey128::new([0x42; 16]);
    let ks2_odd = crate::crypto::SecretKey128::new([0x51; 16]);
    let ks2_even = crate::crypto::SecretKey128::new([0x52; 16]);

    let emm_v0 = build_m2_section_message(
        TABLE_ID_EMM,
        keys.ca_system_id,
        0,
        &build_part3_emm_payload(
            keys.cas_module_id,
            keys.broadcaster_id,
            &keys.master_key,
            1,
            0,
            0,
            &kw1,
        ),
    )
    .unwrap();
    let ecm_v0 = build_m2_section_message(
        TABLE_ID_ECM,
        ch.service_id,
        0,
        &build_part3_ecm_payload(
            keys.broadcaster_id,
            1,
            &kw1,
            &ks1_odd,
            &ks1_even,
            0,
            ch.service_id,
        ),
    )
    .unwrap();
    let ecm_v1 = build_m2_section_message(
        TABLE_ID_ECM,
        ch.service_id,
        1,
        &build_part3_ecm_payload(
            keys.broadcaster_id,
            1,
            &kw1,
            &ks2_odd,
            &ks2_even,
            1,
            ch.service_id,
        ),
    )
    .unwrap();

    let mut state_init1 = VcasState::new(
        keys.ca_system_id,
        keys.cas_module_id,
        keys.broadcaster_id,
        keys.master_key.clone(),
    );
    state_init1.register_service(ch.service_id, keys.broadcaster_id, true);
    let state1 = Arc::new(RwLock::new(state_init1));
    let server1 =
        VcasServerHandle::spawn("127.0.0.1:0", state1, Arc::new(AtomicBool::new(false))).unwrap();
    let addr = server1.local_addr().to_string();

    let mut decoder = DecoderPipeline::new(DecoderConfig::new(addr.clone()));
    let mut si_pkt = MmtpSignalingPacketizer::new();
    let mut sn = HcipSequenceRewriter::new();

    // 第 1 区間で EMM と ECM を受信し ks1 で復号できることを確認する
    let plain1 = [0xAA; 24];
    let mut stage1 = Vec::new();
    for (pid, msg) in [
        (PID_CAT, &cat_msg),
        (PID_PLT, &plt_msg),
        (ch.mpt_pid, &mpt_ca),
        (keys.emm_pid, &emm_v0),
        (keys.ecm_pid, &ecm_v0),
    ] {
        for pkt in si_pkt
            .packetize_signaling(pid, 0x1000_0000, true, msg)
            .unwrap()
        {
            let hcip = build_compressed_hcip_payload(0, sn.next_sn(0), &pkt).unwrap();
            stage1.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
        }
    }
    let mpu1 = make_encrypted_mpu_mmtp(
        ch.video_pid,
        0x1000_1000,
        1,
        ScrambleControl::Even,
        &ks1_even,
        &plain1,
    );
    let hcip_m1 = build_compressed_hcip_payload(0, sn.next_sn(0), &mpu1).unwrap();
    stage1.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip_m1).unwrap());

    let mut out1 = Vec::new();
    let stats1 = decoder.run(stage1.as_slice(), &mut out1).unwrap();
    assert_eq!(stats1.mpu_packets_decrypted, 1);
    assert_eq!(stats1.mpu_dropped_missing_key, 0);
    assert_eq!(stats1.emm_rpc_sent, 1);
    assert_eq!(stats1.ecm_rpc_sent, 1);

    // vCAS サーバを空のワーク鍵状態で同一アドレスへ再起動する
    server1.stop_and_join();
    let mut state_init2 = VcasState::new(
        keys.ca_system_id,
        keys.cas_module_id,
        keys.broadcaster_id,
        keys.master_key.clone(),
    );
    state_init2.register_service(ch.service_id, keys.broadcaster_id, true);
    let state2 = Arc::new(RwLock::new(state_init2));
    let server2 = VcasServerHandle::spawn(&addr, state2, Arc::new(AtomicBool::new(false))).unwrap();

    // ECM 失敗で旧鍵失効し後続 MPU は誤復号せずドロップされ同一 version EMM で復帰する
    let plain2_drop = [0xBB; 24];
    let plain2_ok = [0xCC; 24];
    let mut stage2 = Vec::new();
    for pkt in si_pkt
        .packetize_signaling(keys.ecm_pid, 0x1000_2000, true, &ecm_v1)
        .unwrap()
    {
        let hcip = build_compressed_hcip_payload(0, sn.next_sn(0), &pkt).unwrap();
        stage2.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
    }
    let mpu2_drop = make_encrypted_mpu_mmtp(
        ch.video_pid,
        0x1000_3000,
        2,
        ScrambleControl::Even,
        &ks2_even,
        &plain2_drop,
    );
    let hcip_m2_drop = build_compressed_hcip_payload(0, sn.next_sn(0), &mpu2_drop).unwrap();
    stage2.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip_m2_drop).unwrap());

    for (pid, msg) in [(keys.emm_pid, &emm_v0), (keys.ecm_pid, &ecm_v1)] {
        for pkt in si_pkt
            .packetize_signaling(pid, 0x1000_4000, true, msg)
            .unwrap()
        {
            let hcip = build_compressed_hcip_payload(0, sn.next_sn(0), &pkt).unwrap();
            stage2.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
        }
    }
    let mpu2_ok = make_encrypted_mpu_mmtp(
        ch.video_pid,
        0x1000_5000,
        3,
        ScrambleControl::Odd,
        &ks2_odd,
        &plain2_ok,
    );
    let hcip_m2_ok = build_compressed_hcip_payload(0, sn.next_sn(0), &mpu2_ok).unwrap();
    stage2.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip_m2_ok).unwrap());

    let mut out2 = Vec::new();
    let stats2 = decoder.run(stage2.as_slice(), &mut out2).unwrap();
    assert_eq!(stats2.mpu_dropped_missing_key, 1);
    assert_eq!(stats2.mpu_packets_decrypted, 1);
    assert_eq!(stats2.emm_rpc_sent, 1);
    assert_eq!(stats2.ecm_rpc_sent, 2);
    assert_eq!(stats2.vcas_rpc_errors, 1);

    // 復帰後に出力された MPU のみが ks2 で正しく復号されていることを検証する
    let mut recovered_payloads = Vec::new();
    for p in read_all_tlv_packets(&out2) {
        if p.packet_type == TlvPacketType::Hcip {
            let h = parse_hcip(&p.payload).unwrap();
            let m = &p.payload[h.mmtp_offset..];
            let hdr = parse_mmtp_header(m).unwrap();
            if hdr.payload_type == MMTP_PAYLOAD_TYPE_MPU {
                recovered_payloads.push(m[hdr.payload_offset + MPU_CLEAR_HEADER_LEN..].to_vec());
            }
        }
    }
    assert_eq!(recovered_payloads, vec![plain2_ok.to_vec()]);

    server2.stop_and_join();
}

#[test]
fn deduplicates_emm_per_section_number_within_same_version() {
    let keys = default_test_keys();
    let ch = default_test_channel();

    let plt_msg = build_test_pa_plt(&ch, 1);
    let mpt_orig = build_test_pa_mpt(&ch, 1);
    let mpt_ca = rewrite_pa_mpt_add_ca(
        &mpt_orig,
        keys.ca_system_id,
        keys.ecm_pid,
        &[],
        SCRAMBLER_SYSTEM_AES128,
        false,
    )
    .unwrap();
    let cat_msg =
        build_ca_cat(0, keys.ca_system_id, keys.emm_pid, SCRAMBLER_SYSTEM_AES128).unwrap();

    let kw1 = crate::crypto::SecretKey128::new([0x61; 16]);
    let kw2 = crate::crypto::SecretKey128::new([0x62; 16]);
    let ks_odd = crate::crypto::SecretKey128::new([0x71; 16]);
    let ks_even = crate::crypto::SecretKey128::new([0x72; 16]);

    // 同一 version 3 で section_number 0 と 1 に異なるワーク鍵を格納する
    let emm_sec0 = build_m2_section_with_num(
        TABLE_ID_EMM,
        keys.ca_system_id,
        3,
        0,
        1,
        &build_part3_emm_payload(
            keys.cas_module_id,
            keys.broadcaster_id,
            &keys.master_key,
            1,
            3,
            0,
            &kw1,
        ),
    );
    let emm_sec1 = build_m2_section_with_num(
        TABLE_ID_EMM,
        keys.ca_system_id,
        3,
        1,
        1,
        &build_part3_emm_payload(
            keys.cas_module_id,
            keys.broadcaster_id,
            &keys.master_key,
            2,
            3,
            0,
            &kw2,
        ),
    );
    // section 1 で配送された kw2 で ECM を暗号化する
    let ecm_kw2 = build_m2_section_message(
        TABLE_ID_ECM,
        ch.service_id,
        1,
        &build_part3_ecm_payload(
            keys.broadcaster_id,
            2,
            &kw2,
            &ks_odd,
            &ks_even,
            0,
            ch.service_id,
        ),
    )
    .unwrap();

    let mut state_init = VcasState::new(
        keys.ca_system_id,
        keys.cas_module_id,
        keys.broadcaster_id,
        keys.master_key.clone(),
    );
    state_init.register_service(ch.service_id, keys.broadcaster_id, true);
    let state = Arc::new(RwLock::new(state_init));
    let server =
        VcasServerHandle::spawn("127.0.0.1:0", state, Arc::new(AtomicBool::new(false))).unwrap();

    let plain = [0x99; 24];
    let mut si_pkt = MmtpSignalingPacketizer::new();
    let mut sn = HcipSequenceRewriter::new();
    let mut wire = Vec::new();
    for (pid, msg) in [
        (PID_CAT, &cat_msg),
        (PID_PLT, &plt_msg),
        (ch.mpt_pid, &mpt_ca),
        (keys.emm_pid, &emm_sec0),
        (keys.emm_pid, &emm_sec1),
        (keys.emm_pid, &emm_sec0),
        (keys.emm_pid, &emm_sec1),
        (keys.ecm_pid, &ecm_kw2),
    ] {
        for pkt in si_pkt
            .packetize_signaling(pid, 0x1000_0000, true, msg)
            .unwrap()
        {
            let hcip = build_compressed_hcip_payload(0, sn.next_sn(0), &pkt).unwrap();
            wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
        }
    }
    let mpu = make_encrypted_mpu_mmtp(
        ch.video_pid,
        0x1000_1000,
        1,
        ScrambleControl::Even,
        &ks_even,
        &plain,
    );
    let hcip_mpu = build_compressed_hcip_payload(0, sn.next_sn(0), &mpu).unwrap();
    wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip_mpu).unwrap());

    let mut decoder = DecoderPipeline::new(DecoderConfig::new(server.local_addr().to_string()));
    let mut decoded = Vec::new();
    let stats = decoder.run(wire.as_slice(), &mut decoded).unwrap();

    assert_eq!(stats.emm_rpc_sent, 2);
    assert_eq!(stats.ecm_rpc_sent, 1);
    assert_eq!(stats.vcas_rpc_errors, 0);
    assert_eq!(stats.mpu_packets_decrypted, 1);
    assert_eq!(stats.mpu_dropped_missing_key, 0);

    server.stop_and_join();
}

#[test]
fn pipeline_error_display_and_source() {
    let io_err = PipelineError::from(io::Error::other("io fail"));
    assert!(io_err.source().is_some());
    assert!(io_err.to_string().contains("io fail"));

    let pid_err = PipelineError::PidConflict("0x0110".to_string());
    assert!(pid_err.source().is_none());
    assert!(pid_err.to_string().contains("0x0110"));
}

#[test]
fn skips_emm_and_ecm_rpc_when_ca_system_id_mismatches() {
    let enc_keys = default_test_keys();
    let (input_stream, _mpt_pid, video_pid, _audio_pid) = build_synthetic_stream(4, 20_000);
    let mut enc_cfg = EncoderConfig::from_keys(enc_keys.clone());
    enc_cfg.target_pids = Some(vec![video_pid]);

    let mut encoder = EncoderPipeline::new(enc_cfg, None).unwrap();
    let mut encoded = Vec::new();
    let _ = encoder.run(input_stream.as_slice(), &mut encoded).unwrap();

    // サーバ側の ca_system_id のみ別値にして RPC 転送されないことを検証する
    let mut mismatched = VcasState::with_protocol_number(
        0xFFFC,
        enc_keys.cas_module_id,
        enc_keys.broadcaster_id,
        enc_keys.master_key.clone(),
        enc_keys.protocol_number,
    );
    mismatched.register_service(
        default_test_channel().service_id,
        enc_keys.broadcaster_id,
        true,
    );
    let mismatched_state = Arc::new(RwLock::new(mismatched));
    let server = VcasServerHandle::spawn(
        "127.0.0.1:0",
        mismatched_state,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let mut decoder = DecoderPipeline::new(DecoderConfig::new(server.local_addr().to_string()));
    let mut decoded = Vec::new();
    let stats = decoder.run(encoded.as_slice(), &mut decoded).unwrap();

    assert_eq!(stats.emm_rpc_sent, 0);
    assert_eq!(stats.ecm_rpc_sent, 0);
    assert_eq!(stats.vcas_rpc_errors, 0);
    assert_eq!(stats.mpu_packets_decrypted, 0);
    assert_eq!(stats.mpu_dropped_missing_key, 4);

    server.stop_and_join();
}

#[test]
fn roundtrip_with_custom_ca_system_id_and_protocol_number() {
    let mut keys = default_test_keys();
    keys.ca_system_id = 0xFFFD;
    keys.protocol_number = 0x02;

    let mut state = VcasState::with_protocol_number(
        keys.ca_system_id,
        keys.cas_module_id,
        keys.broadcaster_id,
        keys.master_key.clone(),
        keys.protocol_number,
    );
    state.register_service(default_test_channel().service_id, keys.broadcaster_id, true);
    let vcas_state = Arc::new(RwLock::new(state));
    let server = VcasServerHandle::spawn(
        "127.0.0.1:0",
        Arc::clone(&vcas_state),
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let (input_stream, _mpt_pid, _video_pid, _audio_pid) = build_synthetic_stream(4, 20_000);
    let mut encoder =
        EncoderPipeline::new(EncoderConfig::from_keys(keys), Some(vcas_state)).unwrap();
    let mut encoded = Vec::new();
    let enc_stats = encoder.run(input_stream.as_slice(), &mut encoded).unwrap();
    assert_eq!(enc_stats.mpu_packets_encrypted, 8);

    let mut decoder = DecoderPipeline::new(DecoderConfig::new(server.local_addr().to_string()));
    let mut decoded = Vec::new();
    let dec_stats = decoder.run(encoded.as_slice(), &mut decoded).unwrap();

    assert_eq!(dec_stats.mpu_packets_decrypted, 8);
    assert_eq!(dec_stats.mpu_dropped_missing_key, 0);
    assert_eq!(dec_stats.vcas_rpc_errors, 0);
    assert!(dec_stats.emm_rpc_sent >= 1);
    assert!(dec_stats.ecm_rpc_sent >= 1);

    server.stop_and_join();
}

#[test]
fn encode_external_cas_roundtrip_auto_syncs_ca_system_id() {
    let mut server_keys = default_test_keys();
    server_keys.ca_system_id = 0xFFF1;
    server_keys.protocol_number = 0x03;

    let mut server_init = VcasState::with_protocol_number(
        server_keys.ca_system_id,
        server_keys.cas_module_id,
        server_keys.broadcaster_id,
        server_keys.master_key.clone(),
        server_keys.protocol_number,
    );
    server_init.register_service(
        default_test_channel().service_id,
        server_keys.broadcaster_id,
        true,
    );
    let server_state = Arc::new(RwLock::new(server_init));
    let server = VcasServerHandle::spawn(
        "127.0.0.1:0",
        server_state,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();
    let server_addr = server.local_addr().to_string();

    // エンコーダ側はサーバと異なるダミー鍵と CA システム ID を持つ状態で外部 CAS へ委譲する
    let mut enc_keys = default_test_keys();
    enc_keys.ca_system_id = 0x1111;
    enc_keys.master_key = crate::crypto::SecretKey128::new([0xAA; 16]);
    enc_keys.key_interval_secs = 0.2;
    enc_keys.work_key_interval_secs = 0.4;
    let mut enc_cfg = EncoderConfig::from_keys(enc_keys);
    enc_cfg.external_cas_addr = Some(server_addr.clone());

    let (input_stream, _mpt_pid, _video_pid, _audio_pid) = build_synthetic_stream(12, 50_000);
    let mut encoder = EncoderPipeline::new(enc_cfg, None).unwrap();
    let mut encoded = Vec::new();
    let enc_stats = encoder.run(input_stream.as_slice(), &mut encoded).unwrap();
    assert_eq!(enc_stats.mpu_packets_encrypted, 24);
    assert_eq!(enc_stats.external_cas_errors, 0);
    assert_eq!(enc_stats.work_key_rotations, 0);

    let mut decoder = DecoderPipeline::new(DecoderConfig::new(server_addr));
    let mut decoded = Vec::new();
    let dec_stats = decoder.run(encoded.as_slice(), &mut decoded).unwrap();
    assert_eq!(dec_stats.mpu_packets_decrypted, 24);
    assert_eq!(dec_stats.mpu_dropped_missing_key, 0);
    assert_eq!(dec_stats.vcas_rpc_errors, 0);
    assert!(dec_stats.emm_rpc_sent >= 1);
    assert!(dec_stats.ecm_rpc_sent >= 1);

    server.stop_and_join();
}

#[test]
fn encode_and_decode_roundtrip_with_custom_xor_external_cas_server() {
    use crate::vcas_proto::{
        decode_ecm_req_payload, decode_gen_ecm_req_payload, decode_gen_emm_req_payload,
        encode_ecm_res_payload, encode_gen_ecm_res_payload, encode_gen_emm_res_payload,
        encode_init_res_payload, read_frame, write_frame, VcasCmd, VcasFrame, VcasStatus,
    };
    use std::net::TcpListener;

    const CUSTOM_CA_SYSTEM_ID: u16 = 0xFFFA;
    const CUSTOM_CAS_MODULE_ID: [u8; 6] = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
    const CUSTOM_PROTO: u8 = 0x77;
    let expected_service_id = default_test_channel().service_id;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server_addr = listener.local_addr().unwrap().to_string();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);

    // 内蔵 AES-CBC とは無関係な独自 XOR 暗号化を用いるモック外部 CAS サーバを起動する
    let handle = thread::spawn(move || {
        use std::sync::Mutex;

        let shared = Arc::new(Mutex::new((0x3Cu8, None::<u8>, 0u64)));
        let mut workers = Vec::new();

        while !stop_srv.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
                    let stop_conn = Arc::clone(&stop_srv);
                    let shared_conn = Arc::clone(&shared);
                    workers.push(thread::spawn(move || {
                        while !stop_conn.load(Ordering::Acquire) {
                            let req = match read_frame(&mut stream) {
                                Ok(f) => f,
                                Err(crate::vcas_proto::VcasProtoError::Io(ref e))
                                    if matches!(
                                        e.kind(),
                                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                                    ) =>
                                {
                                    continue;
                                }
                                Err(_) => break,
                            };

                            let res = match req.cmd {
                                VcasCmd::InitReq => VcasFrame {
                                    cmd: VcasCmd::InitRes,
                                    status: VcasStatus::Ok,
                                    payload: encode_init_res_payload(
                                        CUSTOM_CA_SYSTEM_ID,
                                        CUSTOM_CAS_MODULE_ID,
                                    ),
                                },
                                VcasCmd::GenEmmReq => {
                                    let _elapsed_ms =
                                        decode_gen_emm_req_payload(&req.payload).unwrap();
                                    let guard = shared_conn.lock().unwrap();
                                    let mut body = Vec::with_capacity(9);
                                    body.extend_from_slice(&CUSTOM_CAS_MODULE_ID);
                                    body.push(2);
                                    body.push(CUSTOM_PROTO);
                                    body.push(guard.0 ^ 0x5A);
                                    VcasFrame {
                                        cmd: VcasCmd::GenEmmRes,
                                        status: VcasStatus::Ok,
                                        payload: encode_gen_emm_res_payload(&[body]).unwrap(),
                                    }
                                }
                                VcasCmd::GenEcmReq => {
                                    let (service_id, _elapsed_ms) =
                                        decode_gen_ecm_req_payload(&req.payload).unwrap();
                                    if service_id != expected_service_id {
                                        VcasFrame {
                                            cmd: VcasCmd::GenEcmRes,
                                            status: VcasStatus::NotEntitled,
                                            payload: Vec::new(),
                                        }
                                    } else {
                                        let mut guard = shared_conn.lock().unwrap();
                                        let active_kw = guard.0;
                                        let seq = guard.2;
                                        guard.2 = guard.2.wrapping_add(1);
                                        let ks_even = [0x11u8; 16];
                                        let ks_odd = [0x22u8; 16];
                                        let mut payload = Vec::with_capacity(41);
                                        payload.push(CUSTOM_PROTO);
                                        payload.extend_from_slice(&seq.to_be_bytes());
                                        for b in ks_odd {
                                            payload.push(b ^ active_kw);
                                        }
                                        for b in ks_even {
                                            payload.push(b ^ active_kw);
                                        }
                                        VcasFrame {
                                            cmd: VcasCmd::GenEcmRes,
                                            status: VcasStatus::Ok,
                                            payload: encode_gen_ecm_res_payload(
                                                0, false, &ks_even, &ks_odd, &payload,
                                            )
                                            .unwrap(),
                                        }
                                    }
                                }
                                VcasCmd::EmmReq => {
                                    if req.payload.len() == 9
                                        && req.payload[0..6] == CUSTOM_CAS_MODULE_ID
                                        && req.payload[7] == CUSTOM_PROTO
                                    {
                                        shared_conn.lock().unwrap().1 = Some(req.payload[8] ^ 0x5A);
                                        VcasFrame {
                                            cmd: VcasCmd::EmmRes,
                                            status: VcasStatus::Ok,
                                            payload: Vec::new(),
                                        }
                                    } else {
                                        VcasFrame {
                                            cmd: VcasCmd::EmmRes,
                                            status: VcasStatus::InvalidPayload,
                                            payload: Vec::new(),
                                        }
                                    }
                                }
                                VcasCmd::EcmReq => {
                                    let (service_id, ecm_body) =
                                        decode_ecm_req_payload(&req.payload).unwrap();
                                    if service_id != expected_service_id {
                                        VcasFrame {
                                            cmd: VcasCmd::EcmRes,
                                            status: VcasStatus::NotEntitled,
                                            payload: Vec::new(),
                                        }
                                    } else {
                                        let accepted_kw = shared_conn.lock().unwrap().1;
                                        if let Some(kw) = accepted_kw {
                                            if ecm_body.len() == 41 && ecm_body[0] == CUSTOM_PROTO {
                                                let mut ks_odd = [0u8; 16];
                                                let mut ks_even = [0u8; 16];
                                                for (dst, src) in
                                                    ks_odd.iter_mut().zip(&ecm_body[9..25])
                                                {
                                                    *dst = *src ^ kw;
                                                }
                                                for (dst, src) in
                                                    ks_even.iter_mut().zip(&ecm_body[25..41])
                                                {
                                                    *dst = *src ^ kw;
                                                }
                                                VcasFrame {
                                                    cmd: VcasCmd::EcmRes,
                                                    status: VcasStatus::Ok,
                                                    payload: encode_ecm_res_payload(
                                                        &ks_odd, &ks_even,
                                                    ),
                                                }
                                            } else {
                                                VcasFrame {
                                                    cmd: VcasCmd::EcmRes,
                                                    status: VcasStatus::InvalidPayload,
                                                    payload: Vec::new(),
                                                }
                                            }
                                        } else {
                                            VcasFrame {
                                                cmd: VcasCmd::EcmRes,
                                                status: VcasStatus::UnknownWorkKey,
                                                payload: Vec::new(),
                                            }
                                        }
                                    }
                                }
                                other => VcasFrame {
                                    cmd: other,
                                    status: VcasStatus::UnsupportedCmd,
                                    payload: Vec::new(),
                                },
                            };
                            if write_frame(&mut stream, &res).is_err() {
                                break;
                            }
                        }
                    }));
                }
                Err(ref err) if err.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
        for worker in workers {
            let _ = worker.join();
        }
    });

    let mut enc_cfg = EncoderConfig::from_keys(default_test_keys());
    enc_cfg.external_cas_addr = Some(server_addr.clone());

    let (input_stream, _mpt_pid, _video_pid, _audio_pid) = build_synthetic_stream(4, 20_000);
    let mut encoder = EncoderPipeline::new(enc_cfg, None).unwrap();
    let mut encoded = Vec::new();
    let enc_stats = encoder.run(input_stream.as_slice(), &mut encoded).unwrap();
    assert_eq!(enc_stats.mpu_packets_encrypted, 8);
    assert_eq!(enc_stats.external_cas_errors, 0);

    let mut decoder = DecoderPipeline::new(DecoderConfig::new(server_addr));
    let mut decoded = Vec::new();
    let dec_stats = decoder.run(encoded.as_slice(), &mut decoded).unwrap();
    assert_eq!(dec_stats.mpu_packets_decrypted, 8);
    assert_eq!(dec_stats.mpu_dropped_missing_key, 0);
    assert_eq!(dec_stats.vcas_rpc_errors, 0);

    stop.store(true, Ordering::Release);
    handle.join().unwrap();
}

#[test]
fn encode_fails_fast_when_external_cas_is_unreachable() {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let unused_addr = probe.local_addr().unwrap().to_string();
    drop(probe);

    let mut enc_cfg = EncoderConfig::from_keys(default_test_keys());
    enc_cfg.external_cas_addr = Some(unused_addr);
    enc_cfg.external_cas_timeout_ms = 50;

    let (input_stream, _, _, _) = build_synthetic_stream(2, 20_000);
    let mut encoder = EncoderPipeline::new(enc_cfg, None).unwrap();
    let mut encoded = Vec::new();
    let err = encoder
        .run(input_stream.as_slice(), &mut encoded)
        .unwrap_err();
    assert!(matches!(err, PipelineError::ExternalCas(_)));
    assert!(err.source().is_some());
}

// 指定チャンネル設定の合成 TLV ストリームを生成する
fn build_channel_stream(
    ch: &crate::tables::test_fixtures::TestChannel,
    mpu_count: usize,
    step_ticks: u32,
    payload_tag: u8,
) -> Vec<u8> {
    let plt_msg = build_test_pa_plt(ch, 1);
    let mpt_msg = build_test_pa_mpt(ch, 1);

    let mut si_pkt = MmtpSignalingPacketizer::new();
    let mut sn_gen = HcipSequenceRewriter::new();
    let mut wire = Vec::new();
    let mut ts = 0x1000_0000u32;

    for pkt in si_pkt
        .packetize_signaling(PID_PLT, ts, true, &plt_msg)
        .unwrap()
    {
        let hcip = wrap_full_hcip(0, sn_gen.next_sn(0), &pkt);
        wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
    }
    for pkt in si_pkt
        .packetize_signaling(ch.mpt_pid, ts, true, &mpt_msg)
        .unwrap()
    {
        let hcip = build_compressed_hcip_payload(0, sn_gen.next_sn(0), &pkt).unwrap();
        wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
    }

    for i in 0..mpu_count {
        ts = ts.wrapping_add(step_ticks);
        let v_body: Vec<u8> = (0..32)
            .map(|b| ((i * 7 + b) as u8).wrapping_add(payload_tag))
            .collect();
        let v_pkt = make_mpu_mmtp_packet(ch.video_pid, ts, i as u32, &v_body);
        let v_hcip = build_compressed_hcip_payload(0, sn_gen.next_sn(0), &v_pkt).unwrap();
        wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &v_hcip).unwrap());
    }

    wire
}

#[test]
fn encoder_service_id_override_takes_precedence_over_plt_and_mpt() {
    let keys = default_test_keys();
    let ch = default_test_channel();
    let (input_stream, _, _, _) = build_synthetic_stream(2, 4096);

    // PLT に存在しないサービス ID を指定した場合は暗号化せず平文パススルーで待機する
    let mut mismatch_cfg = EncoderConfig::from_keys(keys.clone());
    mismatch_cfg.service_id = Some(0x0555);
    let mut mismatch_enc = EncoderPipeline::new(mismatch_cfg, None).unwrap();
    let mut mismatch_out = Vec::new();
    let mismatch_stats = mismatch_enc
        .run(input_stream.as_slice(), &mut mismatch_out)
        .unwrap();
    assert_eq!(mismatch_stats.mpu_packets_encrypted, 0);
    assert_eq!(mismatch_stats.mpu_packets_passthrough, 4);
    assert_eq!(mismatch_stats.mpt_rewritten, 0);
    assert_eq!(mismatch_stats.ecm_packets_emitted, 0);
    assert_eq!(mismatch_stats.emm_packets_emitted, 0);

    // PLT に一致するサービス ID を指定した場合は束縛して暗号化し ECM と EMM の table_id_ext は 0x0000 となる
    let mut match_cfg = EncoderConfig::from_keys(keys.clone());
    match_cfg.service_id = Some(ch.service_id);
    let mut match_enc = EncoderPipeline::new(match_cfg, None).unwrap();
    let mut encoded = Vec::new();
    let match_stats = match_enc
        .run(input_stream.as_slice(), &mut encoded)
        .unwrap();
    assert_eq!(match_stats.mpu_packets_encrypted, 4);
    assert_eq!(match_stats.mpt_rewritten, 1);

    let mut ecm_reasm = SiReassembler::new();
    let mut emm_reasm = SiReassembler::new();
    let mut ecm_ext_ids = Vec::new();
    let mut emm_ext_ids = Vec::new();
    for p in read_all_tlv_packets(&encoded) {
        if p.packet_type == TlvPacketType::Hcip {
            let h = parse_hcip(&p.payload).unwrap();
            let m = &p.payload[h.mmtp_offset..];
            let hdr = parse_mmtp_header(m).unwrap();
            if hdr.packet_id == keys.ecm_pid {
                if let Some(msg) = ecm_reasm.push_si_payload(keys.ecm_pid, &m[hdr.payload_offset..])
                {
                    let sec = parse_m2_section_message(&msg).unwrap();
                    ecm_ext_ids.push(sec.table_id_ext);
                }
            } else if hdr.packet_id == keys.emm_pid {
                if let Some(msg) = emm_reasm.push_si_payload(keys.emm_pid, &m[hdr.payload_offset..])
                {
                    let sec = parse_m2_section_message(&msg).unwrap();
                    emm_ext_ids.push(sec.table_id_ext);
                }
            }
        }
    }
    assert!(!ecm_ext_ids.is_empty());
    assert!(ecm_ext_ids.iter().all(|&ext| ext == 0x0000));
    assert!(!emm_ext_ids.is_empty());
    assert!(emm_ext_ids.iter().all(|&ext| ext == 0x0000));
}

#[test]
fn multi_service_stream_decrypts_entitled_and_drops_not_entitled_independently() {
    use crate::tables::test_fixtures::TestChannel;

    let keys = default_test_keys();
    let mut state = VcasState::with_protocol_number(
        keys.ca_system_id,
        keys.cas_module_id,
        keys.broadcaster_id,
        keys.master_key.clone(),
        keys.protocol_number,
    );
    state.register_service(101, 1, true);
    state.register_service(102, 2, true);
    state.register_service(103, 3, false);
    let server = VcasServerHandle::spawn(
        "127.0.0.1:0",
        Arc::new(RwLock::new(state)),
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();
    let server_addr = server.local_addr().to_string();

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
    let ch3 = TestChannel {
        service_id: 103,
        mpt_pid: 0x0012,
        video_pid: 0x0300,
        audio_pid: 0x0301,
    };

    let raw1 = build_channel_stream(&ch1, 3, 20_000, 0x10);
    let raw2 = build_channel_stream(&ch2, 3, 20_000, 0x20);
    let raw3 = build_channel_stream(&ch3, 3, 20_000, 0x30);

    let mut keys1 = keys.clone();
    keys1.ecm_pid = 0x0110;
    let mut cfg1 = EncoderConfig::from_keys(keys1);
    cfg1.service_id = Some(101);
    cfg1.external_cas_addr = Some(server_addr.clone());
    let mut enc1_out = Vec::new();
    EncoderPipeline::new(cfg1, None)
        .unwrap()
        .run(raw1.as_slice(), &mut enc1_out)
        .unwrap();

    let mut keys2 = keys.clone();
    keys2.ecm_pid = 0x0120;
    let mut cfg2 = EncoderConfig::from_keys(keys2);
    cfg2.service_id = Some(102);
    cfg2.external_cas_addr = Some(server_addr.clone());
    let mut enc2_out = Vec::new();
    EncoderPipeline::new(cfg2, None)
        .unwrap()
        .run(raw2.as_slice(), &mut enc2_out)
        .unwrap();

    let mut keys3 = keys.clone();
    keys3.ecm_pid = 0x0130;
    keys3.broadcaster_id = 3;
    let mut cfg3 = EncoderConfig::from_keys(keys3);
    cfg3.service_id = Some(103);
    let mut enc3_out = Vec::new();
    EncoderPipeline::new(cfg3, None)
        .unwrap()
        .run(raw3.as_slice(), &mut enc3_out)
        .unwrap();

    let mut multiplexed = Vec::new();
    multiplexed.extend_from_slice(&enc1_out);
    multiplexed.extend_from_slice(&enc2_out);
    multiplexed.extend_from_slice(&enc3_out);

    let mut decoder = DecoderPipeline::new(DecoderConfig::new(server_addr));
    let mut decoded = Vec::new();
    let dec_stats = decoder.run(multiplexed.as_slice(), &mut decoded).unwrap();

    assert_eq!(dec_stats.mpu_packets_decrypted, 6);
    assert_eq!(dec_stats.mpu_dropped_missing_key, 3);
    assert!(dec_stats.vcas_not_entitled >= 1);
    assert_eq!(dec_stats.vcas_rpc_errors, 0);

    let collect_mpu = |bytes: &[u8], target_pid: u16| -> Vec<Vec<u8>> {
        read_all_tlv_packets(bytes)
            .into_iter()
            .filter_map(|p| {
                if p.packet_type != TlvPacketType::Hcip {
                    return None;
                }
                let h = parse_hcip(&p.payload).ok()?;
                let m = &p.payload[h.mmtp_offset..];
                let hdr = parse_mmtp_header(m).ok()?;
                (hdr.payload_type == MMTP_PAYLOAD_TYPE_MPU && hdr.packet_id == target_pid)
                    .then(|| m[hdr.payload_offset + MPU_CLEAR_HEADER_LEN..].to_vec())
            })
            .collect()
    };

    assert_eq!(
        collect_mpu(&decoded, ch1.video_pid),
        collect_mpu(&raw1, ch1.video_pid)
    );
    assert_eq!(
        collect_mpu(&decoded, ch2.video_pid),
        collect_mpu(&raw2, ch2.video_pid)
    );
    assert!(collect_mpu(&decoded, ch3.video_pid).is_empty());

    server.stop_and_join();
}

#[test]
fn decoder_handles_multiple_ca_descriptors_in_cat_and_mpt() {
    use crate::tables::{
        build_access_control_descriptor, build_scrambler_descriptor, MSG_ID_CA, MSG_ID_PA,
        TABLE_ID_CAT, TABLE_ID_MPT,
    };

    let keys = default_test_keys();
    let ch = default_test_channel();
    let foreign_ca_id = 0xFFFAu16;
    let foreign_emm_pid = 0x0112u16;
    let foreign_ecm_pid = 0x0122u16;

    let mut state = VcasState::with_protocol_number(
        keys.ca_system_id,
        keys.cas_module_id,
        keys.broadcaster_id,
        keys.master_key.clone(),
        keys.protocol_number,
    );
    state.register_service(ch.service_id, keys.broadcaster_id, true);
    let server = VcasServerHandle::spawn(
        "127.0.0.1:0",
        Arc::new(RwLock::new(state)),
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    // 複数 0x8004 記述子を含む CAT を生成する
    let mut cat_descs = Vec::new();
    cat_descs.extend_from_slice(&build_access_control_descriptor(
        foreign_ca_id,
        foreign_emm_pid,
    ));
    cat_descs.extend_from_slice(&build_access_control_descriptor(
        keys.ca_system_id,
        keys.emm_pid,
    ));
    cat_descs.extend_from_slice(&build_scrambler_descriptor());
    let cat_msg_len = (4 + cat_descs.len()) as u16;
    let mut multi_cat = Vec::new();
    multi_cat.extend_from_slice(&MSG_ID_CA.to_be_bytes());
    multi_cat.push(0);
    multi_cat.extend_from_slice(&cat_msg_len.to_be_bytes());
    multi_cat.push(TABLE_ID_CAT);
    multi_cat.push(0);
    multi_cat.extend_from_slice(&(cat_descs.len() as u16).to_be_bytes());
    multi_cat.extend_from_slice(&cat_descs);

    // 複数 0x8004 記述子を含む MPT を生成する
    let mut mpt_descs = Vec::new();
    mpt_descs.extend_from_slice(&build_access_control_descriptor(
        foreign_ca_id,
        foreign_ecm_pid,
    ));
    mpt_descs.extend_from_slice(&build_access_control_descriptor(
        keys.ca_system_id,
        keys.ecm_pid,
    ));
    mpt_descs.extend_from_slice(&build_scrambler_descriptor());
    let mut mpt_body = Vec::new();
    mpt_body.push(0x00);
    mpt_body.push(2);
    mpt_body.extend_from_slice(&ch.service_id.to_be_bytes());
    mpt_body.extend_from_slice(&(mpt_descs.len() as u16).to_be_bytes());
    mpt_body.extend_from_slice(&mpt_descs);
    mpt_body.push(1);
    mpt_body.push(0x00);
    mpt_body.extend_from_slice(&0u32.to_be_bytes());
    mpt_body.push(4);
    mpt_body.extend_from_slice(b"vid0");
    mpt_body.extend_from_slice(b"hev1");
    mpt_body.push(0x00);
    mpt_body.push(1);
    mpt_body.push(0x00);
    mpt_body.extend_from_slice(&ch.video_pid.to_be_bytes());
    mpt_body.extend_from_slice(&0u16.to_be_bytes());
    let pa_len = (1 + 4 + mpt_body.len()) as u32;
    let mut multi_mpt = Vec::new();
    multi_mpt.extend_from_slice(&MSG_ID_PA.to_be_bytes());
    multi_mpt.push(1);
    multi_mpt.extend_from_slice(&pa_len.to_be_bytes());
    multi_mpt.push(0x00);
    multi_mpt.push(TABLE_ID_MPT);
    multi_mpt.push(1);
    multi_mpt.extend_from_slice(&(mpt_body.len() as u16).to_be_bytes());
    multi_mpt.extend_from_slice(&mpt_body);

    let plt_msg = build_test_pa_plt(&ch, 1);
    let kw = crate::crypto::SecretKey128::new([0x21; 16]);
    let ks_odd = crate::crypto::SecretKey128::new([0x31; 16]);
    let ks_even = crate::crypto::SecretKey128::new([0x32; 16]);
    let emm_real = build_m2_section_message(
        TABLE_ID_EMM,
        keys.ca_system_id,
        0,
        &build_part3_emm_payload(
            keys.cas_module_id,
            keys.broadcaster_id,
            &keys.master_key,
            1,
            0,
            0,
            &kw,
        ),
    )
    .unwrap();
    let emm_foreign =
        build_m2_section_message(TABLE_ID_EMM, foreign_ca_id, 0, &[0xAA; 16]).unwrap();
    let ecm_real = build_m2_section_message(
        TABLE_ID_ECM,
        ch.service_id,
        0,
        &build_part3_ecm_payload(
            keys.broadcaster_id,
            1,
            &kw,
            &ks_odd,
            &ks_even,
            0,
            ch.service_id,
        ),
    )
    .unwrap();
    let ecm_foreign =
        build_m2_section_message(TABLE_ID_ECM, ch.service_id, 0, &[0xBB; 16]).unwrap();

    let plain = [0x5A; 24];
    let mut si_pkt = MmtpSignalingPacketizer::new();
    let mut sn = HcipSequenceRewriter::new();
    let mut wire = Vec::new();
    for (pid, msg) in [
        (PID_CAT, &multi_cat),
        (PID_PLT, &plt_msg),
        (ch.mpt_pid, &multi_mpt),
        (foreign_emm_pid, &emm_foreign),
        (keys.emm_pid, &emm_real),
        (foreign_ecm_pid, &ecm_foreign),
        (keys.ecm_pid, &ecm_real),
    ] {
        for pkt in si_pkt
            .packetize_signaling(pid, 0x1000_0000, true, msg)
            .unwrap()
        {
            let hcip = build_compressed_hcip_payload(0, sn.next_sn(0), &pkt).unwrap();
            wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
        }
    }
    let mpu = make_encrypted_mpu_mmtp(
        ch.video_pid,
        0x1000_1000,
        1,
        ScrambleControl::Even,
        &ks_even,
        &plain,
    );
    let hcip_mpu = build_compressed_hcip_payload(0, sn.next_sn(0), &mpu).unwrap();
    wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip_mpu).unwrap());

    let mut decoder = DecoderPipeline::new(DecoderConfig::new(server.local_addr().to_string()));
    let mut decoded = Vec::new();
    let stats = decoder.run(wire.as_slice(), &mut decoded).unwrap();

    assert_eq!(stats.mpu_packets_decrypted, 1);
    assert_eq!(stats.mpu_dropped_missing_key, 0);
    assert_eq!(stats.emm_rpc_sent, 1);
    assert_eq!(stats.ecm_rpc_sent, 1);
    assert_eq!(stats.vcas_rpc_errors, 0);
    assert_eq!(stats.vcas_not_entitled, 0);

    server.stop_and_join();
}

#[test]
fn encode_external_cas_fails_fast_on_not_entitled() {
    let keys = default_test_keys();
    let mut state = VcasState::with_protocol_number(
        keys.ca_system_id,
        keys.cas_module_id,
        keys.broadcaster_id,
        keys.master_key.clone(),
        keys.protocol_number,
    );
    let service_id = default_test_channel().service_id;
    state.register_service(service_id, keys.broadcaster_id, false);
    let server = VcasServerHandle::spawn(
        "127.0.0.1:0",
        Arc::new(RwLock::new(state)),
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let (input_stream, _, _, _) = build_synthetic_stream(2, 20_000);
    let mut enc_cfg = EncoderConfig::from_keys(keys);
    enc_cfg.service_id = Some(service_id);
    enc_cfg.external_cas_addr = Some(server.local_addr().to_string());

    let mut encoder = EncoderPipeline::new(enc_cfg, None).unwrap();
    let mut encoded = Vec::new();
    let err = encoder
        .run(input_stream.as_slice(), &mut encoded)
        .unwrap_err();
    assert!(matches!(
        err,
        PipelineError::ExternalCas(VcasClientError::RemoteStatus(VcasStatus::NotEntitled))
    ));

    server.stop_and_join();
}

#[test]
fn encode_external_cas_fails_initial_burst_on_transient_error() {
    use crate::vcas_proto::{
        encode_init_res_payload, read_frame, write_frame, VcasCmd, VcasFrame, VcasStatus,
    };
    use std::net::TcpListener;

    let keys = default_test_keys();
    let ca_system_id = keys.ca_system_id;
    let cas_module_id = keys.cas_module_id;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let init_req = read_frame(&mut stream).unwrap();
        assert_eq!(init_req.cmd, VcasCmd::InitReq);
        write_frame(
            &mut stream,
            &VcasFrame {
                cmd: VcasCmd::InitRes,
                status: VcasStatus::Ok,
                payload: encode_init_res_payload(ca_system_id, cas_module_id),
            },
        )
        .unwrap();
        let gen_emm_req = read_frame(&mut stream).unwrap();
        assert_eq!(gen_emm_req.cmd, VcasCmd::GenEmmReq);
        write_frame(
            &mut stream,
            &VcasFrame {
                cmd: VcasCmd::GenEmmRes,
                status: VcasStatus::InternalError,
                payload: Vec::new(),
            },
        )
        .unwrap();
    });

    let (input_stream, _, _, _) = build_synthetic_stream(2, 20_000);
    let mut enc_cfg = EncoderConfig::from_keys(keys);
    enc_cfg.external_cas_addr = Some(addr);
    let mut encoder = EncoderPipeline::new(enc_cfg, None).unwrap();
    let mut encoded = Vec::new();
    let err = encoder
        .run(input_stream.as_slice(), &mut encoded)
        .unwrap_err();
    assert!(matches!(
        err,
        PipelineError::ExternalCas(VcasClientError::RemoteStatus(VcasStatus::InternalError))
    ));
    handle.join().unwrap();
}

#[test]
fn encoder_locks_to_single_service_on_multi_service_plt_and_mpt() {
    use crate::tables::test_fixtures::TestChannel;
    use crate::tables::{MSG_ID_PA, TABLE_ID_PLT};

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

    // 2 サービスを列挙した PLT を構築する
    let mut plt_body = Vec::new();
    plt_body.push(2);
    for ch in [&ch1, &ch2] {
        plt_body.push(2);
        plt_body.extend_from_slice(&ch.service_id.to_be_bytes());
        plt_body.push(0x00);
        plt_body.extend_from_slice(&ch.mpt_pid.to_be_bytes());
    }
    plt_body.push(0);
    let pa_len = (1 + 4 + plt_body.len()) as u32;
    let mut plt_msg = Vec::new();
    plt_msg.extend_from_slice(&MSG_ID_PA.to_be_bytes());
    plt_msg.push(1);
    plt_msg.extend_from_slice(&pa_len.to_be_bytes());
    plt_msg.push(0x00);
    plt_msg.push(TABLE_ID_PLT);
    plt_msg.push(1);
    plt_msg.extend_from_slice(&(plt_body.len() as u16).to_be_bytes());
    plt_msg.extend_from_slice(&plt_body);

    let mpt1 = build_test_pa_mpt(&ch1, 1);
    let mpt2 = build_test_pa_mpt(&ch2, 1);

    let mut si_pkt = MmtpSignalingPacketizer::new();
    let mut sn = HcipSequenceRewriter::new();
    let mut input = Vec::new();
    for (pid, msg) in [
        (PID_PLT, &plt_msg),
        (ch1.mpt_pid, &mpt1),
        (ch2.mpt_pid, &mpt2),
    ] {
        for pkt in si_pkt
            .packetize_signaling(pid, 0x1000_0000, true, msg)
            .unwrap()
        {
            let hcip = build_compressed_hcip_payload(0, sn.next_sn(0), &pkt).unwrap();
            input.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
        }
    }
    for i in 0u32..2 {
        let p1 = make_mpu_mmtp_packet(ch1.video_pid, 0x1000_1000 + i * 1000, i, &[0x11; 24]);
        let p2 = make_mpu_mmtp_packet(ch2.video_pid, 0x1000_1000 + i * 1000, i, &[0x22; 24]);
        for pkt in [p1, p2] {
            let hcip = build_compressed_hcip_payload(0, sn.next_sn(0), &pkt).unwrap();
            input.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
        }
    }

    // service_id 未指定時は先頭サービスのみ暗号化し後続サービスを混ぜない
    let mut enc_auto =
        EncoderPipeline::new(EncoderConfig::from_keys(default_test_keys()), None).unwrap();
    let mut out_auto = Vec::new();
    let stats_auto = enc_auto.run(input.as_slice(), &mut out_auto).unwrap();
    assert_eq!(stats_auto.mpt_rewritten, 1);
    assert_eq!(stats_auto.mpu_packets_encrypted, 2);
    assert_eq!(stats_auto.mpu_packets_passthrough, 2);
    for p in read_all_tlv_packets(&out_auto) {
        if p.packet_type == TlvPacketType::Hcip {
            let h = parse_hcip(&p.payload).unwrap();
            let m = &p.payload[h.mmtp_offset..];
            let hdr = parse_mmtp_header(m).unwrap();
            if hdr.payload_type == MMTP_PAYLOAD_TYPE_MPU {
                let ext = parse_scramble_extension(m, &hdr).unwrap();
                if hdr.packet_id == ch1.video_pid {
                    assert!(ext.is_some());
                } else if hdr.packet_id == ch2.video_pid {
                    assert!(ext.is_none());
                }
            }
        }
    }

    // service_id 明示指定時は指定サービスのみ暗号化する
    let mut cfg_102 = EncoderConfig::from_keys(default_test_keys());
    cfg_102.service_id = Some(102);
    let mut enc_102 = EncoderPipeline::new(cfg_102, None).unwrap();
    let mut out_102 = Vec::new();
    let stats_102 = enc_102.run(input.as_slice(), &mut out_102).unwrap();
    assert_eq!(stats_102.mpt_rewritten, 1);
    assert_eq!(stats_102.mpu_packets_encrypted, 2);
    assert_eq!(stats_102.mpu_packets_passthrough, 2);
    for p in read_all_tlv_packets(&out_102) {
        if p.packet_type == TlvPacketType::Hcip {
            let h = parse_hcip(&p.payload).unwrap();
            let m = &p.payload[h.mmtp_offset..];
            let hdr = parse_mmtp_header(m).unwrap();
            if hdr.payload_type == MMTP_PAYLOAD_TYPE_MPU {
                let ext = parse_scramble_extension(m, &hdr).unwrap();
                if hdr.packet_id == ch2.video_pid {
                    assert!(ext.is_some());
                } else if hdr.packet_id == ch1.video_pid {
                    assert!(ext.is_none());
                }
            }
        }
    }
}

#[test]
fn decoder_processes_distinct_emm_bodies_with_same_pid_and_version_zero() {
    use crate::tables::test_fixtures::TestChannel;

    let keys = default_test_keys();
    let mut state = VcasState::with_protocol_number(
        keys.ca_system_id,
        keys.cas_module_id,
        keys.broadcaster_id,
        keys.master_key.clone(),
        keys.protocol_number,
    );
    state.register_service(101, 1, true);
    state.register_service(102, 2, true);
    let server = VcasServerHandle::spawn(
        "127.0.0.1:0",
        Arc::new(RwLock::new(state)),
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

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
    let cat_msg =
        build_ca_cat(0, keys.ca_system_id, keys.emm_pid, SCRAMBLER_SYSTEM_AES128).unwrap();
    let plt1 = build_test_pa_plt(&ch1, 1);
    let plt2 = build_test_pa_plt(&ch2, 1);
    let mpt1 = rewrite_pa_mpt_add_ca(
        &build_test_pa_mpt(&ch1, 1),
        keys.ca_system_id,
        0x0110,
        &[],
        SCRAMBLER_SYSTEM_AES128,
        false,
    )
    .unwrap();
    let mpt2 = rewrite_pa_mpt_add_ca(
        &build_test_pa_mpt(&ch2, 1),
        keys.ca_system_id,
        0x0120,
        &[],
        SCRAMBLER_SYSTEM_AES128,
        false,
    )
    .unwrap();

    let kw1 = crate::crypto::SecretKey128::new([0x11; 16]);
    let kw2 = crate::crypto::SecretKey128::new([0x22; 16]);
    let ks1 = crate::crypto::SecretKey128::new([0x31; 16]);
    let ks2 = crate::crypto::SecretKey128::new([0x32; 16]);

    let emm_b1 = build_m2_section_message(
        TABLE_ID_EMM,
        keys.ca_system_id,
        0,
        &build_part3_emm_payload(keys.cas_module_id, 1, &keys.master_key, 1, 0, 0, &kw1),
    )
    .unwrap();
    let emm_b2 = build_m2_section_message(
        TABLE_ID_EMM,
        keys.ca_system_id,
        0,
        &build_part3_emm_payload(keys.cas_module_id, 2, &keys.master_key, 1, 0, 0, &kw2),
    )
    .unwrap();
    let ecm1 = build_m2_section_message(
        TABLE_ID_ECM,
        101,
        0,
        &build_part3_ecm_payload(1, 1, &kw1, &ks1, &ks1, 0, 101),
    )
    .unwrap();
    let ecm2 = build_m2_section_message(
        TABLE_ID_ECM,
        102,
        0,
        &build_part3_ecm_payload(2, 1, &kw2, &ks2, &ks2, 0, 102),
    )
    .unwrap();

    let mut si_pkt = MmtpSignalingPacketizer::new();
    let mut sn = HcipSequenceRewriter::new();
    let mut wire = Vec::new();
    for (pid, msg) in [
        (PID_CAT, &cat_msg),
        (PID_PLT, &plt1),
        (PID_PLT, &plt2),
        (ch1.mpt_pid, &mpt1),
        (ch2.mpt_pid, &mpt2),
        (keys.emm_pid, &emm_b1),
        (keys.emm_pid, &emm_b2),
        (keys.emm_pid, &emm_b1),
        (keys.emm_pid, &emm_b2),
        (0x0110, &ecm1),
        (0x0120, &ecm2),
    ] {
        for pkt in si_pkt
            .packetize_signaling(pid, 0x1000_0000, true, msg)
            .unwrap()
        {
            let hcip = build_compressed_hcip_payload(0, sn.next_sn(0), &pkt).unwrap();
            wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
        }
    }
    for (pid, ks) in [(ch1.video_pid, &ks1), (ch2.video_pid, &ks2)] {
        let mpu =
            make_encrypted_mpu_mmtp(pid, 0x1000_1000, 1, ScrambleControl::Even, ks, &[0x77; 24]);
        let hcip = build_compressed_hcip_payload(0, sn.next_sn(0), &mpu).unwrap();
        wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
    }

    let mut decoder = DecoderPipeline::new(DecoderConfig::new(server.local_addr().to_string()));
    let mut decoded = Vec::new();
    let stats = decoder.run(wire.as_slice(), &mut decoded).unwrap();
    assert_eq!(stats.emm_rpc_sent, 2);
    assert_eq!(stats.ecm_rpc_sent, 2);
    assert_eq!(stats.vcas_rpc_errors, 0);
    assert_eq!(stats.mpu_packets_decrypted, 2);

    server.stop_and_join();
}

#[test]
fn decoder_replaces_ecm_routes_for_updated_service_without_affecting_other_services() {
    use crate::tables::test_fixtures::TestChannel;

    let keys = default_test_keys();
    let mut state = VcasState::with_protocol_number(
        keys.ca_system_id,
        keys.cas_module_id,
        keys.broadcaster_id,
        keys.master_key.clone(),
        keys.protocol_number,
    );
    state.register_service(101, 1, true);
    state.register_service(102, 1, true);
    let server = VcasServerHandle::spawn(
        "127.0.0.1:0",
        Arc::new(RwLock::new(state)),
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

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

    let cat_msg =
        build_ca_cat(0, keys.ca_system_id, keys.emm_pid, SCRAMBLER_SYSTEM_AES128).unwrap();
    let plt1 = build_test_pa_plt(&ch1, 1);
    let plt2 = build_test_pa_plt(&ch2, 1);
    let mpt1_old = rewrite_pa_mpt_add_ca(
        &build_test_pa_mpt(&ch1, 1),
        keys.ca_system_id,
        0x0110,
        &[],
        SCRAMBLER_SYSTEM_AES128,
        false,
    )
    .unwrap();
    let mpt2 = rewrite_pa_mpt_add_ca(
        &build_test_pa_mpt(&ch2, 1),
        keys.ca_system_id,
        0x0110,
        &[],
        SCRAMBLER_SYSTEM_AES128,
        false,
    )
    .unwrap();
    let mpt1_new = rewrite_pa_mpt_add_ca(
        &build_test_pa_mpt(&ch1, 2),
        keys.ca_system_id,
        0x0120,
        &[],
        SCRAMBLER_SYSTEM_AES128,
        false,
    )
    .unwrap();

    let kw = crate::crypto::SecretKey128::new([0x41; 16]);
    let ks1 = crate::crypto::SecretKey128::new([0x51; 16]);
    let ks2 = crate::crypto::SecretKey128::new([0x52; 16]);
    let emm = build_m2_section_message(
        TABLE_ID_EMM,
        keys.ca_system_id,
        0,
        &build_part3_emm_payload(keys.cas_module_id, 1, &keys.master_key, 1, 0, 0, &kw),
    )
    .unwrap();
    let ecm_shared_v1 = build_m2_section_message(
        TABLE_ID_ECM,
        102,
        1,
        &build_part3_ecm_payload(1, 1, &kw, &ks2, &ks2, 1, 102),
    )
    .unwrap();
    let ecm_101_v0 = build_m2_section_message(
        TABLE_ID_ECM,
        101,
        0,
        &build_part3_ecm_payload(1, 1, &kw, &ks1, &ks1, 2, 101),
    )
    .unwrap();

    let mut si_pkt = MmtpSignalingPacketizer::new();
    let mut sn = HcipSequenceRewriter::new();
    let mut wire = Vec::new();
    // 101 と 102 が 0x0110 を共有した後に 101 だけ 0x0120 へ移行する
    for (pid, msg) in [
        (PID_CAT, &cat_msg),
        (PID_PLT, &plt1),
        (PID_PLT, &plt2),
        (ch1.mpt_pid, &mpt1_old),
        (ch2.mpt_pid, &mpt2),
        (ch1.mpt_pid, &mpt1_new),
        (keys.emm_pid, &emm),
        (0x0110, &ecm_shared_v1),
        (0x0120, &ecm_101_v0),
    ] {
        for pkt in si_pkt
            .packetize_signaling(pid, 0x1000_0000, true, msg)
            .unwrap()
        {
            let hcip = build_compressed_hcip_payload(0, sn.next_sn(0), &pkt).unwrap();
            wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
        }
    }
    let mpu1 = make_encrypted_mpu_mmtp(
        ch1.video_pid,
        0x1000_1000,
        1,
        ScrambleControl::Even,
        &ks1,
        &[0x88; 24],
    );
    let mpu2 = make_encrypted_mpu_mmtp(
        ch2.video_pid,
        0x1000_1000,
        1,
        ScrambleControl::Even,
        &ks2,
        &[0x99; 24],
    );
    for pkt in [mpu1, mpu2] {
        let hcip = build_compressed_hcip_payload(0, sn.next_sn(0), &pkt).unwrap();
        wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
    }

    let mut decoder = DecoderPipeline::new(DecoderConfig::new(server.local_addr().to_string()));
    let mut decoded = Vec::new();
    let stats = decoder.run(wire.as_slice(), &mut decoded).unwrap();
    // 0x0110 からは 102 のみ 1 回、0x0120 からは 101 のみ 1 回呼ばれる
    assert_eq!(stats.ecm_rpc_sent, 2);
    assert_eq!(stats.vcas_rpc_errors, 0);
    assert_eq!(stats.mpu_packets_decrypted, 2);

    server.stop_and_join();
}

#[test]
fn decoder_ecm_cache_distinguishes_body_with_same_version_number() {
    let keys = default_test_keys();
    let ch = default_test_channel();

    let plt_msg = build_test_pa_plt(&ch, 1);
    let mpt_ca = rewrite_pa_mpt_add_ca(
        &build_test_pa_mpt(&ch, 1),
        keys.ca_system_id,
        keys.ecm_pid,
        &[],
        SCRAMBLER_SYSTEM_AES128,
        false,
    )
    .unwrap();
    let cat_msg =
        build_ca_cat(0, keys.ca_system_id, keys.emm_pid, SCRAMBLER_SYSTEM_AES128).unwrap();

    let kw = crate::crypto::SecretKey128::new([0x15; 16]);
    let ks1_odd = crate::crypto::SecretKey128::new([0x21; 16]);
    let ks1_even = crate::crypto::SecretKey128::new([0x22; 16]);
    let ks2_odd = crate::crypto::SecretKey128::new([0x31; 16]);
    let ks2_even = crate::crypto::SecretKey128::new([0x32; 16]);

    let emm = build_m2_section_message(
        TABLE_ID_EMM,
        keys.ca_system_id,
        0,
        &build_part3_emm_payload(
            keys.cas_module_id,
            keys.broadcaster_id,
            &keys.master_key,
            1,
            0,
            0,
            &kw,
        ),
    )
    .unwrap();
    // 同一 version_number 0 で本文だけが異なる 2 種類の ECM を作成する
    let ecm_a = build_m2_section_message(
        TABLE_ID_ECM,
        ch.service_id,
        0,
        &build_part3_ecm_payload(
            keys.broadcaster_id,
            1,
            &kw,
            &ks1_odd,
            &ks1_even,
            0,
            ch.service_id,
        ),
    )
    .unwrap();
    let ecm_b = build_m2_section_message(
        TABLE_ID_ECM,
        ch.service_id,
        0,
        &build_part3_ecm_payload(
            keys.broadcaster_id,
            1,
            &kw,
            &ks2_odd,
            &ks2_even,
            1,
            ch.service_id,
        ),
    )
    .unwrap();

    let mut state = VcasState::new(
        keys.ca_system_id,
        keys.cas_module_id,
        keys.broadcaster_id,
        keys.master_key.clone(),
    );
    state.register_service(ch.service_id, keys.broadcaster_id, true);
    let server = VcasServerHandle::spawn(
        "127.0.0.1:0",
        Arc::new(RwLock::new(state)),
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let plain1 = [0xAA; 24];
    let plain2 = [0xBB; 24];
    let mut si_pkt = MmtpSignalingPacketizer::new();
    let mut sn = HcipSequenceRewriter::new();
    let mut wire = Vec::new();

    for (pid, msg) in [
        (PID_CAT, &cat_msg),
        (PID_PLT, &plt_msg),
        (ch.mpt_pid, &mpt_ca),
        (keys.emm_pid, &emm),
        (keys.ecm_pid, &ecm_a),
        (keys.ecm_pid, &ecm_a),
    ] {
        for pkt in si_pkt
            .packetize_signaling(pid, 0x1000_0000, true, msg)
            .unwrap()
        {
            let hcip = build_compressed_hcip_payload(0, sn.next_sn(0), &pkt).unwrap();
            wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
        }
    }
    let mpu1 = make_encrypted_mpu_mmtp(
        ch.video_pid,
        0x1000_1000,
        1,
        ScrambleControl::Even,
        &ks1_even,
        &plain1,
    );
    let hcip_m1 = build_compressed_hcip_payload(0, sn.next_sn(0), &mpu1).unwrap();
    wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip_m1).unwrap());

    for msg in [&ecm_b, &ecm_b] {
        for pkt in si_pkt
            .packetize_signaling(keys.ecm_pid, 0x1000_2000, true, msg)
            .unwrap()
        {
            let hcip = build_compressed_hcip_payload(0, sn.next_sn(0), &pkt).unwrap();
            wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
        }
    }
    let mpu2 = make_encrypted_mpu_mmtp(
        ch.video_pid,
        0x1000_3000,
        2,
        ScrambleControl::Even,
        &ks2_even,
        &plain2,
    );
    let hcip_m2 = build_compressed_hcip_payload(0, sn.next_sn(0), &mpu2).unwrap();
    wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip_m2).unwrap());

    let mut decoder = DecoderPipeline::new(DecoderConfig::new(server.local_addr().to_string()));
    let mut decoded = Vec::new();
    let stats = decoder.run(wire.as_slice(), &mut decoded).unwrap();

    assert_eq!(stats.ecm_rpc_sent, 2);
    assert_eq!(stats.ecm_cache_hits, 2);
    assert_eq!(stats.mpu_packets_decrypted, 2);
    assert_eq!(stats.mpu_dropped_missing_key, 0);

    let mut recovered = Vec::new();
    for p in read_all_tlv_packets(&decoded) {
        if p.packet_type == TlvPacketType::Hcip {
            let h = parse_hcip(&p.payload).unwrap();
            let m = &p.payload[h.mmtp_offset..];
            let hdr = parse_mmtp_header(m).unwrap();
            if hdr.payload_type == MMTP_PAYLOAD_TYPE_MPU {
                recovered.push(m[hdr.payload_offset + MPU_CLEAR_HEADER_LEN..].to_vec());
            }
        }
    }
    assert_eq!(recovered, vec![plain1.to_vec(), plain2.to_vec()]);

    server.stop_and_join();
}

// 不正 HCIP ヘッダと不正 MMTP ヘッダのテスト用 TLV パケットを生成する
fn build_malformed_tlv_packets() -> (Vec<u8>, Vec<u8>) {
    // 3 バイト未満で parse_hcip が必ず失敗する TLV パケット
    let bad_hcip_tlv = encode_tlv_packet(TlvPacketType::Hcip, &[0x00, 0x00]).unwrap();
    // 圧縮 HCIP ヘッダの後ろに 2 バイトしかなく parse_mmtp_header が失敗する TLV パケット
    let bad_mmtp_tlv =
        encode_tlv_packet(TlvPacketType::Hcip, &[0x00, 0x00, 0x61, 0x00, 0x00]).unwrap();
    (bad_hcip_tlv, bad_mmtp_tlv)
}

#[test]
fn skips_transient_malformed_packets_and_resets_timer_on_valid_packet() {
    let keys = default_test_keys();
    let ch = default_test_channel();
    let (bad_hcip_tlv, bad_mmtp_tlv) = build_malformed_tlv_packets();

    let (valid_stream, _, _, _) = build_synthetic_stream(2, 4096);
    let extra_mpu = make_mpu_mmtp_packet(ch.video_pid, 0x1001_0000, 99, &[0x55; 24]);
    let extra_hcip = build_compressed_hcip_payload(0, 15, &extra_mpu).unwrap();
    let extra_tlv = encode_tlv_packet(TlvPacketType::Hcip, &extra_hcip).unwrap();

    // 累積時間 170ms 以上でも有効パケットでタイマがリセットされタイムアウト 150ms を超えない構成
    let enc_reader = DelayedChunkReader::new(vec![
        (Duration::ZERO, bad_hcip_tlv.clone()),
        (Duration::from_millis(110), valid_stream),
        (Duration::ZERO, bad_mmtp_tlv.clone()),
        (Duration::from_millis(60), bad_hcip_tlv.clone()),
        (Duration::ZERO, extra_tlv),
    ]);

    let mut enc_cfg = EncoderConfig::from_keys(keys.clone());
    enc_cfg.malformed_packet_timeout = Duration::from_millis(150);
    let mut encoder = EncoderPipeline::new(enc_cfg, None).unwrap();
    let mut encoded = Vec::new();
    let enc_stats = encoder.run(enc_reader, &mut encoded).unwrap();
    assert_eq!(enc_stats.malformed_packets_skipped, 3);
    assert_eq!(enc_stats.mpu_packets_encrypted, 5);

    // デコーダでも同様に一時的な不正パケットをスキップし有効パケットで連続計測がリセットされる
    let mut state = VcasState::new(
        keys.ca_system_id,
        keys.cas_module_id,
        keys.broadcaster_id,
        keys.master_key.clone(),
    );
    state.register_service(ch.service_id, keys.broadcaster_id, true);
    let server = VcasServerHandle::spawn(
        "127.0.0.1:0",
        Arc::new(RwLock::new(state)),
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let encoded_pkts = read_all_tlv_packets(&encoded);
    let split_at = encoded_pkts.len() - 1;
    let mut first_valid_bytes = Vec::new();
    for pkt in &encoded_pkts[..split_at] {
        first_valid_bytes
            .extend_from_slice(&encode_tlv_packet(pkt.packet_type, &pkt.payload).unwrap());
    }
    let last_pkt = &encoded_pkts[split_at];
    let last_valid_bytes = encode_tlv_packet(last_pkt.packet_type, &last_pkt.payload).unwrap();

    let dec_reader = DelayedChunkReader::new(vec![
        (Duration::ZERO, bad_hcip_tlv),
        (Duration::from_millis(110), first_valid_bytes),
        (Duration::ZERO, bad_mmtp_tlv.clone()),
        (Duration::from_millis(60), bad_mmtp_tlv),
        (Duration::ZERO, last_valid_bytes),
    ]);

    let mut dec_cfg = DecoderConfig::new(server.local_addr().to_string());
    dec_cfg.malformed_packet_timeout = Duration::from_millis(150);
    let mut decoder = DecoderPipeline::new(dec_cfg);
    let mut decoded = Vec::new();
    let dec_stats = decoder.run(dec_reader, &mut decoded).unwrap();
    assert_eq!(dec_stats.malformed_packets_skipped, 3);
    assert_eq!(dec_stats.mpu_packets_decrypted, 5);

    server.stop_and_join();
}

#[test]
fn returns_error_when_continuous_malformed_exceeds_timeout() {
    let keys = default_test_keys();
    let (bad_hcip_tlv, bad_mmtp_tlv) = build_malformed_tlv_packets();

    let mut enc_cfg = EncoderConfig::from_keys(keys.clone());
    enc_cfg.malformed_packet_timeout = Duration::from_millis(50);
    let mut encoder = EncoderPipeline::new(enc_cfg, None).unwrap();
    let enc_reader = DelayedChunkReader::new(vec![
        (Duration::ZERO, bad_hcip_tlv.clone()),
        (Duration::from_millis(70), bad_mmtp_tlv.clone()),
    ]);
    let mut out = Vec::new();
    let enc_err = encoder.run(enc_reader, &mut out).unwrap_err();
    assert!(matches!(enc_err, PipelineError::Mmtp(_)));

    // タイムアウト 0 指定時は最初の不正パケットで即時エラーを返す
    let mut enc_zero_cfg = EncoderConfig::from_keys(keys);
    enc_zero_cfg.malformed_packet_timeout = Duration::ZERO;
    let mut enc_zero = EncoderPipeline::new(enc_zero_cfg, None).unwrap();
    let enc_zero_err = enc_zero.run(bad_hcip_tlv.as_slice(), &mut out).unwrap_err();
    assert!(matches!(enc_zero_err, PipelineError::Hcip(_)));

    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let unused_addr = probe.local_addr().unwrap().to_string();
    drop(probe);

    let mut dec_cfg = DecoderConfig::new(unused_addr);
    dec_cfg.vcas_timeout_ms = 20;
    dec_cfg.malformed_packet_timeout = Duration::from_millis(50);
    let mut decoder = DecoderPipeline::new(dec_cfg);
    let dec_reader = DelayedChunkReader::new(vec![
        (Duration::ZERO, bad_mmtp_tlv),
        (Duration::from_millis(70), bad_hcip_tlv),
    ]);
    let dec_err = decoder.run(dec_reader, &mut out).unwrap_err();
    assert!(matches!(dec_err, PipelineError::Hcip(_)));
}

#[test]
fn returns_error_on_eof_with_only_malformed_packets() {
    let keys = default_test_keys();
    let (bad_hcip_tlv, bad_mmtp_tlv) = build_malformed_tlv_packets();

    // 非 HCIP の Null パケットが混在しても有効 HCIP または MMTP が 0 件なら EOF でエラーとなる
    let mut only_malformed = Vec::new();
    only_malformed.extend_from_slice(&encode_tlv_packet(TlvPacketType::Null, &[0xFF; 4]).unwrap());
    only_malformed.extend_from_slice(&bad_hcip_tlv);
    only_malformed.extend_from_slice(&bad_mmtp_tlv);

    let mut encoder = EncoderPipeline::new(EncoderConfig::from_keys(keys), None).unwrap();
    let mut out = Vec::new();
    let enc_err = encoder
        .run(only_malformed.as_slice(), &mut out)
        .unwrap_err();
    assert!(matches!(enc_err, PipelineError::Mmtp(_)));

    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let unused_addr = probe.local_addr().unwrap().to_string();
    drop(probe);

    let mut dec_cfg = DecoderConfig::new(unused_addr);
    dec_cfg.vcas_timeout_ms = 20;
    let mut decoder = DecoderPipeline::new(dec_cfg);
    let dec_err = decoder
        .run(only_malformed.as_slice(), &mut out)
        .unwrap_err();
    assert!(matches!(dec_err, PipelineError::Mmtp(_)));
}

#[test]
fn decoder_clears_all_ecm_pid_caches_for_service_on_error() {
    use crate::tables::{
        build_access_control_descriptor, build_scrambler_descriptor, MSG_ID_PA, TABLE_ID_MPT,
    };

    let keys = default_test_keys();
    let ch = default_test_channel();
    let primary_ecm_pid = 0x0110u16;
    let secondary_ecm_pid = 0x0120u16;

    // 同一サービスが 2 つの ECM PID を広告する MPT を生成する
    let mut mpt_descs = Vec::new();
    mpt_descs.extend_from_slice(&build_access_control_descriptor(
        keys.ca_system_id,
        primary_ecm_pid,
    ));
    mpt_descs.extend_from_slice(&build_access_control_descriptor(
        keys.ca_system_id,
        secondary_ecm_pid,
    ));
    mpt_descs.extend_from_slice(&build_scrambler_descriptor());
    let mut mpt_body = Vec::new();
    mpt_body.push(0x00);
    mpt_body.push(2);
    mpt_body.extend_from_slice(&ch.service_id.to_be_bytes());
    mpt_body.extend_from_slice(&(mpt_descs.len() as u16).to_be_bytes());
    mpt_body.extend_from_slice(&mpt_descs);
    mpt_body.push(1);
    mpt_body.push(0x00);
    mpt_body.extend_from_slice(&0u32.to_be_bytes());
    mpt_body.push(4);
    mpt_body.extend_from_slice(b"vid0");
    mpt_body.extend_from_slice(b"hev1");
    mpt_body.push(0x00);
    mpt_body.push(1);
    mpt_body.push(0x00);
    mpt_body.extend_from_slice(&ch.video_pid.to_be_bytes());
    mpt_body.extend_from_slice(&0u16.to_be_bytes());
    let pa_len = (1 + 4 + mpt_body.len()) as u32;
    let mut dual_ecm_mpt = Vec::new();
    dual_ecm_mpt.extend_from_slice(&MSG_ID_PA.to_be_bytes());
    dual_ecm_mpt.push(1);
    dual_ecm_mpt.extend_from_slice(&pa_len.to_be_bytes());
    dual_ecm_mpt.push(0x00);
    dual_ecm_mpt.push(TABLE_ID_MPT);
    dual_ecm_mpt.push(1);
    dual_ecm_mpt.extend_from_slice(&(mpt_body.len() as u16).to_be_bytes());
    dual_ecm_mpt.extend_from_slice(&mpt_body);

    let cat_msg =
        build_ca_cat(0, keys.ca_system_id, keys.emm_pid, SCRAMBLER_SYSTEM_AES128).unwrap();
    let plt_msg = build_test_pa_plt(&ch, 1);

    let kw = crate::crypto::SecretKey128::new([0x19; 16]);
    let ks_odd = crate::crypto::SecretKey128::new([0x29; 16]);
    let ks_even = crate::crypto::SecretKey128::new([0x39; 16]);
    let emm = build_m2_section_message(
        TABLE_ID_EMM,
        keys.ca_system_id,
        0,
        &build_part3_emm_payload(
            keys.cas_module_id,
            keys.broadcaster_id,
            &keys.master_key,
            1,
            0,
            0,
            &kw,
        ),
    )
    .unwrap();
    let ecm_ok = build_m2_section_message(
        TABLE_ID_ECM,
        ch.service_id,
        0,
        &build_part3_ecm_payload(
            keys.broadcaster_id,
            1,
            &kw,
            &ks_odd,
            &ks_even,
            0,
            ch.service_id,
        ),
    )
    .unwrap();
    let ecm_bad = build_m2_section_message(TABLE_ID_ECM, ch.service_id, 1, &[0xFF; 16]).unwrap();

    let mut state = VcasState::new(
        keys.ca_system_id,
        keys.cas_module_id,
        keys.broadcaster_id,
        keys.master_key.clone(),
    );
    state.register_service(ch.service_id, keys.broadcaster_id, true);
    let server = VcasServerHandle::spawn(
        "127.0.0.1:0",
        Arc::new(RwLock::new(state)),
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let plain = [0xAB; 24];
    let mut si_pkt = MmtpSignalingPacketizer::new();
    let mut sn = HcipSequenceRewriter::new();
    let mut wire = Vec::new();
    for (pid, msg) in [
        (PID_CAT, &cat_msg),
        (PID_PLT, &plt_msg),
        (ch.mpt_pid, &dual_ecm_mpt),
        (keys.emm_pid, &emm),
        (primary_ecm_pid, &ecm_ok),
        (secondary_ecm_pid, &ecm_bad),
        (primary_ecm_pid, &ecm_ok),
    ] {
        for pkt in si_pkt
            .packetize_signaling(pid, 0x1000_0000, true, msg)
            .unwrap()
        {
            let hcip = build_compressed_hcip_payload(0, sn.next_sn(0), &pkt).unwrap();
            wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
        }
    }
    let mpu = make_encrypted_mpu_mmtp(
        ch.video_pid,
        0x1000_1000,
        1,
        ScrambleControl::Even,
        &ks_even,
        &plain,
    );
    let hcip_mpu = build_compressed_hcip_payload(0, sn.next_sn(0), &mpu).unwrap();
    wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip_mpu).unwrap());

    let mut decoder = DecoderPipeline::new(DecoderConfig::new(server.local_addr().to_string()));
    let mut decoded = Vec::new();
    let stats = decoder.run(wire.as_slice(), &mut decoded).unwrap();

    // 副 PID 失敗で主 PID のキャッシュも破棄され再送で鍵が復旧する
    assert_eq!(stats.ecm_rpc_sent, 3);
    assert_eq!(stats.ecm_cache_hits, 0);
    assert_eq!(stats.vcas_rpc_errors, 1);
    assert_eq!(stats.mpu_packets_decrypted, 1);
    assert_eq!(stats.mpu_dropped_missing_key, 0);

    server.stop_and_join();
}

// 複数サービスを列挙した PA 形式 PLT メッセージを生成する
fn build_multi_service_plt(
    version: u8,
    channels: &[&crate::tables::test_fixtures::TestChannel],
) -> Vec<u8> {
    use crate::tables::{MSG_ID_PA, TABLE_ID_PLT};

    let mut body = Vec::new();
    body.push(channels.len() as u8);
    for ch in channels {
        body.push(2);
        body.extend_from_slice(&ch.service_id.to_be_bytes());
        body.push(0x00);
        body.extend_from_slice(&ch.mpt_pid.to_be_bytes());
    }
    body.push(0);
    let pa_len = (1 + 4 + body.len()) as u32;
    let mut msg = Vec::new();
    msg.extend_from_slice(&MSG_ID_PA.to_be_bytes());
    msg.push(version);
    msg.extend_from_slice(&pa_len.to_be_bytes());
    msg.push(0x00);
    msg.push(TABLE_ID_PLT);
    msg.push(version);
    msg.extend_from_slice(&(body.len() as u16).to_be_bytes());
    msg.extend_from_slice(&body);
    msg
}

#[test]
fn encoder_waits_in_clear_on_plt_mismatch_then_binds_on_match() {
    use crate::tables::test_fixtures::TestChannel;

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
    let ch3 = TestChannel {
        service_id: 103,
        mpt_pid: 0x0012,
        video_pid: 0x0300,
        audio_pid: 0x0301,
    };

    let push_si = |si_pkt: &mut MmtpSignalingPacketizer,
                   sn: &mut HcipSequenceRewriter,
                   wire: &mut Vec<u8>,
                   pid: u16,
                   ts: u32,
                   msg: &[u8]| {
        for pkt in si_pkt.packetize_signaling(pid, ts, true, msg).unwrap() {
            let hcip = build_compressed_hcip_payload(0, sn.next_sn(0), &pkt).unwrap();
            wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
        }
    };
    let push_mpu =
        |sn: &mut HcipSequenceRewriter, wire: &mut Vec<u8>, pid: u16, ts: u32, seq: u32| {
            let pkt = make_mpu_mmtp_packet(pid, ts, seq, &[0x44; 24]);
            let hcip = build_compressed_hcip_payload(0, sn.next_sn(0), &pkt).unwrap();
            wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
        };

    // 単一サービス PLT と複数サービス PLT の双方で未一致待機から一致後暗号化へ遷移することを検証する
    for multi in [false, true] {
        let mut si_pkt = MmtpSignalingPacketizer::new();
        let mut sn = HcipSequenceRewriter::new();
        let mut wire = Vec::new();

        let plt_miss = if multi {
            build_multi_service_plt(1, &[&ch1, &ch3])
        } else {
            build_test_pa_plt(&ch1, 1)
        };
        let mpt1 = build_test_pa_mpt(&ch1, 1);
        let mpt2 = build_test_pa_mpt(&ch2, 1);
        let mpt3 = build_test_pa_mpt(&ch3, 1);

        // 不一致区間の PLT と MPT と MPU を投入する
        push_si(
            &mut si_pkt,
            &mut sn,
            &mut wire,
            PID_PLT,
            0x1000_0000,
            &plt_miss,
        );
        push_si(
            &mut si_pkt,
            &mut sn,
            &mut wire,
            PID_PLT,
            0x1000_0100,
            &plt_miss,
        );
        push_si(
            &mut si_pkt,
            &mut sn,
            &mut wire,
            ch1.mpt_pid,
            0x1000_0200,
            &mpt1,
        );
        if multi {
            push_si(
                &mut si_pkt,
                &mut sn,
                &mut wire,
                ch3.mpt_pid,
                0x1000_0300,
                &mpt3,
            );
        }
        push_mpu(&mut sn, &mut wire, ch1.video_pid, 0x1000_1000, 0);
        push_mpu(&mut sn, &mut wire, ch2.video_pid, 0x1000_1100, 0);

        // 指定 SID 102 を含む PLT 到着後に 102 のみ暗号化される
        let plt_hit = if multi {
            build_multi_service_plt(2, &[&ch1, &ch2])
        } else {
            build_test_pa_plt(&ch2, 2)
        };
        push_si(
            &mut si_pkt,
            &mut sn,
            &mut wire,
            PID_PLT,
            0x1000_2000,
            &plt_hit,
        );
        push_si(
            &mut si_pkt,
            &mut sn,
            &mut wire,
            ch2.mpt_pid,
            0x1000_2100,
            &mpt2,
        );
        push_mpu(&mut sn, &mut wire, ch1.video_pid, 0x1000_3000, 1);
        push_mpu(&mut sn, &mut wire, ch2.video_pid, 0x1000_3100, 1);
        push_mpu(&mut sn, &mut wire, ch2.audio_pid, 0x1000_3200, 1);

        let keys = default_test_keys();
        let mut cfg = EncoderConfig::from_keys(keys);
        cfg.service_id = Some(ch2.service_id);
        let mut enc = EncoderPipeline::new(cfg, None).unwrap();
        let mut out = Vec::new();
        let stats = enc.run(wire.as_slice(), &mut out).unwrap();

        assert_eq!(stats.mpt_rewritten, 1);
        assert_eq!(stats.mpu_packets_encrypted, 2);
        assert_eq!(stats.mpu_packets_passthrough, 3);
        assert!(stats.ecm_packets_emitted >= 1);
        assert!(stats.emm_packets_emitted >= 1);

        for p in read_all_tlv_packets(&out) {
            if p.packet_type == TlvPacketType::Hcip {
                let h = parse_hcip(&p.payload).unwrap();
                let m = &p.payload[h.mmtp_offset..];
                let hdr = parse_mmtp_header(m).unwrap();
                if hdr.payload_type == MMTP_PAYLOAD_TYPE_MPU {
                    let ext = parse_scramble_extension(m, &hdr).unwrap();
                    if hdr.packet_id == ch1.video_pid
                        || (hdr.packet_id == ch2.video_pid && hdr.packet_sequence_number == 0)
                    {
                        assert!(ext.is_none());
                    } else {
                        assert!(ext.is_some());
                    }
                }
            }
        }
    }
}

#[test]
fn decoder_clears_stale_keys_on_mpt_ca_change_but_keeps_on_identical_retransmit() {
    use crate::tables::{
        build_access_control_descriptor, build_scrambler_descriptor, MSG_ID_PA, TABLE_ID_MPT,
    };

    let keys = default_test_keys();
    let ch = default_test_channel();

    let build_mpt_with_ca_pairs = |version: u8, pairs: &[(u16, u16)]| -> Vec<u8> {
        let mut descs = Vec::new();
        for &(ca_id, ecm_pid) in pairs {
            descs.extend_from_slice(&build_access_control_descriptor(ca_id, ecm_pid));
        }
        if !pairs.is_empty() {
            descs.extend_from_slice(&build_scrambler_descriptor());
        }
        let mut body = Vec::new();
        body.push(0x00);
        body.push(2);
        body.extend_from_slice(&ch.service_id.to_be_bytes());
        body.extend_from_slice(&(descs.len() as u16).to_be_bytes());
        body.extend_from_slice(&descs);
        body.push(1);
        body.push(0x00);
        body.extend_from_slice(&0u32.to_be_bytes());
        body.push(4);
        body.extend_from_slice(b"vid0");
        body.extend_from_slice(b"hev1");
        body.push(0x00);
        body.push(1);
        body.push(0x00);
        body.extend_from_slice(&ch.video_pid.to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes());
        let pa_len = (1 + 4 + body.len()) as u32;
        let mut msg = Vec::new();
        msg.extend_from_slice(&MSG_ID_PA.to_be_bytes());
        msg.push(version);
        msg.extend_from_slice(&pa_len.to_be_bytes());
        msg.push(0x00);
        msg.push(TABLE_ID_MPT);
        msg.push(version);
        msg.extend_from_slice(&(body.len() as u16).to_be_bytes());
        msg.extend_from_slice(&body);
        msg
    };

    let cat_msg =
        build_ca_cat(0, keys.ca_system_id, keys.emm_pid, SCRAMBLER_SYSTEM_AES128).unwrap();
    let plt_msg = build_test_pa_plt(&ch, 1);
    let mpt_v1 = build_mpt_with_ca_pairs(1, &[(keys.ca_system_id, 0x0110), (0xFFFA, 0x0115)]);
    let mpt_v1_reordered =
        build_mpt_with_ca_pairs(1, &[(0xFFFA, 0x0115), (keys.ca_system_id, 0x0110)]);
    let mpt_no_ca = build_mpt_with_ca_pairs(2, &[]);
    let mpt_pid_old = build_mpt_with_ca_pairs(3, &[(keys.ca_system_id, 0x0120)]);
    let mpt_pid_new = build_mpt_with_ca_pairs(4, &[(keys.ca_system_id, 0x0130)]);

    let kw = crate::crypto::SecretKey128::new([0x71; 16]);
    let ks = crate::crypto::SecretKey128::new([0x81; 16]);
    let emm = build_m2_section_message(
        TABLE_ID_EMM,
        0x0000,
        0,
        &build_part3_emm_payload(
            keys.cas_module_id,
            keys.broadcaster_id,
            &keys.master_key,
            1,
            0,
            0,
            &kw,
        ),
    )
    .unwrap();
    let ecm = build_m2_section_message(
        TABLE_ID_ECM,
        0x0000,
        0,
        &build_part3_ecm_payload(keys.broadcaster_id, 1, &kw, &ks, &ks, 0, ch.service_id),
    )
    .unwrap();

    let mut state = VcasState::new(
        keys.ca_system_id,
        keys.cas_module_id,
        keys.broadcaster_id,
        keys.master_key.clone(),
    );
    state.register_service(ch.service_id, keys.broadcaster_id, true);
    let server = VcasServerHandle::spawn(
        "127.0.0.1:0",
        Arc::new(RwLock::new(state)),
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let mut decoder = DecoderPipeline::new(DecoderConfig::new(server.local_addr().to_string()));
    let mut si_pkt = MmtpSignalingPacketizer::new();
    let mut sn = HcipSequenceRewriter::new();

    let run_stage = |dec: &mut DecoderPipeline,
                     si: &mut MmtpSignalingPacketizer,
                     sn_gen: &mut HcipSequenceRewriter,
                     sis: &[(u16, &[u8])],
                     mpu_seq: u32|
     -> DecoderStats {
        let mut wire = Vec::new();
        for &(pid, msg) in sis {
            for pkt in si.packetize_signaling(pid, 0x1000_0000, true, msg).unwrap() {
                let hcip = build_compressed_hcip_payload(0, sn_gen.next_sn(0), &pkt).unwrap();
                wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
            }
        }
        let mpu = make_encrypted_mpu_mmtp(
            ch.video_pid,
            0x1000_1000 + mpu_seq * 1000,
            mpu_seq,
            ScrambleControl::Even,
            &ks,
            &[0x33; 24],
        );
        let hcip_mpu = build_compressed_hcip_payload(0, sn_gen.next_sn(0), &mpu).unwrap();
        wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip_mpu).unwrap());
        let mut out = Vec::new();
        dec.run(wire.as_slice(), &mut out).unwrap()
    };

    // 初回ロードで復号可能になる
    let s1 = run_stage(
        &mut decoder,
        &mut si_pkt,
        &mut sn,
        &[
            (PID_CAT, &cat_msg),
            (PID_PLT, &plt_msg),
            (ch.mpt_pid, &mpt_v1),
            (keys.emm_pid, &emm),
            (0x0110, &ecm),
        ],
        1,
    );
    assert_eq!(s1.mpu_packets_decrypted, 1);
    assert_eq!(s1.mpu_dropped_missing_key, 0);

    // 同一集合の周期再送 MPT では順序が違っても鍵を維持する
    let s2 = run_stage(
        &mut decoder,
        &mut si_pkt,
        &mut sn,
        &[(ch.mpt_pid, &mpt_v1), (ch.mpt_pid, &mpt_v1_reordered)],
        2,
    );
    assert_eq!(s2.mpu_packets_decrypted, 1);
    assert_eq!(s2.mpu_dropped_missing_key, 0);

    // CA 記述子が削除された MPT 更新では古い鍵が破棄される
    let s3 = run_stage(
        &mut decoder,
        &mut si_pkt,
        &mut sn,
        &[(ch.mpt_pid, &mpt_no_ca)],
        3,
    );
    assert_eq!(s3.mpu_packets_decrypted, 0);
    assert_eq!(s3.mpu_dropped_missing_key, 1);

    // 別 ECM PID へ再登録して復号復旧後、ECM PID 変更で再び古い鍵が破棄される
    let s4 = run_stage(
        &mut decoder,
        &mut si_pkt,
        &mut sn,
        &[(ch.mpt_pid, &mpt_pid_old), (0x0120, &ecm)],
        4,
    );
    assert_eq!(s4.mpu_packets_decrypted, 1);
    assert_eq!(s4.mpu_dropped_missing_key, 0);

    let s5 = run_stage(
        &mut decoder,
        &mut si_pkt,
        &mut sn,
        &[(ch.mpt_pid, &mpt_pid_new)],
        5,
    );
    assert_eq!(s5.mpu_packets_decrypted, 0);
    assert_eq!(s5.mpu_dropped_missing_key, 1);

    server.stop_and_join();
}

#[test]
fn decoder_skips_emm_items_shorter_than_six_bytes() {
    let my_cas_id = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
    for len in 0..6usize {
        assert!(!decoder::is_emm_item_for_module(
            &my_cas_id[..len],
            &my_cas_id
        ));
    }
    assert!(!decoder::is_emm_item_for_module(
        &[0x01, 0x02, 0x03, 0x04, 0x05, 0xFF, 0x02, 0x01, 0x01],
        &my_cas_id
    ));
    assert!(decoder::is_emm_item_for_module(
        &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x02, 0x01, 0x01],
        &my_cas_id
    ));

    // パイプライン経由でも 6 バイト未満の EMM 本体は request_emm へ送信されない
    let keys = default_test_keys();
    let ch = default_test_channel();
    let cat_msg =
        build_ca_cat(0, keys.ca_system_id, keys.emm_pid, SCRAMBLER_SYSTEM_AES128).unwrap();
    let short_emm =
        build_m2_section_message(TABLE_ID_EMM, 0x0000, 0, &keys.cas_module_id[..5]).unwrap();

    let mut state = VcasState::new(
        keys.ca_system_id,
        keys.cas_module_id,
        keys.broadcaster_id,
        keys.master_key.clone(),
    );
    state.register_service(ch.service_id, keys.broadcaster_id, true);
    let server = VcasServerHandle::spawn(
        "127.0.0.1:0",
        Arc::new(RwLock::new(state)),
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let mut si_pkt = MmtpSignalingPacketizer::new();
    let mut sn = HcipSequenceRewriter::new();
    let mut wire = Vec::new();
    for (pid, msg) in [(PID_CAT, &cat_msg), (keys.emm_pid, &short_emm)] {
        for pkt in si_pkt
            .packetize_signaling(pid, 0x1000_0000, true, msg)
            .unwrap()
        {
            let hcip = build_compressed_hcip_payload(0, sn.next_sn(0), &pkt).unwrap();
            wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
        }
    }

    let mut dec = DecoderPipeline::new(DecoderConfig::new(server.local_addr().to_string()));
    let mut out = Vec::new();
    let stats = dec.run(wire.as_slice(), &mut out).unwrap();
    assert_eq!(stats.emm_rpc_sent, 0);
    assert_eq!(stats.vcas_rpc_errors, 0);

    server.stop_and_join();
}

#[test]
fn encoder_external_cas_handles_transient_ecm_error_gracefully() {
    use crate::vcas_proto::{
        decode_gen_ecm_req_payload, encode_gen_ecm_res_payload, encode_gen_emm_res_payload,
        encode_init_res_payload, read_frame, write_frame, VcasCmd, VcasFrame, VcasStatus,
    };
    use std::net::TcpListener;
    use std::sync::Mutex;

    let keys = default_test_keys();
    let ca_system_id = keys.ca_system_id;
    let cas_module_id = keys.cas_module_id;
    let seen_elapsed = Arc::new(Mutex::new(Vec::<u64>::new()));
    let seen_srv = Arc::clone(&seen_elapsed);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut ecm_calls = 0usize;
        while let Ok(req) = read_frame(&mut stream) {
            let res = match req.cmd {
                VcasCmd::InitReq => VcasFrame {
                    cmd: VcasCmd::InitRes,
                    status: VcasStatus::Ok,
                    payload: encode_init_res_payload(ca_system_id, cas_module_id),
                },
                VcasCmd::GenEmmReq => VcasFrame {
                    cmd: VcasCmd::GenEmmRes,
                    status: VcasStatus::Ok,
                    payload: encode_gen_emm_res_payload(&[vec![0x01; 9]]).unwrap(),
                },
                VcasCmd::GenEcmReq => {
                    let (_sid, elapsed_ms) = decode_gen_ecm_req_payload(&req.payload).unwrap();
                    seen_srv.lock().unwrap().push(elapsed_ms);
                    ecm_calls += 1;
                    if ecm_calls == 2 {
                        VcasFrame {
                            cmd: VcasCmd::GenEcmRes,
                            status: VcasStatus::InternalError,
                            payload: Vec::new(),
                        }
                    } else {
                        VcasFrame {
                            cmd: VcasCmd::GenEcmRes,
                            status: VcasStatus::Ok,
                            payload: encode_gen_ecm_res_payload(
                                0,
                                false,
                                &[0x11; 16],
                                &[0x22; 16],
                                &[0xAA; 16],
                            )
                            .unwrap(),
                        }
                    }
                }
                other => VcasFrame {
                    cmd: other,
                    status: VcasStatus::UnsupportedCmd,
                    payload: Vec::new(),
                },
            };
            if write_frame(&mut stream, &res).is_err() {
                break;
            }
        }
    });

    // 3 回 ECM を送出するストリームを作成し 2 回目失敗が非致命計上されることを検証する
    let step_ticks = (150u32 << 16) / 1000;
    let (input_stream, _, _, _) = build_synthetic_stream(3, step_ticks);
    let mut enc_cfg = EncoderConfig::from_keys(keys);
    enc_cfg.external_cas_addr = Some(addr);
    enc_cfg.ecm_interval_ms = 100;
    enc_cfg.emm_interval_ms = 0;
    enc_cfg.cat_interval_ms = 0;
    let mut encoder = EncoderPipeline::new(enc_cfg, None).unwrap();
    let mut encoded = Vec::new();
    let stats = encoder.run(input_stream.as_slice(), &mut encoded).unwrap();
    drop(encoder);
    handle.join().unwrap();

    let elapsed = seen_elapsed.lock().unwrap();
    assert_eq!(stats.external_cas_errors, 1);
    assert!(elapsed.len() >= 3);
}

#[test]
fn encoder_suppresses_explicit_target_pids_while_waiting_on_plt_mismatch() {
    use crate::tables::test_fixtures::TestChannel;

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

    let mut si_pkt = MmtpSignalingPacketizer::new();
    let mut sn = HcipSequenceRewriter::new();
    let mut wire = Vec::new();

    // 不一致 PLT の間は target_pids を明示指定しても暗号化せず初回バーストも出さない
    for pkt in si_pkt
        .packetize_signaling(PID_PLT, 0x1000_0000, true, &build_test_pa_plt(&ch1, 1))
        .unwrap()
    {
        let hcip = build_compressed_hcip_payload(0, sn.next_sn(0), &pkt).unwrap();
        wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
    }
    let m1 = make_mpu_mmtp_packet(ch2.video_pid, 0x1000_1000, 0, &[0x55; 24]);
    let h1 = build_compressed_hcip_payload(0, sn.next_sn(0), &m1).unwrap();
    wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &h1).unwrap());

    // 一致 PLT 到着後は target_pids の暗号化を開始する
    for pkt in si_pkt
        .packetize_signaling(PID_PLT, 0x1000_2000, true, &build_test_pa_plt(&ch2, 2))
        .unwrap()
    {
        let hcip = build_compressed_hcip_payload(0, sn.next_sn(0), &pkt).unwrap();
        wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
    }
    let m2 = make_mpu_mmtp_packet(ch2.video_pid, 0x1000_3000, 1, &[0x66; 24]);
    let h2 = build_compressed_hcip_payload(0, sn.next_sn(0), &m2).unwrap();
    wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &h2).unwrap());

    let mut cfg = EncoderConfig::from_keys(default_test_keys());
    cfg.service_id = Some(ch2.service_id);
    cfg.target_pids = Some(vec![ch2.video_pid]);
    let mut enc = EncoderPipeline::new(cfg, None).unwrap();
    let mut out = Vec::new();
    let stats = enc.run(wire.as_slice(), &mut out).unwrap();

    assert_eq!(stats.mpu_packets_passthrough, 1);
    assert_eq!(stats.mpu_packets_encrypted, 1);
    assert!(stats.ecm_packets_emitted >= 1);
    assert!(stats.emm_packets_emitted >= 1);

    // PLT を含まないストリームでは target_pids 明示指定で暗号化が継続動作する
    let mut no_plt_wire = Vec::new();
    let m3 = make_mpu_mmtp_packet(ch2.video_pid, 0x1000_4000, 2, &[0x77; 24]);
    let h3 = build_compressed_hcip_payload(0, 0, &m3).unwrap();
    no_plt_wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &h3).unwrap());

    let mut no_plt_cfg = EncoderConfig::from_keys(default_test_keys());
    no_plt_cfg.service_id = Some(ch2.service_id);
    no_plt_cfg.target_pids = Some(vec![ch2.video_pid]);
    let mut no_plt_enc = EncoderPipeline::new(no_plt_cfg, None).unwrap();
    let mut no_plt_out = Vec::new();
    let no_plt_stats = no_plt_enc
        .run(no_plt_wire.as_slice(), &mut no_plt_out)
        .unwrap();
    assert_eq!(no_plt_stats.mpu_packets_encrypted, 1);
    assert_eq!(no_plt_stats.mpu_packets_passthrough, 0);
}

// 任意の暗号方式・サブシステム ID で暗号化した MPU MMTP パケットを生成する
#[allow(clippy::too_many_arguments)]
fn make_encrypted_mpu_with_cipher(
    pid: u16,
    ts: u32,
    seq: u32,
    control: ScrambleControl,
    subsystem_id: Option<u8>,
    cipher: ScrambleCipher,
    ks: &crate::crypto::SecretKey128,
    payload_body: &[u8],
) -> Vec<u8> {
    let clear = make_mpu_mmtp_packet(pid, ts, seq, payload_body);
    let hdr = parse_mmtp_header(&clear).unwrap();
    let (mut enc, off) =
        upsert_scramble_extension_with_subsystem(&clear, &hdr, control, subsystem_id, None)
            .unwrap();
    let iv = build_implicit_iv(pid, seq);
    apply_ctr_in_place(
        cipher,
        ks.as_bytes(),
        &iv,
        &mut enc[off + MPU_CLEAR_HEADER_LEN..],
    );
    enc
}

// 任意の記述子ループで単一 MPT を含む PA メッセージを構築する
fn build_pa_mpt_with_descs(
    service_id: u16,
    version: u8,
    descs: &[u8],
    asset_pids: &[u16],
) -> Vec<u8> {
    use crate::tables::{MSG_ID_PA, TABLE_ID_MPT};

    let mut body = Vec::new();
    body.push(0x00);
    body.push(2);
    body.extend_from_slice(&service_id.to_be_bytes());
    body.extend_from_slice(&(descs.len() as u16).to_be_bytes());
    body.extend_from_slice(descs);
    body.push(asset_pids.len() as u8);
    for (idx, &pid) in asset_pids.iter().enumerate() {
        body.push(0x00);
        body.extend_from_slice(&0u32.to_be_bytes());
        let id = format!("ast{idx:02}");
        body.push(id.len() as u8);
        body.extend_from_slice(id.as_bytes());
        body.extend_from_slice(b"hev1");
        body.push(0x00);
        body.push(1);
        body.push(0x00);
        body.extend_from_slice(&pid.to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes());
    }
    let pa_len = (1 + 4 + body.len()) as u32;
    let mut msg = Vec::new();
    msg.extend_from_slice(&MSG_ID_PA.to_be_bytes());
    msg.push(version);
    msg.extend_from_slice(&pa_len.to_be_bytes());
    msg.push(0x00);
    msg.push(TABLE_ID_MPT);
    msg.push(version);
    msg.extend_from_slice(&(body.len() as u16).to_be_bytes());
    msg.extend_from_slice(&body);
    msg
}

// 任意の記述子ループで CAT メッセージを構築する
fn build_cat_with_descs(version: u8, descs: &[u8]) -> Vec<u8> {
    use crate::tables::{MSG_ID_CA, TABLE_ID_CAT};

    let cat_msg_len = (4 + descs.len()) as u16;
    let mut msg = Vec::new();
    msg.extend_from_slice(&MSG_ID_CA.to_be_bytes());
    msg.push(0);
    msg.extend_from_slice(&cat_msg_len.to_be_bytes());
    msg.push(TABLE_ID_CAT);
    msg.push(version & 0x1F);
    msg.extend_from_slice(&(descs.len() as u16).to_be_bytes());
    msg.extend_from_slice(descs);
    msg
}

// 0x8004 IPv6 別フロー位置情報記述子を構築する
fn build_ipv6_location_ca_desc(
    ca_system_id: u16,
    src: &[u8; 16],
    dst: &[u8; 16],
    dst_port: u16,
    packet_id: u16,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(39);
    body.extend_from_slice(&ca_system_id.to_be_bytes());
    body.push(0x02);
    body.extend_from_slice(src);
    body.extend_from_slice(dst);
    body.extend_from_slice(&dst_port.to_be_bytes());
    body.extend_from_slice(&packet_id.to_be_bytes());

    let mut desc = Vec::with_capacity(3 + body.len());
    desc.extend_from_slice(&0x8004u16.to_be_bytes());
    desc.push(body.len() as u8);
    desc.extend_from_slice(&body);
    desc
}

// 0x8006 メッセージ認証方式記述子を構築する
fn build_mac_desc(algo_id: u8) -> Vec<u8> {
    vec![0x80, 0x06, 0x01, algo_id]
}

#[test]
fn camellia128_roundtrip_and_auto_detect_via_0x8005() {
    let mut keys = default_test_keys();
    keys.cipher = ScrambleCipher::Camellia128;
    let ch = default_test_channel();

    let mut state = VcasState::new(
        keys.ca_system_id,
        keys.cas_module_id,
        keys.broadcaster_id,
        keys.master_key.clone(),
    );
    state.register_service(ch.service_id, keys.broadcaster_id, true);
    let server = VcasServerHandle::spawn(
        "127.0.0.1:0",
        Arc::new(RwLock::new(state)),
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    // エンコーダによる Camellia-128 E2E 暗号化・復号を検証する
    let (input_stream, _, video_pid, audio_pid) = build_synthetic_stream(4, 20_000);
    let mut enc_cfg = EncoderConfig::from_keys(keys.clone());
    enc_cfg.cipher = ScrambleCipher::Camellia128;
    let mut encoder = EncoderPipeline::new(enc_cfg, None).unwrap();
    let mut encoded = Vec::new();
    let enc_stats = encoder.run(input_stream.as_slice(), &mut encoded).unwrap();
    assert_eq!(enc_stats.mpu_packets_encrypted, 8);

    let mut decoder = DecoderPipeline::new(DecoderConfig::new(server.local_addr().to_string()));
    let mut decoded = Vec::new();
    let dec_stats = decoder.run(encoded.as_slice(), &mut decoded).unwrap();
    assert_eq!(dec_stats.mpu_packets_decrypted, 8);
    assert_eq!(dec_stats.unknown_cipher_dropped, 0);

    let orig_mpus: Vec<(u16, Vec<u8>)> = read_all_tlv_packets(&input_stream)
        .into_iter()
        .filter_map(|p| {
            if p.packet_type != TlvPacketType::Hcip {
                return None;
            }
            let h = parse_hcip(&p.payload).ok()?;
            let m = &p.payload[h.mmtp_offset..];
            let hdr = parse_mmtp_header(m).ok()?;
            (hdr.payload_type == MMTP_PAYLOAD_TYPE_MPU
                && (hdr.packet_id == video_pid || hdr.packet_id == audio_pid))
                .then(|| (hdr.packet_id, m[hdr.payload_offset..].to_vec()))
        })
        .collect();
    let dec_mpus: Vec<(u16, Vec<u8>)> = read_all_tlv_packets(&decoded)
        .into_iter()
        .filter_map(|p| {
            if p.packet_type != TlvPacketType::Hcip {
                return None;
            }
            let h = parse_hcip(&p.payload).ok()?;
            let m = &p.payload[h.mmtp_offset..];
            let hdr = parse_mmtp_header(m).ok()?;
            (hdr.payload_type == MMTP_PAYLOAD_TYPE_MPU)
                .then(|| (hdr.packet_id, m[hdr.payload_offset..].to_vec()))
        })
        .collect();
    assert_eq!(dec_mpus, orig_mpus);

    // 拡張ヘッダに subsystem_id が無くても MPT 0x8005 から Camellia-128 を自動判定できる
    let kw = crate::crypto::SecretKey128::new([0x22; 16]);
    let ks = crate::crypto::SecretKey128::new([0x33; 16]);
    let cat = build_ca_cat(
        0,
        keys.ca_system_id,
        keys.emm_pid,
        SCRAMBLER_SYSTEM_CAMELLIA128,
    )
    .unwrap();
    let plt = build_test_pa_plt(&ch, 1);
    let mpt = rewrite_pa_mpt_add_ca(
        &build_test_pa_mpt(&ch, 1),
        keys.ca_system_id,
        keys.ecm_pid,
        &[],
        SCRAMBLER_SYSTEM_CAMELLIA128,
        false,
    )
    .unwrap();
    let emm = build_m2_section_message(
        TABLE_ID_EMM,
        0,
        0,
        &build_part3_emm_payload(
            keys.cas_module_id,
            keys.broadcaster_id,
            &keys.master_key,
            1,
            0,
            0,
            &kw,
        ),
    )
    .unwrap();
    let ecm = build_m2_section_message(
        TABLE_ID_ECM,
        0,
        0,
        &build_part3_ecm_payload(keys.broadcaster_id, 1, &kw, &ks, &ks, 100, ch.service_id),
    )
    .unwrap();
    let plain = [0xC5u8; 24];
    let mut si_pkt = MmtpSignalingPacketizer::new();
    let mut sn = HcipSequenceRewriter::new();
    let mut wire = Vec::new();
    for (pid, msg) in [
        (PID_CAT, &cat),
        (PID_PLT, &plt),
        (ch.mpt_pid, &mpt),
        (keys.emm_pid, &emm),
        (keys.ecm_pid, &ecm),
    ] {
        for pkt in si_pkt
            .packetize_signaling(pid, 0x1000_0000, true, msg)
            .unwrap()
        {
            let hcip = build_compressed_hcip_payload(0, sn.next_sn(0), &pkt).unwrap();
            wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
        }
    }
    let mpu = make_encrypted_mpu_with_cipher(
        ch.video_pid,
        0x1000_1000,
        1,
        ScrambleControl::Even,
        None,
        ScrambleCipher::Camellia128,
        &ks,
        &plain,
    );
    let hcip_mpu = build_compressed_hcip_payload(0, sn.next_sn(0), &mpu).unwrap();
    wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip_mpu).unwrap());

    let mut dec2_state = VcasState::new(
        keys.ca_system_id,
        keys.cas_module_id,
        keys.broadcaster_id,
        keys.master_key.clone(),
    );
    dec2_state.register_service(ch.service_id, keys.broadcaster_id, true);
    let server2 = VcasServerHandle::spawn(
        "127.0.0.1:0",
        Arc::new(RwLock::new(dec2_state)),
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();
    let mut dec2 = DecoderPipeline::new(DecoderConfig::new(server2.local_addr().to_string()));
    let mut out2 = Vec::new();
    let s2 = dec2.run(wire.as_slice(), &mut out2).unwrap();
    assert_eq!(s2.mpu_packets_decrypted, 1);
    assert_eq!(s2.unknown_cipher_dropped, 0);
    let recovered = read_all_tlv_packets(&out2)
        .into_iter()
        .find_map(|p| {
            let h = parse_hcip(&p.payload).ok()?;
            let m = &p.payload[h.mmtp_offset..];
            let hdr = parse_mmtp_header(m).ok()?;
            (hdr.payload_type == MMTP_PAYLOAD_TYPE_MPU)
                .then(|| m[hdr.payload_offset + MPU_CLEAR_HEADER_LEN..].to_vec())
        })
        .unwrap();
    assert_eq!(recovered, plain);

    server2.stop_and_join();
    server.stop_and_join();
}

#[test]
fn cipher_priority_ext_over_mpt_over_cat_and_unknown_cipher_drop() {
    use crate::tables::{build_access_control_descriptor, build_scrambler_descriptor_with_scheme};

    let keys = default_test_keys();
    let ch = default_test_channel();
    let mut state = VcasState::new(
        keys.ca_system_id,
        keys.cas_module_id,
        keys.broadcaster_id,
        keys.master_key.clone(),
    );
    state.register_service(ch.service_id, keys.broadcaster_id, true);
    let server = VcasServerHandle::spawn(
        "127.0.0.1:0",
        Arc::new(RwLock::new(state)),
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    // CAT=Camellia(0x02), MPT=AES(0x01) とし ext が最優先になることを検証する
    let mut cat_descs = build_access_control_descriptor(keys.ca_system_id, keys.emm_pid);
    cat_descs.extend_from_slice(&build_scrambler_descriptor_with_scheme(
        SCRAMBLER_SYSTEM_CAMELLIA128,
    ));
    let cat_camellia = build_cat_with_descs(0, &cat_descs);

    let mut mpt_descs_aes = build_access_control_descriptor(keys.ca_system_id, keys.ecm_pid);
    mpt_descs_aes.extend_from_slice(&build_scrambler_descriptor_with_scheme(
        SCRAMBLER_SYSTEM_AES128,
    ));
    let mpt_aes = build_pa_mpt_with_descs(ch.service_id, 1, &mpt_descs_aes, &[ch.video_pid]);
    let mpt_no_0x8005 = build_pa_mpt_with_descs(
        ch.service_id,
        2,
        &build_access_control_descriptor(keys.ca_system_id, keys.ecm_pid),
        &[ch.video_pid],
    );
    let plt = build_test_pa_plt(&ch, 1);

    let kw = crate::crypto::SecretKey128::new([0x44; 16]);
    let ks = crate::crypto::SecretKey128::new([0x55; 16]);
    let emm = build_m2_section_message(
        TABLE_ID_EMM,
        0,
        0,
        &build_part3_emm_payload(
            keys.cas_module_id,
            keys.broadcaster_id,
            &keys.master_key,
            1,
            0,
            0,
            &kw,
        ),
    )
    .unwrap();
    let ecm = build_m2_section_message(
        TABLE_ID_ECM,
        0,
        0,
        &build_part3_ecm_payload(keys.broadcaster_id, 1, &kw, &ks, &ks, 100, ch.service_id),
    )
    .unwrap();

    let mut si_pkt = MmtpSignalingPacketizer::new();
    let mut sn = HcipSequenceRewriter::new();
    let mut wire = Vec::new();
    let push_si = |si: &mut MmtpSignalingPacketizer,
                   sn_g: &mut HcipSequenceRewriter,
                   buf: &mut Vec<u8>,
                   pid: u16,
                   msg: &[u8]| {
        for pkt in si.packetize_signaling(pid, 0x1000_0000, true, msg).unwrap() {
            let hcip = build_compressed_hcip_payload(0, sn_g.next_sn(0), &pkt).unwrap();
            buf.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
        }
    };

    push_si(&mut si_pkt, &mut sn, &mut wire, PID_CAT, &cat_camellia);
    push_si(&mut si_pkt, &mut sn, &mut wire, PID_PLT, &plt);
    push_si(&mut si_pkt, &mut sn, &mut wire, ch.mpt_pid, &mpt_aes);
    push_si(&mut si_pkt, &mut sn, &mut wire, keys.emm_pid, &emm);
    push_si(&mut si_pkt, &mut sn, &mut wire, keys.ecm_pid, &ecm);

    let p_ext = [0x11u8; 24];
    let p_mpt = [0x22u8; 24];
    let p_cat = [0x33u8; 24];
    // 1) ext=Camellia > MPT=AES > CAT=Camellia
    let m1 = make_encrypted_mpu_with_cipher(
        ch.video_pid,
        0x1000_1000,
        1,
        ScrambleControl::Even,
        Some(SCRAMBLER_SYSTEM_CAMELLIA128),
        ScrambleCipher::Camellia128,
        &ks,
        &p_ext,
    );
    // 2) ext=None, MPT=AES > CAT=Camellia
    let m2 = make_encrypted_mpu_with_cipher(
        ch.video_pid,
        0x1000_2000,
        2,
        ScrambleControl::Even,
        None,
        ScrambleCipher::Aes128,
        &ks,
        &p_mpt,
    );
    // 3) 未知暗号方式 ID 0x09 は破棄され unknown_cipher_dropped へ計上される
    let m_unknown = make_encrypted_mpu_with_cipher(
        ch.video_pid,
        0x1000_3000,
        3,
        ScrambleControl::Even,
        Some(0x09),
        ScrambleCipher::Aes128,
        &ks,
        &[0x44u8; 24],
    );
    for pkt in [m1, m2, m_unknown] {
        let hcip = build_compressed_hcip_payload(0, sn.next_sn(0), &pkt).unwrap();
        wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
    }
    // 4) MPT から 0x8005 を除くと CAT=Camellia が選択される
    push_si(&mut si_pkt, &mut sn, &mut wire, ch.mpt_pid, &mpt_no_0x8005);
    push_si(&mut si_pkt, &mut sn, &mut wire, keys.ecm_pid, &ecm);
    let m3 = make_encrypted_mpu_with_cipher(
        ch.video_pid,
        0x1000_4000,
        4,
        ScrambleControl::Even,
        None,
        ScrambleCipher::Camellia128,
        &ks,
        &p_cat,
    );
    let h3 = build_compressed_hcip_payload(0, sn.next_sn(0), &m3).unwrap();
    wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &h3).unwrap());

    let mut decoder = DecoderPipeline::new(DecoderConfig::new(server.local_addr().to_string()));
    let mut out = Vec::new();
    let stats = decoder.run(wire.as_slice(), &mut out).unwrap();
    assert_eq!(stats.mpu_packets_decrypted, 3);
    assert_eq!(stats.unknown_cipher_dropped, 1);

    let got: Vec<Vec<u8>> = read_all_tlv_packets(&out)
        .into_iter()
        .filter_map(|p| {
            let h = parse_hcip(&p.payload).ok()?;
            let m = &p.payload[h.mmtp_offset..];
            let hdr = parse_mmtp_header(m).ok()?;
            (hdr.payload_type == MMTP_PAYLOAD_TYPE_MPU)
                .then(|| m[hdr.payload_offset + MPU_CLEAR_HEADER_LEN..].to_vec())
        })
        .collect();
    assert_eq!(got, vec![p_ext.to_vec(), p_mpt.to_vec(), p_cat.to_vec()]);

    server.stop_and_join();
}

#[test]
fn mac_0x8006_control_1_dropped_and_control_0_unaffected() {
    use crate::tables::{build_access_control_descriptor, build_scrambler_descriptor};

    let keys = default_test_keys();
    let ch = default_test_channel();
    let mut state = VcasState::new(
        keys.ca_system_id,
        keys.cas_module_id,
        keys.broadcaster_id,
        keys.master_key.clone(),
    );
    state.register_service(ch.service_id, keys.broadcaster_id, true);
    let server = VcasServerHandle::spawn(
        "127.0.0.1:0",
        Arc::new(RwLock::new(state)),
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let mut cat_descs = build_access_control_descriptor(keys.ca_system_id, keys.emm_pid);
    cat_descs.extend_from_slice(&build_scrambler_descriptor());
    cat_descs.extend_from_slice(&build_mac_desc(0x01));
    let cat = build_cat_with_descs(0, &cat_descs);
    let mut mpt_descs = build_access_control_descriptor(keys.ca_system_id, keys.ecm_pid);
    mpt_descs.extend_from_slice(&build_scrambler_descriptor());
    mpt_descs.extend_from_slice(&build_mac_desc(0x02));
    let mpt = build_pa_mpt_with_descs(ch.service_id, 1, &mpt_descs, &[ch.video_pid]);
    let plt = build_test_pa_plt(&ch, 1);

    let kw = crate::crypto::SecretKey128::new([0x66; 16]);
    let ks = crate::crypto::SecretKey128::new([0x77; 16]);
    let emm = build_m2_section_message(
        TABLE_ID_EMM,
        0,
        0,
        &build_part3_emm_payload(
            keys.cas_module_id,
            keys.broadcaster_id,
            &keys.master_key,
            1,
            0,
            0,
            &kw,
        ),
    )
    .unwrap();
    let ecm = build_m2_section_message(
        TABLE_ID_ECM,
        0,
        0,
        &build_part3_ecm_payload(keys.broadcaster_id, 1, &kw, &ks, &ks, 100, ch.service_id),
    )
    .unwrap();

    let mut si_pkt = MmtpSignalingPacketizer::new();
    let mut sn = HcipSequenceRewriter::new();
    let mut wire = Vec::new();
    for (pid, msg) in [
        (PID_CAT, &cat),
        (PID_PLT, &plt),
        (ch.mpt_pid, &mpt),
        (keys.emm_pid, &emm),
        (keys.ecm_pid, &ecm),
    ] {
        for pkt in si_pkt
            .packetize_signaling(pid, 0x1000_0000, true, msg)
            .unwrap()
        {
            let hcip = build_compressed_hcip_payload(0, sn.next_sn(0), &pkt).unwrap();
            wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
        }
    }

    // 通常パケット message_authentication_control=0 はそのまま復号される
    let plain_ok = [0xABu8; 24];
    let mpu_ok = make_encrypted_mpu_mmtp(
        ch.video_pid,
        0x1000_1000,
        1,
        ScrambleControl::Even,
        &ks,
        &plain_ok,
    );
    let h_ok = build_compressed_hcip_payload(0, sn.next_sn(0), &mpu_ok).unwrap();
    wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &h_ok).unwrap());

    // message_authentication_control=1 を持つパケットは破棄される
    let mut mpu_mac = Vec::new();
    mpu_mac.push(0x03);
    mpu_mac.push(MMTP_PAYLOAD_TYPE_MPU);
    mpu_mac.extend_from_slice(&ch.video_pid.to_be_bytes());
    mpu_mac.extend_from_slice(&0x1000_2000u32.to_be_bytes());
    mpu_mac.extend_from_slice(&2u32.to_be_bytes());
    // 0x0000 マルチタイプ拡張ヘッダ内に 0x8001 (end=1) + flags=0xF2 (Even, has_mac=1) + mac_payload_length=16
    mpu_mac.extend_from_slice(&0x0000u16.to_be_bytes());
    mpu_mac.extend_from_slice(&7u16.to_be_bytes());
    mpu_mac.extend_from_slice(&0x8001u16.to_be_bytes());
    mpu_mac.extend_from_slice(&3u16.to_be_bytes());
    mpu_mac.push(0xF2);
    mpu_mac.extend_from_slice(&16u16.to_be_bytes());
    mpu_mac.extend_from_slice(&[0x22u8; 24]);
    let h_mac = build_compressed_hcip_payload(0, sn.next_sn(0), &mpu_mac).unwrap();
    wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &h_mac).unwrap());

    let mut decoder = DecoderPipeline::new(DecoderConfig::new(server.local_addr().to_string()));
    let mut out = Vec::new();
    let stats = decoder.run(wire.as_slice(), &mut out).unwrap();
    assert_eq!(stats.mpu_packets_decrypted, 1);
    assert_eq!(stats.mac_dropped, 1);

    server.stop_and_join();
}

#[test]
fn reserved_scrambling_control_01_dropped() {
    let keys = default_test_keys();
    let ch = default_test_channel();
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let unused_addr = probe.local_addr().unwrap().to_string();
    drop(probe);

    let clear = make_mpu_mmtp_packet(ch.video_pid, 0x1000_1000, 1, &[0x99; 24]);
    let hdr = parse_mmtp_header(&clear).unwrap();
    let (resv_pkt, _) =
        upsert_scramble_extension(&clear, &hdr, ScrambleControl::Reserved, None).unwrap();
    let hcip = build_compressed_hcip_payload(0, 0, &resv_pkt).unwrap();
    let wire = encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap();

    let mut dec_cfg = DecoderConfig::new(unused_addr);
    dec_cfg.vcas_timeout_ms = 20;
    let mut decoder = DecoderPipeline::new(dec_cfg);
    let mut out = Vec::new();
    let stats = decoder.run(wire.as_slice(), &mut out).unwrap();
    assert_eq!(stats.reserved_scrambling_dropped, 1);
    assert_eq!(stats.mpu_packets_decrypted, 0);
    assert_eq!(stats.mpu_packets_clear, 0);
    let _ = keys;
}

#[test]
fn sixteen_simultaneous_assets_roundtrip() {
    let keys = default_test_keys();
    let sid = 1001u16;
    let mpt_pid = 0x0010u16;
    let asset_pids: Vec<u16> = (0..16u16).map(|i| 0x0200 + i).collect();

    let mut state = VcasState::new(
        keys.ca_system_id,
        keys.cas_module_id,
        keys.broadcaster_id,
        keys.master_key.clone(),
    );
    state.register_service(sid, keys.broadcaster_id, true);
    let server = VcasServerHandle::spawn(
        "127.0.0.1:0",
        Arc::new(RwLock::new(state)),
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let ch = crate::tables::test_fixtures::TestChannel {
        service_id: sid,
        mpt_pid,
        video_pid: asset_pids[0],
        audio_pid: asset_pids[1],
    };
    let plt = build_test_pa_plt(&ch, 1);
    let mpt = build_pa_mpt_with_descs(sid, 1, &[], &asset_pids);

    let mut si_pkt = MmtpSignalingPacketizer::new();
    let mut sn = HcipSequenceRewriter::new();
    let mut input = Vec::new();
    for (pid, msg) in [(PID_PLT, &plt), (mpt_pid, &mpt)] {
        for pkt in si_pkt
            .packetize_signaling(pid, 0x1000_0000, true, msg)
            .unwrap()
        {
            let hcip = wrap_full_hcip(0, sn.next_sn(0), &pkt);
            input.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
        }
    }
    for (idx, &pid) in asset_pids.iter().enumerate() {
        let body = vec![(0x10 + idx) as u8; 24];
        let pkt = make_mpu_mmtp_packet(pid, 0x1000_1000 + (idx as u32) * 100, idx as u32, &body);
        let hcip = build_compressed_hcip_payload(0, sn.next_sn(0), &pkt).unwrap();
        input.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
    }

    let mut encoder = EncoderPipeline::new(EncoderConfig::from_keys(keys), None).unwrap();
    let mut encoded = Vec::new();
    let enc_stats = encoder.run(input.as_slice(), &mut encoded).unwrap();
    assert_eq!(enc_stats.mpu_packets_encrypted, 16);

    let mut decoder = DecoderPipeline::new(DecoderConfig::new(server.local_addr().to_string()));
    let mut decoded = Vec::new();
    let dec_stats = decoder.run(encoded.as_slice(), &mut decoded).unwrap();
    assert_eq!(dec_stats.mpu_packets_decrypted, 16);
    assert_eq!(dec_stats.mpu_dropped_missing_key, 0);

    server.stop_and_join();
}

#[test]
fn multi_cid_same_pid_mux_leaves_other_cid_untouched() {
    let keys = default_test_keys();
    let ch1 = crate::tables::test_fixtures::TestChannel {
        service_id: 101,
        mpt_pid: 0x0010,
        video_pid: 0x0100,
        audio_pid: 0x0101,
    };
    let ch2 = crate::tables::test_fixtures::TestChannel {
        service_id: 102,
        mpt_pid: 0x0010,
        video_pid: 0x0100,
        audio_pid: 0x0101,
    };

    let mut state = VcasState::new(
        keys.ca_system_id,
        keys.cas_module_id,
        keys.broadcaster_id,
        keys.master_key.clone(),
    );
    state.register_service(101, keys.broadcaster_id, true);
    let server = VcasServerHandle::spawn(
        "127.0.0.1:0",
        Arc::new(RwLock::new(state)),
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let mut si_pkt = MmtpSignalingPacketizer::new();
    let mut sn = HcipSequenceRewriter::new();
    let mut input = Vec::new();
    let mut cid2_raw_packets = Vec::new();

    for (cid, ch, tag) in [(1u16, &ch1, 0xA1u8), (2u16, &ch2, 0xB2u8)] {
        for (pid, msg) in [
            (PID_PLT, &build_test_pa_plt(ch, 1)),
            (ch.mpt_pid, &build_test_pa_mpt(ch, 1)),
        ] {
            for pkt in si_pkt
                .packetize_signaling_for_context(cid, pid, 0x1000_0000, true, msg)
                .unwrap()
            {
                let hcip = wrap_full_hcip(cid, sn.next_sn(cid), &pkt);
                if cid == 2 {
                    cid2_raw_packets.push(hcip.clone());
                }
                input.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
            }
        }
        for i in 0..3u32 {
            let pkt = make_mpu_mmtp_packet(ch.video_pid, 0x1000_1000 + i * 1000, i, &[tag; 24]);
            let hcip = build_compressed_hcip_payload(cid, sn.next_sn(cid), &pkt).unwrap();
            if cid == 2 {
                cid2_raw_packets.push(hcip.clone());
            }
            input.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
        }
    }

    let mut enc_cfg = EncoderConfig::from_keys(keys);
    enc_cfg.service_id = Some(101);
    let mut encoder = EncoderPipeline::new(enc_cfg, None).unwrap();
    let mut encoded = Vec::new();
    let enc_stats = encoder.run(input.as_slice(), &mut encoded).unwrap();
    assert_eq!(enc_stats.mpu_packets_encrypted, 3);

    // CID 2 の全 TLV ペイロードがバイト単位で無変更であることを検証する
    let enc_cid2: Vec<Vec<u8>> = read_all_tlv_packets(&encoded)
        .into_iter()
        .filter_map(|p| {
            let h = parse_hcip(&p.payload).ok()?;
            (h.context_id == 2).then_some(p.payload)
        })
        .collect();
    assert_eq!(enc_cid2, cid2_raw_packets);

    let mut decoder = DecoderPipeline::new(DecoderConfig::new(server.local_addr().to_string()));
    let mut decoded = Vec::new();
    let dec_stats = decoder.run(encoded.as_slice(), &mut decoded).unwrap();
    assert_eq!(dec_stats.mpu_packets_decrypted, 3);
    let dec_cid2: Vec<Vec<u8>> = read_all_tlv_packets(&decoded)
        .into_iter()
        .filter_map(|p| {
            let h = parse_hcip(&p.payload).ok()?;
            (h.context_id == 2).then_some(p.payload)
        })
        .collect();
    assert_eq!(dec_cid2, cid2_raw_packets);

    server.stop_and_join();
}

#[test]
fn ipv4_hcip_0x20_0x21_roundtrip_with_incrementing_id() {
    let keys = default_test_keys();
    let ch = default_test_channel();
    let mut state = VcasState::new(
        keys.ca_system_id,
        keys.cas_module_id,
        keys.broadcaster_id,
        keys.master_key.clone(),
    );
    state.register_service(ch.service_id, keys.broadcaster_id, true);
    let server = VcasServerHandle::spawn(
        "127.0.0.1:0",
        Arc::new(RwLock::new(state)),
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let v4_hdr = make_valid_ipv4_udp_partial([10, 0, 0, 1], [239, 1, 1, 1], 10000, 20000);
    let flow = HcipFlowHeader::Ipv4 {
        raw: v4_hdr,
        src: [10, 0, 0, 1],
        dst: [239, 1, 1, 1],
        src_port: 10000,
        dst_port: 20000,
    };

    let mut si_pkt = MmtpSignalingPacketizer::new();
    let mut sn = HcipSequenceRewriter::new();
    let mut ipv4_id = 0u16;
    let mut input = Vec::new();
    let mut first = true;
    for (pid, msg) in [
        (PID_PLT, &build_test_pa_plt(&ch, 1)),
        (ch.mpt_pid, &build_test_pa_mpt(&ch, 1)),
    ] {
        for pkt in si_pkt
            .packetize_signaling(pid, 0x1000_0000, true, msg)
            .unwrap()
        {
            let mut hcip =
                build_hcip_payload_for_context(3, first, Some(&flow), ipv4_id, &pkt).unwrap();
            hcip[1] = (hcip[1] & 0xF0) | (sn.next_sn(3) & 0x0F);
            ipv4_id = ipv4_id.wrapping_add(1);
            first = false;
            input.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
        }
    }
    for i in 0..4u32 {
        let pkt = make_mpu_mmtp_packet(ch.video_pid, 0x1000_1000 + i * 1000, i, &[0x42; 24]);
        let mut hcip =
            build_hcip_payload_for_context(3, false, Some(&flow), ipv4_id, &pkt).unwrap();
        hcip[1] = (hcip[1] & 0xF0) | (sn.next_sn(3) & 0x0F);
        ipv4_id = ipv4_id.wrapping_add(1);
        input.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
    }

    let mut encoder = EncoderPipeline::new(EncoderConfig::from_keys(keys), None).unwrap();
    let mut encoded = Vec::new();
    let enc_stats = encoder.run(input.as_slice(), &mut encoded).unwrap();
    assert_eq!(enc_stats.mpu_packets_encrypted, 4);

    // 出力に 0x20 フルヘッダと単調増加する 0x21 IPv4 ID が含まれることを確認する
    let mut saw_0x20 = false;
    let mut emitted_0x21_ids = Vec::new();
    for p in read_all_tlv_packets(&encoded) {
        let h = parse_hcip(&p.payload).unwrap();
        if h.header_type == HCIP_TYPE_IPV4_PARTIAL {
            saw_0x20 = true;
        } else if h.header_type == HCIP_TYPE_IPV4_ID {
            emitted_0x21_ids.push(u16::from_be_bytes([p.payload[3], p.payload[4]]));
        }
    }
    assert!(saw_0x20);
    assert!(emitted_0x21_ids.len() >= 2);
    assert!(emitted_0x21_ids.windows(2).any(|w| w[1] > w[0]));

    let mut decoder = DecoderPipeline::new(DecoderConfig::new(server.local_addr().to_string()));
    let mut decoded = Vec::new();
    let dec_stats = decoder.run(encoded.as_slice(), &mut decoded).unwrap();
    assert_eq!(dec_stats.mpu_packets_decrypted, 4);
    assert_eq!(dec_stats.mpu_dropped_missing_key, 0);

    server.stop_and_join();
}

#[test]
fn cross_cid_location_type_0x02_ipv6_resolution() {
    use crate::tables::build_scrambler_descriptor;

    let keys = default_test_keys();
    let ch = default_test_channel();
    let src2 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    let dst2 = [0xff, 0x3e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    let dst_port2 = 30002u16;

    let mut state = VcasState::new(
        keys.ca_system_id,
        keys.cas_module_id,
        keys.broadcaster_id,
        keys.master_key.clone(),
    );
    state.register_service(ch.service_id, keys.broadcaster_id, true);
    let server = VcasServerHandle::spawn(
        "127.0.0.1:0",
        Arc::new(RwLock::new(state)),
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    // CID 1 の CAT/MPT が location_type=0x02 で CID 2 の EMM/ECM PID を参照する
    let mut cat_descs =
        build_ipv6_location_ca_desc(keys.ca_system_id, &src2, &dst2, dst_port2, keys.emm_pid);
    cat_descs.extend_from_slice(&build_scrambler_descriptor());
    let cat = build_cat_with_descs(0, &cat_descs);

    let mut mpt_descs =
        build_ipv6_location_ca_desc(keys.ca_system_id, &src2, &dst2, dst_port2, keys.ecm_pid);
    mpt_descs.extend_from_slice(&build_scrambler_descriptor());
    let mpt = build_pa_mpt_with_descs(ch.service_id, 1, &mpt_descs, &[ch.video_pid]);
    let plt = build_test_pa_plt(&ch, 1);

    let kw = crate::crypto::SecretKey128::new([0x88; 16]);
    let ks = crate::crypto::SecretKey128::new([0x99; 16]);
    let emm = build_m2_section_message(
        TABLE_ID_EMM,
        0,
        0,
        &build_part3_emm_payload(
            keys.cas_module_id,
            keys.broadcaster_id,
            &keys.master_key,
            1,
            0,
            0,
            &kw,
        ),
    )
    .unwrap();
    let ecm = build_m2_section_message(
        TABLE_ID_ECM,
        0,
        0,
        &build_part3_ecm_payload(keys.broadcaster_id, 1, &kw, &ks, &ks, 100, ch.service_id),
    )
    .unwrap();

    let hdr2 = make_valid_ipv6_udp_partial(src2, dst2, 10000, dst_port2);
    let flow2 = HcipFlowHeader::Ipv6 {
        raw: hdr2,
        src: src2,
        dst: dst2,
        src_port: 10000,
        dst_port: dst_port2,
    };

    let mut si_pkt = MmtpSignalingPacketizer::new();
    let mut sn = HcipSequenceRewriter::new();
    let mut wire = Vec::new();
    for (pid, msg) in [(PID_CAT, &cat), (PID_PLT, &plt), (ch.mpt_pid, &mpt)] {
        for pkt in si_pkt
            .packetize_signaling_for_context(1, pid, 0x1000_0000, true, msg)
            .unwrap()
        {
            let hcip = wrap_full_hcip(1, sn.next_sn(1), &pkt);
            wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
        }
    }
    let mut first2 = true;
    for (pid, msg) in [(keys.emm_pid, &emm), (keys.ecm_pid, &ecm)] {
        for pkt in si_pkt
            .packetize_signaling_for_context(2, pid, 0x1000_0000, true, msg)
            .unwrap()
        {
            let mut hcip =
                build_hcip_payload_for_context(2, first2, Some(&flow2), 0, &pkt).unwrap();
            hcip[1] = (hcip[1] & 0xF0) | (sn.next_sn(2) & 0x0F);
            first2 = false;
            wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
        }
    }
    let mpu = make_encrypted_mpu_mmtp(
        ch.video_pid,
        0x1000_1000,
        1,
        ScrambleControl::Even,
        &ks,
        &[0x5E; 24],
    );
    let hcip_mpu = build_compressed_hcip_payload(1, sn.next_sn(1), &mpu).unwrap();
    wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip_mpu).unwrap());

    let mut decoder = DecoderPipeline::new(DecoderConfig::new(server.local_addr().to_string()));
    let mut out = Vec::new();
    let stats = decoder.run(wire.as_slice(), &mut out).unwrap();
    assert_eq!(stats.emm_rpc_sent, 1);
    assert_eq!(stats.ecm_rpc_sent, 1);
    assert_eq!(stats.mpu_packets_decrypted, 1);

    server.stop_and_join();
}

#[test]
fn existing_cat_merge_and_stale_emm_route_replacement() {
    use crate::tables::{build_access_control_descriptor, parse_ca_cat_all};

    let keys = default_test_keys();
    let ch = default_test_channel();
    let foreign_ca = 0xFFFAu16;
    let foreign_emm_pid = 0x0199u16;
    let non_ca_desc = vec![0x80, 0x30, 0x02, 0xAB, 0xCD];

    // 既存 CAT に他 CAS 記述子と非 CA 記述子を配置してエンコードする
    let mut orig_cat_descs = build_access_control_descriptor(foreign_ca, foreign_emm_pid);
    orig_cat_descs.extend_from_slice(&non_ca_desc);
    let orig_cat = build_cat_with_descs(2, &orig_cat_descs);

    let mut si_pkt = MmtpSignalingPacketizer::new();
    let mut sn = HcipSequenceRewriter::new();
    let mut input = Vec::new();
    for (pid, msg) in [
        (PID_CAT, &orig_cat),
        (PID_PLT, &build_test_pa_plt(&ch, 1)),
        (ch.mpt_pid, &build_test_pa_mpt(&ch, 1)),
    ] {
        for pkt in si_pkt
            .packetize_signaling(pid, 0x1000_0000, true, msg)
            .unwrap()
        {
            let hcip = wrap_full_hcip(0, sn.next_sn(0), &pkt);
            input.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
        }
    }
    let mpu = make_mpu_mmtp_packet(ch.video_pid, 0x1000_1000, 1, &[0x12; 24]);
    let h_mpu = build_compressed_hcip_payload(0, sn.next_sn(0), &mpu).unwrap();
    input.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &h_mpu).unwrap());

    let mut encoder = EncoderPipeline::new(EncoderConfig::from_keys(keys.clone()), None).unwrap();
    let mut encoded = Vec::new();
    encoder.run(input.as_slice(), &mut encoded).unwrap();

    // 出力 CAT に他 CAS と非 CA 記述子が保持され自 CAS が追加されていることを確認する
    let mut reasm = SiReassembler::new();
    let mut merged_cat = None;
    for p in read_all_tlv_packets(&encoded) {
        let h = parse_hcip(&p.payload).unwrap();
        let m = &p.payload[h.mmtp_offset..];
        let hdr = parse_mmtp_header(m).unwrap();
        if hdr.packet_id == PID_CAT {
            if let Some(msg) = reasm.push_si_payload(PID_CAT, &m[hdr.payload_offset..]) {
                merged_cat = Some(msg);
            }
        }
    }
    let merged_cat = merged_cat.unwrap();
    let entries = parse_ca_cat_all(&merged_cat).unwrap();
    assert!(entries.contains(&(foreign_ca, foreign_emm_pid)));
    assert!(entries.contains(&(keys.ca_system_id, keys.emm_pid)));
    assert!(merged_cat
        .windows(non_ca_desc.len())
        .any(|w| w == non_ca_desc.as_slice()));

    // CAT 更新で旧 EMM PID が ECM PID へ再割り当てされても table_id で正しく復号される
    let mut state = VcasState::new(
        keys.ca_system_id,
        keys.cas_module_id,
        keys.broadcaster_id,
        keys.master_key.clone(),
    );
    state.register_service(ch.service_id, keys.broadcaster_id, true);
    let server = VcasServerHandle::spawn(
        "127.0.0.1:0",
        Arc::new(RwLock::new(state)),
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let reassigned_pid = 0x0150u16;
    let new_emm_pid = 0x0151u16;
    let cat1 = build_ca_cat(
        0,
        keys.ca_system_id,
        reassigned_pid,
        SCRAMBLER_SYSTEM_AES128,
    )
    .unwrap();
    let cat2 = build_ca_cat(1, keys.ca_system_id, new_emm_pid, SCRAMBLER_SYSTEM_AES128).unwrap();
    let mpt = rewrite_pa_mpt_add_ca(
        &build_test_pa_mpt(&ch, 1),
        keys.ca_system_id,
        reassigned_pid,
        &[],
        SCRAMBLER_SYSTEM_AES128,
        false,
    )
    .unwrap();
    let kw = crate::crypto::SecretKey128::new([0x3A; 16]);
    let ks = crate::crypto::SecretKey128::new([0x4B; 16]);
    let emm = build_m2_section_message(
        TABLE_ID_EMM,
        0,
        0,
        &build_part3_emm_payload(
            keys.cas_module_id,
            keys.broadcaster_id,
            &keys.master_key,
            1,
            0,
            0,
            &kw,
        ),
    )
    .unwrap();
    let ecm = build_m2_section_message(
        TABLE_ID_ECM,
        0,
        0,
        &build_part3_ecm_payload(keys.broadcaster_id, 1, &kw, &ks, &ks, 100, ch.service_id),
    )
    .unwrap();

    let mut wire = Vec::new();
    for (pid, msg) in [
        (PID_CAT, &cat1),
        (PID_CAT, &cat2),
        (PID_PLT, &build_test_pa_plt(&ch, 1)),
        (ch.mpt_pid, &mpt),
        (new_emm_pid, &emm),
        (reassigned_pid, &ecm),
    ] {
        for pkt in si_pkt
            .packetize_signaling(pid, 0x1000_0000, true, msg)
            .unwrap()
        {
            let hcip = build_compressed_hcip_payload(0, sn.next_sn(0), &pkt).unwrap();
            wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
        }
    }
    let mpu_enc = make_encrypted_mpu_mmtp(
        ch.video_pid,
        0x1000_1000,
        1,
        ScrambleControl::Even,
        &ks,
        &[0x7D; 24],
    );
    let h_enc = build_compressed_hcip_payload(0, sn.next_sn(0), &mpu_enc).unwrap();
    wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &h_enc).unwrap());

    let mut decoder = DecoderPipeline::new(DecoderConfig::new(server.local_addr().to_string()));
    let mut out = Vec::new();
    let stats = decoder.run(wire.as_slice(), &mut out).unwrap();
    assert_eq!(stats.emm_rpc_sent, 1);
    assert_eq!(stats.ecm_rpc_sent, 1);
    assert_eq!(stats.mpu_packets_decrypted, 1);

    server.stop_and_join();
}

#[test]
fn multi_cas_mpt_coexistence() {
    use crate::tables::build_access_control_descriptor;

    let keys = default_test_keys();
    let ch = default_test_channel();
    let foreign_ca = 0xFFFCu16;
    let foreign_ecm_pid = 0x0188u16;

    let mpt_with_foreign = build_pa_mpt_with_descs(
        ch.service_id,
        1,
        &build_access_control_descriptor(foreign_ca, foreign_ecm_pid),
        &[ch.video_pid, ch.audio_pid],
    );
    let mut si_pkt = MmtpSignalingPacketizer::new();
    let mut sn = HcipSequenceRewriter::new();
    let mut input = Vec::new();
    for (pid, msg) in [
        (PID_PLT, &build_test_pa_plt(&ch, 1)),
        (ch.mpt_pid, &mpt_with_foreign),
    ] {
        for pkt in si_pkt
            .packetize_signaling(pid, 0x1000_0000, true, msg)
            .unwrap()
        {
            let hcip = wrap_full_hcip(0, sn.next_sn(0), &pkt);
            input.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
        }
    }

    let mut encoder = EncoderPipeline::new(EncoderConfig::from_keys(keys.clone()), None).unwrap();
    let mut encoded = Vec::new();
    encoder.run(input.as_slice(), &mut encoded).unwrap();

    let mut reasm = SiReassembler::new();
    let mut out_mpt = None;
    for p in read_all_tlv_packets(&encoded) {
        let h = parse_hcip(&p.payload).unwrap();
        let m = &p.payload[h.mmtp_offset..];
        let hdr = parse_mmtp_header(m).unwrap();
        if hdr.packet_id == ch.mpt_pid {
            if let Some(msg) = reasm.push_si_payload(ch.mpt_pid, &m[hdr.payload_offset..]) {
                out_mpt = Some(msg);
            }
        }
    }
    let parsed = crate::tables::parse_pa_mpt(&out_mpt.unwrap()).unwrap();
    assert!(parsed
        .ca_descriptors
        .contains(&(foreign_ca, foreign_ecm_pid)));
    assert!(parsed
        .ca_descriptors
        .contains(&(keys.ca_system_id, keys.ecm_pid)));
}

#[test]
fn target_service_only_mh_sdt_and_mh_eit_rewrite_and_strip() {
    let keys = default_test_keys();
    let ch1 = crate::tables::test_fixtures::TestChannel {
        service_id: 101,
        mpt_pid: 0x0010,
        video_pid: 0x0100,
        audio_pid: 0x0101,
    };
    let mut state = VcasState::new(
        keys.ca_system_id,
        keys.cas_module_id,
        keys.broadcaster_id,
        keys.master_key.clone(),
    );
    state.register_service(101, keys.broadcaster_id, true);
    let server = VcasServerHandle::spawn(
        "127.0.0.1:0",
        Arc::new(RwLock::new(state)),
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    // SID 101 と SID 102 を含む MH-SDT (0x9F) と SID 102 用 MH-EIT を構築する
    let mut sdt_body = vec![0x00, 0x04, 0xFF];
    sdt_body.extend_from_slice(&101u16.to_be_bytes());
    sdt_body.push(0xFF);
    sdt_body.extend_from_slice(&0x8000u16.to_be_bytes());
    sdt_body.extend_from_slice(&102u16.to_be_bytes());
    sdt_body.push(0xFF);
    sdt_body.extend_from_slice(&0x8000u16.to_be_bytes());
    let sdt_msg = build_m2_section_message(0x9F, 0x4010, 1, &sdt_body).unwrap();
    let eit_other = build_test_mh_eit_message(102);

    let mut si_pkt = MmtpSignalingPacketizer::new();
    let mut sn = HcipSequenceRewriter::new();
    let mut input = Vec::new();
    for (pid, msg) in [
        (PID_PLT, &build_test_pa_plt(&ch1, 1)),
        (ch1.mpt_pid, &build_test_pa_mpt(&ch1, 1)),
        (PID_MH_SDT, &sdt_msg),
        (PID_MH_EIT, &eit_other),
    ] {
        for pkt in si_pkt
            .packetize_signaling(pid, 0x1000_0000, true, msg)
            .unwrap()
        {
            let hcip = wrap_full_hcip(0, sn.next_sn(0), &pkt);
            input.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
        }
    }

    let mut enc_cfg = EncoderConfig::from_keys(keys);
    enc_cfg.service_id = Some(101);
    enc_cfg.set_free_ca_mode = true;
    let mut encoder = EncoderPipeline::new(enc_cfg, None).unwrap();
    let mut encoded = Vec::new();
    let enc_stats = encoder.run(input.as_slice(), &mut encoded).unwrap();
    // MH-SDT のみ書き換えられ他サービス 102 の MH-EIT は未変更
    assert_eq!(enc_stats.sdt_eit_rewritten, 1);

    let mut reasm = SiReassembler::new();
    for p in read_all_tlv_packets(&encoded) {
        let h = parse_hcip(&p.payload).unwrap();
        let m = &p.payload[h.mmtp_offset..];
        let hdr = parse_mmtp_header(m).unwrap();
        if hdr.packet_id == PID_MH_SDT {
            if let Some(msg) = reasm.push_si_payload(PID_MH_SDT, &m[hdr.payload_offset..]) {
                let sec = parse_m2_section_message(&msg).unwrap();
                assert_eq!(sec.body[6] & 0x10, 0x10);
                assert!(sec.body.windows(2).any(|w| w == [0x80, 0x41]));
                // 0x8041 8B 挿入後の SID 102 エントリは free_CA_mode=0 のまま
                let off_102 = 3 + 5 + 8;
                assert_eq!(
                    u16::from_be_bytes([sec.body[off_102], sec.body[off_102 + 1]]),
                    102
                );
                assert_eq!(sec.body[off_102 + 3] & 0x10, 0x00);
            }
        }
    }

    let mut dec_cfg = DecoderConfig::new(server.local_addr().to_string());
    dec_cfg.strip_ca = true;
    let mut decoder = DecoderPipeline::new(dec_cfg);
    let mut decoded = Vec::new();
    let _ = decoder.run(encoded.as_slice(), &mut decoded).unwrap();

    let mut dec_reasm = SiReassembler::new();
    for p in read_all_tlv_packets(&decoded) {
        let h = parse_hcip(&p.payload).unwrap();
        let m = &p.payload[h.mmtp_offset..];
        let hdr = parse_mmtp_header(m).unwrap();
        if hdr.packet_id == PID_MH_SDT {
            if let Some(msg) = dec_reasm.push_si_payload(PID_MH_SDT, &m[hdr.payload_offset..]) {
                let sec = parse_m2_section_message(&msg).unwrap();
                assert_eq!(sec.body[6] & 0x10, 0x00);
                assert!(!sec.body.windows(2).any(|w| w == [0x80, 0x41]));
            }
        }
    }

    server.stop_and_join();
}

#[test]
fn emm_section_separation_and_min_max_asc_order_on_kw_preload() {
    let id1 = [0, 0, 0, 0, 0, 1];
    let id2 = [0, 0, 0, 0, 0, 2];
    let id3 = [0, 0, 0, 0, 0, 3];
    let entries = vec![
        (id2, vec![2, 0x10]),
        (id1, vec![1, 0x20]),
        (id3, vec![3, 0x30]),
        (id1, vec![1, 0x21]),
    ];
    let sections = pack_emm_section_payloads(&entries, EMM_MAX_SECTION_PAYLOAD);
    assert_eq!(sections.len(), 2);
    // 先頭セクションは [min=1, max=3, asc=2] 順で重複 ID なし
    assert_eq!(sections[0], vec![1, 0x20, 3, 0x30, 2, 0x10]);
    assert_eq!(sections[1], vec![1, 0x21]);
}

#[test]
fn ecm_service_id_mismatch_and_replay_rejected_gracefully() {
    let keys = default_test_keys();
    let ch = default_test_channel();
    let mut state = VcasState::new(
        keys.ca_system_id,
        keys.cas_module_id,
        keys.broadcaster_id,
        keys.master_key.clone(),
    );
    state.register_service(ch.service_id, keys.broadcaster_id, true);
    let server = VcasServerHandle::spawn(
        "127.0.0.1:0",
        Arc::new(RwLock::new(state)),
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    let kw = crate::crypto::SecretKey128::new([0x11; 16]);
    let ks = crate::crypto::SecretKey128::new([0x22; 16]);
    let cat = build_ca_cat(0, keys.ca_system_id, keys.emm_pid, SCRAMBLER_SYSTEM_AES128).unwrap();
    let plt = build_test_pa_plt(&ch, 1);
    let mpt = rewrite_pa_mpt_add_ca(
        &build_test_pa_mpt(&ch, 1),
        keys.ca_system_id,
        keys.ecm_pid,
        &[],
        SCRAMBLER_SYSTEM_AES128,
        false,
    )
    .unwrap();
    let emm = build_m2_section_message(
        TABLE_ID_EMM,
        0,
        0,
        &build_part3_emm_payload(
            keys.cas_module_id,
            keys.broadcaster_id,
            &keys.master_key,
            1,
            0,
            0,
            &kw,
        ),
    )
    .unwrap();
    // 1) 正しい service_id, seq=5
    let ecm_ok = build_m2_section_message(
        TABLE_ID_ECM,
        0,
        0,
        &build_part3_ecm_payload(keys.broadcaster_id, 1, &kw, &ks, &ks, 5, ch.service_id),
    )
    .unwrap();
    // 2) service_id 不一致 (0x7777)
    let ecm_wrong_sid = build_m2_section_message(
        TABLE_ID_ECM,
        0,
        1,
        &build_part3_ecm_payload(keys.broadcaster_id, 1, &kw, &ks, &ks, 6, 0x7777),
    )
    .unwrap();
    // 3) リプレイ / ロールバック (seq=3 < 5)
    let ecm_replay = build_m2_section_message(
        TABLE_ID_ECM,
        0,
        2,
        &build_part3_ecm_payload(keys.broadcaster_id, 1, &kw, &ks, &ks, 3, ch.service_id),
    )
    .unwrap();

    let mut si_pkt = MmtpSignalingPacketizer::new();
    let mut sn = HcipSequenceRewriter::new();
    let mut wire = Vec::new();
    for (pid, msg) in [
        (PID_CAT, &cat),
        (PID_PLT, &plt),
        (ch.mpt_pid, &mpt),
        (keys.emm_pid, &emm),
        (keys.ecm_pid, &ecm_ok),
        (keys.ecm_pid, &ecm_wrong_sid),
        (keys.ecm_pid, &ecm_replay),
    ] {
        for pkt in si_pkt
            .packetize_signaling(pid, 0x1000_0000, true, msg)
            .unwrap()
        {
            let hcip = build_compressed_hcip_payload(0, sn.next_sn(0), &pkt).unwrap();
            wire.extend_from_slice(&encode_tlv_packet(TlvPacketType::Hcip, &hcip).unwrap());
        }
    }

    let mut decoder = DecoderPipeline::new(DecoderConfig::new(server.local_addr().to_string()));
    let mut out = Vec::new();
    let stats = decoder.run(wire.as_slice(), &mut out).unwrap();
    assert_eq!(stats.ecm_rpc_sent, 3);
    assert_eq!(stats.vcas_rpc_errors, 2);

    server.stop_and_join();
}

#[test]
fn external_cas_media_clock_with_ecm_cache_hits() {
    let keys = default_test_keys();
    let ch = default_test_channel();
    let mut state = VcasState::with_protocol_number(
        keys.ca_system_id,
        keys.cas_module_id,
        keys.broadcaster_id,
        keys.master_key.clone(),
        keys.protocol_number,
    );
    state.register_service(ch.service_id, keys.broadcaster_id, true);
    state.set_key_period_ms(5000);
    let server = VcasServerHandle::spawn(
        "127.0.0.1:0",
        Arc::new(RwLock::new(state)),
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();
    let addr = server.local_addr().to_string();

    let step_ticks = (120u32 << 16) / 1000;
    let (input_stream, _, _, _) = build_synthetic_stream(10, step_ticks);
    let mut enc_cfg = EncoderConfig::from_keys(keys);
    enc_cfg.external_cas_addr = Some(addr.clone());
    enc_cfg.clock_mode = crate::key_manager::ClockMode::Media;
    enc_cfg.ecm_interval_ms = 100;
    let mut encoder = EncoderPipeline::new(enc_cfg, None).unwrap();
    let mut encoded = Vec::new();
    let enc_stats = encoder.run(input_stream.as_slice(), &mut encoded).unwrap();
    assert!(enc_stats.ecm_packets_emitted >= 4);
    assert_eq!(enc_stats.external_cas_errors, 0);

    let mut decoder = DecoderPipeline::new(DecoderConfig::new(addr));
    let mut decoded = Vec::new();
    let dec_stats = decoder.run(encoded.as_slice(), &mut decoded).unwrap();
    assert_eq!(dec_stats.mpu_packets_decrypted, 20);
    assert!(dec_stats.ecm_cache_hits > 0);
    assert_eq!(dec_stats.vcas_rpc_errors, 0);

    server.stop_and_join();
}
