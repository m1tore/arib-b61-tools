use std::collections::{HashMap, HashSet};
use std::io::{self, Cursor, ErrorKind, Read};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use arib_b61_tools::cas::{CasError, EmmProcessOutcome, VcasState};
use arib_b61_tools::crypto::SecretKey128;
use arib_b61_tools::hcip::{build_compressed_hcip_payload, parse_hcip, HCIP_TYPE_IPV6_UDP_PARTIAL};
use arib_b61_tools::key_manager::ClockMode;
use arib_b61_tools::keys_config::{
    resolve_keys_config_with_env, KeysOverrides, ResolvedKeysConfig, ServiceConfig,
};
use arib_b61_tools::mmtp::{
    parse_mmtp_header, parse_scramble_extension, MmtpSignalingPacketizer, ScrambleControl,
    ScrambleExtInfo, MMTP_PAYLOAD_TYPE_MPU, MMTP_PAYLOAD_TYPE_SI, MPU_CLEAR_HEADER_LEN,
};
use arib_b61_tools::pipeline::{DecoderConfig, DecoderPipeline, EncoderConfig, EncoderPipeline};
use arib_b61_tools::tables::{
    build_m2_section_message, parse_ca_cat, parse_m2_section_message, parse_pa_mpt, SiReassembler,
    DESC_TAG_ACCESS_CONTROL, DESC_TAG_SCRAMBLER, MSG_ID_PA, PID_CAT, PID_MH_SDT, PID_PLT,
    SCRAMBLER_LAYER_MMTP_BYTE, SCRAMBLER_SYSTEM_AES128, TABLE_ID_ECM, TABLE_ID_EMM,
    TABLE_ID_MH_SDT_ACTUAL, TABLE_ID_MPT, TABLE_ID_PLT,
};
use arib_b61_tools::tlv::{encode_tlv_packet, TlvPacketType, TlvStreamReader};
use arib_b61_tools::vcas_proto::{
    decode_ecm_req_payload, encode_ecm_res_payload, encode_init_res_payload, read_frame,
    write_frame, VcasCmd, VcasFrame, VcasProtoError, VcasStatus,
};
use arib_b61_tools::vcas_server::VcasServerHandle;

// テスト用チャンネル識別子群
#[derive(Debug, Clone, Copy)]
struct TestChannel {
    service_id: u16,
    mpt_pid: u16,
    video_pid: u16,
    audio_pid: u16,
}

// 単一互換 PA 形式のメッセージを生成する
fn wrap_single_pa_message(
    pa_version: u8,
    table_id: u8,
    table_ver: u8,
    table_body: &[u8],
) -> Vec<u8> {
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
    out
}

// テスト用 PLT メッセージを生成する
fn build_test_plt(ch: &TestChannel, version: u8) -> Vec<u8> {
    let mut body = Vec::new();
    body.push(1);
    body.push(2);
    body.extend_from_slice(&ch.service_id.to_be_bytes());
    body.push(0x00);
    body.extend_from_slice(&ch.mpt_pid.to_be_bytes());
    body.push(0);
    wrap_single_pa_message(version, TABLE_ID_PLT, version, &body)
}

// テスト用 MPT メッセージを生成する
fn build_test_mpt(ch: &TestChannel, version: u8) -> Vec<u8> {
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
        body.push(0x00);
        body.extend_from_slice(&pid.to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes());
    }

    wrap_single_pa_message(version, TABLE_ID_MPT, version, &body)
}

// テスト用 MH-SDT メッセージを生成する
fn build_test_mh_sdt(ch: &TestChannel, version: u8) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0x0004u16.to_be_bytes());
    body.push(0xFF);
    body.extend_from_slice(&ch.service_id.to_be_bytes());
    body.push(0xFF);
    body.extend_from_slice(&0x8000u16.to_be_bytes());
    build_m2_section_message(TABLE_ID_MH_SDT_ACTUAL, 0x4010, version, &body)
        .expect("テスト用 MH-SDT の生成に失敗")
}

// テスト用 MPU MMTP パケットを生成する
fn build_test_mpu_packet(pid: u16, timestamp: u32, seq: u32, payload_body: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(12 + MPU_CLEAR_HEADER_LEN + payload_body.len());
    pkt.push(0x01);
    pkt.push(MMTP_PAYLOAD_TYPE_MPU);
    pkt.extend_from_slice(&pid.to_be_bytes());
    pkt.extend_from_slice(&timestamp.to_be_bytes());
    pkt.extend_from_slice(&seq.to_be_bytes());
    let mpu_payload_len = (MPU_CLEAR_HEADER_LEN - 2 + payload_body.len()) as u16;
    pkt.extend_from_slice(&mpu_payload_len.to_be_bytes());
    pkt.extend_from_slice(&[0x28, 0x00]);
    pkt.extend_from_slice(&seq.to_be_bytes());
    pkt.extend_from_slice(payload_body);
    pkt
}

// IPv6/UDP 部分ヘッダ付き HCIP ペイロードを生成する
fn wrap_full_hcip(cid: u16, sn: u8, mmtp: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(3 + 42 + mmtp.len());
    buf.push((cid >> 4) as u8);
    buf.push((((cid & 0x0F) as u8) << 4) | (sn & 0x0F));
    buf.push(HCIP_TYPE_IPV6_UDP_PARTIAL);
    let mut hdr = [0u8; 42];
    hdr[0] = 0x60;
    hdr[4] = 0x11;
    hdr[6..22].copy_from_slice(&[0x20; 16]);
    hdr[22..38].copy_from_slice(&[0xFF; 16]);
    hdr[38..40].copy_from_slice(&10000u16.to_be_bytes());
    hdr[40..42].copy_from_slice(&12345u16.to_be_bytes());
    buf.extend_from_slice(&hdr);
    buf.extend_from_slice(mmtp);
    buf
}

// 指定チャンネルとコンテキストIDでテスト用合成 MMT/TLV ストリームをメモリ上に生成する
fn generate_test_b60_stream_for_channel(
    duration_secs: f64,
    channel: TestChannel,
    context_id: u16,
) -> Vec<u8> {
    let plt_msg = build_test_plt(&channel, 1);
    let mpt_msg = build_test_mpt(&channel, 1);
    let sdt_msg = build_test_mh_sdt(&channel, 1);

    let mut bytes = Vec::new();
    // 非 HCIP パケットを先頭へ配置する
    bytes.extend_from_slice(
        &encode_tlv_packet(TlvPacketType::Ipv6, &[0x60, 0x00, 0xAA, 0xBB])
            .expect("IPv6 TLV 生成に失敗"),
    );
    bytes.extend_from_slice(
        &encode_tlv_packet(TlvPacketType::Null, &[0xFF; 4]).expect("Null TLV 生成に失敗"),
    );

    let mut si_packetizer = MmtpSignalingPacketizer::new();
    let mut sn = 0u8;
    let mut emitted_full_hcip = false;

    let mut push_hcip_mmtp = |mmtp: &[u8]| {
        let hcip = if !emitted_full_hcip {
            emitted_full_hcip = true;
            wrap_full_hcip(context_id, sn, mmtp)
        } else {
            build_compressed_hcip_payload(context_id, sn, mmtp).expect("圧縮 HCIP 生成に失敗")
        };
        sn = (sn + 1) & 0x0F;
        bytes.extend_from_slice(
            &encode_tlv_packet(TlvPacketType::Hcip, &hcip).expect("TLV 生成に失敗"),
        );
    };

    let total_ms = (duration_secs * 1000.0).round() as u64;
    let base_ts = 0x1000_0000u32;
    let mut next_si_ms = 0u64;
    let mut next_video_ms = 0u64;
    let mut next_audio_ms = 10u64;
    let mut video_seq = 0u32;
    let mut audio_seq = 0u32;

    loop {
        let t_ms = next_si_ms.min(next_video_ms).min(next_audio_ms);
        if t_ms > total_ms {
            break;
        }
        let ts = base_ts.wrapping_add(((t_ms * 65_536) / 1000) as u32);

        if t_ms == next_si_ms {
            for (pid, msg) in [
                (PID_PLT, &plt_msg),
                (channel.mpt_pid, &mpt_msg),
                (PID_MH_SDT, &sdt_msg),
            ] {
                for pkt in si_packetizer
                    .packetize_signaling(pid, ts, true, msg)
                    .expect("SI パケタイズに失敗")
                {
                    push_hcip_mmtp(&pkt);
                }
            }
            next_si_ms += 500;
        }

        if t_ms == next_video_ms {
            let mut body = vec![0u8; 64];
            body[0..4].copy_from_slice(&video_seq.to_be_bytes());
            for (idx, b) in body[4..].iter_mut().enumerate() {
                *b = ((video_seq as usize * 7 + idx) & 0xFF) as u8;
            }
            let pkt = build_test_mpu_packet(channel.video_pid, ts, video_seq, &body);
            push_hcip_mmtp(&pkt);
            video_seq = video_seq.wrapping_add(1);
            next_video_ms += 17;
        }

        if t_ms == next_audio_ms {
            let mut body = vec![0u8; 32];
            body[0..4].copy_from_slice(&audio_seq.to_be_bytes());
            for (idx, b) in body[4..].iter_mut().enumerate() {
                *b = ((audio_seq as usize * 13 + idx + 0x40) & 0xFF) as u8;
            }
            let pkt = build_test_mpu_packet(channel.audio_pid, ts, audio_seq, &body);
            push_hcip_mmtp(&pkt);
            audio_seq = audio_seq.wrapping_add(1);
            next_audio_ms += 21;
        }
    }

    bytes
}

// テスト用 BS4K 形式合成 MMT/TLV ストリームをメモリ上に生成する
fn generate_test_b60_stream(duration_secs: f64) -> (Vec<u8>, TestChannel) {
    let channel = TestChannel {
        service_id: 999,
        mpt_pid: 0x0010,
        video_pid: 0x0100,
        audio_pid: 0x0101,
    };
    let bytes = generate_test_b60_stream_for_channel(duration_secs, channel, 0);
    (bytes, channel)
}

// 既定の鍵設定を環境変数に依存せず解決する
fn resolve_default_keys() -> ResolvedKeysConfig {
    resolve_keys_config_with_env(&KeysOverrides::default(), |_| None)
        .expect("埋め込み既定鍵の解決に失敗")
}

// 解決済み鍵設定からサービス登録済みかつ空のワーク鍵状態を持つ vCAS 状態を構築する
fn build_empty_vcas_state(keys: &ResolvedKeysConfig) -> Arc<RwLock<VcasState>> {
    let mut state = VcasState::with_protocol_number(
        keys.ca_system_id,
        keys.cas_module_id,
        keys.broadcaster_id,
        keys.master_key.clone(),
        keys.protocol_number,
    );
    for svc in &keys.services {
        state.register_service(svc.service_id, svc.broadcaster_id, svc.entitled);
    }
    Arc::new(RwLock::new(state))
}

// 解析済み MPU パケットの要約情報
#[derive(Debug, Clone)]
struct InspectedMpu {
    pid: u16,
    seq: u32,
    extension_flag: bool,
    scramble_ext: Option<ScrambleExtInfo>,
    payload: Vec<u8>,
}

// 解析済み M2 セクションの要約情報
#[derive(Debug, Clone)]
struct InspectedM2Section {
    table_id: u8,
    version_number: u8,
    current_next_indicator: bool,
}

// MMT/TLV ストリーム全体の解析結果
#[derive(Debug, Default)]
struct StreamInspection {
    tlv_count: usize,
    resync_bytes_skipped: u64,
    hcip_sn_discontinuities: usize,
    plt_messages: Vec<Vec<u8>>,
    mpt_messages: Vec<Vec<u8>>,
    cat_messages: Vec<Vec<u8>>,
    emm_sections: Vec<InspectedM2Section>,
    ecm_sections: Vec<InspectedM2Section>,
    cat_packet_count: usize,
    emm_packet_count: usize,
    ecm_packet_count: usize,
    mpus: Vec<InspectedMpu>,
}

// MMT-SI 記述子ループをタグと本体の組一覧へ分解する
fn parse_mmt_si_descriptors(desc_slice: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < desc_slice.len() {
        assert!(
            pos + 2 <= desc_slice.len(),
            "記述子タグが途中で切れています"
        );
        let tag = u16::from_be_bytes([desc_slice[pos], desc_slice[pos + 1]]);
        pos += 2;
        let len_width = match tag {
            0x0000..=0x3FFF | 0x8000..=0xEFFF => 1,
            0x4000..=0x6FFF | 0xF000..=0xFFFF => 2,
            0x7000..=0x7FFF => 4,
        };
        assert!(
            pos + len_width <= desc_slice.len(),
            "記述子長フィールドが途中で切れています"
        );
        let body_len = match len_width {
            1 => usize::from(desc_slice[pos]),
            2 => usize::from(u16::from_be_bytes([desc_slice[pos], desc_slice[pos + 1]])),
            4 => u32::from_be_bytes([
                desc_slice[pos],
                desc_slice[pos + 1],
                desc_slice[pos + 2],
                desc_slice[pos + 3],
            ]) as usize,
            _ => unreachable!(),
        };
        pos += len_width;
        assert!(
            pos + body_len <= desc_slice.len(),
            "記述子本体が途中で切れています"
        );
        out.push((tag, desc_slice[pos..pos + body_len].to_vec()));
        pos += body_len;
    }
    out
}

// PA 内 MPT メッセージから MPT_descriptors_byte スライスを取り出す
fn extract_mpt_descriptors_slice(si_msg: &[u8]) -> &[u8] {
    assert!(si_msg.len() >= 18, "PA 内 MPT メッセージが短すぎます");
    let body = &si_msg[12..];
    let pkg_id_len = usize::from(body[1]);
    let desc_len_pos = 2 + pkg_id_len;
    let desc_len = usize::from(u16::from_be_bytes([
        body[desc_len_pos],
        body[desc_len_pos + 1],
    ]));
    let desc_start = desc_len_pos + 2;
    &body[desc_start..desc_start + desc_len]
}

// CA 内 CAT メッセージから記述子ループスライスを取り出す
fn extract_cat_descriptors_slice(si_msg: &[u8]) -> &[u8] {
    assert!(si_msg.len() >= 9, "CA 内 CAT メッセージが短すぎます");
    let cat_len = usize::from(u16::from_be_bytes([si_msg[7], si_msg[8]]));
    &si_msg[9..9 + cat_len]
}

// TLV ストリームを走査して HCIP と SI と MPU の整合性を抽出する
fn inspect_stream(bytes: &[u8], mpt_pid: u16, ecm_pid: u16, emm_pid: u16) -> StreamInspection {
    let mut reader = TlvStreamReader::new(Cursor::new(bytes));
    let mut inspection = StreamInspection::default();
    let mut last_hcip_sn: HashMap<u16, u8> = HashMap::new();
    let mut si_reassembler = SiReassembler::new();

    while let Some(pkt) = reader.next_packet().expect("TLV パケットの解析に失敗") {
        inspection.tlv_count += 1;
        if pkt.packet_type != TlvPacketType::Hcip {
            continue;
        }

        let hcip = parse_hcip(&pkt.payload).expect("HCIP ヘッダの解析に失敗");
        if let Some(prev) = last_hcip_sn.insert(hcip.context_id, hcip.sequence_number) {
            if hcip.sequence_number != ((prev + 1) & 0x0F) {
                inspection.hcip_sn_discontinuities += 1;
            }
        }

        let mmtp = &pkt.payload[hcip.mmtp_offset..];
        let hdr = parse_mmtp_header(mmtp).expect("MMTP ヘッダの解析に失敗");

        match hdr.payload_type {
            MMTP_PAYLOAD_TYPE_MPU => {
                let scramble_ext = parse_scramble_extension(mmtp, &hdr)
                    .expect("スクランブル拡張ヘッダの解析に失敗");
                inspection.mpus.push(InspectedMpu {
                    pid: hdr.packet_id,
                    seq: hdr.packet_sequence_number,
                    extension_flag: hdr.extension_flag,
                    scramble_ext,
                    payload: mmtp[hdr.payload_offset..].to_vec(),
                });
            }
            MMTP_PAYLOAD_TYPE_SI => {
                if hdr.packet_id == PID_CAT {
                    inspection.cat_packet_count += 1;
                } else if hdr.packet_id == emm_pid {
                    inspection.emm_packet_count += 1;
                } else if hdr.packet_id == ecm_pid {
                    inspection.ecm_packet_count += 1;
                }

                if let Some(si_msg) =
                    si_reassembler.push_si_payload(hdr.packet_id, &mmtp[hdr.payload_offset..])
                {
                    if hdr.packet_id == PID_PLT {
                        inspection.plt_messages.push(si_msg);
                    } else if hdr.packet_id == mpt_pid {
                        inspection.mpt_messages.push(si_msg);
                    } else if hdr.packet_id == PID_CAT {
                        inspection.cat_messages.push(si_msg);
                    } else if hdr.packet_id == emm_pid {
                        let sec =
                            parse_m2_section_message(&si_msg).expect("EMM セクションの解析に失敗");
                        inspection.emm_sections.push(InspectedM2Section {
                            table_id: sec.table_id,
                            version_number: sec.version_number,
                            current_next_indicator: sec.current_next_indicator,
                        });
                    } else if hdr.packet_id == ecm_pid {
                        let sec =
                            parse_m2_section_message(&si_msg).expect("ECM セクションの解析に失敗");
                        inspection.ecm_sections.push(InspectedM2Section {
                            table_id: sec.table_id,
                            version_number: sec.version_number,
                            current_next_indicator: sec.current_next_indicator,
                        });
                    }
                }
            }
            _ => {}
        }
    }

    inspection.resync_bytes_skipped = reader.resync_bytes_skipped();
    inspection
}

// 復号済み MPU 群が元の映像および音声 MPU とバイト単位で完全一致することを検証する
fn assert_mpus_match_exactly(
    expected: &[InspectedMpu],
    actual: &[InspectedMpu],
    video_pid: u16,
    audio_pid: u16,
) {
    assert_eq!(
        actual.len(),
        expected.len(),
        "MPU パケット総数が一致しません"
    );

    let mut video_checked = 0usize;
    let mut audio_checked = 0usize;
    for (orig, dec) in expected.iter().zip(actual.iter()) {
        assert_eq!(dec.pid, orig.pid, "MPU の PID 順序が一致しません");
        assert_eq!(dec.seq, orig.seq, "MPU の SN 順序が一致しません");
        assert_eq!(
            dec.payload, orig.payload,
            "PID 0x{:04X} SN {} の MPU ペイロードが元ストリームと不一致です",
            orig.pid, orig.seq
        );
        if orig.pid == video_pid {
            video_checked += 1;
        } else if orig.pid == audio_pid {
            audio_checked += 1;
        }
    }
    assert!(
        video_checked > 0,
        "映像 MPU が 1 件以上検証されている必要があります"
    );
    assert!(
        audio_checked > 0,
        "音声 MPU が 1 件以上検証されている必要があります"
    );
}

// テスト専用の軽量モック TCP vCAS サーバハンドル
struct MockVcasServer {
    addr: String,
    stop: Arc<AtomicBool>,
    init_req_count: Arc<AtomicUsize>,
    emm_req_count: Arc<AtomicUsize>,
    ecm_req_count: Arc<AtomicUsize>,
    accept_thread: Option<JoinHandle<()>>,
}

impl MockVcasServer {
    // 6 バイトバイナリ RPC を処理し各要求回数を計測するモックサーバを起動する
    fn spawn(state: Arc<RwLock<VcasState>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("モックサーバの待受開始に失敗");
        let addr = listener
            .local_addr()
            .expect("モックサーバアドレス取得に失敗")
            .to_string();
        listener
            .set_nonblocking(true)
            .expect("モックリスナの非ブロッキング設定に失敗");

        let stop = Arc::new(AtomicBool::new(false));
        let init_req_count = Arc::new(AtomicUsize::new(0));
        let emm_req_count = Arc::new(AtomicUsize::new(0));
        let ecm_req_count = Arc::new(AtomicUsize::new(0));

        let stop_bg = Arc::clone(&stop);
        let init_bg = Arc::clone(&init_req_count);
        let emm_bg = Arc::clone(&emm_req_count);
        let ecm_bg = Arc::clone(&ecm_req_count);

        let accept_thread = thread::spawn(move || {
            let mut workers = Vec::new();
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let st = Arc::clone(&state);
                        let st_stop = Arc::clone(&stop_bg);
                        let st_init = Arc::clone(&init_bg);
                        let st_emm = Arc::clone(&emm_bg);
                        let st_ecm = Arc::clone(&ecm_bg);
                        workers.push(thread::spawn(move || {
                            serve_mock_vcas_conn(stream, st, st_stop, st_init, st_emm, st_ecm);
                        }));
                    }
                    Err(err) if err.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
            for worker in workers {
                let _ = worker.join();
            }
        });

        Self {
            addr,
            stop,
            init_req_count,
            emm_req_count,
            ecm_req_count,
            accept_thread: Some(accept_thread),
        }
    }

    // モックサーバの接続先アドレスを返す
    fn addr(&self) -> &str {
        &self.addr
    }

    // 受信した EcmReq の総回数を返す
    fn ecm_req_count(&self) -> usize {
        self.ecm_req_count.load(Ordering::SeqCst)
    }

    // 受信した EmmReq の総回数を返す
    fn emm_req_count(&self) -> usize {
        self.emm_req_count.load(Ordering::SeqCst)
    }

    // 受信した InitReq の総回数を返す
    fn init_req_count(&self) -> usize {
        self.init_req_count.load(Ordering::SeqCst)
    }

    // モックサーバを停止し全スレッドを終了待機する
    fn stop_and_join(mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for MockVcasServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

// モック TCP vCAS サーバの単一クライアント接続ループを処理する
fn serve_mock_vcas_conn(
    mut stream: TcpStream,
    state: Arc<RwLock<VcasState>>,
    stop: Arc<AtomicBool>,
    init_req_count: Arc<AtomicUsize>,
    emm_req_count: Arc<AtomicUsize>,
    ecm_req_count: Arc<AtomicUsize>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));

    let mut peek_buf = [0u8; 1];
    while !stop.load(Ordering::Acquire) {
        match stream.peek(&mut peek_buf) {
            Ok(0) => break,
            Ok(_) => {}
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(_) => break,
        }

        let req = match read_frame(&mut stream) {
            Ok(frame) => frame,
            Err(VcasProtoError::Io(_)) | Err(_) => break,
        };

        let res = match req.cmd {
            VcasCmd::InitReq => {
                init_req_count.fetch_add(1, Ordering::SeqCst);
                let guard = state.read().expect("vCAS 状態ロック取得に失敗");
                VcasFrame {
                    cmd: VcasCmd::InitRes,
                    status: VcasStatus::Ok,
                    payload: encode_init_res_payload(guard.ca_system_id(), guard.cas_module_id()),
                }
            }
            VcasCmd::EmmReq => {
                emm_req_count.fetch_add(1, Ordering::SeqCst);
                let mut guard = state.write().expect("vCAS 状態書込ロック取得に失敗");
                let status = match guard.process_emm(&req.payload) {
                    Ok(EmmProcessOutcome::Updated { .. }) => VcasStatus::Ok,
                    Ok(EmmProcessOutcome::IgnoredNotAddressed) => VcasStatus::IgnoredNotAddressed,
                    Err(CasError::AuthFailed) => VcasStatus::AuthFailed,
                    Err(CasError::UnknownWorkKey(_)) => VcasStatus::UnknownWorkKey,
                    Err(_) => VcasStatus::InvalidPayload,
                };
                VcasFrame {
                    cmd: VcasCmd::EmmRes,
                    status,
                    payload: Vec::new(),
                }
            }
            VcasCmd::EcmReq => {
                ecm_req_count.fetch_add(1, Ordering::SeqCst);
                match decode_ecm_req_payload(&req.payload) {
                    Ok((service_id, ecm_body)) => {
                        let mut guard = state.write().expect("vCAS 状態書込ロック取得に失敗");
                        match guard.process_ecm(service_id, ecm_body) {
                            Ok((ks_odd, ks_even)) => VcasFrame {
                                cmd: VcasCmd::EcmRes,
                                status: VcasStatus::Ok,
                                payload: encode_ecm_res_payload(
                                    ks_odd.as_bytes(),
                                    ks_even.as_bytes(),
                                ),
                            },
                            Err(CasError::NotEntitled(_)) => VcasFrame {
                                cmd: VcasCmd::EcmRes,
                                status: VcasStatus::NotEntitled,
                                payload: Vec::new(),
                            },
                            Err(CasError::UnknownWorkKey(_)) => VcasFrame {
                                cmd: VcasCmd::EcmRes,
                                status: VcasStatus::UnknownWorkKey,
                                payload: Vec::new(),
                            },
                            Err(CasError::AuthFailed) => VcasFrame {
                                cmd: VcasCmd::EcmRes,
                                status: VcasStatus::AuthFailed,
                                payload: Vec::new(),
                            },
                            Err(_) => VcasFrame {
                                cmd: VcasCmd::EcmRes,
                                status: VcasStatus::InvalidPayload,
                                payload: Vec::new(),
                            },
                        }
                    }
                    Err(_) => VcasFrame {
                        cmd: VcasCmd::EcmRes,
                        status: VcasStatus::InvalidPayload,
                        payload: Vec::new(),
                    },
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
}

// スクランブル済みストリームを ECM バージョン境界で 3 ステージへ分割する
struct SplitRecoveryStream {
    stage0_connected: Vec<u8>,
    stage1_disconnected: Vec<u8>,
    stage2_reconnected: Vec<u8>,
    stage0_mpus: Vec<(u16, u32)>,
    stage1_post_fail_mpus: Vec<(u16, u32)>,
    stage2_tail_mpus: Vec<(u16, u32)>,
}

// ECM バージョン遷移を基準に 3 ステージと各区間の MPU 識別子一覧を構築する
fn split_stream_for_disconnect_recovery(bytes: &[u8], ecm_pid: u16) -> SplitRecoveryStream {
    let mut reader = TlvStreamReader::new(Cursor::new(bytes));
    let mut si_reassembler = SiReassembler::new();

    let mut stage0 = Vec::new();
    let mut stage1 = Vec::new();
    let mut stage2 = Vec::new();
    let mut stage0_mpus = Vec::new();
    let mut stage1_post_fail_mpus = Vec::new();
    let mut stage2_tail_mpus = Vec::new();

    let mut current_stage = 0usize;
    let mut seen_ecm_v1 = false;
    let mut stage0_mpus_after_v1 = 0usize;
    let mut seen_stage1_new_ecm = false;
    let mut stage1_mpus_after_ecm = 0usize;
    let mut seen_stage2_ecm_versions: HashSet<u8> = HashSet::new();

    while let Some(pkt) = reader.next_packet().expect("分割用 TLV 解析に失敗") {
        let raw = encode_tlv_packet(pkt.packet_type, &pkt.payload)
            .expect("分割用 TLV 再エンコードに失敗");

        let mut ecm_version_in_pkt: Option<u8> = None;
        let mut mpu_key_in_pkt: Option<(u16, u32)> = None;

        if pkt.packet_type == TlvPacketType::Hcip {
            let hcip = parse_hcip(&pkt.payload).expect("分割用 HCIP 解析に失敗");
            let mmtp = &pkt.payload[hcip.mmtp_offset..];
            let hdr = parse_mmtp_header(mmtp).expect("分割用 MMTP 解析に失敗");
            if hdr.payload_type == MMTP_PAYLOAD_TYPE_SI && hdr.packet_id == ecm_pid {
                if let Some(si_msg) =
                    si_reassembler.push_si_payload(hdr.packet_id, &mmtp[hdr.payload_offset..])
                {
                    let sec = parse_m2_section_message(&si_msg).expect("分割用 ECM 解析に失敗");
                    ecm_version_in_pkt = Some(sec.version_number);
                }
            } else if hdr.payload_type == MMTP_PAYLOAD_TYPE_MPU {
                mpu_key_in_pkt = Some((hdr.packet_id, hdr.packet_sequence_number));
            }
        }

        if current_stage == 0
            && seen_ecm_v1
            && stage0_mpus_after_v1 >= 20
            && ecm_version_in_pkt == Some(2)
        {
            current_stage = 1;
        } else if current_stage == 1 && seen_stage1_new_ecm && stage1_mpus_after_ecm >= 25 {
            current_stage = 2;
        }

        match current_stage {
            0 => {
                stage0.extend_from_slice(&raw);
                if let Some(ver) = ecm_version_in_pkt {
                    if ver >= 1 {
                        seen_ecm_v1 = true;
                    }
                }
                if let Some(key) = mpu_key_in_pkt {
                    stage0_mpus.push(key);
                    if seen_ecm_v1 {
                        stage0_mpus_after_v1 += 1;
                    }
                }
            }
            1 => {
                stage1.extend_from_slice(&raw);
                if let Some(ver) = ecm_version_in_pkt {
                    if ver >= 2 {
                        seen_stage1_new_ecm = true;
                    }
                }
                if let Some(key) = mpu_key_in_pkt {
                    if seen_stage1_new_ecm {
                        stage1_mpus_after_ecm += 1;
                        stage1_post_fail_mpus.push(key);
                    }
                }
            }
            _ => {
                stage2.extend_from_slice(&raw);
                if let Some(ver) = ecm_version_in_pkt {
                    seen_stage2_ecm_versions.insert(ver);
                }
                if let Some(key) = mpu_key_in_pkt {
                    if seen_stage2_ecm_versions.len() >= 2 {
                        stage2_tail_mpus.push(key);
                    }
                }
            }
        }
    }

    SplitRecoveryStream {
        stage0_connected: stage0,
        stage1_disconnected: stage1,
        stage2_reconnected: stage2,
        stage0_mpus,
        stage1_post_fail_mpus,
        stage2_tail_mpus,
    }
}

#[test]
fn b60_stream_roundtrip_default_and_strip_ca() {
    let (original_stream, channel) = generate_test_b60_stream(2.0);
    let keys = resolve_default_keys();
    let orig_info = inspect_stream(
        &original_stream,
        channel.mpt_pid,
        keys.ecm_pid,
        keys.emm_pid,
    );
    assert_eq!(orig_info.resync_bytes_skipped, 0);
    assert_eq!(orig_info.hcip_sn_discontinuities, 0);
    assert!(!orig_info.mpt_messages.is_empty());
    assert!(!orig_info.mpus.is_empty());

    let shared_state = build_empty_vcas_state(&keys);
    let cancel = Arc::new(AtomicBool::new(false));
    let vcas_server = VcasServerHandle::spawn(
        "127.0.0.1:0",
        Arc::clone(&shared_state),
        Arc::clone(&cancel),
    )
    .expect("内蔵 vCAS サーバの起動に失敗");
    let vcas_addr = vcas_server.local_addr().to_string();

    // エンコーダでテスト用合成ストリームをスクランブル暗号化する
    let enc_config = EncoderConfig::from_keys(keys.clone());
    let mut encoder = EncoderPipeline::new(enc_config, Some(Arc::clone(&shared_state)))
        .expect("エンコーダ初期化に失敗");
    let mut scrambled_stream = Vec::new();
    let enc_stats = encoder
        .run(Cursor::new(&original_stream), &mut scrambled_stream)
        .expect("エンコード実行に失敗");

    assert_eq!(enc_stats.resync_bytes_skipped, 0);
    assert_eq!(enc_stats.mpu_packets_passthrough, 0);
    assert_eq!(
        enc_stats.mpu_packets_encrypted as usize,
        orig_info.mpus.len()
    );
    assert!(enc_stats.cat_packets_emitted >= 1);
    assert!(enc_stats.emm_packets_emitted >= 1);
    assert!(enc_stats.ecm_packets_emitted >= 1);
    assert!(enc_stats.mpt_rewritten >= 1);

    // スクランブル済み出力のテーブル構造と暗号化境界と HCIP SN 連続性を検証する
    let scr_info = inspect_stream(
        &scrambled_stream,
        channel.mpt_pid,
        keys.ecm_pid,
        keys.emm_pid,
    );
    assert_eq!(scr_info.resync_bytes_skipped, 0);
    assert_eq!(
        scr_info.hcip_sn_discontinuities, 0,
        "暗号化後 HCIP SN に不連続があります"
    );

    assert!(!scr_info.cat_messages.is_empty(), "CAT が含まれていません");
    for cat_msg in &scr_info.cat_messages {
        let parsed_cat = parse_ca_cat(cat_msg).expect("CAT の解析に失敗");
        assert_eq!(parsed_cat, Some((0xFFFE, 0x0111)));
        let cat_descs = parse_mmt_si_descriptors(extract_cat_descriptors_slice(cat_msg));
        let cat_tags: HashSet<u16> = cat_descs.iter().map(|(tag, _)| *tag).collect();
        assert!(
            cat_tags.contains(&DESC_TAG_ACCESS_CONTROL),
            "CAT に 0x8004 記述子がありません"
        );
        assert!(
            cat_tags.contains(&DESC_TAG_SCRAMBLER),
            "CAT に 0x8005 記述子がありません"
        );
    }

    assert!(!scr_info.emm_sections.is_empty(), "EMM が含まれていません");
    assert!(scr_info
        .emm_sections
        .iter()
        .all(|s| s.table_id == TABLE_ID_EMM && s.current_next_indicator));

    assert!(!scr_info.ecm_sections.is_empty(), "ECM が含まれていません");
    assert!(scr_info
        .ecm_sections
        .iter()
        .all(|s| s.table_id == TABLE_ID_ECM && s.current_next_indicator));

    assert_eq!(scr_info.mpt_messages.len(), orig_info.mpt_messages.len());
    for mpt_msg in &scr_info.mpt_messages {
        let parsed_mpt = parse_pa_mpt(mpt_msg).expect("暗号化後 MPT の解析に失敗");
        assert_eq!(parsed_mpt.ca_system_id, Some(0xFFFE));
        assert_eq!(parsed_mpt.ecm_pid, Some(0x0110));

        let mpt_descs = parse_mmt_si_descriptors(extract_mpt_descriptors_slice(mpt_msg));
        let mut saw_0x8004 = false;
        let mut saw_0x8005 = false;
        for (tag, body) in &mpt_descs {
            if *tag == DESC_TAG_ACCESS_CONTROL {
                assert_eq!(body.len(), 5);
                assert_eq!(u16::from_be_bytes([body[0], body[1]]), 0xFFFE);
                assert_eq!(body[2], 0x00);
                assert_eq!(u16::from_be_bytes([body[3], body[4]]), 0x0110);
                saw_0x8004 = true;
            } else if *tag == DESC_TAG_SCRAMBLER {
                assert_eq!(
                    body.as_slice(),
                    &[SCRAMBLER_LAYER_MMTP_BYTE, SCRAMBLER_SYSTEM_AES128]
                );
                saw_0x8005 = true;
            }
        }
        assert!(saw_0x8004, "MPT 記述子領域に 0x8004 が付与されていません");
        assert!(saw_0x8005, "MPT 記述子領域に 0x8005 が付与されていません");
    }

    assert_eq!(scr_info.mpus.len(), orig_info.mpus.len());
    for (orig, scr) in orig_info.mpus.iter().zip(scr_info.mpus.iter()) {
        assert_eq!(scr.pid, orig.pid);
        assert_eq!(scr.seq, orig.seq);
        assert!(
            scr.extension_flag,
            "暗号化 MPU は X フラグが 1 である必要があります"
        );
        let ext = scr
            .scramble_ext
            .as_ref()
            .expect("暗号化 MPU に 0x0001 スクランブル拡張ヘッダがありません");
        assert!(
            matches!(ext.control, ScrambleControl::Even | ScrambleControl::Odd),
            "暗号化 MPU のスクランブル制御が Even または Odd ではありません"
        );
        assert!(orig.payload.len() > MPU_CLEAR_HEADER_LEN);
        assert_eq!(scr.payload.len(), orig.payload.len());
        assert_eq!(
            &scr.payload[..MPU_CLEAR_HEADER_LEN],
            &orig.payload[..MPU_CLEAR_HEADER_LEN],
            "MPU 先頭 8 バイト平文ヘッダが改変されています"
        );
        assert_ne!(
            &scr.payload[MPU_CLEAR_HEADER_LEN..],
            &orig.payload[MPU_CLEAR_HEADER_LEN..],
            "MPU 9 バイト目以降が暗号化されていません"
        );
    }

    // 既定モードで復号し 0x0001 制御ビットクリアと全 MPU バイト一致を検証する
    let default_dec_cfg = DecoderConfig::new(vcas_addr.clone());
    let mut default_decoder = DecoderPipeline::new(default_dec_cfg);
    let mut default_decoded = Vec::new();
    let default_stats = default_decoder
        .run(Cursor::new(&scrambled_stream), &mut default_decoded)
        .expect("既定モード復号に失敗");

    assert_eq!(default_stats.mpu_dropped_missing_key, 0);
    assert_eq!(default_stats.vcas_rpc_errors, 0);
    assert_eq!(default_stats.vcas_not_entitled, 0);
    assert_eq!(
        default_stats.mpu_packets_decrypted as usize,
        orig_info.mpus.len()
    );

    let default_info = inspect_stream(
        &default_decoded,
        channel.mpt_pid,
        keys.ecm_pid,
        keys.emm_pid,
    );
    assert_eq!(default_info.resync_bytes_skipped, 0);
    assert_eq!(
        default_info.hcip_sn_discontinuities, 0,
        "既定復号後 HCIP SN に不連続があります"
    );
    for dec in &default_info.mpus {
        let ext = dec
            .scramble_ext
            .as_ref()
            .expect("既定モード復号では 0x0001 拡張ヘッダを維持する必要があります");
        assert_eq!(ext.control, ScrambleControl::Clear);
        assert_eq!((ext.raw_flags >> 3) & 0x03, 0b00);
    }
    assert_mpus_match_exactly(
        &orig_info.mpus,
        &default_info.mpus,
        channel.video_pid,
        channel.audio_pid,
    );

    // 完全復元モードで復号し CA 除去と X=0 復元と映像音声および MPT の完全一致を検証する
    let mut strip_dec_cfg = DecoderConfig::new(vcas_addr);
    strip_dec_cfg.strip_ca = true;
    let mut strip_decoder = DecoderPipeline::new(strip_dec_cfg);
    let mut strip_decoded = Vec::new();
    let strip_stats = strip_decoder
        .run(Cursor::new(&scrambled_stream), &mut strip_decoded)
        .expect("完全復元モード復号に失敗");

    assert_eq!(strip_stats.mpu_dropped_missing_key, 0);
    assert_eq!(strip_stats.vcas_rpc_errors, 0);
    assert_eq!(strip_stats.vcas_not_entitled, 0);
    assert_eq!(
        strip_stats.mpu_packets_decrypted as usize,
        orig_info.mpus.len()
    );
    assert!(strip_stats.ca_packets_stripped > 0);

    let strip_info = inspect_stream(&strip_decoded, channel.mpt_pid, keys.ecm_pid, keys.emm_pid);
    assert_eq!(strip_info.resync_bytes_skipped, 0);
    assert_eq!(
        strip_info.hcip_sn_discontinuities, 0,
        "完全復元後 HCIP SN に不連続があります"
    );
    assert_eq!(
        strip_info.cat_packet_count, 0,
        "完全復元後に CAT が残存しています"
    );
    assert_eq!(
        strip_info.emm_packet_count, 0,
        "完全復元後に EMM が残存しています"
    );
    assert_eq!(
        strip_info.ecm_packet_count, 0,
        "完全復元後に ECM が残存しています"
    );

    assert_eq!(strip_info.mpt_messages.len(), orig_info.mpt_messages.len());
    for (orig_mpt, dec_mpt) in orig_info
        .mpt_messages
        .iter()
        .zip(strip_info.mpt_messages.iter())
    {
        let mpt_descs = parse_mmt_si_descriptors(extract_mpt_descriptors_slice(dec_mpt));
        assert!(
            mpt_descs
                .iter()
                .all(|(tag, _)| *tag != DESC_TAG_ACCESS_CONTROL
                    && *tag != DESC_TAG_SCRAMBLER
                    && *tag != 0x8006),
            "完全復元後 MPT に 0x8004 または 0x8005 または 0x8006 が残存しています"
        );
        let orig_parsed = parse_pa_mpt(orig_mpt).expect("元 MPT の解析に失敗");
        let dec_parsed = parse_pa_mpt(dec_mpt).expect("復元後 MPT の解析に失敗");
        assert_eq!(dec_parsed.service_id, orig_parsed.service_id);
        assert_eq!(dec_parsed.asset_pids, orig_parsed.asset_pids);
        assert!(dec_parsed.ca_descriptors.is_empty());
        assert!(dec_parsed.mpt_scrambling_desc.is_none());
        assert!(dec_parsed.mpt_mac_desc.is_none());
    }

    for dec in &strip_info.mpus {
        assert!(
            !dec.extension_flag,
            "完全復元後 MPU の X フラグが 0 に戻っていません"
        );
        assert!(
            dec.scramble_ext.is_none(),
            "完全復元後 MPU から 0x0001 拡張ヘッダが除去されていません"
        );
    }
    assert_mpus_match_exactly(
        &orig_info.mpus,
        &strip_info.mpus,
        channel.video_pid,
        channel.audio_pid,
    );

    vcas_server.stop_and_join();
}

#[test]
fn external_mock_vcas_server_and_ecm_version_dedup() {
    let (original_stream, channel) = generate_test_b60_stream(2.5);
    let mut keys = resolve_default_keys();
    keys.key_interval_secs = 0.8;
    keys.work_key_interval_secs = 0.0;

    let orig_info = inspect_stream(
        &original_stream,
        channel.mpt_pid,
        keys.ecm_pid,
        keys.emm_pid,
    );

    // 200ms 毎の ECM 再送と鍵ローテーションを含むスクランブルストリームを生成する
    let mut enc_config = EncoderConfig::from_keys(keys.clone());
    enc_config.clock_mode = ClockMode::Media;
    enc_config.ecm_interval_ms = 200;
    let mut encoder = EncoderPipeline::new(enc_config, None).expect("エンコーダ初期化に失敗");
    let mut scrambled_stream = Vec::new();
    let enc_stats = encoder
        .run(Cursor::new(&original_stream), &mut scrambled_stream)
        .expect("エンコード実行に失敗");
    assert!(
        enc_stats.key_rotations >= 2,
        "鍵ローテーション回数が不足しています"
    );

    // ストリーム内の ECM 総数と version_number 変化回数を正確に数える
    let scr_info = inspect_stream(
        &scrambled_stream,
        channel.mpt_pid,
        keys.ecm_pid,
        keys.emm_pid,
    );
    let total_ecm_sections = scr_info.ecm_sections.len();
    let mut ecm_version_changes = 0usize;
    let mut prev_version: Option<u8> = None;
    for sec in &scr_info.ecm_sections {
        assert_eq!(sec.table_id, TABLE_ID_ECM);
        assert!(sec.current_next_indicator);
        if prev_version != Some(sec.version_number) {
            ecm_version_changes += 1;
            prev_version = Some(sec.version_number);
        }
    }
    assert!(
        ecm_version_changes >= 3,
        "鍵ローテーションによる ECM version_number 変化回数が不足しています: {ecm_version_changes}"
    );
    assert!(
        total_ecm_sections > ecm_version_changes,
        "200ms 再送による同一バージョンの ECM 重複送出が確認できません"
    );

    // 自前の軽量モック TCP vCAS サーバを起動しデコーダを接続する
    let mock_state = build_empty_vcas_state(&keys);
    let mock_server = MockVcasServer::spawn(mock_state);

    let dec_config = DecoderConfig::new(mock_server.addr().to_string());
    let mut decoder = DecoderPipeline::new(dec_config);
    let mut decoded_stream = Vec::new();
    let dec_stats = decoder
        .run(Cursor::new(&scrambled_stream), &mut decoded_stream)
        .expect("モックサーバ接続での復号に失敗");

    assert_eq!(dec_stats.mpu_dropped_missing_key, 0);
    assert_eq!(dec_stats.vcas_rpc_errors, 0);
    assert_eq!(dec_stats.vcas_not_entitled, 0);
    assert!(mock_server.init_req_count() >= 1);
    assert!(mock_server.emm_req_count() >= 1);
    assert!(
        dec_stats.ecm_cache_hits > 0,
        "同一バージョン ECM のキャッシュヒットがありません"
    );
    assert_eq!(
        dec_stats.ecm_rpc_sent as usize, ecm_version_changes,
        "デコーダの ECM RPC 送信回数が version_number 変化回数と一致しません"
    );
    assert_eq!(
        mock_server.ecm_req_count(),
        ecm_version_changes,
        "モックサーバの EcmReq 受信回数が version_number 変化回数と一致しません"
    );
    assert_eq!(
        dec_stats.ecm_cache_hits as usize,
        total_ecm_sections - ecm_version_changes,
        "ECM キャッシュヒット数が再送重複回数と一致しません"
    );

    let dec_info = inspect_stream(&decoded_stream, channel.mpt_pid, keys.ecm_pid, keys.emm_pid);
    assert_eq!(dec_info.hcip_sn_discontinuities, 0);
    assert_mpus_match_exactly(
        &orig_info.mpus,
        &dec_info.mpus,
        channel.video_pid,
        channel.audio_pid,
    );

    mock_server.stop_and_join();
}

#[test]
fn media_clock_rotation_boundary_zero_drop() {
    let (original_stream, channel) = generate_test_b60_stream(3.0);
    let mut keys = resolve_default_keys();
    keys.key_interval_secs = 0.5;
    keys.work_key_interval_secs = 1.0;

    let orig_info = inspect_stream(
        &original_stream,
        channel.mpt_pid,
        keys.ecm_pid,
        keys.emm_pid,
    );

    // Media クロックで短いクリプトピリオドを一括暗号化する
    let mut enc_config = EncoderConfig::from_keys(keys.clone());
    enc_config.clock_mode = ClockMode::Media;
    let mut encoder = EncoderPipeline::new(enc_config, None).expect("エンコーダ初期化に失敗");
    let mut scrambled_stream = Vec::new();
    let enc_stats = encoder
        .run(Cursor::new(&original_stream), &mut scrambled_stream)
        .expect("短周期ローテーションのエンコードに失敗");

    assert!(
        enc_stats.key_rotations >= 3,
        "Ks ローテーション回数が不足しています: {}",
        enc_stats.key_rotations
    );
    assert!(
        enc_stats.work_key_rotations >= 1,
        "Kw ローテーション回数が不足しています: {}",
        enc_stats.work_key_rotations
    );

    let cancel = Arc::new(AtomicBool::new(false));
    let vcas_server = VcasServerHandle::spawn(
        "127.0.0.1:0",
        build_empty_vcas_state(&keys),
        Arc::clone(&cancel),
    )
    .expect("vCAS サーバ起動に失敗");

    let dec_config = DecoderConfig::new(vcas_server.local_addr().to_string());
    let mut decoder = DecoderPipeline::new(dec_config);
    let mut decoded_stream = Vec::new();
    let dec_stats = decoder
        .run(Cursor::new(&scrambled_stream), &mut decoded_stream)
        .expect("ローテーション境界を含むストリームの復号に失敗");

    assert_eq!(
        dec_stats.mpu_dropped_missing_key, 0,
        "鍵切替境界で MPU ドロップが発生しました"
    );
    assert_eq!(dec_stats.vcas_rpc_errors, 0);
    assert_eq!(dec_stats.vcas_not_entitled, 0);
    assert!(
        dec_stats.emm_rpc_sent >= 2,
        "Kw 更新に伴う複数回 EMM RPC が送信されていません"
    );
    assert!(
        dec_stats.ecm_rpc_sent >= 4,
        "Ks 更新に伴う複数回 ECM RPC が送信されていません"
    );

    let dec_info = inspect_stream(&decoded_stream, channel.mpt_pid, keys.ecm_pid, keys.emm_pid);
    assert_eq!(dec_info.hcip_sn_discontinuities, 0);
    assert_mpus_match_exactly(
        &orig_info.mpus,
        &dec_info.mpus,
        channel.video_pid,
        channel.audio_pid,
    );

    vcas_server.stop_and_join();
}

#[test]
fn standalone_vcas_server_offline_recording_decode() {
    let (original_stream, channel) = generate_test_b60_stream(2.0);

    // 既定鍵とは異なる独立したマスタ鍵と CAS モジュール ID を用意する
    let mut keys = resolve_default_keys();
    keys.master_key = SecretKey128::from_hex("102132435465768798a9bacbdcedfe0f")
        .expect("テスト用マスタ鍵の生成に失敗");
    keys.cas_module_id = [0xAA, 0xBB, 0xCC, 0x11, 0x22, 0x33];
    keys.broadcaster_id = 0x07;
    keys.services = vec![ServiceConfig {
        service_id: 999,
        broadcaster_id: 0x07,
        entitled: true,
    }];
    keys.key_interval_secs = 0.7;
    keys.work_key_interval_secs = 1.2;

    let orig_info = inspect_stream(
        &original_stream,
        channel.mpt_pid,
        keys.ecm_pid,
        keys.emm_pid,
    );

    // shared_vcas_state なしでオフライン録画バイト列を完全に書き出し切る
    let mut recorded_stream = Vec::new();
    {
        let enc_config = EncoderConfig::from_keys(keys.clone());
        let mut encoder = EncoderPipeline::new(enc_config, None).expect("エンコーダ初期化に失敗");
        let enc_stats = encoder
            .run(Cursor::new(&original_stream), &mut recorded_stream)
            .expect("オフライン録画エンコードに失敗");
        assert_eq!(
            enc_stats.mpu_packets_encrypted as usize,
            orig_info.mpus.len()
        );
        assert!(enc_stats.emm_packets_emitted >= 1);
        assert!(enc_stats.ecm_packets_emitted >= 1);
    }

    // 録画完了後に Km と cas_module_id のみで Kw 空の独立 vCAS サーバを新規起動する
    let standalone_state = build_empty_vcas_state(&keys);
    let cancel = Arc::new(AtomicBool::new(false));
    let vcas_server = VcasServerHandle::spawn("127.0.0.1:0", standalone_state, Arc::clone(&cancel))
        .expect("独立 vCAS サーバの起動に失敗");

    let dec_config = DecoderConfig::new(vcas_server.local_addr().to_string());
    let mut decoder = DecoderPipeline::new(dec_config);
    let mut decoded_stream = Vec::new();
    let dec_stats = decoder
        .run(Cursor::new(&recorded_stream), &mut decoded_stream)
        .expect("独立 vCAS サーバ経由の録画復号に失敗");

    assert!(dec_stats.emm_rpc_sent >= 1, "EMM RPC が送信されていません");
    assert!(dec_stats.ecm_rpc_sent >= 1, "ECM RPC が送信されていません");
    assert_eq!(dec_stats.mpu_dropped_missing_key, 0);
    assert_eq!(dec_stats.vcas_rpc_errors, 0);
    assert_eq!(dec_stats.vcas_not_entitled, 0);

    let dec_info = inspect_stream(&decoded_stream, channel.mpt_pid, keys.ecm_pid, keys.emm_pid);
    assert_eq!(dec_info.hcip_sn_discontinuities, 0);
    assert_mpus_match_exactly(
        &orig_info.mpus,
        &dec_info.mpus,
        channel.video_pid,
        channel.audio_pid,
    );

    vcas_server.stop_and_join();
}

#[test]
fn tcp_disconnect_drop_and_reconnect_recovery() {
    let (original_stream, channel) = generate_test_b60_stream(3.0);
    let mut keys = resolve_default_keys();
    keys.key_interval_secs = 0.5;
    keys.work_key_interval_secs = 0.0;

    let orig_info = inspect_stream(
        &original_stream,
        channel.mpt_pid,
        keys.ecm_pid,
        keys.emm_pid,
    );
    let orig_mpu_map: HashMap<(u16, u32), Vec<u8>> = orig_info
        .mpus
        .iter()
        .map(|m| ((m.pid, m.seq), m.payload.clone()))
        .collect();

    // 同一 EMM バージョン維持のまま短周期 Ks 切替と 200ms 再送で暗号化する
    let mut enc_config = EncoderConfig::from_keys(keys.clone());
    enc_config.clock_mode = ClockMode::Media;
    enc_config.emm_interval_ms = 200;
    enc_config.ecm_interval_ms = 200;
    let mut encoder = EncoderPipeline::new(enc_config, None).expect("エンコーダ初期化に失敗");
    let mut scrambled_stream = Vec::new();
    let enc_stats = encoder
        .run(Cursor::new(&original_stream), &mut scrambled_stream)
        .expect("再接続テスト用エンコードに失敗");
    assert!(enc_stats.key_rotations >= 4);

    let split = split_stream_for_disconnect_recovery(&scrambled_stream, keys.ecm_pid);
    assert!(!split.stage0_connected.is_empty());
    assert!(!split.stage1_disconnected.is_empty());
    assert!(!split.stage2_reconnected.is_empty());
    assert!(!split.stage0_mpus.is_empty());
    assert!(split.stage1_post_fail_mpus.len() >= 25);
    assert!(!split.stage2_tail_mpus.is_empty());

    // 初回 vCAS サーバを空 Kw 状態で起動する
    let cancel = Arc::new(AtomicBool::new(false));
    let server1 = VcasServerHandle::spawn(
        "127.0.0.1:0",
        build_empty_vcas_state(&keys),
        Arc::clone(&cancel),
    )
    .expect("初回 vCAS サーバの起動に失敗");
    let server_addr = server1.local_addr().to_string();

    let server_slot: Arc<std::sync::Mutex<Option<VcasServerHandle>>> =
        Arc::new(std::sync::Mutex::new(Some(server1)));
    let slot_for_stop = Arc::clone(&server_slot);
    let slot_for_restart = Arc::clone(&server_slot);
    let addr_for_restart = server_addr.clone();
    let keys_for_restart = keys.clone();
    let cancel_for_restart = Arc::clone(&cancel);

    // ステージ 0 終了後にサーバを停止して途中切断状態へ移行する
    let stop_server_hook: Box<dyn FnOnce() + Send> = Box::new(move || {
        let running = slot_for_stop
            .lock()
            .expect("停止用サーバロック取得に失敗")
            .take()
            .expect("稼働中の初回 vCAS サーバが見つかりません");
        running.stop_and_join();
    });

    // ステージ 1 終了後に空 Kw の新 vCAS サーバを同アドレスで再起動する
    let restart_server_hook: Box<dyn FnOnce() + Send> = Box::new(move || {
        let restarted = VcasServerHandle::spawn(
            &addr_for_restart,
            build_empty_vcas_state(&keys_for_restart),
            Arc::clone(&cancel_for_restart),
        )
        .expect("空 Kw の新 vCAS サーバ再起動に失敗");
        *slot_for_restart
            .lock()
            .expect("再起動サーバ格納ロック取得に失敗") = Some(restarted);
        thread::sleep(Duration::from_millis(350));
    });

    // 同一 DecoderPipeline インスタンスで切断と再起動復帰を各ステージ境界で確実に分離検証する
    let mut dec_config = DecoderConfig::new(server_addr);
    dec_config.vcas_timeout_ms = 50;
    let mut decoder = DecoderPipeline::new(dec_config);
    let mut decoded_stream = Vec::new();

    let s0 = decoder
        .run(Cursor::new(&split.stage0_connected), &mut decoded_stream)
        .expect("ステージ 0 復号に失敗");
    stop_server_hook();

    let s1 = decoder
        .run(Cursor::new(&split.stage1_disconnected), &mut decoded_stream)
        .expect("ステージ 1 復号に失敗");
    restart_server_hook();

    let s2 = decoder
        .run(Cursor::new(&split.stage2_reconnected), &mut decoded_stream)
        .expect("ステージ 2 復号に失敗");

    let dec_stats = arib_b61_tools::pipeline::DecoderStats {
        tlv_packets_in: s0.tlv_packets_in + s1.tlv_packets_in + s2.tlv_packets_in,
        tlv_packets_out: s0.tlv_packets_out + s1.tlv_packets_out + s2.tlv_packets_out,
        mpu_packets_decrypted: s0.mpu_packets_decrypted
            + s1.mpu_packets_decrypted
            + s2.mpu_packets_decrypted,
        mpu_packets_clear: s0.mpu_packets_clear + s1.mpu_packets_clear + s2.mpu_packets_clear,
        mpu_dropped_missing_key: s0.mpu_dropped_missing_key
            + s1.mpu_dropped_missing_key
            + s2.mpu_dropped_missing_key,
        mac_dropped: s0.mac_dropped + s1.mac_dropped + s2.mac_dropped,
        reserved_scrambling_dropped: s0.reserved_scrambling_dropped
            + s1.reserved_scrambling_dropped
            + s2.reserved_scrambling_dropped,
        unknown_cipher_dropped: s0.unknown_cipher_dropped
            + s1.unknown_cipher_dropped
            + s2.unknown_cipher_dropped,
        emm_rpc_sent: s0.emm_rpc_sent + s1.emm_rpc_sent + s2.emm_rpc_sent,
        ecm_rpc_sent: s0.ecm_rpc_sent + s1.ecm_rpc_sent + s2.ecm_rpc_sent,
        ecm_cache_hits: s0.ecm_cache_hits + s1.ecm_cache_hits + s2.ecm_cache_hits,
        vcas_rpc_errors: s0.vcas_rpc_errors + s1.vcas_rpc_errors + s2.vcas_rpc_errors,
        vcas_not_entitled: s0.vcas_not_entitled + s1.vcas_not_entitled + s2.vcas_not_entitled,
        ca_packets_stripped: s0.ca_packets_stripped
            + s1.ca_packets_stripped
            + s2.ca_packets_stripped,
        resync_bytes_skipped: s0.resync_bytes_skipped
            + s1.resync_bytes_skipped
            + s2.resync_bytes_skipped,
        malformed_packets_skipped: s0.malformed_packets_skipped
            + s1.malformed_packets_skipped
            + s2.malformed_packets_skipped,
        stopped_by_broken_pipe: s0.stopped_by_broken_pipe
            || s1.stopped_by_broken_pipe
            || s2.stopped_by_broken_pipe,
        stopped_by_cancel: s0.stopped_by_cancel || s1.stopped_by_cancel || s2.stopped_by_cancel,
    };

    assert!(
        dec_stats.mpu_dropped_missing_key >= split.stage1_post_fail_mpus.len() as u64,
        "サーバ停止後の次期鍵区間で暗号化 MPU が安全ドロップされていません"
    );
    assert!(
        dec_stats.vcas_rpc_errors > 0,
        "サーバ停止区間の RPC 失敗が計上されていません"
    );
    assert_eq!(dec_stats.vcas_not_entitled, 0);
    assert!(
        dec_stats.emm_rpc_sent >= 2,
        "空 Kw サーバ再起動後に EMM キャッシュクリア経由の再送が行われていません"
    );
    assert!(
        dec_stats.mpu_packets_decrypted > 0,
        "再接続後の復号パケットが存在しません"
    );

    let dec_info = inspect_stream(&decoded_stream, channel.mpt_pid, keys.ecm_pid, keys.emm_pid);
    assert_eq!(dec_info.resync_bytes_skipped, 0);
    assert_eq!(
        dec_info.hcip_sn_discontinuities, 0,
        "ドロップを含む連続出力でも HCIP SN は連続である必要があります"
    );
    assert_eq!(
        dec_info.plt_messages.len(),
        orig_info.plt_messages.len(),
        "切断中も PLT シグナリングが全件通過している必要があります"
    );
    assert_eq!(
        dec_info.mpt_messages.len(),
        orig_info.mpt_messages.len(),
        "切断中も MPT シグナリングが全件通過している必要があります"
    );
    assert_eq!(
        dec_info.mpus.len(),
        dec_stats.mpu_packets_decrypted as usize
    );

    let decoded_mpu_map: HashMap<(u16, u32), &Vec<u8>> = dec_info
        .mpus
        .iter()
        .map(|m| ((m.pid, m.seq), &m.payload))
        .collect();

    // ステージ 0 の初期接続区間 MPU が全件復号され元ストリームと完全一致することを検証する
    for key in &split.stage0_mpus {
        let actual = decoded_mpu_map
            .get(key)
            .expect("初期接続区間の MPU が復号出力に存在しません");
        let expected = orig_mpu_map
            .get(key)
            .expect("元ストリームの初期区間 MPU が見つかりません");
        assert_eq!(
            *actual, expected,
            "初期接続区間の復号 MPU が元と一致しません"
        );
    }

    // ステージ 1 の次期鍵失敗後 MPU が全件安全ドロップされたことを検証する
    for key in &split.stage1_post_fail_mpus {
        assert!(
            !decoded_mpu_map.contains_key(key),
            "サーバ停止後の次期鍵区間 MPU がドロップされず出力されました"
        );
    }

    // ステージ 2 の再起動復帰および次期鍵切替後 MPU が全件完全一致することを検証する
    let mut recovered_video = 0usize;
    let mut recovered_audio = 0usize;
    for key in &split.stage2_tail_mpus {
        let actual = decoded_mpu_map
            .get(key)
            .expect("空 Kw サーバ再起動および次期鍵切替後の MPU が復号されていません");
        let expected = orig_mpu_map
            .get(key)
            .expect("元ストリームの復帰後 MPU が見つかりません");
        assert_eq!(
            *actual, expected,
            "復帰および次期鍵切替後の復号 MPU が元ストリームと一致しません"
        );
        if key.0 == channel.video_pid {
            recovered_video += 1;
        } else if key.0 == channel.audio_pid {
            recovered_audio += 1;
        }
    }
    assert!(recovered_video > 0, "復帰後の映像 MPU が検証されていません");
    assert!(recovered_audio > 0, "復帰後の音声 MPU が検証されていません");

    let final_server = server_slot
        .lock()
        .expect("終了時サーバロック取得に失敗")
        .take();
    if let Some(server) = final_server {
        server.stop_and_join();
    }
}

// チャンク読み出しごとに一定時間待機し壁時計ベースの鍵ローテーションを進めるリーダ
struct PacedReader {
    data: Vec<u8>,
    offset: usize,
    chunk_size: usize,
    delay: Duration,
}

impl PacedReader {
    // 入力バイト列と分割数と総待機時間からリーダを構築する
    fn new(data: Vec<u8>, steps: usize, total_delay: Duration) -> Self {
        let steps = steps.max(1);
        let chunk_size = data.len().div_ceil(steps).max(1);
        let delay = total_delay / (steps as u32);
        Self {
            data,
            offset: 0,
            chunk_size,
            delay,
        }
    }
}

impl Read for PacedReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.offset >= self.data.len() {
            return Ok(0);
        }
        if self.offset > 0 && !self.delay.is_zero() {
            thread::sleep(self.delay);
        }
        let remaining = self.data.len() - self.offset;
        let to_copy = remaining.min(self.chunk_size).min(buf.len());
        buf[..to_copy].copy_from_slice(&self.data[self.offset..self.offset + to_copy]);
        self.offset += to_copy;
        Ok(to_copy)
    }
}

// 複数の TLV ストリームをパケット単位のラウンドロビンで 1 本の多重化ストリームへ合成する
fn multiplex_tlv_streams(streams: &[&[u8]]) -> Vec<u8> {
    let mut readers: Vec<TlvStreamReader<Cursor<&[u8]>>> = streams
        .iter()
        .map(|bytes| TlvStreamReader::new(Cursor::new(*bytes)))
        .collect();
    let mut out = Vec::new();
    loop {
        let mut progressed = false;
        for reader in &mut readers {
            if let Some(pkt) = reader.next_packet().expect("多重化用 TLV 解析に失敗") {
                let raw = encode_tlv_packet(pkt.packet_type, &pkt.payload)
                    .expect("多重化用 TLV 生成に失敗");
                out.extend_from_slice(&raw);
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }
    out
}

#[test]
fn multi_service_external_cas_kw_rotation_and_not_entitled() {
    let base_keys = resolve_default_keys();

    // 1 台の vCAS サーバに 4 サービスを登録し事業者別の Kw とローテーション周期を設定する
    let mut vcas_state = VcasState::with_protocol_number(
        base_keys.ca_system_id,
        base_keys.cas_module_id,
        1,
        base_keys.master_key.clone(),
        base_keys.protocol_number,
    );
    vcas_state.register_service(101, 1, true);
    vcas_state.register_service(102, 1, true);
    vcas_state.register_service(103, 2, true);
    vcas_state.register_service(104, 2, false);
    vcas_state.set_work_key_period_ms(300);

    let shared_state = Arc::new(RwLock::new(vcas_state));
    let cancel = Arc::new(AtomicBool::new(false));
    let vcas_server = VcasServerHandle::spawn(
        "127.0.0.1:0",
        Arc::clone(&shared_state),
        Arc::clone(&cancel),
    )
    .expect("複数サービス用 vCAS サーバの起動に失敗");
    let vcas_addr = vcas_server.local_addr().to_string();

    let ch101 = TestChannel {
        service_id: 101,
        mpt_pid: 0x0011,
        video_pid: 0x0101,
        audio_pid: 0x0102,
    };
    let ch102 = TestChannel {
        service_id: 102,
        mpt_pid: 0x0012,
        video_pid: 0x0111,
        audio_pid: 0x0112,
    };
    let ch103 = TestChannel {
        service_id: 103,
        mpt_pid: 0x0013,
        video_pid: 0x0121,
        audio_pid: 0x0122,
    };
    let ch104 = TestChannel {
        service_id: 104,
        mpt_pid: 0x0014,
        video_pid: 0x0131,
        audio_pid: 0x0132,
    };

    let plain_101 = generate_test_b60_stream_for_channel(2.0, ch101, 0);
    let plain_102 = generate_test_b60_stream_for_channel(2.0, ch102, 1);
    let plain_103 = generate_test_b60_stream_for_channel(2.0, ch103, 2);
    let plain_104 = generate_test_b60_stream_for_channel(2.0, ch104, 3);

    let orig_101 = inspect_stream(&plain_101, ch101.mpt_pid, 0x0201, 0x0301);
    let orig_102 = inspect_stream(&plain_102, ch102.mpt_pid, 0x0202, 0x0302);
    let orig_103 = inspect_stream(&plain_103, ch103.mpt_pid, 0x0203, 0x0303);
    let orig_104 = inspect_stream(&plain_104, ch104.mpt_pid, 0x0204, 0x0304);

    // SID 101 102 103 は同一の外部 vCAS へ接続して並行エンコードし Kw ローテーションを通過させる
    let external_specs = [
        (ch101, plain_101, 0x0201u16, 0x0301u16),
        (ch102, plain_102, 0x0202u16, 0x0302u16),
        (ch103, plain_103, 0x0203u16, 0x0303u16),
    ];
    let mut enc_handles = Vec::new();
    for (ch, plain, ecm_pid, emm_pid) in external_specs {
        let mut cfg = EncoderConfig::from_keys(base_keys.clone());
        cfg.service_id = Some(ch.service_id);
        cfg.external_cas_addr = Some(vcas_addr.clone());
        cfg.clock_mode = ClockMode::Media;
        cfg.keys.ecm_pid = ecm_pid;
        cfg.keys.emm_pid = emm_pid;
        cfg.keys.key_interval_secs = 0.4;
        cfg.ecm_interval_ms = 100;
        cfg.emm_interval_ms = 100;

        enc_handles.push(thread::spawn(move || {
            let mut encoder =
                EncoderPipeline::new(cfg, None).expect("外部 CAS エンコーダ初期化に失敗");
            let mut scrambled = Vec::new();
            let reader = PacedReader::new(plain, 24, Duration::from_millis(600));
            let stats = encoder
                .run(reader, &mut scrambled)
                .expect("外部 CAS エンコード実行に失敗");
            assert_eq!(stats.external_cas_errors, 0);
            (ch, ecm_pid, emm_pid, scrambled)
        }));
    }

    let mut scr_101 = Vec::new();
    let mut scr_102 = Vec::new();
    let mut scr_103 = Vec::new();
    for handle in enc_handles {
        let (ch, ecm_pid, emm_pid, scrambled) =
            handle.join().expect("エンコーダスレッドが異常終了");
        let scr_info = inspect_stream(&scrambled, ch.mpt_pid, ecm_pid, emm_pid);
        let emm_versions: HashSet<u8> = scr_info
            .emm_sections
            .iter()
            .map(|s| s.version_number)
            .collect();
        assert!(
            emm_versions.len() >= 2,
            "SID {} で Kw ローテーションによる EMM バージョン更新が確認できません",
            ch.service_id
        );
        match ch.service_id {
            101 => scr_101 = scrambled,
            102 => scr_102 = scrambled,
            103 => scr_103 = scrambled,
            _ => unreachable!(),
        }
    }

    // SID 104 は送信側の独立鍵を用いてローカルエンコードする
    let mut keys_104 = base_keys;
    keys_104.master_key = SecretKey128::from_hex("fedcba98765432100123456789abcdef")
        .expect("SID 104 用マスタ鍵の生成に失敗");
    keys_104.cas_module_id = [0x99, 0x88, 0x77, 0x66, 0x55, 0x44];
    keys_104.broadcaster_id = 2;
    keys_104.services = vec![ServiceConfig {
        service_id: 104,
        broadcaster_id: 2,
        entitled: true,
    }];
    keys_104.ecm_pid = 0x0204;
    keys_104.emm_pid = 0x0304;
    keys_104.key_interval_secs = 0.4;
    keys_104.work_key_interval_secs = 0.0;

    let mut cfg_104 = EncoderConfig::from_keys(keys_104);
    cfg_104.service_id = Some(104);
    cfg_104.clock_mode = ClockMode::Media;
    cfg_104.ecm_interval_ms = 100;
    cfg_104.emm_interval_ms = 100;

    let mut encoder_104 =
        EncoderPipeline::new(cfg_104, None).expect("SID 104 エンコーダ初期化に失敗");
    let mut scr_104 = Vec::new();
    let stats_104 = encoder_104
        .run(Cursor::new(&plain_104), &mut scr_104)
        .expect("SID 104 エンコード実行に失敗");
    assert_eq!(
        stats_104.mpu_packets_encrypted as usize,
        orig_104.mpus.len()
    );

    // 4 サービスのストリームを 1 本の多重化 TLV ストリームへ合成し単一デコーダで復号する
    let multiplexed = multiplex_tlv_streams(&[&scr_101, &scr_102, &scr_103, &scr_104]);

    let dec_cfg = DecoderConfig::new(vcas_addr);
    let mut decoder = DecoderPipeline::new(dec_cfg);
    let mut decoded = Vec::new();
    let dec_stats = decoder
        .run(Cursor::new(&multiplexed), &mut decoded)
        .expect("多重化ストリームの復号に失敗");

    let expected_decrypted = orig_101.mpus.len() + orig_102.mpus.len() + orig_103.mpus.len();
    assert!(
        dec_stats.vcas_not_entitled >= 1,
        "未契約 SID 104 の NotEntitled が計上されていません"
    );
    assert_eq!(dec_stats.vcas_rpc_errors, 0);
    assert_eq!(
        dec_stats.mpu_dropped_missing_key,
        orig_104.mpus.len() as u64,
        "未契約 SID 104 のみがドロップされる必要があります"
    );
    assert_eq!(
        dec_stats.mpu_packets_decrypted, expected_decrypted as u64,
        "契約済み SID 101 102 103 は Kw ローテーション境界を含め全件復号される必要があります"
    );

    let dec_info = inspect_stream(&decoded, ch101.mpt_pid, 0x0201, 0x0301);
    assert_eq!(dec_info.resync_bytes_skipped, 0);
    assert_eq!(dec_info.hcip_sn_discontinuities, 0);

    for (ch, orig) in [(ch101, &orig_101), (ch102, &orig_102), (ch103, &orig_103)] {
        let dec_mpus: Vec<InspectedMpu> = dec_info
            .mpus
            .iter()
            .filter(|m| m.pid == ch.video_pid || m.pid == ch.audio_pid)
            .cloned()
            .collect();
        assert_mpus_match_exactly(&orig.mpus, &dec_mpus, ch.video_pid, ch.audio_pid);
    }

    let dec_104_count = dec_info
        .mpus
        .iter()
        .filter(|m| m.pid == ch104.video_pid || m.pid == ch104.audio_pid)
        .count();
    assert_eq!(dec_104_count, 0, "未契約 SID 104 の MPU が出力されています");

    vcas_server.stop_and_join();
}
