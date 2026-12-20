use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use crate::cas::{
    build_part3_ecm_payload_with_protocol, build_part3_emm_payload_with_protocol,
    pack_emm_section_payloads, VcasState, EMM_MAX_SECTION_PAYLOAD,
};
use crate::crypto::{apply_ctr_in_place, build_implicit_iv, random_iv, SecretKey128};
use crate::hcip::{HcipContextCache, HcipSequenceRewriter};
use crate::key_manager::{KeyParity, KeyRotator, StreamClock};
use crate::keys_config::{validate_indirect_pid, KeysConfigError};
use crate::mmtp::{
    mpu_encryption_range, upsert_scramble_extension_with_subsystem, MmtpSignalingPacketizer,
    ScrambleControl, MMTP_PAYLOAD_TYPE_MPU, MMTP_PAYLOAD_TYPE_SI,
};
use crate::tables::{
    build_ca_cat, build_m2_section_message, parse_pa_mpts, parse_pa_plt, rewrite_ca_cat_merge,
    rewrite_mh_eit_for_service, rewrite_mh_sdt_for_service, rewrite_pa_mpt_add_ca_for_service,
    SiReassembler, PID_CAT, PID_MH_EIT, PID_MH_SDT, PID_PLT, TABLE_ID_ECM, TABLE_ID_EMM,
    UNSCRAMBLED_ASSET_MARKER_PID,
};
use crate::tlv::{TlvPacketType, TlvStreamReader};
use crate::vcas_client::{VcasClient, VcasClientError};
use crate::vcas_proto::VcasStatus;

use super::common::{
    is_cancelled, HcipMmtpPacket, MalformedPacketTracker, PacketOutcome, PacketWriter,
};
use super::{EncoderConfig, EncoderStats, PipelineError};

// フル HCIP ヘッダを定期再送する間隔ミリ秒
const FULL_HEADER_REFRESH_INTERVAL_MS: u64 = 1000;

// 内蔵モードで再利用する ECM キャッシュのキー型
type EcmCacheKey = (u8, u8, u32, u16, u8);

// 外部 CAS から取得した現在の Ks 状態
#[derive(Clone)]
struct ExternalKsState {
    is_odd_active: bool,
    ks_even: SecretKey128,
    ks_odd: SecretKey128,
}

/// ARIB STD-B61 スクランブル処理を行うエンコーダパイプライン
pub struct EncoderPipeline {
    config: EncoderConfig,
    shared_vcas_state: Option<Arc<RwLock<VcasState>>>,
    external_cas_client: Option<VcasClient>,
    external_ks: Option<ExternalKsState>,
    last_external_emm_sections: Option<Vec<Vec<u8>>>,
    rotator: KeyRotator,
    clock: StreamClock,
    hcip_cache: HcipContextCache,
    hcip_sn: HcipSequenceRewriter,
    ipv4_id_by_cid: HashMap<u16, u16>,
    si_packetizer: MmtpSignalingPacketizer,
    si_reassembler: SiReassembler,
    mpt_pids: HashSet<(u16, u16)>,
    target_cid: Option<u16>,
    existing_cat_by_cid: HashMap<u16, Vec<u8>>,
    last_full_header_ms_by_cid: HashMap<u16, u64>,
    last_timestamp_by_cid: HashMap<u16, u32>,
    scramble_pids: HashSet<u16>,
    service_id: u16,
    bound_stream_service_id: Option<u16>,
    plt_mismatch_warned: bool,
    initial_burst_sent: bool,
    cat_version: u8,
    emm_version: u8,
    ecm_version: u8,
    ecm_sequence: u64,
    cached_ecm: Option<(EcmCacheKey, Vec<u8>)>,
    last_cat_ms: u64,
    last_emm_ms: u64,
    last_ecm_ms: u64,
    last_timestamp: u32,
}

impl EncoderPipeline {
    /// 設定検証と鍵ローテータ初期化を行いエンコーダパイプラインを構築する
    pub fn new(
        config: EncoderConfig,
        shared_vcas_state: Option<Arc<RwLock<VcasState>>>,
    ) -> Result<Self, PipelineError> {
        if validate_indirect_pid(config.keys.ecm_pid, "ecm_pid").is_err() {
            return Err(PipelineError::Keys(KeysConfigError::ReservedPid(
                config.keys.ecm_pid,
            )));
        }
        if validate_indirect_pid(config.keys.emm_pid, "emm_pid").is_err() {
            return Err(PipelineError::Keys(KeysConfigError::ReservedPid(
                config.keys.emm_pid,
            )));
        }
        if config.keys.ecm_pid == config.keys.emm_pid {
            return Err(PipelineError::Keys(KeysConfigError::DuplicateEcmEmmPid(
                config.keys.ecm_pid,
            )));
        }

        let mut scramble_pids = HashSet::new();
        if let Some(ref pids) = config.target_pids {
            for &pid in pids {
                if pid == config.keys.ecm_pid || pid == config.keys.emm_pid {
                    return Err(PipelineError::PidConflict(format!(
                        "スクランブル対象 PID 0x{pid:04X} が ECM または EMM の PID と衝突しています"
                    )));
                }
                scramble_pids.insert(pid);
            }
        }

        let ks_period_ms = (config.keys.key_interval_secs * 1000.0).round().max(1.0) as u64;
        let kw_period_ms =
            if config.external_cas_addr.is_some() || config.keys.work_key_interval_secs <= 0.0 {
                0
            } else {
                (config.keys.work_key_interval_secs * 1000.0)
                    .round()
                    .max(1.0) as u64
            };
        let rotator = KeyRotator::new(ks_period_ms, kw_period_ms);
        let clock = StreamClock::new(config.clock_mode);
        let external_cas_client = config.external_cas_addr.as_ref().map(|addr| {
            VcasClient::new(
                addr.clone(),
                Duration::from_millis(config.external_cas_timeout_ms),
            )
        });
        let initial_service_id = config
            .service_id
            .or_else(|| config.keys.default_entitled_service_id())
            .unwrap_or(999);

        let pipeline = Self {
            config,
            shared_vcas_state,
            external_cas_client,
            external_ks: None,
            last_external_emm_sections: None,
            rotator,
            clock,
            hcip_cache: HcipContextCache::new(),
            hcip_sn: HcipSequenceRewriter::new(),
            ipv4_id_by_cid: HashMap::new(),
            si_packetizer: MmtpSignalingPacketizer::new(),
            si_reassembler: SiReassembler::new(),
            mpt_pids: HashSet::new(),
            target_cid: None,
            existing_cat_by_cid: HashMap::new(),
            last_full_header_ms_by_cid: HashMap::new(),
            last_timestamp_by_cid: HashMap::new(),
            scramble_pids,
            service_id: initial_service_id,
            bound_stream_service_id: None,
            plt_mismatch_warned: false,
            initial_burst_sent: false,
            cat_version: 0,
            emm_version: 0,
            ecm_version: 0,
            ecm_sequence: 0,
            cached_ecm: None,
            last_cat_ms: 0,
            last_emm_ms: 0,
            last_ecm_ms: 0,
            last_timestamp: 0,
        };
        if pipeline.external_cas_client.is_none() {
            pipeline.sync_work_keys_to_vcas();
        }
        Ok(pipeline)
    }

    /// 入力ストリームをスクランブルしながら出力ストリームへ書き出す
    pub fn run<R: Read, W: Write>(
        &mut self,
        reader: R,
        writer: W,
    ) -> Result<EncoderStats, PipelineError> {
        if let Some(ref mut client) = self.external_cas_client {
            let (server_ca_system_id, _) = client
                .ensure_connected_and_init()
                .map_err(PipelineError::ExternalCas)?;
            self.config.keys.ca_system_id = server_ca_system_id;
        }

        let mut tlv_reader = TlvStreamReader::new(reader);
        let mut pkt_writer = PacketWriter::new(writer);
        let mut stats = EncoderStats::default();
        let mut tracker = MalformedPacketTracker::new(self.config.malformed_packet_timeout);

        loop {
            if is_cancelled(&self.config.cancel_flag) {
                stats.stopped_by_cancel = true;
                break;
            }

            let Some(pkt) = tlv_reader.next_packet()? else {
                break;
            };
            stats.tlv_packets_in += 1;

            if pkt.packet_type != TlvPacketType::Hcip {
                if !pkt_writer.write_tlv_checked(pkt.packet_type, &pkt.payload)? {
                    break;
                }
                continue;
            }

            let hcip = match HcipMmtpPacket::parse(&pkt.payload) {
                Ok(parsed) => parsed,
                Err(err) => {
                    stats.malformed_packets_skipped += 1;
                    if let Some(fatal) = tracker.record_malformed(err) {
                        return Err(fatal);
                    }
                    continue;
                }
            };
            let cid = hcip.hcip_info.context_id;
            self.hcip_cache.observe(&hcip.hcip_info, hcip.tlv_payload);
            self.last_timestamp_by_cid
                .insert(cid, hcip.header.timestamp);
            if self.target_cid.is_none() || self.target_cid == Some(cid) {
                self.last_timestamp = hcip.header.timestamp;
            }

            let now_ms = self.clock.advance(Some(hcip.header.timestamp));
            if self.external_cas_client.is_none() {
                let events = self.rotator.tick_with_emm_grace(now_ms);
                if events.kw_preloaded {
                    self.sync_work_keys_to_vcas();
                    self.emm_version = self.rotator.emm_version();
                    if self.initial_burst_sent {
                        if !self.emit_emm(&mut pkt_writer, now_ms, &mut stats)? {
                            break;
                        }
                        self.last_emm_ms = now_ms;
                    }
                }
                let mut need_ecm = false;
                if events.kw_switched {
                    stats.work_key_rotations += 1;
                    self.cached_ecm = None;
                    need_ecm = true;
                }
                if events.ks_preloaded {
                    self.cached_ecm = None;
                    need_ecm = true;
                }
                if need_ecm {
                    self.ecm_version = self.rotator.ecm_version();
                    if self.initial_burst_sent {
                        if !self.emit_ecm(&mut pkt_writer, now_ms, &mut stats)? {
                            break;
                        }
                        self.last_ecm_ms = now_ms;
                    }
                }
                if events.ks_switched {
                    stats.key_rotations += 1;
                }
            }

            let outcome = if self.target_cid.is_some_and(|t| t != cid) {
                // 対象外 CID のパケットはバイト単位で無変更通過させる
                PacketOutcome::from_keep_going(
                    pkt_writer.write_tlv_checked(TlvPacketType::Hcip, hcip.tlv_payload)?,
                )
            } else {
                match hcip.header.payload_type {
                    MMTP_PAYLOAD_TYPE_SI => {
                        self.handle_si_packet(&mut pkt_writer, &hcip, now_ms, &mut stats)?
                    }
                    MMTP_PAYLOAD_TYPE_MPU => {
                        self.handle_mpu_packet(&mut pkt_writer, &hcip, now_ms, &mut stats)?
                    }
                    _ => match pkt_writer.emit_rebuilt_hcip(&hcip, &mut self.hcip_sn, hcip.mmtp) {
                        Ok(ok) => PacketOutcome::from_keep_going(ok),
                        Err(err @ PipelineError::Hcip(_)) => PacketOutcome::Malformed(err),
                        Err(err) => return Err(err),
                    },
                }
            };

            match outcome {
                PacketOutcome::Continue => {
                    tracker.record_valid();
                }
                PacketOutcome::Stop => {
                    tracker.record_valid();
                    break;
                }
                PacketOutcome::Malformed(err) => {
                    stats.malformed_packets_skipped += 1;
                    if let Some(fatal) = tracker.record_malformed(err) {
                        return Err(fatal);
                    }
                    continue;
                }
            }

            if !self.emit_periodic_ca(&mut pkt_writer, now_ms, &mut stats)? {
                break;
            }
        }

        pkt_writer.flush()?;
        stats.tlv_packets_out = pkt_writer.tlv_packets_out;
        stats.stopped_by_broken_pipe = pkt_writer.stopped_by_broken_pipe;
        stats.resync_bytes_skipped = tlv_reader.resync_bytes_skipped();

        if !stats.stopped_by_broken_pipe && !stats.stopped_by_cancel {
            tracker.check_eof()?;
        }

        Ok(stats)
    }

    // 共有 vCAS 状態へ現在の有効ワーク鍵群を同期する
    fn sync_work_keys_to_vcas(&self) {
        if let Some(ref state) = self.shared_vcas_state {
            let broadcaster_id = self.config.keys.broadcaster_id_for_service(self.service_id);
            let mut guard = state.write().unwrap_or_else(|e| e.into_inner());
            for (kw_id, kw) in self.rotator.all_valid_work_keys() {
                guard.register_work_key_for_broadcaster(broadcaster_id, kw_id, kw);
            }
        }
    }

    // 入力 PID が ECM または EMM の PID と衝突していないか検証する
    fn check_pid_conflict(&self, pid: u16, context: &str) -> Result<(), PipelineError> {
        if pid == self.config.keys.ecm_pid || pid == self.config.keys.emm_pid {
            return Err(PipelineError::PidConflict(format!(
                "{context} の PID 0x{pid:04X} が ECM または EMM の PID と衝突しています"
            )));
        }
        Ok(())
    }

    // 送出先 CID を取得する
    fn active_cid(&self) -> u16 {
        self.target_cid
            .unwrap_or_else(|| self.hcip_cache.primary_context_id())
    }

    // フル HCIP ヘッダ再送が必要か判定する
    fn should_emit_full_header(&self, cid: u16, now_ms: u64, force: bool) -> bool {
        if !self.hcip_cache.has_full_header(cid) {
            return false;
        }
        force
            || self
                .last_full_header_ms_by_cid
                .get(&cid)
                .map_or(true, |&prev| {
                    now_ms.saturating_sub(prev) >= FULL_HEADER_REFRESH_INTERVAL_MS
                })
    }

    // MMTP パケットを非致命 HCIP エラー隔離付きで再構築送出する
    fn emit_rebuilt_or_malformed<W: Write>(
        &mut self,
        pkt_writer: &mut PacketWriter<W>,
        hcip: &HcipMmtpPacket<'_>,
        new_mmtp: &[u8],
    ) -> Result<PacketOutcome, PipelineError> {
        match pkt_writer.emit_rebuilt_hcip(hcip, &mut self.hcip_sn, new_mmtp) {
            Ok(ok) => Ok(PacketOutcome::from_keep_going(ok)),
            Err(err @ PipelineError::Hcip(_)) => Ok(PacketOutcome::Malformed(err)),
            Err(err) => Err(err),
        }
    }

    // 書き換え済み SI メッセージを非致命 HCIP エラー隔離付きで出力する
    fn emit_si_or_malformed<W: Write>(
        &mut self,
        pkt_writer: &mut PacketWriter<W>,
        hcip: &HcipMmtpPacket<'_>,
        unfragmented: bool,
        msg: &[u8],
    ) -> Result<PacketOutcome, PipelineError> {
        match pkt_writer.emit_rewritten_si(
            hcip,
            unfragmented,
            msg,
            &mut self.si_packetizer,
            &self.hcip_cache,
            &mut self.ipv4_id_by_cid,
            &mut self.hcip_sn,
        ) {
            Ok(ok) => Ok(PacketOutcome::from_keep_going(ok)),
            Err(err @ PipelineError::Hcip(_)) => Ok(PacketOutcome::Malformed(err)),
            Err(err) => Err(err),
        }
    }

    // エンコーダ側の SI パケットを解析および必要時書き換えして送出する
    fn handle_si_packet<W: Write>(
        &mut self,
        pkt_writer: &mut PacketWriter<W>,
        hcip: &HcipMmtpPacket<'_>,
        now_ms: u64,
        stats: &mut EncoderStats,
    ) -> Result<PacketOutcome, PipelineError> {
        let cid = hcip.hcip_info.context_id;
        let hdr = &hcip.header;
        self.si_packetizer
            .observe_sequence_number(cid, hdr.packet_id, hdr.packet_sequence_number);

        if hdr.packet_id == PID_CAT {
            let messages = self.si_reassembler.push_for_context(
                cid,
                PID_CAT,
                &hcip.mmtp[hdr.payload_offset..],
            );
            if !messages.is_empty() {
                for si_msg in messages {
                    self.existing_cat_by_cid.insert(cid, si_msg);
                }
                if self.target_cid == Some(cid) && !self.config.no_rewrite_tables {
                    let keep_going = self.emit_cat(pkt_writer, now_ms, false, stats)?;
                    if keep_going {
                        self.last_cat_ms = now_ms;
                    }
                    return Ok(PacketOutcome::from_keep_going(keep_going));
                }
            }
            if self.target_cid == Some(cid) && !self.config.no_rewrite_tables {
                return Ok(PacketOutcome::Continue);
            }
            return self.emit_rebuilt_or_malformed(pkt_writer, hcip, hcip.mmtp);
        }

        if hdr.packet_id == PID_PLT {
            let messages = self.si_reassembler.push_for_context(
                cid,
                PID_PLT,
                &hcip.mmtp[hdr.payload_offset..],
            );
            let mut cid_matched = false;
            for si_msg in messages {
                if let Ok(entries) = parse_pa_plt(&si_msg) {
                    if self.bound_stream_service_id.is_none() && !entries.is_empty() {
                        if let Some(cfg_sid) = self.config.service_id {
                            if let Some((svc_id, _)) =
                                entries.iter().copied().find(|&(sid, _)| sid == cfg_sid)
                            {
                                self.bound_stream_service_id = Some(svc_id);
                                self.target_cid = Some(cid);
                                cid_matched = true;
                            } else if !self.plt_mismatch_warned {
                                eprintln!(
                                    "警告: PLT に指定サービス ID 0x{cfg_sid:04X} が見つからないため平文パススルーで待機します"
                                );
                                self.plt_mismatch_warned = true;
                            }
                        } else {
                            let chosen = entries[0];
                            self.bound_stream_service_id = Some(chosen.0);
                            self.target_cid = Some(cid);
                            cid_matched = true;
                            let changed = self.service_id != chosen.0;
                            self.service_id = chosen.0;
                            if changed && self.external_cas_client.is_none() {
                                self.sync_work_keys_to_vcas();
                            }
                        }
                    } else if self.target_cid == Some(cid) {
                        cid_matched = true;
                    }
                    for (svc_id, mpt_pid) in entries {
                        if Some(svc_id) == self.bound_stream_service_id
                            && self.target_cid == Some(cid)
                        {
                            self.check_pid_conflict(mpt_pid, "PLT 内 MPT")?;
                            self.mpt_pids.insert((cid, mpt_pid));
                        }
                    }
                }
            }
            if !cid_matched && self.target_cid.is_some_and(|t| t != cid) {
                return Ok(PacketOutcome::from_keep_going(
                    pkt_writer.write_tlv_checked(TlvPacketType::Hcip, hcip.tlv_payload)?,
                ));
            }
            return self.emit_rebuilt_or_malformed(pkt_writer, hcip, hcip.mmtp);
        }

        if self.mpt_pids.contains(&(cid, hdr.packet_id)) {
            let unfragmented = hcip.is_unfragmented_si();
            let messages = self.si_reassembler.push_for_context(
                cid,
                hdr.packet_id,
                &hcip.mmtp[hdr.payload_offset..],
            );

            if messages.is_empty() {
                if self.config.no_rewrite_tables {
                    return self.emit_rebuilt_or_malformed(pkt_writer, hcip, hcip.mmtp);
                }
                return Ok(PacketOutcome::Continue);
            }

            let mut any_rewritten = false;
            for si_msg in messages {
                let mpts = parse_pa_mpts(&si_msg);
                if mpts.is_empty() {
                    let outcome = if self.config.no_rewrite_tables {
                        self.emit_rebuilt_or_malformed(pkt_writer, hcip, hcip.mmtp)?
                    } else {
                        self.emit_si_or_malformed(pkt_writer, hcip, unfragmented, &si_msg)?
                    };
                    if !matches!(outcome, PacketOutcome::Continue) {
                        return Ok(outcome);
                    }
                    continue;
                }

                let target_mpt = if let Some(cfg_sid) = self.config.service_id {
                    mpts.iter().find(|m| m.service_id == cfg_sid)
                } else if let Some(bound_sid) = self.bound_stream_service_id {
                    mpts.iter().find(|m| m.service_id == bound_sid)
                } else {
                    mpts.first()
                };

                let Some(parsed) = target_mpt else {
                    let outcome = if self.config.no_rewrite_tables {
                        self.emit_rebuilt_or_malformed(pkt_writer, hcip, hcip.mmtp)?
                    } else {
                        self.emit_si_or_malformed(pkt_writer, hcip, unfragmented, &si_msg)?
                    };
                    if !matches!(outcome, PacketOutcome::Continue) {
                        return Ok(outcome);
                    }
                    continue;
                };

                self.target_cid = Some(cid);
                self.bound_stream_service_id = Some(parsed.service_id);
                if self.config.service_id.is_none() {
                    let changed = self.service_id != parsed.service_id;
                    self.service_id = parsed.service_id;
                    if changed && self.external_cas_client.is_none() {
                        self.sync_work_keys_to_vcas();
                    }
                }

                // アセット単位 0x8004 で自 CAS が 0xFFFF 指定のものは暗号化対象外にする
                let mut asset_excluded_pids = HashSet::new();
                for asset in &parsed.assets {
                    if let Some(asset_pid) = asset.packet_id {
                        let excluded_by_desc = asset.ca_descriptors.iter().any(|d| {
                            d.ca_system_id == self.config.keys.ca_system_id
                                && d.location.same_flow_pid() == Some(UNSCRAMBLED_ASSET_MARKER_PID)
                        });
                        if excluded_by_desc {
                            asset_excluded_pids.insert(asset_pid);
                        }
                    }
                }

                if self.config.target_pids.is_none() {
                    self.scramble_pids.clear();
                }
                for &asset_pid in &parsed.asset_pids {
                    self.check_pid_conflict(asset_pid, "MPT 内アセット")?;
                    if self.config.target_pids.is_none()
                        && !asset_excluded_pids.contains(&asset_pid)
                    {
                        self.scramble_pids.insert(asset_pid);
                    }
                }

                let outcome = if self.config.no_rewrite_tables {
                    self.emit_rebuilt_or_malformed(pkt_writer, hcip, hcip.mmtp)?
                } else {
                    let excluded_pids: Vec<u16> = parsed
                        .asset_pids
                        .iter()
                        .copied()
                        .filter(|pid| {
                            !self.scramble_pids.contains(pid) || asset_excluded_pids.contains(pid)
                        })
                        .collect();
                    let rewritten = rewrite_pa_mpt_add_ca_for_service(
                        &si_msg,
                        Some(parsed.service_id),
                        self.config.keys.ca_system_id,
                        self.config.keys.ecm_pid,
                        &excluded_pids,
                        self.config.cipher.scheme_id(),
                        false,
                    )?;
                    let res =
                        self.emit_si_or_malformed(pkt_writer, hcip, unfragmented, &rewritten)?;
                    if matches!(res, PacketOutcome::Continue) {
                        stats.mpt_rewritten += 1;
                    }
                    res
                };
                if !matches!(outcome, PacketOutcome::Continue) {
                    return Ok(outcome);
                }
                any_rewritten = true;
            }

            if any_rewritten
                && !self.initial_burst_sent
                && !self.emit_initial_burst(pkt_writer, now_ms, stats)?
            {
                return Ok(PacketOutcome::Stop);
            }
            return Ok(PacketOutcome::Continue);
        }

        if (hdr.packet_id == PID_MH_SDT || hdr.packet_id == PID_MH_EIT)
            && self.config.set_free_ca_mode
            && !self.config.no_rewrite_tables
        {
            let target_sid = if let Some(bound_sid) = self.bound_stream_service_id {
                bound_sid
            } else if let Some(cfg_sid) = self.config.service_id {
                cfg_sid
            } else {
                self.service_id
            };

            let unfragmented = hcip.is_unfragmented_si();
            let messages = self.si_reassembler.push_for_context(
                cid,
                hdr.packet_id,
                &hcip.mmtp[hdr.payload_offset..],
            );
            if messages.is_empty() {
                return Ok(PacketOutcome::Continue);
            }

            for si_msg in messages {
                let rewrite_res = if hdr.packet_id == PID_MH_SDT {
                    rewrite_mh_sdt_for_service(
                        &si_msg,
                        target_sid,
                        self.config.keys.ca_system_id,
                        true,
                        true,
                    )
                } else {
                    rewrite_mh_eit_for_service(&si_msg, target_sid, true)
                };

                let outcome = match rewrite_res {
                    Some(rewritten) => {
                        let res =
                            self.emit_si_or_malformed(pkt_writer, hcip, unfragmented, &rewritten)?;
                        if matches!(res, PacketOutcome::Continue) {
                            stats.sdt_eit_rewritten += 1;
                        }
                        res
                    }
                    None => self.emit_si_or_malformed(pkt_writer, hcip, unfragmented, &si_msg)?,
                };
                if !matches!(outcome, PacketOutcome::Continue) {
                    return Ok(outcome);
                }
            }
            return Ok(PacketOutcome::Continue);
        }

        self.check_pid_conflict(hdr.packet_id, "入力 SI")?;
        self.emit_rebuilt_or_malformed(pkt_writer, hcip, hcip.mmtp)
    }

    // エンコーダ側の MPU パケットを判定し対象 PID を暗号化して送出する
    fn handle_mpu_packet<W: Write>(
        &mut self,
        pkt_writer: &mut PacketWriter<W>,
        hcip: &HcipMmtpPacket<'_>,
        now_ms: u64,
        stats: &mut EncoderStats,
    ) -> Result<PacketOutcome, PipelineError> {
        let cid = hcip.hcip_info.context_id;
        let hdr = &hcip.header;
        self.check_pid_conflict(hdr.packet_id, "入力 MPU")?;

        if !self.scramble_pids.contains(&hdr.packet_id)
            || (self.plt_mismatch_warned && self.bound_stream_service_id.is_none())
        {
            let outcome = self.emit_rebuilt_or_malformed(pkt_writer, hcip, hcip.mmtp)?;
            if matches!(outcome, PacketOutcome::Continue) {
                stats.mpu_packets_passthrough += 1;
            }
            return Ok(outcome);
        }

        // service_id と target_cid が確定するまでデフォルト 999 で初回バーストしない
        if self.bound_stream_service_id.is_none() {
            if self.config.service_id.is_some() && self.config.target_pids.is_some() {
                self.bound_stream_service_id = self.config.service_id;
                self.target_cid = Some(cid);
            } else {
                let outcome = self.emit_rebuilt_or_malformed(pkt_writer, hcip, hcip.mmtp)?;
                if matches!(outcome, PacketOutcome::Continue) {
                    stats.mpu_packets_passthrough += 1;
                }
                return Ok(outcome);
            }
        }

        if !self.initial_burst_sent && !self.emit_initial_burst(pkt_writer, now_ms, stats)? {
            return Ok(PacketOutcome::Stop);
        }

        let (control, ks) = if let Some(ref ext_ks) = self.external_ks {
            if ext_ks.is_odd_active {
                (ScrambleControl::Odd, ext_ks.ks_odd.clone())
            } else {
                (ScrambleControl::Even, ext_ks.ks_even.clone())
            }
        } else {
            let control = match self.rotator.active_parity() {
                KeyParity::Even => ScrambleControl::Even,
                KeyParity::Odd => ScrambleControl::Odd,
            };
            (control, self.rotator.active_ks().clone())
        };

        let (iv, explicit_iv_opt) = if self.config.explicit_iv {
            let iv = random_iv();
            (iv, Some(iv))
        } else {
            (
                build_implicit_iv(hdr.packet_id, hdr.packet_sequence_number),
                None,
            )
        };

        let (mut new_mmtp, new_payload_offset) = match upsert_scramble_extension_with_subsystem(
            hcip.mmtp,
            hdr,
            control,
            Some(self.config.cipher.scheme_id()),
            explicit_iv_opt,
        ) {
            Ok(res) => res,
            Err(err) => return Ok(PacketOutcome::Malformed(PipelineError::Mmtp(err))),
        };

        if let Some(range) = mpu_encryption_range(&new_mmtp, new_payload_offset, None) {
            apply_ctr_in_place(self.config.cipher, ks.as_bytes(), &iv, &mut new_mmtp[range]);
        }

        let outcome = self.emit_rebuilt_or_malformed(pkt_writer, hcip, &new_mmtp)?;
        if matches!(outcome, PacketOutcome::Continue) {
            stats.mpu_packets_encrypted += 1;
        }
        Ok(outcome)
    }

    // 初回バーストとして CAT と EMM と ECM を連続送出する
    fn emit_initial_burst<W: Write>(
        &mut self,
        pkt_writer: &mut PacketWriter<W>,
        now_ms: u64,
        stats: &mut EncoderStats,
    ) -> Result<bool, PipelineError> {
        if !self.emit_cat(pkt_writer, now_ms, true, stats)? {
            return Ok(false);
        }
        if !self.emit_emm_inner(pkt_writer, now_ms, stats, true, false)? {
            return Ok(false);
        }
        if !self.emit_ecm_inner(pkt_writer, now_ms, stats, true, false)? {
            return Ok(false);
        }

        self.initial_burst_sent = true;
        self.last_cat_ms = now_ms;
        self.last_emm_ms = now_ms;
        self.last_ecm_ms = now_ms;
        Ok(true)
    }

    // 定期送出タイマを確認し期限到来の CAT と EMM と ECM を送出する
    fn emit_periodic_ca<W: Write>(
        &mut self,
        pkt_writer: &mut PacketWriter<W>,
        now_ms: u64,
        stats: &mut EncoderStats,
    ) -> Result<bool, PipelineError> {
        if !self.initial_burst_sent {
            return Ok(true);
        }

        if self.config.cat_interval_ms > 0
            && now_ms.saturating_sub(self.last_cat_ms) >= self.config.cat_interval_ms
        {
            if !self.emit_cat(pkt_writer, now_ms, false, stats)? {
                return Ok(false);
            }
            self.last_cat_ms = now_ms;
        }

        if self.config.emm_interval_ms > 0
            && now_ms.saturating_sub(self.last_emm_ms) >= self.config.emm_interval_ms
        {
            if !self.emit_emm(pkt_writer, now_ms, stats)? {
                return Ok(false);
            }
            self.last_emm_ms = now_ms;
        }

        if self.config.ecm_interval_ms > 0
            && now_ms.saturating_sub(self.last_ecm_ms) >= self.config.ecm_interval_ms
        {
            if !self.emit_ecm(pkt_writer, now_ms, stats)? {
                return Ok(false);
            }
            self.last_ecm_ms = now_ms;
        }

        Ok(true)
    }

    // CAT パケットを生成して対象 CID のフロー形式で出力する
    fn emit_cat<W: Write>(
        &mut self,
        pkt_writer: &mut PacketWriter<W>,
        now_ms: u64,
        force_full_header: bool,
        stats: &mut EncoderStats,
    ) -> Result<bool, PipelineError> {
        let cid = self.active_cid();
        let msg = if let Some(existing) = self.existing_cat_by_cid.get(&cid) {
            rewrite_ca_cat_merge(
                existing,
                self.config.keys.ca_system_id,
                self.config.keys.emm_pid,
                self.config.cipher.scheme_id(),
            )?
        } else {
            build_ca_cat(
                self.cat_version,
                self.config.keys.ca_system_id,
                self.config.keys.emm_pid,
                self.config.cipher.scheme_id(),
            )?
        };
        let ts = self
            .last_timestamp_by_cid
            .get(&cid)
            .copied()
            .unwrap_or(self.last_timestamp);
        let packets = self
            .si_packetizer
            .packetize_signaling_for_context(cid, PID_CAT, ts, true, &msg)?;
        let full = self.should_emit_full_header(cid, now_ms, force_full_header);
        let ok = pkt_writer.emit_mmtp_packets_for_context(
            cid,
            full,
            &self.hcip_cache,
            &mut self.ipv4_id_by_cid,
            &mut self.hcip_sn,
            &packets,
            Some(&mut stats.cat_packets_emitted),
        )?;
        if ok && full {
            self.last_full_header_ms_by_cid.insert(cid, now_ms);
        }
        Ok(ok)
    }

    // 有効ワーク鍵群を含む EMM パケットを生成して出力する
    fn emit_emm<W: Write>(
        &mut self,
        pkt_writer: &mut PacketWriter<W>,
        now_ms: u64,
        stats: &mut EncoderStats,
    ) -> Result<bool, PipelineError> {
        self.emit_emm_inner(pkt_writer, now_ms, stats, false, false)
    }

    // 外部 CAS 失敗時の振る舞いを切り替えて EMM セクション群を生成送出する
    fn emit_emm_inner<W: Write>(
        &mut self,
        pkt_writer: &mut PacketWriter<W>,
        now_ms: u64,
        stats: &mut EncoderStats,
        fail_on_external_error: bool,
        force_full_header: bool,
    ) -> Result<bool, PipelineError> {
        let (emm_version, sections) = if let Some(ref mut client) = self.external_cas_client {
            match client.request_gen_emm(now_ms) {
                Ok(secs) => {
                    if let Some(ref prev) = self.last_external_emm_sections {
                        if *prev != secs {
                            self.emm_version = (self.emm_version + 1) & 0x1F;
                        }
                    }
                    self.last_external_emm_sections = Some(secs.clone());
                    (self.emm_version, secs)
                }
                Err(err @ VcasClientError::RemoteStatus(VcasStatus::NotEntitled)) => {
                    return Err(PipelineError::ExternalCas(err));
                }
                Err(err) => {
                    stats.external_cas_errors += 1;
                    if fail_on_external_error {
                        return Err(PipelineError::ExternalCas(err));
                    }
                    return Ok(true);
                }
            }
        } else {
            let broadcaster_id = self.config.keys.broadcaster_id_for_service(self.service_id);
            let mut entries = Vec::new();
            for (kw_id, kw_gen, kw) in self.rotator.all_valid_work_keys_with_gen() {
                let emm = build_part3_emm_payload_with_protocol(
                    self.config.keys.cas_module_id,
                    broadcaster_id,
                    self.config.keys.protocol_number,
                    &self.config.keys.master_key,
                    kw_id,
                    self.emm_version,
                    kw_gen,
                    &kw,
                );
                entries.push((self.config.keys.cas_module_id, emm));
            }
            let packed = pack_emm_section_payloads(&entries, EMM_MAX_SECTION_PAYLOAD);
            (self.emm_version, packed)
        };

        if sections.is_empty() {
            return Ok(true);
        }

        let cid = self.active_cid();
        let ts = self
            .last_timestamp_by_cid
            .get(&cid)
            .copied()
            .unwrap_or(self.last_timestamp);
        let mut full_pending = self.should_emit_full_header(cid, now_ms, force_full_header);

        for section_body in &sections {
            if section_body.is_empty() {
                continue;
            }
            let msg = build_m2_section_message(TABLE_ID_EMM, 0x0000, emm_version, section_body)?;
            let packets = self.si_packetizer.packetize_signaling_for_context(
                cid,
                self.config.keys.emm_pid,
                ts,
                true,
                &msg,
            )?;
            let ok = pkt_writer.emit_mmtp_packets_for_context(
                cid,
                full_pending,
                &self.hcip_cache,
                &mut self.ipv4_id_by_cid,
                &mut self.hcip_sn,
                &packets,
                Some(&mut stats.emm_packets_emitted),
            )?;
            if !ok {
                return Ok(false);
            }
            if full_pending {
                self.last_full_header_ms_by_cid.insert(cid, now_ms);
                full_pending = false;
            }
        }

        if self.external_cas_client.is_none() && self.rotator.next_work_key_generation().is_some() {
            self.rotator.mark_next_emm_emitted(now_ms);
        }

        Ok(true)
    }

    // 現在のアクティブワーク鍵で暗号化した ECM パケットを生成して出力する
    fn emit_ecm<W: Write>(
        &mut self,
        pkt_writer: &mut PacketWriter<W>,
        now_ms: u64,
        stats: &mut EncoderStats,
    ) -> Result<bool, PipelineError> {
        self.emit_ecm_inner(pkt_writer, now_ms, stats, false, false)
    }

    // 外部 CAS 失敗時の振る舞いと ECM 再生成要否を切り替えて送出する
    fn emit_ecm_inner<W: Write>(
        &mut self,
        pkt_writer: &mut PacketWriter<W>,
        now_ms: u64,
        stats: &mut EncoderStats,
        is_initial_burst: bool,
        force_full_header: bool,
    ) -> Result<bool, PipelineError> {
        let ecm_body = if let Some(ref mut client) = self.external_cas_client {
            match client.request_gen_ecm(self.service_id, now_ms) {
                Ok(res) => {
                    if let Some(ref prev) = self.external_ks {
                        if prev.is_odd_active != res.is_odd_active
                            || prev.ks_even != res.ks_even
                            || prev.ks_odd != res.ks_odd
                        {
                            stats.key_rotations += 1;
                        }
                    }
                    self.ecm_version = res.ecm_version;
                    self.external_ks = Some(ExternalKsState {
                        is_odd_active: res.is_odd_active,
                        ks_even: res.ks_even,
                        ks_odd: res.ks_odd,
                    });
                    res.ecm_bytes
                }
                Err(err @ VcasClientError::RemoteStatus(VcasStatus::NotEntitled)) => {
                    return Err(PipelineError::ExternalCas(err));
                }
                Err(err) => {
                    stats.external_cas_errors += 1;
                    if is_initial_burst {
                        return Err(PipelineError::ExternalCas(err));
                    }
                    return Ok(true);
                }
            }
        } else {
            let (kw_id, kw) = self.rotator.active_work_key();
            let kw_gen = self.rotator.active_work_key_generation();
            let broadcaster_id = self.config.keys.broadcaster_id_for_service(self.service_id);
            let cache_key = (
                self.ecm_version,
                kw_id,
                kw_gen,
                self.service_id,
                broadcaster_id,
            );
            let cached_body = self
                .cached_ecm
                .as_ref()
                .filter(|(key, _)| *key == cache_key)
                .map(|(_, body)| body.clone());
            if let Some(body) = cached_body {
                body
            } else {
                let ecm_seq = self.ecm_sequence;
                self.ecm_sequence = self.ecm_sequence.wrapping_add(1);
                let body = build_part3_ecm_payload_with_protocol(
                    broadcaster_id,
                    self.config.keys.protocol_number,
                    kw_id,
                    kw,
                    self.rotator.ks_odd(),
                    self.rotator.ks_even(),
                    ecm_seq,
                    self.service_id,
                );
                self.cached_ecm = Some((cache_key, body.clone()));
                body
            }
        };

        let cid = self.active_cid();
        let ts = self
            .last_timestamp_by_cid
            .get(&cid)
            .copied()
            .unwrap_or(self.last_timestamp);
        let msg = build_m2_section_message(TABLE_ID_ECM, 0x0000, self.ecm_version, &ecm_body)?;
        let packets = self.si_packetizer.packetize_signaling_for_context(
            cid,
            self.config.keys.ecm_pid,
            ts,
            true,
            &msg,
        )?;
        let full = self.should_emit_full_header(cid, now_ms, force_full_header);
        let ok = pkt_writer.emit_mmtp_packets_for_context(
            cid,
            full,
            &self.hcip_cache,
            &mut self.ipv4_id_by_cid,
            &mut self.hcip_sn,
            &packets,
            Some(&mut stats.ecm_packets_emitted),
        )?;
        if ok && full {
            self.last_full_header_ms_by_cid.insert(cid, now_ms);
        }
        Ok(ok)
    }
}
