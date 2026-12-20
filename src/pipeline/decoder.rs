use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::cas::split_emm_section_payloads;
use crate::crypto::{apply_ctr_in_place, build_implicit_iv, ScrambleCipher};
use crate::hcip::{HcipContextCache, HcipSequenceRewriter};
use crate::key_manager::{
    ClockMode, KeyParity, KeySlotState, KeySource, SharedKeyStore, StreamClock,
};
use crate::mmtp::{
    clear_scramble_control_in_place, mpu_encryption_range, parse_scramble_extension,
    remove_scramble_extension, MmtpSignalingPacketizer, ScrambleControl, MMTP_PAYLOAD_TYPE_MPU,
    MMTP_PAYLOAD_TYPE_SI,
};
use crate::tables::{
    parse_ca_cat_detail, parse_m2_section_message, parse_pa_mpts, parse_pa_plt,
    rewrite_mh_eit_for_service, rewrite_mh_sdt_for_service, rewrite_pa_mpt_strip_ca,
    MessageAuthDescriptor, MmtLocation, ParsedCat, ParsedMpt, ScramblingDescriptor, SiReassembler,
    PID_CAT, PID_MH_EIT, PID_MH_SDT, PID_PLT, TABLE_ID_ECM, TABLE_ID_EMM,
    UNSCRAMBLED_ASSET_MARKER_PID,
};
use crate::tlv::{TlvPacketType, TlvStreamReader};
use crate::vcas_client::{VcasClient, VcasClientError};
use crate::vcas_proto::VcasStatus;

use super::common::{
    is_cancelled, HcipMmtpPacket, MalformedPacketTracker, PacketOutcome, PacketWriter,
};
use super::{DecoderConfig, DecoderStats, PipelineError};

// 同一セクションキーあたり保持する EMM ダイジェスト履歴上限
const MAX_EMM_CACHE_ENTRIES_PER_KEY: usize = 16;

// EMM 重複排除キャッシュのキー型
type EmmCacheKey = (u16, u16, u16, u8);

// ECM 重複排除キャッシュのキー型
type EcmCacheKey = (u16, u16, u16, u16, Option<u16>);

// セクションバージョンと本体 SHA-256 ダイジェストのキャッシュエントリ型
type SectionDigestEntry = (u8, [u8; 32]);

// 解決済み ECM 経路の宛先情報
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct EcmRouteTarget {
    service_cid: u16,
    service_id: u16,
    ca_system_id: u16,
    asset_pid: Option<u16>,
}

// 個別 EMM の長さと CAS モジュール ID の一致を判定する
pub(super) fn is_emm_item_for_module(item: &[u8], my_cas_id: &[u8; 6]) -> bool {
    item.len() >= 6 && item[0..6] == *my_cas_id
}

/// vCAS TCP RPC 経由で鍵を取得し MMT/TLV ストリームを復号するパイプライン
pub struct DecoderPipeline {
    config: DecoderConfig,
    vcas_client: VcasClient,
    key_stores: HashMap<(u16, u16), SharedKeyStore>,
    asset_key_stores: HashMap<(u16, u16), SharedKeyStore>,
    excluded_assets: HashSet<(u16, u16, u16)>,
    asset_to_service: HashMap<(u16, u16), (u16, u16)>,
    clock: StreamClock,
    hcip_cache: HcipContextCache,
    ipv4_id_by_cid: HashMap<u16, u16>,
    si_reassembler: SiReassembler,
    si_packetizer: MmtpSignalingPacketizer,
    hcip_sn: HcipSequenceRewriter,
    mpt_pids: HashSet<(u16, u16)>,
    cat_info_by_cid: HashMap<u16, ParsedCat>,
    mpt_info_by_service: HashMap<(u16, u16), ParsedMpt>,
    cat_scrambling_by_cid: HashMap<u16, ScramblingDescriptor>,
    mpt_scrambling_by_service: HashMap<(u16, u16), ScramblingDescriptor>,
    cat_mac_by_cid: HashMap<u16, MessageAuthDescriptor>,
    mpt_mac_by_service: HashMap<(u16, u16), MessageAuthDescriptor>,
    emm_routes: HashMap<(u16, u16), Vec<u16>>,
    ecm_routes: HashMap<(u16, u16), Vec<EcmRouteTarget>>,
    emm_version_cache: HashMap<EmmCacheKey, Vec<SectionDigestEntry>>,
    ecm_version_cache: HashMap<EcmCacheKey, SectionDigestEntry>,
    dirty_sn_cids: HashSet<u16>,
}

impl DecoderPipeline {
    /// デコーダ設定から vCAS クライアントと鍵ストアを初期化する
    pub fn new(config: DecoderConfig) -> Self {
        let timeout = Duration::from_millis(config.vcas_timeout_ms);
        let vcas_client = VcasClient::new(config.vcas_addr.clone(), timeout);
        Self {
            config,
            vcas_client,
            key_stores: HashMap::new(),
            asset_key_stores: HashMap::new(),
            excluded_assets: HashSet::new(),
            asset_to_service: HashMap::new(),
            clock: StreamClock::new(ClockMode::Media),
            hcip_cache: HcipContextCache::new(),
            ipv4_id_by_cid: HashMap::new(),
            si_reassembler: SiReassembler::new(),
            si_packetizer: MmtpSignalingPacketizer::new(),
            hcip_sn: HcipSequenceRewriter::new(),
            mpt_pids: HashSet::new(),
            cat_info_by_cid: HashMap::new(),
            mpt_info_by_service: HashMap::new(),
            cat_scrambling_by_cid: HashMap::new(),
            mpt_scrambling_by_service: HashMap::new(),
            cat_mac_by_cid: HashMap::new(),
            mpt_mac_by_service: HashMap::new(),
            emm_routes: HashMap::new(),
            ecm_routes: HashMap::new(),
            emm_version_cache: HashMap::new(),
            ecm_version_cache: HashMap::new(),
            dirty_sn_cids: HashSet::new(),
        }
    }

    /// 入力ストリームを復号しながら出力ストリームへ書き出す
    pub fn run<R: Read, W: Write>(
        &mut self,
        reader: R,
        writer: W,
    ) -> Result<DecoderStats, PipelineError> {
        let _ = self.vcas_client.ensure_connected_and_init();

        let mut tlv_reader = TlvStreamReader::new(reader);
        let mut pkt_writer = PacketWriter::new(writer);
        let mut stats = DecoderStats::default();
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
            let had_flow = self.hcip_cache.has_full_header(cid);
            self.hcip_cache.observe(&hcip.hcip_info, hcip.tlv_payload);
            if !had_flow && self.hcip_cache.has_full_header(cid) {
                self.rebuild_emm_routes();
                self.rebuild_ecm_routes();
            }

            let now_ms = self.clock.advance(Some(hcip.header.timestamp));

            let outcome = match hcip.header.payload_type {
                MMTP_PAYLOAD_TYPE_SI => {
                    self.handle_si_packet(&mut pkt_writer, &hcip, now_ms, &mut stats)?
                }
                MMTP_PAYLOAD_TYPE_MPU => {
                    self.handle_mpu_packet(&mut pkt_writer, &hcip, &mut stats)?
                }
                _ => self.emit_passthrough_packet(&mut pkt_writer, &hcip)?,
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

    // 位置情報から対象 CID と MMTP パケット ID を解決する
    fn resolve_location(&self, default_cid: u16, loc: &MmtLocation) -> Option<(u16, u16)> {
        match *loc {
            MmtLocation::SameFlowPid(pid) => Some((default_cid, pid)),
            MmtLocation::Ipv6Udp {
                ref src,
                ref dst,
                dst_port,
                packet_id,
            } => self
                .hcip_cache
                .find_cid_by_ipv6_flow(src, dst, 0, dst_port)
                .map(|c| (c, packet_id)),
            MmtLocation::Ipv4Udp {
                ref src,
                ref dst,
                dst_port,
                packet_id,
            } => self
                .hcip_cache
                .find_cid_by_ipv4_flow(src, dst, 0, dst_port)
                .map(|c| (c, packet_id)),
            MmtLocation::Other { .. } => None,
        }
    }

    // 保持中の全 CAT 情報から EMM 経路表を再構築する
    fn rebuild_emm_routes(&mut self) {
        self.emm_routes.clear();
        for (&cat_cid, cat) in &self.cat_info_by_cid {
            for entry in &cat.ca_entries {
                if let Some((target_cid, emm_pid)) = self.resolve_location(cat_cid, &entry.location)
                {
                    let ca_list = self.emm_routes.entry((target_cid, emm_pid)).or_default();
                    if !ca_list.contains(&entry.ca_system_id) {
                        ca_list.push(entry.ca_system_id);
                    }
                }
            }
        }
    }

    // 保持中の全 MPT 情報から ECM 経路表を再構築する
    fn rebuild_ecm_routes(&mut self) {
        self.ecm_routes.clear();
        self.excluded_assets.clear();

        for (&(service_cid, service_id), mpt) in &self.mpt_info_by_service {
            for desc in &mpt.mpt_ca_descriptors {
                if let Some((target_cid, ecm_pid)) =
                    self.resolve_location(service_cid, &desc.location)
                {
                    if ecm_pid == UNSCRAMBLED_ASSET_MARKER_PID {
                        continue;
                    }
                    let target = EcmRouteTarget {
                        service_cid,
                        service_id,
                        ca_system_id: desc.ca_system_id,
                        asset_pid: None,
                    };
                    let list = self.ecm_routes.entry((target_cid, ecm_pid)).or_default();
                    if !list.contains(&target) {
                        list.push(target);
                    }
                }
            }

            for asset in &mpt.assets {
                let Some((asset_cid, asset_pid)) =
                    self.resolve_location(service_cid, &asset.location)
                else {
                    continue;
                };
                for desc in &asset.ca_descriptors {
                    if desc.location.same_flow_pid() == Some(UNSCRAMBLED_ASSET_MARKER_PID) {
                        self.excluded_assets
                            .insert((asset_cid, asset_pid, desc.ca_system_id));
                        continue;
                    }
                    if let Some((target_cid, ecm_pid)) =
                        self.resolve_location(service_cid, &desc.location)
                    {
                        let target = EcmRouteTarget {
                            service_cid,
                            service_id,
                            ca_system_id: desc.ca_system_id,
                            asset_pid: Some(asset_pid),
                        };
                        let list = self.ecm_routes.entry((target_cid, ecm_pid)).or_default();
                        if !list.contains(&target) {
                            list.push(target);
                        }
                    }
                }
            }
        }
    }

    // 特定サービスの解決済み ECM 記述子集合を取得する
    fn ca_signature_for_service(
        &self,
        service_cid: u16,
        service_id: u16,
    ) -> HashSet<(u16, u16, u16, Option<u16>)> {
        let mut sig = HashSet::new();
        for (&(ecm_cid, ecm_pid), targets) in &self.ecm_routes {
            for t in targets {
                if t.service_cid == service_cid && t.service_id == service_id {
                    sig.insert((t.ca_system_id, ecm_cid, ecm_pid, t.asset_pid));
                }
            }
        }
        sig
    }

    // 非書き換えパケットを未変更 CID では生バイト維持で通過させる
    fn emit_passthrough_packet<W: Write>(
        &mut self,
        pkt_writer: &mut PacketWriter<W>,
        hcip: &HcipMmtpPacket<'_>,
    ) -> Result<PacketOutcome, PipelineError> {
        let cid = hcip.hcip_info.context_id;
        if self.dirty_sn_cids.contains(&cid) {
            self.emit_rebuilt_or_malformed(pkt_writer, hcip, hcip.mmtp)
        } else {
            let ok = pkt_writer.write_tlv_checked(TlvPacketType::Hcip, hcip.tlv_payload)?;
            if ok {
                let _ = self.hcip_sn.next_sn(cid);
            }
            Ok(PacketOutcome::from_keep_going(ok))
        }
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

    // 指定 CID に属する対象サービス ID 一覧を返す
    fn target_service_ids_for_cid(&self, cid: u16) -> Vec<(u16, Vec<u16>)> {
        let mut by_sid: HashMap<u16, Vec<u16>> = HashMap::new();
        for (&(svc_cid, sid), mpt) in &self.mpt_info_by_service {
            if svc_cid != cid {
                continue;
            }
            let entry = by_sid.entry(sid).or_default();
            for desc in &mpt.mpt_ca_descriptors {
                if !entry.contains(&desc.ca_system_id) {
                    entry.push(desc.ca_system_id);
                }
            }
            for asset in &mpt.assets {
                for desc in &asset.ca_descriptors {
                    if !entry.contains(&desc.ca_system_id) {
                        entry.push(desc.ca_system_id);
                    }
                }
            }
            if let Some(cat) = self.cat_info_by_cid.get(&cid) {
                for desc in &cat.ca_entries {
                    if !entry.contains(&desc.ca_system_id) {
                        entry.push(desc.ca_system_id);
                    }
                }
            }
        }
        if let Some((server_ca_id, _)) = self.vcas_client.cached_cas_info() {
            for ids in by_sid.values_mut() {
                if !ids.contains(&server_ca_id) {
                    ids.push(server_ca_id);
                }
            }
        }
        by_sid.into_iter().collect()
    }

    // デコーダ側の SI パケットを解析し vCAS RPC 呼び出しや CA 除去を行う
    fn handle_si_packet<W: Write>(
        &mut self,
        pkt_writer: &mut PacketWriter<W>,
        hcip: &HcipMmtpPacket<'_>,
        now_ms: u64,
        stats: &mut DecoderStats,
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
            for si_msg in messages {
                if let Ok(parsed) = parse_ca_cat_detail(&si_msg) {
                    match parsed.scrambling_desc {
                        Some(desc) => {
                            self.cat_scrambling_by_cid.insert(cid, desc);
                        }
                        None => {
                            self.cat_scrambling_by_cid.remove(&cid);
                        }
                    }
                    match parsed.mac_desc.clone() {
                        Some(desc) => {
                            self.cat_mac_by_cid.insert(cid, desc);
                        }
                        None => {
                            self.cat_mac_by_cid.remove(&cid);
                        }
                    }
                    self.cat_info_by_cid.insert(cid, parsed);
                    self.rebuild_emm_routes();
                }
            }
            if self.config.strip_ca {
                stats.ca_packets_stripped += 1;
                self.dirty_sn_cids.insert(cid);
                return Ok(PacketOutcome::Continue);
            }
            return self.emit_passthrough_packet(pkt_writer, hcip);
        }

        if hdr.packet_id == PID_PLT {
            let messages = self.si_reassembler.push_for_context(
                cid,
                PID_PLT,
                &hcip.mmtp[hdr.payload_offset..],
            );
            for si_msg in messages {
                if let Ok(entries) = parse_pa_plt(&si_msg) {
                    for (_, mpt_pid) in entries {
                        self.mpt_pids.insert((cid, mpt_pid));
                    }
                }
            }
            return self.emit_passthrough_packet(pkt_writer, hcip);
        }

        if self.mpt_pids.contains(&(cid, hdr.packet_id)) {
            let unfragmented = hcip.is_unfragmented_si();
            let messages = self.si_reassembler.push_for_context(
                cid,
                hdr.packet_id,
                &hcip.mmtp[hdr.payload_offset..],
            );

            if messages.is_empty() {
                if self.config.strip_ca {
                    self.dirty_sn_cids.insert(cid);
                    return Ok(PacketOutcome::Continue);
                }
                return self.emit_passthrough_packet(pkt_writer, hcip);
            }

            for si_msg in &messages {
                let mpts = parse_pa_mpts(si_msg);
                for parsed in mpts {
                    let svc_key = (cid, parsed.service_id);
                    let prev_ca = self.ca_signature_for_service(cid, parsed.service_id);

                    let old_assets: Vec<(u16, u16)> = self
                        .asset_to_service
                        .iter()
                        .filter_map(|(&ak, &sk)| (sk == svc_key).then_some(ak))
                        .collect();
                    for ak in &old_assets {
                        self.asset_to_service.remove(ak);
                    }
                    for asset in &parsed.assets {
                        if let Some((asset_cid, asset_pid)) =
                            self.resolve_location(cid, &asset.location)
                        {
                            self.asset_to_service
                                .insert((asset_cid, asset_pid), svc_key);
                        }
                    }

                    match parsed.mpt_scrambling_desc {
                        Some(desc) => {
                            self.mpt_scrambling_by_service.insert(svc_key, desc);
                        }
                        None => {
                            self.mpt_scrambling_by_service.remove(&svc_key);
                        }
                    }
                    match parsed.mpt_mac_desc.clone() {
                        Some(desc) => {
                            self.mpt_mac_by_service.insert(svc_key, desc);
                        }
                        None => {
                            self.mpt_mac_by_service.remove(&svc_key);
                        }
                    }

                    self.mpt_info_by_service.insert(svc_key, parsed.clone());
                    self.rebuild_ecm_routes();

                    let new_ca = self.ca_signature_for_service(cid, parsed.service_id);
                    if prev_ca != new_ca {
                        if let Some(store) = self.key_stores.get(&svc_key) {
                            store.clear();
                        }
                        for ak in &old_assets {
                            if let Some(store) = self.asset_key_stores.get(ak) {
                                store.clear();
                            }
                        }
                        self.ecm_version_cache.retain(|&(_, _, sc, sid, _), _| {
                            !(sc == cid && sid == parsed.service_id)
                        });
                    }
                }
            }

            if self.config.strip_ca {
                for si_msg in messages {
                    let output_msg = rewrite_pa_mpt_strip_ca(&si_msg).unwrap_or(si_msg);
                    let outcome =
                        self.emit_si_or_malformed(pkt_writer, hcip, unfragmented, &output_msg)?;
                    if !matches!(outcome, PacketOutcome::Continue) {
                        return Ok(outcome);
                    }
                }
                return Ok(PacketOutcome::Continue);
            }

            return self.emit_passthrough_packet(pkt_writer, hcip);
        }

        let is_emm_pid = self.emm_routes.contains_key(&(cid, hdr.packet_id));
        let is_ecm_pid = self.ecm_routes.contains_key(&(cid, hdr.packet_id));
        if is_emm_pid || is_ecm_pid {
            let messages = self.si_reassembler.push_for_context(
                cid,
                hdr.packet_id,
                &hcip.mmtp[hdr.payload_offset..],
            );
            for si_msg in messages {
                // EMM PID 再割り当て時の誤認を防ぐため table_id で厳密に振り分ける
                let Ok(sec) = parse_m2_section_message(&si_msg) else {
                    continue;
                };
                if sec.table_id == TABLE_ID_EMM && is_emm_pid {
                    if let Some(ca_ids) = self.emm_routes.get(&(cid, hdr.packet_id)).cloned() {
                        self.process_emm_message(cid, hdr.packet_id, &ca_ids, &sec, stats);
                    }
                } else if sec.table_id == TABLE_ID_ECM && is_ecm_pid {
                    if let Some(targets) = self.ecm_routes.get(&(cid, hdr.packet_id)).cloned() {
                        self.process_ecm_message(cid, hdr.packet_id, &targets, &sec, now_ms, stats);
                    }
                }
            }
            if self.config.strip_ca {
                stats.ca_packets_stripped += 1;
                self.dirty_sn_cids.insert(cid);
                return Ok(PacketOutcome::Continue);
            }
            return self.emit_passthrough_packet(pkt_writer, hcip);
        }

        if (hdr.packet_id == PID_MH_SDT || hdr.packet_id == PID_MH_EIT) && self.config.strip_ca {
            let unfragmented = hcip.is_unfragmented_si();
            let messages = self.si_reassembler.push_for_context(
                cid,
                hdr.packet_id,
                &hcip.mmtp[hdr.payload_offset..],
            );
            if messages.is_empty() {
                self.dirty_sn_cids.insert(cid);
                return Ok(PacketOutcome::Continue);
            }

            let target_services = self.target_service_ids_for_cid(cid);
            for si_msg in messages {
                let mut current = si_msg;
                for (sid, ca_ids) in &target_services {
                    if hdr.packet_id == PID_MH_SDT {
                        if ca_ids.is_empty() {
                            if let Some(rw) =
                                rewrite_mh_sdt_for_service(&current, *sid, 0, false, false)
                            {
                                current = rw;
                            }
                        } else {
                            for &ca_id in ca_ids {
                                if let Some(rw) =
                                    rewrite_mh_sdt_for_service(&current, *sid, ca_id, false, true)
                                {
                                    current = rw;
                                }
                            }
                        }
                    } else if let Some(rw) = rewrite_mh_eit_for_service(&current, *sid, false) {
                        current = rw;
                    }
                }

                let outcome =
                    self.emit_si_or_malformed(pkt_writer, hcip, unfragmented, &current)?;
                if !matches!(outcome, PacketOutcome::Continue) {
                    return Ok(outcome);
                }
            }
            return Ok(PacketOutcome::Continue);
        }

        self.emit_passthrough_packet(pkt_writer, hcip)
    }

    // 接続先 vCAS サーバの CA システム ID と一致する候補があるか検証する
    fn ensure_matching_ca_system_id(
        &mut self,
        stream_ca_system_ids: &[u16],
    ) -> Result<Option<(u16, [u8; 6])>, VcasClientError> {
        let (server_ca_system_id, my_cas_id) = self.vcas_client.ensure_connected_and_init()?;
        if !stream_ca_system_ids.contains(&server_ca_system_id) {
            return Ok(None);
        }
        Ok(Some((server_ca_system_id, my_cas_id)))
    }

    // ECM 取得や vCAS 接続に失敗した際に該当サービスの鍵スロットと関連キャッシュを破棄する
    fn record_ecm_rpc_error(
        &mut self,
        target: &EcmRouteTarget,
        err: &VcasClientError,
        stats: &mut DecoderStats,
    ) {
        stats.vcas_rpc_errors += 1;
        eprintln!(
            "警告: ECM 処理に失敗しました (CID={}, SID=0x{:04X}): {err}",
            target.service_cid, target.service_id
        );
        self.clear_keys_for_target(target);
        if matches!(
            err,
            VcasClientError::RemoteStatus(VcasStatus::UnknownWorkKey)
                | VcasClientError::Io(_)
                | VcasClientError::Proto(_)
        ) {
            self.emm_version_cache.clear();
        }
    }

    // 指定 ECM 経路の鍵スロットとキャッシュを破棄する
    fn clear_keys_for_target(&mut self, target: &EcmRouteTarget) {
        if let Some(asset_pid) = target.asset_pid {
            if let Some(store) = self.asset_key_stores.get(&(target.service_cid, asset_pid)) {
                store.clear();
            }
        } else if let Some(store) = self
            .key_stores
            .get(&(target.service_cid, target.service_id))
        {
            store.clear();
        }
        self.ecm_version_cache.retain(|&(_, _, sc, sid, ap), _| {
            !(sc == target.service_cid && sid == target.service_id && ap == target.asset_pid)
        });
    }

    // EMM セクションを検証し該当する個別 EMM を vCAS サーバへ送信する
    fn process_emm_message(
        &mut self,
        emm_cid: u16,
        emm_pid: u16,
        stream_ca_system_ids: &[u16],
        sec: &crate::tables::ParsedM2Section<'_>,
        stats: &mut DecoderStats,
    ) {
        if !sec.current_next_indicator {
            return;
        }
        let body_hash: [u8; 32] = Sha256::digest(sec.body).into();
        let cache_key = (emm_cid, emm_pid, sec.table_id_ext, sec.section_number);
        if self
            .emm_version_cache
            .get(&cache_key)
            .is_some_and(|entries| entries.contains(&(sec.version_number, body_hash)))
        {
            return;
        }
        let Ok(items) = split_emm_section_payloads(sec.body) else {
            return;
        };

        let (server_ca_system_id, my_cas_id) =
            match self.ensure_matching_ca_system_id(stream_ca_system_ids) {
                Ok(Some(info)) => info,
                Ok(None) => return,
                Err(_) => {
                    stats.vcas_rpc_errors += 1;
                    return;
                }
            };
        if stream_ca_system_ids.len() > 1
            && stream_ca_system_ids.contains(&sec.table_id_ext)
            && sec.table_id_ext != server_ca_system_id
        {
            return;
        }

        let mut any_failed = false;
        for item in items {
            if !is_emm_item_for_module(item, &my_cas_id) {
                continue;
            }
            stats.emm_rpc_sent += 1;
            match self.vcas_client.request_emm(item) {
                Ok(_) => {}
                Err(err) => {
                    stats.vcas_rpc_errors += 1;
                    any_failed = true;
                    if matches!(
                        err,
                        VcasClientError::Backoff
                            | VcasClientError::Io(_)
                            | VcasClientError::Proto(_)
                    ) {
                        break;
                    }
                }
            }
        }

        if !any_failed {
            let entries = self.emm_version_cache.entry(cache_key).or_default();
            let entry = (sec.version_number, body_hash);
            if !entries.contains(&entry) {
                if entries.len() >= MAX_EMM_CACHE_ENTRIES_PER_KEY {
                    entries.remove(0);
                }
                entries.push(entry);
            }
        }
    }

    // ECM セクションを検証し一致する各サービスまたはアセット向けにキャッシュ確認後 vCAS から鍵を取得する
    fn process_ecm_message(
        &mut self,
        ecm_cid: u16,
        ecm_pid: u16,
        ecm_targets: &[EcmRouteTarget],
        sec: &crate::tables::ParsedM2Section<'_>,
        now_ms: u64,
        stats: &mut DecoderStats,
    ) {
        if !sec.current_next_indicator {
            return;
        }

        let server_ca_system_id = if let Some((ca_id, _)) = self.vcas_client.cached_cas_info() {
            ca_id
        } else {
            match self.vcas_client.ensure_connected_and_init() {
                Ok((ca_id, _)) => ca_id,
                Err(err) => {
                    stats.vcas_rpc_errors += 1;
                    for target in ecm_targets {
                        self.clear_keys_for_target(target);
                    }
                    if matches!(
                        err,
                        VcasClientError::RemoteStatus(VcasStatus::UnknownWorkKey)
                            | VcasClientError::Io(_)
                            | VcasClientError::Proto(_)
                    ) {
                        self.emm_version_cache.clear();
                    }
                    return;
                }
            }
        };

        let body_hash: [u8; 32] = Sha256::digest(sec.body).into();
        let cache_entry = (sec.version_number, body_hash);

        for target in ecm_targets {
            if target.ca_system_id != server_ca_system_id {
                continue;
            }
            let cache_key = (
                ecm_cid,
                ecm_pid,
                target.service_cid,
                target.service_id,
                target.asset_pid,
            );
            if self.ecm_version_cache.get(&cache_key) == Some(&cache_entry) {
                stats.ecm_cache_hits += 1;
                continue;
            }

            stats.ecm_rpc_sent += 1;
            match self.vcas_client.request_ecm(target.service_id, sec.body) {
                Ok((ks_odd, ks_even)) => {
                    let store = if let Some(asset_pid) = target.asset_pid {
                        self.asset_key_stores
                            .entry((target.service_cid, asset_pid))
                            .or_default()
                    } else {
                        self.key_stores
                            .entry((target.service_cid, target.service_id))
                            .or_default()
                    };
                    store.set_pair(ks_odd, ks_even, KeySource::VcasRpc, now_ms);
                    self.ecm_version_cache.insert(cache_key, cache_entry);
                }
                Err(VcasClientError::RemoteStatus(VcasStatus::NotEntitled)) => {
                    stats.vcas_not_entitled += 1;
                    self.clear_keys_for_target(target);
                }
                Err(err) => {
                    self.record_ecm_rpc_error(target, &err, stats);
                }
            }
        }
    }

    // 拡張ヘッダ > MPT 0x8005 > CAT 0x8005 の優先順位で暗号方式を解決する
    fn resolve_cipher(
        &self,
        cid: u16,
        svc_key: Option<(u16, u16)>,
        ext_subsystem_id: Option<u8>,
    ) -> Result<ScrambleCipher, u8> {
        let selected_id = ext_subsystem_id
            .or_else(|| {
                svc_key
                    .and_then(|sk| self.mpt_scrambling_by_service.get(&sk))
                    .map(|d| d.encryption_algorithm_id)
            })
            .or_else(|| {
                svc_key
                    .and_then(|(sc, _)| self.cat_scrambling_by_cid.get(&sc))
                    .or_else(|| self.cat_scrambling_by_cid.get(&cid))
                    .map(|d| d.encryption_algorithm_id)
            });

        match selected_id {
            None => Ok(ScrambleCipher::Aes128),
            Some(id) => ScrambleCipher::from_scheme_id(id).ok_or(id),
        }
    }

    // MPT > CAT の優先順位で 0x8006 MAC 記述子を取得する
    fn resolve_mac_desc(
        &self,
        cid: u16,
        svc_key: Option<(u16, u16)>,
    ) -> Option<&MessageAuthDescriptor> {
        svc_key
            .and_then(|sk| self.mpt_mac_by_service.get(&sk))
            .or_else(|| {
                svc_key
                    .and_then(|(sc, _)| self.cat_mac_by_cid.get(&sc))
                    .or_else(|| self.cat_mac_by_cid.get(&cid))
            })
    }

    // デコーダ側の MPU パケットを復号または平文通過し異常時は破棄する
    fn handle_mpu_packet<W: Write>(
        &mut self,
        pkt_writer: &mut PacketWriter<W>,
        hcip: &HcipMmtpPacket<'_>,
        stats: &mut DecoderStats,
    ) -> Result<PacketOutcome, PipelineError> {
        let cid = hcip.hcip_info.context_id;
        let hdr = &hcip.header;
        let ext_opt = match parse_scramble_extension(hcip.mmtp, hdr) {
            Ok(ext) => ext,
            Err(err) => return Ok(PacketOutcome::Malformed(PipelineError::Mmtp(err))),
        };

        let Some(ext) = ext_opt else {
            let outcome = self.emit_passthrough_packet(pkt_writer, hcip)?;
            if matches!(outcome, PacketOutcome::Continue) {
                stats.mpu_packets_clear += 1;
            }
            return Ok(outcome);
        };

        let svc_key = self.asset_to_service.get(&(cid, hdr.packet_id)).copied();

        // message_authentication_control == 0 の通常パケットは MAC 処理を完全にバイパスする
        if ext.message_authentication_control {
            let _bounded_range = mpu_encryption_range(
                hcip.mmtp,
                hdr.payload_offset,
                ext.mac_payload_length.map(usize::from),
            );
            let algo = self
                .resolve_mac_desc(cid, svc_key)
                .map(|d| d.mac_algorithm_id);
            match algo {
                Some(id) => eprintln!(
                    "警告: 未検証または未対応のメッセージ認証方式 0x{id:02X} のためパケットを破棄します (CID={cid}, PID=0x{:04X})",
                    hdr.packet_id
                ),
                None => eprintln!(
                    "警告: message_authentication_control=1 の未検証パケットを破棄します (CID={cid}, PID=0x{:04X})",
                    hdr.packet_id
                ),
            }
            stats.mac_dropped += 1;
            self.dirty_sn_cids.insert(cid);
            return Ok(PacketOutcome::Continue);
        }

        let parity = match ext.control {
            ScrambleControl::Even => KeyParity::Even,
            ScrambleControl::Odd => KeyParity::Odd,
            ScrambleControl::Clear => {
                let output_mmtp = if self.config.strip_ca {
                    match remove_scramble_extension(hcip.mmtp, hdr) {
                        Ok((stripped, _)) => stripped,
                        Err(err) => return Ok(PacketOutcome::Malformed(PipelineError::Mmtp(err))),
                    }
                } else {
                    hcip.mmtp.to_vec()
                };
                let outcome = self.emit_rebuilt_or_malformed(pkt_writer, hcip, &output_mmtp)?;
                if matches!(outcome, PacketOutcome::Continue) {
                    stats.mpu_packets_clear += 1;
                }
                return Ok(outcome);
            }
            ScrambleControl::Reserved => {
                eprintln!(
                    "警告: 予約スクランブル制御値 01 のパケットを破棄します (CID={cid}, PID=0x{:04X})",
                    hdr.packet_id
                );
                stats.reserved_scrambling_dropped += 1;
                self.dirty_sn_cids.insert(cid);
                return Ok(PacketOutcome::Continue);
            }
        };

        let cipher = match self.resolve_cipher(cid, svc_key, ext.scrambling_subsystem_id) {
            Ok(c) => c,
            Err(unknown_id) => {
                eprintln!(
                    "警告: 未対応の暗号方式 ID 0x{unknown_id:02X} のためパケットを破棄します (CID={cid}, PID=0x{:04X})",
                    hdr.packet_id
                );
                stats.unknown_cipher_dropped += 1;
                self.dirty_sn_cids.insert(cid);
                return Ok(PacketOutcome::Continue);
            }
        };

        if let Some((server_ca_id, _)) = self.vcas_client.cached_cas_info() {
            if self
                .excluded_assets
                .contains(&(cid, hdr.packet_id, server_ca_id))
            {
                stats.mpu_dropped_missing_key += 1;
                self.dirty_sn_cids.insert(cid);
                return Ok(PacketOutcome::Continue);
            }
        }

        let key_state = self
            .asset_key_stores
            .get(&(cid, hdr.packet_id))
            .or_else(|| svc_key.and_then(|sk| self.key_stores.get(&sk)))
            .map(|store| store.get(parity))
            .unwrap_or(KeySlotState::Unset);
        let mat = match key_state {
            KeySlotState::Unset => {
                stats.mpu_dropped_missing_key += 1;
                self.dirty_sn_cids.insert(cid);
                return Ok(PacketOutcome::Continue);
            }
            KeySlotState::Ready(mat) => mat,
        };

        let iv = ext
            .sicv()
            .unwrap_or_else(|| build_implicit_iv(hdr.packet_id, hdr.packet_sequence_number));

        let mut decrypted_mmtp = hcip.mmtp.to_vec();
        if let Some(range) = mpu_encryption_range(&decrypted_mmtp, hdr.payload_offset, None) {
            apply_ctr_in_place(cipher, mat.key.as_bytes(), &iv, &mut decrypted_mmtp[range]);
        }

        let final_mmtp = if self.config.strip_ca {
            match remove_scramble_extension(&decrypted_mmtp, hdr) {
                Ok((stripped, _)) => stripped,
                Err(err) => return Ok(PacketOutcome::Malformed(PipelineError::Mmtp(err))),
            }
        } else {
            if let Err(err) = clear_scramble_control_in_place(&mut decrypted_mmtp, hdr) {
                return Ok(PacketOutcome::Malformed(PipelineError::Mmtp(err)));
            }
            decrypted_mmtp
        };

        let outcome = self.emit_rebuilt_or_malformed(pkt_writer, hcip, &final_mmtp)?;
        if matches!(outcome, PacketOutcome::Continue) {
            stats.mpu_packets_decrypted += 1;
        }
        Ok(outcome)
    }
}
