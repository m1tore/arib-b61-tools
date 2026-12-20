use std::collections::{BTreeSet, HashMap};
use std::error::Error;
use std::fmt;
use std::time::Instant;

use aes::Aes128;
use cbc::cipher::block_padding::NoPadding;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::crypto::{random_iv, SecretKey128};
use crate::key_manager::{KeyParity, KeyRotator};

type Aes128CbcEnc = cbc::Encryptor<Aes128>;
type Aes128CbcDec = cbc::Decryptor<Aes128>;
type HmacSha256 = Hmac<Sha256>;

/// B61 エミュレータ用プロトコル番号
pub const PROTOCOL_NUMBER_B61_EMU: u8 = 0x01;

/// ECM 固定ヘッダ長
pub const ECM_FIXED_HEADER_LEN: usize = 4;

/// EMM 固定ヘッダ長
pub const EMM_FIXED_HEADER_LEN: usize = 9;

/// AES-CBC 用 IV 長
pub const CBC_IV_LEN: usize = 16;

/// HMAC-SHA256 先頭切り出しタグ長
pub const HMAC_TAG_LEN: usize = 16;

/// ECM 暗号化対象平文長
pub const ECM_PLAINTEXT_LEN: usize = 48;

/// EMM 暗号化対象平文長
pub const EMM_PLAINTEXT_LEN: usize = 32;

/// ECM 関連情報長
const ECM_ASSOCIATED_LEN: usize = 3 + CBC_IV_LEN + ECM_PLAINTEXT_LEN + HMAC_TAG_LEN;

/// ECM ペイロード全体長
const ECM_TOTAL_LEN: usize = ECM_FIXED_HEADER_LEN + CBC_IV_LEN + ECM_PLAINTEXT_LEN + HMAC_TAG_LEN;

/// EMM 関連情報長
const EMM_ASSOCIATED_LEN: usize = 2 + CBC_IV_LEN + EMM_PLAINTEXT_LEN + HMAC_TAG_LEN;

/// EMM ペイロード全体長
const EMM_TOTAL_LEN: usize = EMM_FIXED_HEADER_LEN + CBC_IV_LEN + EMM_PLAINTEXT_LEN + HMAC_TAG_LEN;

/// 復号側ワーク鍵キャッシュの最大保持世代数
pub const MAX_DECODE_WORK_KEY_GENERATIONS: usize = 4;

/// 送信側 EMM セクション本体あたりの既定最大長
pub const EMM_MAX_SECTION_PAYLOAD: usize = 1024;

/// 送信側ワーク鍵 ID の最大値
const MAX_WORK_KEY_ID: u8 = u8::MAX;

/// EMM および ECM バージョン番号のビットマスク
const EMM_VERSION_MASK: u8 = 0x1F;

/// 既定のスクランブル鍵 Ks ローテーション周期ミリ秒
const DEFAULT_KS_PERIOD_MS: u64 = 5_000;

/// CAS 処理エラー
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CasError {
    /// ECM または EMM ペイロードの長さが不正である
    InvalidPayloadLength,
    /// ヘッダ記載の関連情報長と実データ長が一致しない
    InvalidAssociatedLength,
    /// 未対応の CAS プロトコル番号が指定された
    UnsupportedProtocol(u8),
    /// 指定されたワーク鍵 ID が登録されていない
    UnknownWorkKey(u8),
    /// 指定されたサービスが未契約である
    NotEntitled(u16),
    /// ECM 内のサービス ID が要求先サービスと一致しない
    ServiceMismatch {
        /// 要求された期待サービス ID
        expected: u16,
        /// ECM 平文に埋め込まれていたサービス ID
        actual: u16,
    },
    /// 既受領の連番より古い ECM が再送された
    ReplayDetected,
    /// 既受領の世代より古い EMM が受信された
    RollbackDetected,
    /// HMAC 検証または復号処理に失敗した
    AuthFailed,
}

impl fmt::Display for CasError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPayloadLength => write!(f, "CAS ペイロード長が不正です"),
            Self::InvalidAssociatedLength => write!(f, "CAS 関連情報長が一致しません"),
            Self::UnsupportedProtocol(proto) => {
                write!(f, "未対応の CAS プロトコル番号です: 0x{proto:02X}")
            }
            Self::UnknownWorkKey(id) => {
                write!(f, "指定されたワーク鍵が未登録です: 0x{id:02X}")
            }
            Self::NotEntitled(service_id) => {
                write!(f, "サービス {service_id} は契約されていません")
            }
            Self::ServiceMismatch { expected, actual } => {
                write!(
                    f,
                    "ECM のサービス ID が一致しません: 期待値 {expected}, 実際 {actual}"
                )
            }
            Self::ReplayDetected => write!(f, "古い連番の ECM を検出したため拒否しました"),
            Self::RollbackDetected => write!(f, "古い世代の EMM を検出したため拒否しました"),
            Self::AuthFailed => write!(f, "CAS メッセージの認証に失敗しました"),
        }
    }
}

impl Error for CasError {}

/// サービスごとの事業者紐付けと契約可否ポリシー
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServicePolicy {
    /// サービスが属する事業者識別子
    pub broadcaster_id: u8,
    /// サービスの視聴または利用が許可されているかを示すフラグ
    pub entitled: bool,
}

/// EMM 処理結果
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmmProcessOutcome {
    /// ワーク鍵の登録または更新が完了した
    Updated {
        /// 更新されたワーク鍵 ID
        work_key_id: u8,
        /// 適用されたワーク鍵バージョン
        kw_version: u8,
        /// 適用されたワーク鍵世代番号
        kw_generation: u32,
    },
    /// 自モジュールまたは契約事業者宛てではないため無視した
    IgnoredNotAddressed,
}

/// サーバ側管理 Ks で生成された ECM 応答情報
#[derive(Clone, PartialEq, Eq)]
pub struct GeneratedEcm {
    /// ECM セクションのバージョン番号
    pub ecm_version: u8,
    /// 奇数パリティ Ks が現在アクティブかどうか
    pub is_odd_active: bool,
    /// 偶数パリティスクランブル鍵
    pub ks_even: SecretKey128,
    /// 奇数パリティスクランブル鍵
    pub ks_odd: SecretKey128,
    /// 生成された ECM ペイロードバイト列
    pub payload: Vec<u8>,
}

impl fmt::Debug for GeneratedEcm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedEcm")
            .field("ecm_version", &self.ecm_version)
            .field("is_odd_active", &self.is_odd_active)
            .field("ks_even", &self.ks_even)
            .field("ks_odd", &self.ks_odd)
            .field("payload_len", &self.payload.len())
            .finish()
    }
}

/// 複数スライスに対する HMAC-SHA256 先頭 16 バイトを計算する
fn compute_hmac_tag(key: &SecretKey128, parts: &[&[u8]]) -> [u8; HMAC_TAG_LEN] {
    let mut mac =
        HmacSha256::new_from_slice(key.as_bytes()).expect("HMAC-SHA256 は任意長鍵を受理する");
    for part in parts {
        mac.update(part);
    }
    let full = mac.finalize().into_bytes();
    let mut tag = [0u8; HMAC_TAG_LEN];
    tag.copy_from_slice(&full[..HMAC_TAG_LEN]);
    tag
}

/// B61 Part 3 形式の ECM ペイロードを既定プロトコル番号で構築する
#[allow(clippy::too_many_arguments)]
pub fn build_part3_ecm_payload(
    broadcaster_id: u8,
    work_key_id: u8,
    work_key: &SecretKey128,
    ks_odd: &SecretKey128,
    ks_even: &SecretKey128,
    ecm_sequence: u64,
    service_id: u16,
) -> Vec<u8> {
    build_part3_ecm_payload_with_protocol(
        broadcaster_id,
        PROTOCOL_NUMBER_B61_EMU,
        work_key_id,
        work_key,
        ks_odd,
        ks_even,
        ecm_sequence,
        service_id,
    )
}

/// B61 Part 3 形式の ECM ペイロードを指定プロトコル番号で構築する
#[allow(clippy::too_many_arguments)]
pub fn build_part3_ecm_payload_with_protocol(
    broadcaster_id: u8,
    protocol_number: u8,
    work_key_id: u8,
    work_key: &SecretKey128,
    ks_odd: &SecretKey128,
    ks_even: &SecretKey128,
    ecm_sequence: u64,
    service_id: u16,
) -> Vec<u8> {
    let fixed = [
        ECM_ASSOCIATED_LEN as u8,
        protocol_number,
        broadcaster_id,
        work_key_id,
    ];
    let cbc_iv = random_iv();

    let mut buf = [0u8; ECM_PLAINTEXT_LEN];
    buf[0..16].copy_from_slice(ks_odd.as_bytes());
    buf[16..32].copy_from_slice(ks_even.as_bytes());
    buf[32..40].copy_from_slice(&ecm_sequence.to_be_bytes());
    buf[40..42].copy_from_slice(&service_id.to_be_bytes());

    let encryptor = Aes128CbcEnc::new_from_slices(work_key.as_bytes(), &cbc_iv)
        .expect("AES-128 鍵長と IV 長は固定");
    let encrypted = encryptor
        .encrypt_padded_mut::<NoPadding>(&mut buf, ECM_PLAINTEXT_LEN)
        .expect("ECM 平文長は AES ブロック長の倍数");
    let mut ciphertext = [0u8; ECM_PLAINTEXT_LEN];
    ciphertext.copy_from_slice(encrypted);
    buf.zeroize();

    let tag = compute_hmac_tag(
        work_key,
        &[&fixed[0..ECM_FIXED_HEADER_LEN], &cbc_iv, &ciphertext],
    );

    let mut out = Vec::with_capacity(ECM_TOTAL_LEN);
    out.extend_from_slice(&fixed);
    out.extend_from_slice(&cbc_iv);
    out.extend_from_slice(&ciphertext);
    out.extend_from_slice(&tag);
    out
}

/// B61 Part 3 形式の EMM ペイロードを既定プロトコル番号で構築する
#[allow(clippy::too_many_arguments)]
pub fn build_part3_emm_payload(
    cas_module_id: [u8; 6],
    broadcaster_id: u8,
    master_key: &SecretKey128,
    work_key_id: u8,
    kw_version: u8,
    kw_generation: u32,
    work_key: &SecretKey128,
) -> Vec<u8> {
    build_part3_emm_payload_with_protocol(
        cas_module_id,
        broadcaster_id,
        PROTOCOL_NUMBER_B61_EMU,
        master_key,
        work_key_id,
        kw_version,
        kw_generation,
        work_key,
    )
}

/// B61 Part 3 形式の EMM ペイロードを指定プロトコル番号で構築する
#[allow(clippy::too_many_arguments)]
pub fn build_part3_emm_payload_with_protocol(
    cas_module_id: [u8; 6],
    broadcaster_id: u8,
    protocol_number: u8,
    master_key: &SecretKey128,
    work_key_id: u8,
    kw_version: u8,
    kw_generation: u32,
    work_key: &SecretKey128,
) -> Vec<u8> {
    let mut fixed = [0u8; EMM_FIXED_HEADER_LEN];
    fixed[0..6].copy_from_slice(&cas_module_id);
    fixed[6] = EMM_ASSOCIATED_LEN as u8;
    fixed[7] = protocol_number;
    fixed[8] = broadcaster_id;

    let cbc_iv = random_iv();

    let mut buf = [0u8; EMM_PLAINTEXT_LEN];
    buf[0] = work_key_id;
    buf[1] = kw_version;
    buf[2..6].copy_from_slice(&kw_generation.to_be_bytes());
    buf[16..32].copy_from_slice(work_key.as_bytes());

    let encryptor = Aes128CbcEnc::new_from_slices(master_key.as_bytes(), &cbc_iv)
        .expect("AES-128 鍵長と IV 長は固定");
    let encrypted = encryptor
        .encrypt_padded_mut::<NoPadding>(&mut buf, EMM_PLAINTEXT_LEN)
        .expect("EMM 平文長は AES ブロック長の倍数");
    let mut ciphertext = [0u8; EMM_PLAINTEXT_LEN];
    ciphertext.copy_from_slice(encrypted);
    buf.zeroize();

    let tag = compute_hmac_tag(master_key, &[&fixed, &cbc_iv, &ciphertext]);

    let mut out = Vec::with_capacity(EMM_TOTAL_LEN);
    out.extend_from_slice(&fixed);
    out.extend_from_slice(&cbc_iv);
    out.extend_from_slice(&ciphertext);
    out.extend_from_slice(&tag);
    out
}

/// CAS モジュール ID と EMM ペイロードの組
pub type EmmEntry = ([u8; 6], Vec<u8>);

/// EMM セクション格納処理中のバケット
type EmmSectionBucket<'a> = (usize, Vec<([u8; 6], &'a [u8])>);

/// 同一 CAS モジュール ID を分離しつつ B61 Part 3 順で EMM セクション群へ格納する
pub fn pack_emm_section_payloads(entries: &[EmmEntry], max_section_payload: usize) -> Vec<Vec<u8>> {
    if entries.is_empty() {
        return Vec::new();
    }

    let mut sections: Vec<EmmSectionBucket<'_>> = Vec::new();
    for (cas_id, payload) in entries {
        let target = sections.iter_mut().find(|(cur_len, items)| {
            !items.iter().any(|(id, _)| id == cas_id)
                && cur_len.saturating_add(payload.len()) <= max_section_payload
        });
        if let Some((cur_len, items)) = target {
            *cur_len = cur_len.saturating_add(payload.len());
            items.push((*cas_id, payload.as_slice()));
        } else {
            sections.push((payload.len(), vec![(*cas_id, payload.as_slice())]));
        }
    }

    let mut out = Vec::with_capacity(sections.len());
    for (total_len, mut items) in sections {
        // 最小 ID を先頭、最大 ID を 2 番目、残りを昇順へ並べ替える
        items.sort_by_key(|(id, _)| *id);
        if items.len() >= 3 {
            let max_item = items.pop().expect("要素数 3 以上なら末尾が存在する");
            items.insert(1, max_item);
        }
        let mut section = Vec::with_capacity(total_len);
        for (_, payload) in items {
            section.extend_from_slice(payload);
        }
        out.push(section);
    }

    out
}

/// EMM セクション本体を個別 EMM ペイロード群へ厳密分割する
pub fn split_emm_section_payloads(section_body: &[u8]) -> Result<Vec<&[u8]>, CasError> {
    if section_body.is_empty() {
        return Err(CasError::InvalidPayloadLength);
    }

    let mut payloads = Vec::new();
    let mut offset = 0usize;
    while offset < section_body.len() {
        if section_body.len() - offset < 7 {
            return Err(CasError::InvalidPayloadLength);
        }
        let associated_len = section_body[offset + 6] as usize;
        if associated_len < 2 {
            return Err(CasError::InvalidPayloadLength);
        }
        let item_len = 7 + associated_len;
        if section_body.len() - offset < item_len {
            return Err(CasError::InvalidPayloadLength);
        }
        payloads.push(&section_body[offset..offset + item_len]);
        offset += item_len;
    }

    Ok(payloads)
}

/// 1 から 255 の範囲でワーク鍵 ID を指定回数循環加算する
fn advance_work_key_id(current: u8, steps: u64) -> u8 {
    let span = u64::from(MAX_WORK_KEY_ID);
    let zero_based = u64::from(current.saturating_sub(1));
    (((zero_based + (steps % span)) % span) + 1) as u8
}

/// 事業者ごとのワーク鍵世代とローテーション状態
struct BroadcasterKeyState {
    decode_work_keys: Vec<(u8, SecretKey128)>,
    active_kw: Option<(u8, u32, SecretKey128)>,
    next_kw: Option<(u8, u32, SecretKey128)>,
    next_emm_first_emitted_ms: Option<u64>,
    next_work_key_id_seq: u8,
    kw_generation_seq: u32,
    emm_version: u8,
    kw_next_switch_ms: u64,
    emm_cache: HashMap<(u8, u32), Vec<u8>>,
}

impl fmt::Debug for BroadcasterKeyState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let decode_work_key_ids: Vec<u8> =
            self.decode_work_keys.iter().map(|(id, _)| *id).collect();
        f.debug_struct("BroadcasterKeyState")
            .field("decode_work_key_ids", &decode_work_key_ids)
            .field(
                "active_kw_id",
                &self.active_kw.as_ref().map(|(id, gen, _)| (*id, *gen)),
            )
            .field(
                "next_kw_id",
                &self.next_kw.as_ref().map(|(id, gen, _)| (*id, *gen)),
            )
            .field("next_emm_first_emitted_ms", &self.next_emm_first_emitted_ms)
            .field("next_work_key_id_seq", &self.next_work_key_id_seq)
            .field("kw_generation_seq", &self.kw_generation_seq)
            .field("emm_version", &self.emm_version)
            .field("kw_next_switch_ms", &self.kw_next_switch_ms)
            .field("emm_cache_len", &self.emm_cache.len())
            .finish()
    }
}

impl Default for BroadcasterKeyState {
    fn default() -> Self {
        Self::new()
    }
}

impl BroadcasterKeyState {
    /// 空の事業者鍵状態を生成する
    fn new() -> Self {
        Self {
            decode_work_keys: Vec::with_capacity(MAX_DECODE_WORK_KEY_GENERATIONS),
            active_kw: None,
            next_kw: None,
            next_emm_first_emitted_ms: None,
            next_work_key_id_seq: 1,
            kw_generation_seq: 0,
            emm_version: 0,
            kw_next_switch_ms: 0,
            emm_cache: HashMap::new(),
        }
    }

    /// 次の単調増加ワーク鍵世代番号を払い出す
    fn next_kw_generation(&mut self) -> u32 {
        self.kw_generation_seq = self.kw_generation_seq.saturating_add(1);
        self.kw_generation_seq
    }

    /// 現在の有効鍵以外を EMM 暗号文キャッシュから除去する
    fn prune_emm_cache(&mut self) {
        let active_pair = self.active_kw.as_ref().map(|(id, gen, _)| (*id, *gen));
        let next_pair = self.next_kw.as_ref().map(|(id, gen, _)| (*id, *gen));
        self.emm_cache
            .retain(|key, _| Some(*key) == active_pair || Some(*key) == next_pair);
    }

    /// 復号用ワーク鍵を最大 4 世代まで格納または置換更新する
    fn insert_decode_work_key(&mut self, work_key_id: u8, work_key: SecretKey128) {
        if let Some(pos) = self
            .decode_work_keys
            .iter()
            .position(|(id, _)| *id == work_key_id)
        {
            if self.decode_work_keys[pos].1 == work_key {
                return;
            }
            self.decode_work_keys.remove(pos);
        }
        self.decode_work_keys.push((work_key_id, work_key));
        while self.decode_work_keys.len() > MAX_DECODE_WORK_KEY_GENERATIONS {
            self.decode_work_keys.remove(0);
        }
    }

    /// 明示登録されたワーク鍵をアクティブ鍵として設定し鍵値変化時は EMM 版数を進める
    fn register_work_key(&mut self, work_key_id: u8, work_key: SecretKey128) {
        let replaced_existing_with_diff = self
            .decode_work_keys
            .iter()
            .find(|(id, _)| *id == work_key_id)
            .is_some_and(|(_, existing)| *existing != work_key);
        let active_changed = self
            .active_kw
            .as_ref()
            .is_some_and(|(id, _, existing)| *id != work_key_id || *existing != work_key);
        let active_same = self
            .active_kw
            .as_ref()
            .is_some_and(|(id, _, existing)| *id == work_key_id && *existing == work_key);
        if replaced_existing_with_diff || active_changed {
            self.bump_emm_version();
        }
        let kw_gen = if active_same {
            self.active_kw.as_ref().map(|(_, gen, _)| *gen).unwrap_or(1)
        } else {
            self.next_kw_generation()
        };
        self.insert_decode_work_key(work_key_id, work_key.clone());
        self.active_kw = Some((work_key_id, kw_gen, work_key));
        if self
            .next_kw
            .as_ref()
            .is_some_and(|(id, _, _)| *id == work_key_id)
        {
            self.next_kw = None;
            self.next_emm_first_emitted_ms = None;
        }
        if work_key_id == self.next_work_key_id_seq || work_key_id == 0 {
            self.next_work_key_id_seq = advance_work_key_id(work_key_id.max(1), 1);
        }
        self.prune_emm_cache();
    }

    /// 復号用ワーク鍵を ID で検索する
    fn find_work_key(&self, work_key_id: u8) -> Option<&SecretKey128> {
        self.decode_work_keys
            .iter()
            .rev()
            .find(|(id, _)| *id == work_key_id)
            .map(|(_, key)| key)
    }

    /// 指定のワーク鍵 ID が使用中かどうかを返す
    fn is_kw_id_in_use(&self, kw_id: u8) -> bool {
        self.decode_work_keys.iter().any(|(id, _)| *id == kw_id)
            || self
                .active_kw
                .as_ref()
                .is_some_and(|(id, _, _)| *id == kw_id)
            || self.next_kw.as_ref().is_some_and(|(id, _, _)| *id == kw_id)
    }

    /// 未使用の次のワーク鍵 ID を 1 から 255 の範囲で払い出す
    fn allocate_next_kw_id(&mut self) -> u8 {
        let mut kw_id = self.next_work_key_id_seq.max(1);
        while self.is_kw_id_in_use(kw_id) {
            kw_id = advance_work_key_id(kw_id, 1);
        }
        self.next_work_key_id_seq = advance_work_key_id(kw_id, 1);
        kw_id
    }

    /// EMM バージョンを 0 から 31 の範囲で更新する
    fn bump_emm_version(&mut self) {
        self.emm_version = (self.emm_version + 1) & EMM_VERSION_MASK;
    }

    /// 次期ワーク鍵を生成してプリロード状態へ設定する
    fn preload_next_kw(&mut self) {
        let next_id = self.allocate_next_kw_id();
        let next_gen = self.next_kw_generation();
        let next_key = SecretKey128::random_csprng();
        self.insert_decode_work_key(next_id, next_key.clone());
        self.next_kw = Some((next_id, next_gen, next_key));
        self.next_emm_first_emitted_ms = None;
        self.bump_emm_version();
        self.prune_emm_cache();
    }

    /// 経過ミリ秒と初回 EMM 送出後の猶予期間に応じてワーク鍵のプリロードと昇格を進める
    fn advance_kw(&mut self, elapsed_ms: u64, kw_period_ms: u64) {
        if self.active_kw.is_none() {
            let kw_id = self.allocate_next_kw_id();
            let kw_gen = self.next_kw_generation();
            let kw = SecretKey128::random_csprng();
            self.insert_decode_work_key(kw_id, kw.clone());
            self.active_kw = Some((kw_id, kw_gen, kw));
            if kw_period_ms > 0 {
                self.kw_next_switch_ms = elapsed_ms.saturating_add(kw_period_ms);
            }
            return;
        }

        if kw_period_ms == 0 {
            return;
        }

        if self.kw_next_switch_ms == 0 {
            self.kw_next_switch_ms = elapsed_ms.saturating_add(kw_period_ms);
            return;
        }

        let half_ms = kw_period_ms / 2;
        let grace_ms = half_ms.max(1);
        if elapsed_ms >= self.kw_next_switch_ms {
            if let Some((next_id, next_gen, next_key)) = self.next_kw.as_ref() {
                let grace_satisfied = self
                    .next_emm_first_emitted_ms
                    .is_some_and(|emitted_at| elapsed_ms.saturating_sub(emitted_at) >= grace_ms);
                if grace_satisfied {
                    let promoted = (*next_id, *next_gen, next_key.clone());
                    self.next_kw = None;
                    self.next_emm_first_emitted_ms = None;
                    self.active_kw = Some(promoted);
                    self.prune_emm_cache();
                    let extra_periods = (elapsed_ms - self.kw_next_switch_ms) / kw_period_ms;
                    let total_switches = extra_periods + 1;
                    self.kw_next_switch_ms = self
                        .kw_next_switch_ms
                        .saturating_add(total_switches.saturating_mul(kw_period_ms));
                }
            } else {
                // 半周期プリロード未通過で満周期へ達した場合は未通知鍵を即昇格せず先にプリロードする
                self.preload_next_kw();
                self.kw_next_switch_ms = elapsed_ms.saturating_add(grace_ms);
                return;
            }
        }

        let preload_at = self.kw_next_switch_ms.saturating_sub(half_ms);
        if self.next_kw.is_none() && elapsed_ms >= preload_at {
            self.preload_next_kw();
        }
    }

    /// 送信側 EMM 送出対象のワーク鍵情報を最大 2 世代取得し初回送出時刻を記録する
    fn collect_emm_target_keys(&mut self, elapsed_ms: u64) -> Vec<(u8, u32, SecretKey128)> {
        let mut out = Vec::with_capacity(2);
        if let Some((active_id, active_gen, active_key)) = &self.active_kw {
            out.push((*active_id, *active_gen, active_key.clone()));
        }
        if let Some((next_id, next_gen, next_key)) = &self.next_kw {
            if self
                .active_kw
                .as_ref()
                .map_or(true, |(active_id, _, _)| active_id != next_id)
            {
                out.push((*next_id, *next_gen, next_key.clone()));
                if self.next_emm_first_emitted_ms.is_none() {
                    self.next_emm_first_emitted_ms = Some(elapsed_ms);
                }
            }
        }
        out
    }

    /// 現在のアクティブワーク鍵 ID と世代番号と鍵参照を返す
    fn active_work_key(&self) -> Option<(u8, u32, &SecretKey128)> {
        let (active_id, active_gen, key) = self.active_kw.as_ref()?;
        Some((*active_id, *active_gen, key))
    }
}

/// サービス単位の ECM 再送キャッシュ
struct ServiceEcmCache {
    ks_odd: SecretKey128,
    ks_even: SecretKey128,
    kw_id: u8,
    kw_generation: u32,
    ecm_version: u8,
    payload: Vec<u8>,
}

/// vCAS の鍵と識別子およびサービス契約状態
pub struct VcasState {
    ca_system_id: u16,
    cas_module_id: [u8; 6],
    default_broadcaster_id: u8,
    protocol_number: u8,
    master_key: SecretKey128,
    services: HashMap<u16, ServicePolicy>,
    broadcasters: HashMap<u8, BroadcasterKeyState>,
    service_rotators: HashMap<u16, KeyRotator>,
    ecm_versions: HashMap<u16, u8>,
    ecm_sequences: HashMap<u16, u64>,
    ecm_cache: HashMap<u16, ServiceEcmCache>,
    last_ecm_seq: HashMap<u16, u64>,
    last_kw_gen: HashMap<(u8, u8), u32>,
    ks_period_ms: u64,
    kw_period_ms: u64,
    started_at: Instant,
}

impl fmt::Debug for VcasState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VcasState")
            .field("ca_system_id", &self.ca_system_id)
            .field("cas_module_id", &self.cas_module_id)
            .field("broadcaster_id", &self.default_broadcaster_id)
            .field("protocol_number", &self.protocol_number)
            .field("master_key", &"<redacted>")
            .field("services", &self.services)
            .field("broadcasters", &self.broadcasters)
            .field("ks_period_ms", &self.ks_period_ms)
            .field("kw_period_ms", &self.kw_period_ms)
            .field("ecm_cache_len", &self.ecm_cache.len())
            .finish()
    }
}

impl VcasState {
    /// 既定プロトコル番号で空のサービス契約状態の vCAS 状態を初期化する
    pub fn new(
        ca_system_id: u16,
        cas_module_id: [u8; 6],
        broadcaster_id: u8,
        master_key: SecretKey128,
    ) -> Self {
        Self::with_protocol_number(
            ca_system_id,
            cas_module_id,
            broadcaster_id,
            master_key,
            PROTOCOL_NUMBER_B61_EMU,
        )
    }

    /// プロトコル番号を指定して空のサービス契約状態の vCAS 状態を初期化する
    pub fn with_protocol_number(
        ca_system_id: u16,
        cas_module_id: [u8; 6],
        broadcaster_id: u8,
        master_key: SecretKey128,
        protocol_number: u8,
    ) -> Self {
        Self {
            ca_system_id,
            cas_module_id,
            default_broadcaster_id: broadcaster_id,
            protocol_number,
            master_key,
            services: HashMap::new(),
            broadcasters: HashMap::new(),
            service_rotators: HashMap::new(),
            ecm_versions: HashMap::new(),
            ecm_sequences: HashMap::new(),
            ecm_cache: HashMap::new(),
            last_ecm_seq: HashMap::new(),
            last_kw_gen: HashMap::new(),
            ks_period_ms: DEFAULT_KS_PERIOD_MS,
            kw_period_ms: 0,
            started_at: Instant::now(),
        }
    }

    /// CA システム ID を返す
    pub fn ca_system_id(&self) -> u16 {
        self.ca_system_id
    }

    /// CAS モジュール ID を返す
    pub fn cas_module_id(&self) -> [u8; 6] {
        self.cas_module_id
    }

    /// プロトコル番号を返す
    pub fn protocol_number(&self) -> u8 {
        self.protocol_number
    }

    /// サービス ID の事業者紐付けと契約可否を登録または更新する
    pub fn register_service(&mut self, service_id: u16, broadcaster_id: u8, entitled: bool) {
        self.services.insert(
            service_id,
            ServicePolicy {
                broadcaster_id,
                entitled,
            },
        );
    }

    /// 指定サービス ID の契約ポリシーを返す
    pub fn service_policy(&self, service_id: u16) -> Option<ServicePolicy> {
        self.services.get(&service_id).copied()
    }

    /// 登録済みサービス数を返す
    pub fn service_count(&self) -> usize {
        self.services.len()
    }

    /// サーバ管理のスクランブル鍵 Ks ローテーション周期をミリ秒単位で設定する
    pub fn set_key_period_ms(&mut self, period_ms: u64) {
        self.ks_period_ms = period_ms.max(1);
        self.service_rotators.clear();
        self.ecm_cache.clear();
    }

    /// ワーク鍵の自動ローテーション周期をミリ秒単位で設定する
    pub fn set_work_key_period_ms(&mut self, period_ms: u64) {
        self.kw_period_ms = period_ms;
        for state in self.broadcasters.values_mut() {
            state.kw_next_switch_ms = 0;
            if period_ms == 0 {
                state.next_kw = None;
                state.next_emm_first_emitted_ms = None;
                state.prune_emm_cache();
            }
        }
    }

    /// 既定事業者向けにワーク鍵を登録または上書き更新する
    pub fn register_work_key(&mut self, work_key_id: u8, work_key: SecretKey128) {
        self.register_work_key_for_broadcaster(self.default_broadcaster_id, work_key_id, work_key);
    }

    /// 指定事業者向けにワーク鍵を最大 4 世代まで登録または上書き更新する
    pub fn register_work_key_for_broadcaster(
        &mut self,
        broadcaster_id: u8,
        work_key_id: u8,
        work_key: SecretKey128,
    ) {
        self.broadcasters
            .entry(broadcaster_id)
            .or_default()
            .register_work_key(work_key_id, work_key);
    }

    /// 指定サービスが視聴許可済みか確認し契約ポリシーを返す
    fn require_entitled_service(&self, service_id: u16) -> Result<ServicePolicy, CasError> {
        self.services
            .get(&service_id)
            .copied()
            .filter(|policy| policy.entitled)
            .ok_or(CasError::NotEntitled(service_id))
    }

    /// 指定事業者の EMM エントリ一覧をキャッシュ利用で生成する
    fn generate_emm_entries_for_broadcaster_at(
        &mut self,
        broadcaster_id: u8,
        elapsed_ms: u64,
    ) -> (u8, Vec<EmmEntry>) {
        let kw_period_ms = self.kw_period_ms;
        let cas_module_id = self.cas_module_id;
        let protocol_number = self.protocol_number;

        let bstate = self.broadcasters.entry(broadcaster_id).or_default();
        bstate.advance_kw(elapsed_ms, kw_period_ms);

        let emm_version = bstate.emm_version;
        let targets = bstate.collect_emm_target_keys(elapsed_ms);
        let mut entries = Vec::with_capacity(targets.len());
        for (kw_id, kw_gen, kw) in targets {
            let item = if let Some(cached) = bstate.emm_cache.get(&(kw_id, kw_gen)) {
                cached.clone()
            } else {
                let built = build_part3_emm_payload_with_protocol(
                    cas_module_id,
                    broadcaster_id,
                    protocol_number,
                    &self.master_key,
                    kw_id,
                    emm_version,
                    kw_gen,
                    &kw,
                );
                bstate.emm_cache.insert((kw_id, kw_gen), built.clone());
                built
            };
            entries.push((cas_module_id, item));
        }
        (emm_version, entries)
    }

    /// 経過ミリ秒を指定してサービス向け EMM バージョンと個別エントリ一覧を生成する
    pub fn generate_emm_entries_for_service_at(
        &mut self,
        service_id: u16,
        elapsed_ms: u64,
    ) -> Result<(u8, Vec<EmmEntry>), CasError> {
        let policy = self.require_entitled_service(service_id)?;
        Ok(self.generate_emm_entries_for_broadcaster_at(policy.broadcaster_id, elapsed_ms))
    }

    /// 経過ミリ秒を指定してサービス向け EMM バージョンとセクション群を生成する
    pub fn generate_emm_sections_for_service_at(
        &mut self,
        service_id: u16,
        elapsed_ms: u64,
        max_section_payload: usize,
    ) -> Result<(u8, Vec<Vec<u8>>), CasError> {
        let (emm_version, entries) =
            self.generate_emm_entries_for_service_at(service_id, elapsed_ms)?;
        Ok((
            emm_version,
            pack_emm_section_payloads(&entries, max_section_payload),
        ))
    }

    /// 経過ミリ秒を指定して全契約事業者向け EMM セクション群を生成する
    pub fn generate_emm_sections_all_at(
        &mut self,
        elapsed_ms: u64,
        max_section_payload: usize,
    ) -> Result<(u8, Vec<Vec<u8>>), CasError> {
        let broadcaster_ids: BTreeSet<u8> = self
            .services
            .values()
            .filter(|policy| policy.entitled)
            .map(|policy| policy.broadcaster_id)
            .collect();
        if broadcaster_ids.is_empty() {
            return Err(CasError::NotEntitled(0));
        }

        let mut emm_version = 0u8;
        let mut all_entries = Vec::new();
        for broadcaster_id in broadcaster_ids {
            let (ver, entries) =
                self.generate_emm_entries_for_broadcaster_at(broadcaster_id, elapsed_ms);
            emm_version = ver;
            all_entries.extend(entries);
        }
        Ok((
            emm_version,
            pack_emm_section_payloads(&all_entries, max_section_payload),
        ))
    }

    /// 経過ミリ秒を指定してサービス向け EMM バージョンとセクション本体を生成する
    pub fn generate_emm_for_service_at(
        &mut self,
        service_id: u16,
        elapsed_ms: u64,
    ) -> Result<(u8, Vec<u8>), CasError> {
        let (emm_version, entries) =
            self.generate_emm_entries_for_service_at(service_id, elapsed_ms)?;
        let mut body = Vec::with_capacity(entries.len() * EMM_TOTAL_LEN);
        for (_, item) in entries {
            body.extend_from_slice(&item);
        }
        Ok((emm_version, body))
    }

    /// 指定サービス向けに EMM バージョンとセクション本体を生成する
    pub fn generate_emm_for_service(&mut self, service_id: u16) -> Result<(u8, Vec<u8>), CasError> {
        let elapsed_ms = self.started_at.elapsed().as_millis() as u64;
        self.generate_emm_for_service_at(service_id, elapsed_ms)
    }

    /// キャッシュとバージョン更新を用いてサービス向け ECM を構築する
    fn build_or_reuse_ecm_at(
        &mut self,
        service_id: u16,
        ks_odd: &SecretKey128,
        ks_even: &SecretKey128,
        explicit_seq: Option<u64>,
        elapsed_ms: u64,
    ) -> Result<(u8, Vec<u8>), CasError> {
        let policy = self.require_entitled_service(service_id)?;
        let broadcaster_id = policy.broadcaster_id;
        let kw_period_ms = self.kw_period_ms;
        let protocol_number = self.protocol_number;

        let bstate = self.broadcasters.entry(broadcaster_id).or_default();
        bstate.advance_kw(elapsed_ms, kw_period_ms);

        let (kw_id, kw_gen, kw) = bstate
            .active_work_key()
            .expect("advance_kw 後にアクティブ鍵が存在すべき");

        if let Some(cached) = self.ecm_cache.get(&service_id) {
            if cached.ks_odd == *ks_odd
                && cached.ks_even == *ks_even
                && cached.kw_id == kw_id
                && cached.kw_generation == kw_gen
            {
                return Ok((cached.ecm_version, cached.payload.clone()));
            }
        }

        let ecm_version = match self.ecm_versions.get(&service_id).copied() {
            Some(prev) => (prev + 1) & EMM_VERSION_MASK,
            None => 0,
        };
        self.ecm_versions.insert(service_id, ecm_version);

        let seq_slot = self.ecm_sequences.entry(service_id).or_insert(0);
        let ecm_sequence = match explicit_seq {
            Some(seq) => {
                *seq_slot = seq.saturating_add(1);
                seq
            }
            None => {
                let seq = *seq_slot;
                *seq_slot = seq.saturating_add(1);
                seq
            }
        };

        let payload = build_part3_ecm_payload_with_protocol(
            broadcaster_id,
            protocol_number,
            kw_id,
            kw,
            ks_odd,
            ks_even,
            ecm_sequence,
            service_id,
        );
        self.ecm_cache.insert(
            service_id,
            ServiceEcmCache {
                ks_odd: ks_odd.clone(),
                ks_even: ks_even.clone(),
                kw_id,
                kw_generation: kw_gen,
                ecm_version,
                payload: payload.clone(),
            },
        );
        Ok((ecm_version, payload))
    }

    /// 経過ミリ秒を指定してサービス向け ECM バージョンとペイロードを生成する
    pub fn generate_ecm_with_version_at(
        &mut self,
        service_id: u16,
        ks_odd: &SecretKey128,
        ks_even: &SecretKey128,
        ecm_sequence: u64,
        elapsed_ms: u64,
    ) -> Result<(u8, Vec<u8>), CasError> {
        self.build_or_reuse_ecm_at(service_id, ks_odd, ks_even, Some(ecm_sequence), elapsed_ms)
    }

    /// 経過ミリ秒を指定してサービス向け ECM ペイロードを生成する
    pub fn generate_ecm_for_service_at(
        &mut self,
        service_id: u16,
        ks_odd: &SecretKey128,
        ks_even: &SecretKey128,
        ecm_sequence: u64,
        elapsed_ms: u64,
    ) -> Result<Vec<u8>, CasError> {
        let (_, payload) = self.generate_ecm_with_version_at(
            service_id,
            ks_odd,
            ks_even,
            ecm_sequence,
            elapsed_ms,
        )?;
        Ok(payload)
    }

    /// サーバ管理の Ks ローテータと経過ミリ秒で ECM 応答一式を生成する
    pub fn generate_ecm_managed_at(
        &mut self,
        service_id: u16,
        elapsed_ms: u64,
    ) -> Result<GeneratedEcm, CasError> {
        let _ = self.require_entitled_service(service_id)?;
        let ks_period_ms = self.ks_period_ms;
        let rotator = self
            .service_rotators
            .entry(service_id)
            .or_insert_with(|| KeyRotator::new(ks_period_ms, 0));
        let _ = rotator.tick(elapsed_ms);
        let is_odd_active = rotator.active_parity() == KeyParity::Odd;
        let ks_odd = rotator.ks_odd().clone();
        let ks_even = rotator.ks_even().clone();

        let (ecm_version, payload) =
            self.build_or_reuse_ecm_at(service_id, &ks_odd, &ks_even, None, elapsed_ms)?;
        Ok(GeneratedEcm {
            ecm_version,
            is_odd_active,
            ks_even,
            ks_odd,
            payload,
        })
    }

    /// 指定サービス向けに現在のアクティブワーク鍵で暗号化した ECM ペイロードを生成する
    pub fn generate_ecm_for_service(
        &mut self,
        service_id: u16,
        ks_odd: &SecretKey128,
        ks_even: &SecretKey128,
        ecm_sequence: u64,
    ) -> Result<Vec<u8>, CasError> {
        let elapsed_ms = self.started_at.elapsed().as_millis() as u64;
        self.generate_ecm_for_service_at(service_id, ks_odd, ks_even, ecm_sequence, elapsed_ms)
    }

    /// EMM ペイロードを検証および復号して該当事業者のワーク鍵を更新する
    pub fn process_emm(&mut self, emm_payload: &[u8]) -> Result<EmmProcessOutcome, CasError> {
        if emm_payload.len() < EMM_FIXED_HEADER_LEN {
            return Err(CasError::InvalidPayloadLength);
        }

        let associated_len = emm_payload[6] as usize;
        if 7 + associated_len != emm_payload.len() {
            return Err(CasError::InvalidAssociatedLength);
        }

        if emm_payload[0..6] != self.cas_module_id {
            return Ok(EmmProcessOutcome::IgnoredNotAddressed);
        }

        let protocol_number = emm_payload[7];
        if protocol_number != self.protocol_number {
            return Err(CasError::UnsupportedProtocol(protocol_number));
        }

        if emm_payload.len() != EMM_TOTAL_LEN {
            return Err(CasError::InvalidPayloadLength);
        }

        let fixed = &emm_payload[0..EMM_FIXED_HEADER_LEN];
        let iv_start = EMM_FIXED_HEADER_LEN;
        let ct_start = iv_start + CBC_IV_LEN;
        let tag_start = ct_start + EMM_PLAINTEXT_LEN;

        let cbc_iv = &emm_payload[iv_start..ct_start];
        let ciphertext = &emm_payload[ct_start..tag_start];
        let received_tag = &emm_payload[tag_start..EMM_TOTAL_LEN];

        let expected_tag = compute_hmac_tag(&self.master_key, &[fixed, cbc_iv, ciphertext]);
        if !bool::from(expected_tag.ct_eq(received_tag)) {
            return Err(CasError::AuthFailed);
        }

        let broadcaster_id = emm_payload[8];
        let has_entitled_service = self
            .services
            .values()
            .any(|policy| policy.broadcaster_id == broadcaster_id && policy.entitled);
        if !has_entitled_service {
            return Ok(EmmProcessOutcome::IgnoredNotAddressed);
        }

        let mut buf = [0u8; EMM_PLAINTEXT_LEN];
        buf.copy_from_slice(ciphertext);
        let decryptor = Aes128CbcDec::new_from_slices(self.master_key.as_bytes(), cbc_iv)
            .expect("AES-128 鍵長と IV 長は固定");
        if decryptor.decrypt_padded_mut::<NoPadding>(&mut buf).is_err() {
            buf.zeroize();
            return Err(CasError::AuthFailed);
        }

        let work_key_id = buf[0];
        let kw_version = buf[1];
        let kw_generation = u32::from_be_bytes([buf[2], buf[3], buf[4], buf[5]]);
        let mut raw_kw = [0u8; 16];
        raw_kw.copy_from_slice(&buf[16..32]);
        buf.zeroize();

        if let Some(&last_gen) = self.last_kw_gen.get(&(broadcaster_id, work_key_id)) {
            if kw_generation < last_gen {
                raw_kw.zeroize();
                return Err(CasError::RollbackDetected);
            }
        }
        self.last_kw_gen
            .insert((broadcaster_id, work_key_id), kw_generation);

        let work_key = SecretKey128::new(raw_kw);
        raw_kw.zeroize();
        self.broadcasters
            .entry(broadcaster_id)
            .or_default()
            .insert_decode_work_key(work_key_id, work_key);

        Ok(EmmProcessOutcome::Updated {
            work_key_id,
            kw_version,
            kw_generation,
        })
    }

    /// 指定サービス契約を確認し ECM ペイロードを検証および復号してスクランブル鍵ペアを返す
    pub fn process_ecm(
        &mut self,
        service_id: u16,
        ecm_payload: &[u8],
    ) -> Result<(SecretKey128, SecretKey128), CasError> {
        let policy = self.require_entitled_service(service_id)?;

        if ecm_payload.len() < ECM_FIXED_HEADER_LEN {
            return Err(CasError::InvalidPayloadLength);
        }

        let associated_len = ecm_payload[0] as usize;
        if 1 + associated_len != ecm_payload.len() {
            return Err(CasError::InvalidAssociatedLength);
        }

        let protocol_number = ecm_payload[1];
        if protocol_number != self.protocol_number {
            return Err(CasError::UnsupportedProtocol(protocol_number));
        }

        let overhead = ECM_FIXED_HEADER_LEN + CBC_IV_LEN + HMAC_TAG_LEN;
        if ecm_payload.len() < overhead {
            return Err(CasError::InvalidPayloadLength);
        }
        let ciphertext_len = ecm_payload.len() - overhead;
        if ciphertext_len < ECM_PLAINTEXT_LEN || ciphertext_len % 16 != 0 {
            return Err(CasError::InvalidPayloadLength);
        }

        let broadcaster_id = ecm_payload[2];
        let work_key_id = ecm_payload[3];
        let work_key = self
            .broadcasters
            .get(&policy.broadcaster_id)
            .and_then(|state| state.find_work_key(work_key_id))
            .ok_or(CasError::UnknownWorkKey(work_key_id))?;

        let fixed_for_mac = &ecm_payload[0..ECM_FIXED_HEADER_LEN];
        let iv_start = ECM_FIXED_HEADER_LEN;
        let ct_start = iv_start + CBC_IV_LEN;
        let tag_start = ct_start + ciphertext_len;

        let cbc_iv = &ecm_payload[iv_start..ct_start];
        let ciphertext = &ecm_payload[ct_start..tag_start];
        let received_tag = &ecm_payload[tag_start..tag_start + HMAC_TAG_LEN];

        let expected_tag = compute_hmac_tag(work_key, &[fixed_for_mac, cbc_iv, ciphertext]);
        if !bool::from(expected_tag.ct_eq(received_tag)) {
            return Err(CasError::AuthFailed);
        }

        if broadcaster_id != policy.broadcaster_id {
            return Err(CasError::AuthFailed);
        }

        let mut buf = ciphertext.to_vec();
        let decryptor = Aes128CbcDec::new_from_slices(work_key.as_bytes(), cbc_iv)
            .expect("AES-128 鍵長と IV 長は固定");
        if decryptor.decrypt_padded_mut::<NoPadding>(&mut buf).is_err() {
            buf.zeroize();
            return Err(CasError::AuthFailed);
        }

        let ecm_seq = u64::from_be_bytes([
            buf[32], buf[33], buf[34], buf[35], buf[36], buf[37], buf[38], buf[39],
        ]);
        let embedded_service_id = u16::from_be_bytes([buf[40], buf[41]]);
        if embedded_service_id != service_id {
            buf.zeroize();
            return Err(CasError::ServiceMismatch {
                expected: service_id,
                actual: embedded_service_id,
            });
        }

        if let Some(&last_seq) = self.last_ecm_seq.get(&service_id) {
            if ecm_seq < last_seq {
                buf.zeroize();
                return Err(CasError::ReplayDetected);
            }
        }

        let mut raw_odd = [0u8; 16];
        let mut raw_even = [0u8; 16];
        raw_odd.copy_from_slice(&buf[0..16]);
        raw_even.copy_from_slice(&buf[16..32]);
        buf.zeroize();

        self.last_ecm_seq.insert(service_id, ecm_seq);

        let ks_odd = SecretKey128::new(raw_odd);
        let ks_even = SecretKey128::new(raw_even);
        raw_odd.zeroize();
        raw_even.zeroize();

        Ok((ks_odd, ks_even))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_SERVICE_ID: u16 = 999;

    fn sample_master_key() -> SecretKey128 {
        SecretKey128::from_hex("00112233445566778899aabbccddeeff").unwrap()
    }

    fn sample_work_key(seed: u8) -> SecretKey128 {
        SecretKey128::new([seed; 16])
    }

    #[test]
    fn emm_and_ecm_roundtrip() {
        let cas_id = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
        let broadcaster_id = 0x10;
        let km = sample_master_key();
        let kw = sample_work_key(0x21);
        let ks_odd = SecretKey128::from_hex("101112131415161718191a1b1c1d1e1f").unwrap();
        let ks_even = SecretKey128::from_hex("202122232425262728292a2b2c2d2e2f").unwrap();

        let mut state = VcasState::new(0x0005, cas_id, broadcaster_id, km.clone());
        assert_eq!(state.service_count(), 0);
        state.register_service(TEST_SERVICE_ID, broadcaster_id, true);
        assert_eq!(state.service_count(), 1);
        assert_eq!(
            state.service_policy(TEST_SERVICE_ID),
            Some(ServicePolicy {
                broadcaster_id,
                entitled: true,
            })
        );
        assert_eq!(state.ca_system_id(), 0x0005);
        assert_eq!(state.cas_module_id(), cas_id);

        let emm = build_part3_emm_payload(cas_id, broadcaster_id, &km, 0x01, 0x02, 1, &kw);
        assert_eq!(emm.len(), EMM_TOTAL_LEN);
        let outcome = state.process_emm(&emm).expect("EMM 処理が成功すべき");
        assert_eq!(
            outcome,
            EmmProcessOutcome::Updated {
                work_key_id: 0x01,
                kw_version: 0x02,
                kw_generation: 1,
            }
        );

        let ecm = build_part3_ecm_payload(
            broadcaster_id,
            0x01,
            &kw,
            &ks_odd,
            &ks_even,
            42,
            TEST_SERVICE_ID,
        );
        assert_eq!(ecm.len(), ECM_TOTAL_LEN);
        let (dec_odd, dec_even) = state
            .process_ecm(TEST_SERVICE_ID, &ecm)
            .expect("ECM 復号が成功すべき");
        assert_eq!(dec_odd, ks_odd);
        assert_eq!(dec_even, ks_even);
    }

    #[test]
    fn retains_four_work_key_generations_and_overwrites_same_id() {
        let cas_id = [0xAA; 6];
        let broadcaster_id = 0x05;
        let km = sample_master_key();
        let kw1 = sample_work_key(0x11);
        let kw2 = sample_work_key(0x22);
        let kw2_updated = sample_work_key(0x2A);
        let kw3 = sample_work_key(0x33);
        let kw4 = sample_work_key(0x44);
        let kw5 = sample_work_key(0x55);
        let ks_odd = sample_work_key(0x71);
        let ks_even = sample_work_key(0x72);

        let mut state = VcasState::new(0x0005, cas_id, broadcaster_id, km);
        state.register_service(TEST_SERVICE_ID, broadcaster_id, true);
        state.register_work_key(1, kw1.clone());
        state.register_work_key(2, kw2.clone());
        state.register_work_key(3, kw3.clone());
        state.register_work_key(4, kw4.clone());

        let ecm1 = build_part3_ecm_payload(
            broadcaster_id,
            1,
            &kw1,
            &ks_odd,
            &ks_even,
            1,
            TEST_SERVICE_ID,
        );
        let ecm2_old = build_part3_ecm_payload(
            broadcaster_id,
            2,
            &kw2,
            &ks_odd,
            &ks_even,
            2,
            TEST_SERVICE_ID,
        );
        let ecm3 = build_part3_ecm_payload(
            broadcaster_id,
            3,
            &kw3,
            &ks_odd,
            &ks_even,
            3,
            TEST_SERVICE_ID,
        );
        let ecm4 = build_part3_ecm_payload(
            broadcaster_id,
            4,
            &kw4,
            &ks_odd,
            &ks_even,
            4,
            TEST_SERVICE_ID,
        );
        assert!(state.process_ecm(TEST_SERVICE_ID, &ecm1).is_ok());
        assert!(state.process_ecm(TEST_SERVICE_ID, &ecm2_old).is_ok());
        assert!(state.process_ecm(TEST_SERVICE_ID, &ecm3).is_ok());
        assert!(state.process_ecm(TEST_SERVICE_ID, &ecm4).is_ok());

        state.register_work_key(2, kw2_updated.clone());
        assert_eq!(
            state.process_ecm(TEST_SERVICE_ID, &ecm2_old),
            Err(CasError::AuthFailed)
        );
        let ecm2_new = build_part3_ecm_payload(
            broadcaster_id,
            2,
            &kw2_updated,
            &ks_odd,
            &ks_even,
            5,
            TEST_SERVICE_ID,
        );
        assert!(state.process_ecm(TEST_SERVICE_ID, &ecm2_new).is_ok());
        let ecm1_re = build_part3_ecm_payload(
            broadcaster_id,
            1,
            &kw1,
            &ks_odd,
            &ks_even,
            6,
            TEST_SERVICE_ID,
        );
        assert!(state.process_ecm(TEST_SERVICE_ID, &ecm1_re).is_ok());

        // 5 世代目登録で最古の 1 が追い出され 3, 4, 2, 5 の 4 世代が保持される
        state.register_work_key(5, kw5.clone());
        assert_eq!(
            state.process_ecm(TEST_SERVICE_ID, &ecm1_re),
            Err(CasError::UnknownWorkKey(1))
        );
        let ecm2_check = build_part3_ecm_payload(
            broadcaster_id,
            2,
            &kw2_updated,
            &ks_odd,
            &ks_even,
            7,
            TEST_SERVICE_ID,
        );
        let ecm3_check = build_part3_ecm_payload(
            broadcaster_id,
            3,
            &kw3,
            &ks_odd,
            &ks_even,
            8,
            TEST_SERVICE_ID,
        );
        let ecm4_check = build_part3_ecm_payload(
            broadcaster_id,
            4,
            &kw4,
            &ks_odd,
            &ks_even,
            9,
            TEST_SERVICE_ID,
        );
        assert!(state.process_ecm(TEST_SERVICE_ID, &ecm2_check).is_ok());
        assert!(state.process_ecm(TEST_SERVICE_ID, &ecm3_check).is_ok());
        assert!(state.process_ecm(TEST_SERVICE_ID, &ecm4_check).is_ok());
        let ecm5 = build_part3_ecm_payload(
            broadcaster_id,
            5,
            &kw5,
            &ks_odd,
            &ks_even,
            10,
            TEST_SERVICE_ID,
        );
        assert!(state.process_ecm(TEST_SERVICE_ID, &ecm5).is_ok());
    }

    #[test]
    fn detects_single_bit_tamper_in_mac_and_body() {
        let cas_id = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        let broadcaster_id = 0x07;
        let km = sample_master_key();
        let kw = sample_work_key(0x44);
        let ks_odd = sample_work_key(0x55);
        let ks_even = sample_work_key(0x66);

        let mut state = VcasState::new(0x0005, cas_id, broadcaster_id, km.clone());
        state.register_service(TEST_SERVICE_ID, broadcaster_id, true);

        let emm = build_part3_emm_payload(cas_id, broadcaster_id, &km, 0x09, 0x01, 1, &kw);
        for idx in [8usize, 9, 25, EMM_TOTAL_LEN - 1] {
            let mut tampered = emm.clone();
            tampered[idx] ^= 0x01;
            assert_eq!(state.process_emm(&tampered), Err(CasError::AuthFailed));
        }

        state.process_emm(&emm).expect("正当な EMM は成功すべき");

        let ecm = build_part3_ecm_payload(
            broadcaster_id,
            0x09,
            &kw,
            &ks_odd,
            &ks_even,
            99,
            TEST_SERVICE_ID,
        );
        for idx in [2usize, 4, 20, ECM_TOTAL_LEN - 1] {
            let mut tampered = ecm.clone();
            tampered[idx] ^= 0x80;
            assert_eq!(
                state.process_ecm(TEST_SERVICE_ID, &tampered),
                Err(CasError::AuthFailed)
            );
        }
    }

    #[test]
    fn rejects_wrong_master_key_and_wrong_work_key() {
        let cas_id = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
        let broadcaster_id = 0x03;
        let km_good = sample_master_key();
        let km_bad = sample_work_key(0xFE);
        let kw_good = sample_work_key(0x31);
        let kw_bad = sample_work_key(0x32);
        let ks_odd = sample_work_key(0x81);
        let ks_even = sample_work_key(0x82);

        let mut state = VcasState::new(0x0005, cas_id, broadcaster_id, km_good);
        state.register_service(TEST_SERVICE_ID, broadcaster_id, true);
        let bad_emm = build_part3_emm_payload(cas_id, broadcaster_id, &km_bad, 1, 1, 1, &kw_good);
        assert_eq!(state.process_emm(&bad_emm), Err(CasError::AuthFailed));

        state.register_work_key(1, kw_good);
        let bad_ecm = build_part3_ecm_payload(
            broadcaster_id,
            1,
            &kw_bad,
            &ks_odd,
            &ks_even,
            10,
            TEST_SERVICE_ID,
        );
        assert_eq!(
            state.process_ecm(TEST_SERVICE_ID, &bad_ecm),
            Err(CasError::AuthFailed)
        );
    }

    #[test]
    fn ignores_emm_for_different_cas_module_id_or_unentitled_broadcaster() {
        let my_cas_id = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
        let other_cas_id = [0x01, 0x02, 0x03, 0x04, 0x05, 0x07];
        let km = sample_master_key();
        let kw = sample_work_key(0x41);

        let mut state = VcasState::new(0x0005, my_cas_id, 0x01, km.clone());
        state.register_service(101, 0x01, true);
        state.register_service(104, 0x02, false);

        let other_emm = build_part3_emm_payload(other_cas_id, 0x01, &km, 5, 1, 1, &kw);
        assert_eq!(
            state.process_emm(&other_emm),
            Ok(EmmProcessOutcome::IgnoredNotAddressed)
        );

        let unentitled_broadcaster_emm =
            build_part3_emm_payload(my_cas_id, 0x02, &km, 6, 1, 1, &kw);
        assert_eq!(
            state.process_emm(&unentitled_broadcaster_emm),
            Ok(EmmProcessOutcome::IgnoredNotAddressed)
        );
        // 契約有効化しても未登録だった EMM の鍵は保持されていないことを確認する
        state.register_service(104, 0x02, true);
        let ecm_b2 = build_part3_ecm_payload(
            0x02,
            6,
            &kw,
            &sample_work_key(0x91),
            &sample_work_key(0x92),
            1,
            104,
        );
        assert_eq!(
            state.process_ecm(104, &ecm_b2),
            Err(CasError::UnknownWorkKey(6))
        );

        let ecm = build_part3_ecm_payload(
            0x01,
            5,
            &kw,
            &sample_work_key(0x91),
            &sample_work_key(0x92),
            1,
            101,
        );
        assert_eq!(
            state.process_ecm(101, &ecm),
            Err(CasError::UnknownWorkKey(5))
        );
    }

    #[test]
    fn splits_multiple_emm_payloads_and_rejects_malformed() {
        let km = sample_master_key();
        let kw1 = sample_work_key(0x12);
        let kw2 = sample_work_key(0x34);
        let emm1 = build_part3_emm_payload([1, 2, 3, 4, 5, 6], 0x01, &km, 1, 1, 1, &kw1);
        let emm2 = build_part3_emm_payload([6, 5, 4, 3, 2, 1], 0x01, &km, 2, 2, 2, &kw2);

        let mut section = Vec::new();
        section.extend_from_slice(&emm1);
        section.extend_from_slice(&emm2);

        let parts = split_emm_section_payloads(&section).expect("2 件の EMM 分割に成功すべき");
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0], emm1.as_slice());
        assert_eq!(parts[1], emm2.as_slice());

        assert_eq!(
            split_emm_section_payloads(&[]),
            Err(CasError::InvalidPayloadLength)
        );
        assert_eq!(
            split_emm_section_payloads(&section[..section.len() - 1]),
            Err(CasError::InvalidPayloadLength)
        );
        assert_eq!(
            split_emm_section_payloads(&[0, 1, 2, 3, 4, 5]),
            Err(CasError::InvalidPayloadLength)
        );
        assert_eq!(
            split_emm_section_payloads(&[0, 1, 2, 3, 4, 5, 1, 0xAA]),
            Err(CasError::InvalidPayloadLength)
        );
    }

    #[test]
    fn rejects_invalid_lengths_and_protocol() {
        let cas_id = [0x10; 6];
        let km = sample_master_key();
        let kw = sample_work_key(0x51);
        let mut state = VcasState::new(0x0005, cas_id, 0x01, km.clone());
        state.register_service(TEST_SERVICE_ID, 0x01, true);
        state.register_work_key(1, kw.clone());

        assert_eq!(
            state.process_emm(&[0u8; 8]),
            Err(CasError::InvalidPayloadLength)
        );
        assert_eq!(
            state.process_ecm(TEST_SERVICE_ID, &[0u8; 3]),
            Err(CasError::InvalidPayloadLength)
        );

        let mut bad_assoc_emm = build_part3_emm_payload(cas_id, 0x01, &km, 1, 1, 1, &kw);
        bad_assoc_emm[6] = 10;
        assert_eq!(
            state.process_emm(&bad_assoc_emm),
            Err(CasError::InvalidAssociatedLength)
        );

        let mut bad_proto_emm = build_part3_emm_payload(cas_id, 0x01, &km, 1, 1, 1, &kw);
        bad_proto_emm[7] = 0x99;
        assert_eq!(
            state.process_emm(&bad_proto_emm),
            Err(CasError::UnsupportedProtocol(0x99))
        );

        let mut bad_assoc_ecm = build_part3_ecm_payload(
            0x01,
            1,
            &kw,
            &sample_work_key(1),
            &sample_work_key(2),
            1,
            TEST_SERVICE_ID,
        );
        bad_assoc_ecm[0] = 10;
        assert_eq!(
            state.process_ecm(TEST_SERVICE_ID, &bad_assoc_ecm),
            Err(CasError::InvalidAssociatedLength)
        );

        let mut bad_proto_ecm = build_part3_ecm_payload(
            0x01,
            1,
            &kw,
            &sample_work_key(1),
            &sample_work_key(2),
            1,
            TEST_SERVICE_ID,
        );
        bad_proto_ecm[1] = 0x77;
        assert_eq!(
            state.process_ecm(TEST_SERVICE_ID, &bad_proto_ecm),
            Err(CasError::UnsupportedProtocol(0x77))
        );
    }

    #[test]
    fn debug_does_not_leak_keys() {
        let km = SecretKey128::from_hex("deadbeefcafebabe0123456789abcdef").unwrap();
        let kw1 = SecretKey128::from_hex("fedcba9876543210babecafebeefdead").unwrap();
        let kw2 = SecretKey128::from_hex("00112233445566778899aabbccddeeff").unwrap();
        let mut state = VcasState::new(0x0005, [1, 2, 3, 4, 5, 6], 0x02, km);
        state.register_service(101, 0x02, true);
        state.register_service(102, 0x03, true);
        state.register_work_key(7, kw1);
        state.register_work_key_for_broadcaster(0x03, 8, kw2);

        let dbg = format!("{state:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("dead"));
        assert!(!dbg.contains("beef"));
        assert!(!dbg.contains("222"));
        assert!(!dbg.contains("254"));
        assert!(!dbg.contains("255"));
    }

    #[test]
    fn custom_protocol_number_roundtrip_and_mismatch_rejection() {
        let cas_id = [0x21, 0x22, 0x23, 0x24, 0x25, 0x26];
        let broadcaster_id = 0x05;
        let custom_proto = 0x02;
        let km = sample_master_key();
        let kw = sample_work_key(0x31);
        let ks_odd = sample_work_key(0x32);
        let ks_even = sample_work_key(0x33);

        let mut state = VcasState::with_protocol_number(
            0xFFFE,
            cas_id,
            broadcaster_id,
            km.clone(),
            custom_proto,
        );
        state.register_service(TEST_SERVICE_ID, broadcaster_id, true);
        assert_eq!(state.protocol_number(), custom_proto);

        let emm_default = build_part3_emm_payload(cas_id, broadcaster_id, &km, 1, 1, 1, &kw);
        assert_eq!(
            state.process_emm(&emm_default),
            Err(CasError::UnsupportedProtocol(PROTOCOL_NUMBER_B61_EMU))
        );

        let emm_custom = build_part3_emm_payload_with_protocol(
            cas_id,
            broadcaster_id,
            custom_proto,
            &km,
            1,
            1,
            1,
            &kw,
        );
        assert_eq!(
            state.process_emm(&emm_custom),
            Ok(EmmProcessOutcome::Updated {
                work_key_id: 1,
                kw_version: 1,
                kw_generation: 1,
            })
        );

        let ecm_default = build_part3_ecm_payload(
            broadcaster_id,
            1,
            &kw,
            &ks_odd,
            &ks_even,
            10,
            TEST_SERVICE_ID,
        );
        assert_eq!(
            state.process_ecm(TEST_SERVICE_ID, &ecm_default),
            Err(CasError::UnsupportedProtocol(PROTOCOL_NUMBER_B61_EMU))
        );

        let ecm_custom = build_part3_ecm_payload_with_protocol(
            broadcaster_id,
            custom_proto,
            1,
            &kw,
            &ks_odd,
            &ks_even,
            10,
            TEST_SERVICE_ID,
        );
        let (dec_odd, dec_even) = state.process_ecm(TEST_SERVICE_ID, &ecm_custom).unwrap();
        assert_eq!(dec_odd, ks_odd);
        assert_eq!(dec_even, ks_even);
    }

    #[test]
    fn enforces_strict_whitelist_multi_broadcaster_and_auth_checks() {
        let cas_id = [0x31, 0x32, 0x33, 0x34, 0x35, 0x36];
        let km = sample_master_key();
        let mut sender = VcasState::with_protocol_number(0xFFFE, cas_id, 0x01, km.clone(), 0x02);
        let mut receiver = VcasState::with_protocol_number(0xFFFE, cas_id, 0x01, km, 0x02);

        // 初期状態は空で全サービスが NotEntitled になる
        let ks_odd = sample_work_key(0xA1);
        let ks_even = sample_work_key(0xB1);
        assert_eq!(
            sender.generate_emm_for_service(101),
            Err(CasError::NotEntitled(101))
        );
        assert_eq!(
            sender.generate_ecm_for_service(101, &ks_odd, &ks_even, 1),
            Err(CasError::NotEntitled(101))
        );
        assert_eq!(
            receiver.process_ecm(101, &[0u8; 3]),
            Err(CasError::NotEntitled(101))
        );

        // SID 101 と 102 は broadcaster 1 共有、103 は broadcaster 2 独立、104 は未契約
        for target in [&mut sender, &mut receiver] {
            target.register_service(101, 1, true);
            target.register_service(102, 1, true);
            target.register_service(103, 2, true);
            target.register_service(104, 2, false);
        }
        assert_eq!(sender.service_count(), 4);
        assert_eq!(
            sender.generate_emm_for_service(104),
            Err(CasError::NotEntitled(104))
        );
        assert_eq!(
            sender.generate_ecm_for_service(104, &ks_odd, &ks_even, 1),
            Err(CasError::NotEntitled(104))
        );
        assert_eq!(
            receiver.process_ecm(104, &[0u8; 3]),
            Err(CasError::NotEntitled(104))
        );
        assert_eq!(
            receiver.process_ecm(999, &[0u8; 3]),
            Err(CasError::NotEntitled(999))
        );

        let (ver1, emm_b1) = sender.generate_emm_for_service(101).unwrap();
        let (_, emm_b2) = sender.generate_emm_for_service(103).unwrap();
        assert_eq!(ver1, 0);
        for item in split_emm_section_payloads(&emm_b1).unwrap() {
            assert!(matches!(
                receiver.process_emm(item),
                Ok(EmmProcessOutcome::Updated { .. })
            ));
        }
        for item in split_emm_section_payloads(&emm_b2).unwrap() {
            assert!(matches!(
                receiver.process_emm(item),
                Ok(EmmProcessOutcome::Updated { .. })
            ));
        }

        // 同一事業者であっても別サービスの ECM は cross-service 差し替えとして拒否する
        let ecm_101 = sender
            .generate_ecm_for_service(101, &ks_odd, &ks_even, 1)
            .unwrap();
        assert_eq!(
            receiver.process_ecm(102, &ecm_101),
            Err(CasError::ServiceMismatch {
                expected: 102,
                actual: 101,
            })
        );
        assert_eq!(
            receiver.process_ecm(101, &ecm_101).unwrap(),
            (ks_odd.clone(), ks_even.clone())
        );

        // broadcaster 2 の 103 で生成した ECM を broadcaster 1 の 101 で復号すると AuthFailed
        let ecm_103 = sender
            .generate_ecm_for_service(103, &ks_odd, &ks_even, 2)
            .unwrap();
        assert_eq!(
            receiver.process_ecm(101, &ecm_103),
            Err(CasError::AuthFailed)
        );

        // 同一鍵と同一 work_key_id でも ecm_payload[2] が policy.broadcaster_id と異なれば AuthFailed
        let shared_kw = sample_work_key(0xCC);
        receiver.register_work_key_for_broadcaster(1, 50, shared_kw.clone());
        receiver.register_work_key_for_broadcaster(2, 50, shared_kw.clone());
        let mismatched_ecm = build_part3_ecm_payload_with_protocol(
            2, 0x02, 50, &shared_kw, &ks_odd, &ks_even, 3, 103,
        );
        assert_eq!(
            receiver.process_ecm(101, &mismatched_ecm),
            Err(CasError::AuthFailed)
        );
        assert_eq!(
            receiver.process_ecm(103, &mismatched_ecm).unwrap(),
            (ks_odd, ks_even)
        );
    }

    #[test]
    fn deterministic_half_period_preload_and_full_period_promotion() {
        let cas_id = [0x41, 0x42, 0x43, 0x44, 0x45, 0x46];
        let km = sample_master_key();
        let mut sender = VcasState::with_protocol_number(0xFFFE, cas_id, 1, km.clone(), 0x02);
        let mut receiver = VcasState::with_protocol_number(0xFFFE, cas_id, 1, km, 0x02);
        sender.register_service(101, 1, true);
        receiver.register_service(101, 1, true);
        sender.set_work_key_period_ms(10_000);

        let ks_odd = sample_work_key(0xA1);
        let ks_even = sample_work_key(0xB1);

        // t=0 では初期鍵 kw_id=1 のみが送出される
        let (v0, emm0) = sender.generate_emm_for_service_at(101, 0).unwrap();
        assert_eq!(v0, 0);
        let items0 = split_emm_section_payloads(&emm0).unwrap();
        assert_eq!(items0.len(), 1);
        let ecm0 = sender
            .generate_ecm_for_service_at(101, &ks_odd, &ks_even, 1, 0)
            .unwrap();
        assert_eq!(ecm0[3], 1);

        // 半周期直前 t=4999 ではプリロードされない
        let (v4999, emm4999) = sender.generate_emm_for_service_at(101, 4999).unwrap();
        assert_eq!(v4999, 0);
        assert_eq!(split_emm_section_payloads(&emm4999).unwrap().len(), 1);

        // 半周期 t=5000 で next_kw プリロードと emm_version 更新が行われ ECM は 1 を維持する
        let (v5000, emm5000) = sender.generate_emm_for_service_at(101, 5000).unwrap();
        assert_eq!(v5000, 1);
        let items5000 = split_emm_section_payloads(&emm5000).unwrap();
        assert_eq!(items5000.len(), 2);
        for item in items5000 {
            receiver.process_emm(item).unwrap();
        }
        let ecm5000 = sender
            .generate_ecm_for_service_at(101, &ks_odd, &ks_even, 2, 5000)
            .unwrap();
        assert_eq!(ecm5000[3], 1);
        assert_eq!(
            receiver.process_ecm(101, &ecm5000).unwrap(),
            (ks_odd.clone(), ks_even.clone())
        );

        // 切替直前 t=9999 でも ECM は active_kw=1 を維持する
        let ecm9999 = sender
            .generate_ecm_for_service_at(101, &ks_odd, &ks_even, 3, 9999)
            .unwrap();
        assert_eq!(ecm9999[3], 1);

        // 満周期 t=10000 で next_kw=2 が active_kw へ昇格し EMM は 1 件に戻る
        let ecm10000 = sender
            .generate_ecm_for_service_at(101, &ks_odd, &ks_even, 4, 10_000)
            .unwrap();
        assert_eq!(ecm10000[3], 2);
        assert_eq!(
            receiver.process_ecm(101, &ecm10000).unwrap(),
            (ks_odd.clone(), ks_even.clone())
        );
        let (v10000, emm10000) = sender.generate_emm_for_service_at(101, 10_000).unwrap();
        assert_eq!(v10000, 1);
        assert_eq!(split_emm_section_payloads(&emm10000).unwrap().len(), 1);

        // 4 世代保持確認のためさらに 3 回昇格させても直近 4 世代は復号でき最古は追い出される
        let ecm_k1 = ecm0;
        let ecm_k2 = ecm10000;
        let mut ecm_k5 = Vec::new();
        for step in 1u64..=3 {
            let half_t = 10_000 * step + 5_000;
            let full_t = 10_000 * (step + 1);
            let (_, emm_half) = sender.generate_emm_for_service_at(101, half_t).unwrap();
            let items = split_emm_section_payloads(&emm_half).unwrap();
            assert_eq!(items.len(), 2);
            for item in items {
                receiver.process_emm(item).unwrap();
            }
            if step == 3 {
                ecm_k5 = sender
                    .generate_ecm_for_service_at(101, &ks_odd, &ks_even, 10 + step, full_t)
                    .unwrap();
            }
        }
        assert_eq!(ecm_k5[3], 5);
        assert_eq!(
            receiver.process_ecm(101, &ecm_k1),
            Err(CasError::UnknownWorkKey(1))
        );
        // ecm_k2 は最新受領の seq 4 を保持しており再受領可能である
        assert!(receiver.process_ecm(101, &ecm_k2).is_ok());
        assert!(receiver.process_ecm(101, &ecm_k5).is_ok());

        // 32 世代分ローテーションしても emm_version は 0..=31 で循環し work_key_id も 1..=255 を維持する
        for step in 4u64..=260 {
            let half_t = 10_000 * step + 5_000;
            let (ver, emm_half) = sender.generate_emm_for_service_at(101, half_t).unwrap();
            assert!(ver <= 31);
            assert_eq!(split_emm_section_payloads(&emm_half).unwrap().len(), 2);
            let ecm_full = sender
                .generate_ecm_for_service_at(
                    101,
                    &ks_odd,
                    &ks_even,
                    100 + step,
                    10_000 * (step + 1),
                )
                .unwrap();
            assert_ne!(ecm_full[3], 0);
        }
    }

    #[test]
    fn duplicate_emm_preserves_eviction_order_and_decode_cache_does_not_evict_sender_key() {
        let cas_id = [0x51, 0x52, 0x53, 0x54, 0x55, 0x56];
        let broadcaster_id = 0x04;
        let km = sample_master_key();
        let kw1 = sample_work_key(0x11);
        let kw2 = sample_work_key(0x22);
        let kw3 = sample_work_key(0x33);
        let kw4 = sample_work_key(0x44);
        let kw5 = sample_work_key(0x55);
        let ks_odd = sample_work_key(0xA1);
        let ks_even = sample_work_key(0xB1);

        let mut state = VcasState::new(0x0005, cas_id, broadcaster_id, km.clone());
        state.register_service(101, broadcaster_id, true);

        // 送信側アクティブ鍵を生成した後に 4 件以上の別鍵を process_emm しても送信側鍵は追い出されない
        let (ver0, _) = state.generate_emm_for_service_at(101, 0).unwrap();
        assert_eq!(ver0, 0);
        for (id, kw) in [(10, &kw1), (11, &kw2), (12, &kw3), (13, &kw4), (14, &kw5)] {
            let emm = build_part3_emm_payload(cas_id, broadcaster_id, &km, id, 1, 1, kw);
            state.process_emm(&emm).unwrap();
        }
        let ecm = state
            .generate_ecm_for_service_at(101, &ks_odd, &ks_even, 1, 100)
            .unwrap();
        assert_eq!(ecm[3], 1);

        // 同一 work_key_id かつ同一鍵を再送しても末尾移動せず最古の 10 ではなく 11 が残る
        let mut lru_state = VcasState::new(0x0005, cas_id, broadcaster_id, km.clone());
        lru_state.register_service(101, broadcaster_id, true);
        for (id, kw) in [(10, &kw1), (11, &kw2), (12, &kw3), (13, &kw4)] {
            let emm = build_part3_emm_payload(cas_id, broadcaster_id, &km, id, 1, 1, kw);
            lru_state.process_emm(&emm).unwrap();
        }
        let dup_emm_10 = build_part3_emm_payload(cas_id, broadcaster_id, &km, 10, 2, 1, &kw1);
        lru_state.process_emm(&dup_emm_10).unwrap();
        let new_emm_14 = build_part3_emm_payload(cas_id, broadcaster_id, &km, 14, 3, 2, &kw5);
        lru_state.process_emm(&new_emm_14).unwrap();

        let ecm_10 = build_part3_ecm_payload(broadcaster_id, 10, &kw1, &ks_odd, &ks_even, 1, 101);
        let ecm_11 = build_part3_ecm_payload(broadcaster_id, 11, &kw2, &ks_odd, &ks_even, 2, 101);
        assert_eq!(
            lru_state.process_ecm(101, &ecm_10),
            Err(CasError::UnknownWorkKey(10))
        );
        assert!(lru_state.process_ecm(101, &ecm_11).is_ok());
    }

    #[test]
    fn skips_promoting_unannounced_work_key_and_bumps_emm_version_on_key_change() {
        let cas_id = [0x61, 0x62, 0x63, 0x64, 0x65, 0x66];
        let km = sample_master_key();
        let mut sender = VcasState::with_protocol_number(0xFFFE, cas_id, 1, km.clone(), 0x02);
        let mut receiver = VcasState::with_protocol_number(0xFFFE, cas_id, 1, km, 0x02);
        sender.register_service(101, 1, true);
        receiver.register_service(101, 1, true);
        sender.set_work_key_period_ms(10_000);

        let ks_odd = sample_work_key(0xA1);
        let ks_even = sample_work_key(0xB1);

        // t=0 で kw1 を EMM 配信した後、半周期を飛ばして t=10000 で ECM を要求しても未通知の kw2 へは切り替わらない
        let (_, emm0) = sender.generate_emm_for_service_at(101, 0).unwrap();
        for item in split_emm_section_payloads(&emm0).unwrap() {
            receiver.process_emm(item).unwrap();
        }
        let ecm_at_full = sender
            .generate_ecm_for_service_at(101, &ks_odd, &ks_even, 1, 10_000)
            .unwrap();
        assert_eq!(ecm_at_full[3], 1);
        assert_eq!(
            receiver.process_ecm(101, &ecm_at_full).unwrap(),
            (ks_odd.clone(), ks_even.clone())
        );

        // t=10000 で EMM を送出して kw2 を通知した後は猶予期間後の t=15000 で kw2 へ昇格できる
        let (ver_pre, emm_pre) = sender.generate_emm_for_service_at(101, 10_000).unwrap();
        assert_eq!(ver_pre, 1);
        let items_pre = split_emm_section_payloads(&emm_pre).unwrap();
        assert_eq!(items_pre.len(), 2);
        for item in items_pre {
            receiver.process_emm(item).unwrap();
        }
        let ecm_after_announce = sender
            .generate_ecm_for_service_at(101, &ks_odd, &ks_even, 2, 15_000)
            .unwrap();
        assert_eq!(ecm_after_announce[3], 2);
        assert_eq!(
            receiver.process_ecm(101, &ecm_after_announce).unwrap(),
            (ks_odd, ks_even)
        );

        // register_work_key で同一鍵の再登録時は EMM バージョンが変わらず、異なる鍵への差し替え時のみ進む
        let mut reg_state = VcasState::new(0x0005, cas_id, 1, sample_master_key());
        reg_state.register_service(101, 1, true);
        let kw_a = sample_work_key(0x71);
        let kw_b = sample_work_key(0x72);

        reg_state.register_work_key(1, kw_a.clone());
        let (v_init, _) = reg_state.generate_emm_for_service(101).unwrap();
        assert_eq!(v_init, 0);

        reg_state.register_work_key(1, kw_a);
        let (v_same, _) = reg_state.generate_emm_for_service(101).unwrap();
        assert_eq!(v_same, 0);

        reg_state.register_work_key(1, kw_b);
        let (v_diff, _) = reg_state.generate_emm_for_service(101).unwrap();
        assert_eq!(v_diff, 1);
    }

    #[test]
    fn pack_emm_sections_separates_same_module_and_sorts_min_max_asc() {
        let id_a = [0, 0, 0, 0, 0, 1];
        let id_b = [0, 0, 0, 0, 0, 2];
        let id_c = [0, 0, 0, 0, 0, 3];
        let id_d = [0, 0, 0, 0, 0, 4];

        let mk = |id: [u8; 6], tag: u8| {
            let mut v = id.to_vec();
            v.push(tag);
            (id, v)
        };

        // 4 件の異なるモジュール ID は [min, max, remaining...] 順に並ぶ
        let entries = vec![mk(id_c, 3), mk(id_a, 1), mk(id_d, 4), mk(id_b, 2)];
        let secs = pack_emm_section_payloads(&entries, 1024);
        assert_eq!(secs.len(), 1);
        let order: Vec<u8> = secs[0].chunks(7).map(|c| c[6]).collect();
        assert_eq!(order, vec![1, 4, 2, 3]);

        // 同一 CAS_module_ID の 2 件は別セクションへ分離される
        let dup_entries = vec![mk(id_a, 10), mk(id_a, 11)];
        let dup_secs = pack_emm_section_payloads(&dup_entries, 1024);
        assert_eq!(dup_secs.len(), 2);
        assert_eq!(dup_secs[0][6], 10);
        assert_eq!(dup_secs[1][6], 11);

        // max_section_payload を超える場合は追加セクションへ分割される
        let split_entries = vec![mk(id_a, 1), mk(id_b, 2), mk(id_c, 3)];
        let split_secs = pack_emm_section_payloads(&split_entries, 14);
        assert_eq!(split_secs.len(), 2);
        assert_eq!(split_secs[0].len(), 14);
        assert_eq!(split_secs[1].len(), 7);
    }

    #[test]
    fn advance_kw_waits_full_grace_after_first_emm_emission() {
        let cas_id = [0x71; 6];
        let km = sample_master_key();
        let mut sender = VcasState::new(0x0005, cas_id, 1, km);
        sender.register_service(101, 1, true);
        sender.set_work_key_period_ms(10_000);

        let ks_odd = sample_work_key(0xA1);
        let ks_even = sample_work_key(0xB1);

        // t=0 で初期鍵 kw1 の EMM を送出し、t=5000 では ECM のみで EMM は送出しない
        let _ = sender.generate_emm_for_service_at(101, 0).unwrap();
        let ecm_5000 = sender
            .generate_ecm_for_service_at(101, &ks_odd, &ks_even, 1, 5000)
            .unwrap();
        assert_eq!(ecm_5000[3], 1);

        // t=9000 で初めて kw2 の EMM が送出された場合、t=10000 や t=13999 では昇格しない
        let (_, emm_9000) = sender.generate_emm_for_service_at(101, 9000).unwrap();
        assert_eq!(split_emm_section_payloads(&emm_9000).unwrap().len(), 2);
        let ecm_10000 = sender
            .generate_ecm_for_service_at(101, &ks_odd, &ks_even, 2, 10_000)
            .unwrap();
        assert_eq!(ecm_10000[3], 1);
        let ecm_13999 = sender
            .generate_ecm_for_service_at(101, &ks_odd, &ks_even, 3, 13_999)
            .unwrap();
        assert_eq!(ecm_13999[3], 1);

        // 初回 EMM 送出から半周期 5000ms 経過した t=14000 で初めて kw2 へ昇格する
        let ecm_14000 = sender
            .generate_ecm_for_service_at(101, &ks_odd, &ks_even, 4, 14_000)
            .unwrap();
        assert_eq!(ecm_14000[3], 2);
    }

    #[test]
    fn stable_ciphertext_cache_and_ecm_version_bump() {
        let cas_id = [0x81; 6];
        let km = sample_master_key();
        let mut sender = VcasState::new(0x0005, cas_id, 1, km);
        sender.register_service(101, 1, true);
        sender.set_work_key_period_ms(10_000);

        let ks_odd1 = sample_work_key(0x11);
        let ks_even1 = sample_work_key(0x22);
        let ks_odd2 = sample_work_key(0x33);

        // 同一の Kw なら EMM 再送はバイト単位で同一
        let (_, emm_a) = sender.generate_emm_for_service_at(101, 0).unwrap();
        let (_, emm_b) = sender.generate_emm_for_service_at(101, 1000).unwrap();
        assert_eq!(emm_a, emm_b);

        // 同一の Ks と Kw なら ECM 再送はバージョンと暗号文が同一
        let (ver1, ecm1) = sender
            .generate_ecm_with_version_at(101, &ks_odd1, &ks_even1, 1, 0)
            .unwrap();
        let (ver2, ecm2) = sender
            .generate_ecm_with_version_at(101, &ks_odd1, &ks_even1, 2, 100)
            .unwrap();
        assert_eq!(ver1, 0);
        assert_eq!(ver2, 0);
        assert_eq!(ecm1, ecm2);

        // Ks が変化すると ecm_version が進み暗号文も更新される
        let (ver3, ecm3) = sender
            .generate_ecm_with_version_at(101, &ks_odd2, &ks_even1, 3, 200)
            .unwrap();
        assert_eq!(ver3, 1);
        assert_ne!(ecm3, ecm1);

        // Kw が切り替わると Ks が同一でも ecm_version が進む
        let _ = sender.generate_emm_for_service_at(101, 5000).unwrap();
        let (ver4, ecm4) = sender
            .generate_ecm_with_version_at(101, &ks_odd2, &ks_even1, 4, 10_000)
            .unwrap();
        assert_eq!(ver4, 2);
        assert_eq!(ecm4[3], 2);
    }

    #[test]
    fn rejects_ecm_replay_emm_rollback_and_accepts_variable_ecm_length() {
        let cas_id = [0x91; 6];
        let km = sample_master_key();
        let kw = sample_work_key(0x55);
        let ks_odd = sample_work_key(0x66);
        let ks_even = sample_work_key(0x77);

        let mut state = VcasState::new(0x0005, cas_id, 1, km.clone());
        state.register_service(101, 1, true);

        // EMM の世代巻き戻しは拒否し、同世代再送は許可する
        let emm_g5 = build_part3_emm_payload(cas_id, 1, &km, 1, 5, 5, &kw);
        let emm_g4 = build_part3_emm_payload(cas_id, 1, &km, 1, 4, 4, &kw);
        assert!(state.process_emm(&emm_g5).is_ok());
        assert!(state.process_emm(&emm_g5).is_ok());
        assert_eq!(state.process_emm(&emm_g4), Err(CasError::RollbackDetected));

        // ECM の連番巻き戻しは拒否し、同連番再送は許可する
        let ecm_s10 = build_part3_ecm_payload(1, 1, &kw, &ks_odd, &ks_even, 10, 101);
        let ecm_s9 = build_part3_ecm_payload(1, 1, &kw, &ks_odd, &ks_even, 9, 101);
        assert!(state.process_ecm(101, &ecm_s10).is_ok());
        assert!(state.process_ecm(101, &ecm_s10).is_ok());
        assert_eq!(
            state.process_ecm(101, &ecm_s9),
            Err(CasError::ReplayDetected)
        );

        // 64B 平文を持つ可変長 ECM ペイロードを受理する
        let ext_pt_len = 64usize;
        let ext_assoc_len = 3 + CBC_IV_LEN + ext_pt_len + HMAC_TAG_LEN;
        let fixed = [ext_assoc_len as u8, PROTOCOL_NUMBER_B61_EMU, 1, 1];
        let iv = [0x12u8; CBC_IV_LEN];
        let mut pt = vec![0u8; ext_pt_len];
        pt[0..16].copy_from_slice(ks_odd.as_bytes());
        pt[16..32].copy_from_slice(ks_even.as_bytes());
        pt[32..40].copy_from_slice(&11u64.to_be_bytes());
        pt[40..42].copy_from_slice(&101u16.to_be_bytes());
        let enc = Aes128CbcEnc::new_from_slices(kw.as_bytes(), &iv).unwrap();
        let ct = enc
            .encrypt_padded_mut::<NoPadding>(&mut pt, ext_pt_len)
            .unwrap()
            .to_vec();
        let tag = compute_hmac_tag(&kw, &[&fixed, &iv, &ct]);
        let mut var_ecm = Vec::new();
        var_ecm.extend_from_slice(&fixed);
        var_ecm.extend_from_slice(&iv);
        var_ecm.extend_from_slice(&ct);
        var_ecm.extend_from_slice(&tag);
        assert_eq!(
            state.process_ecm(101, &var_ecm).unwrap(),
            (ks_odd.clone(), ks_even.clone())
        );

        // HMAC 範囲に fixed[0] が含まれるため改ざん時は AuthFailed または長不一致になる
        let mut fixed0_tamper = ecm_s10.clone();
        fixed0_tamper[0] ^= 0x01;
        assert_eq!(
            state.process_ecm(101, &fixed0_tamper),
            Err(CasError::InvalidAssociatedLength)
        );
    }
}
