use std::fmt;
use std::sync::{Arc, RwLock};
use std::time::Instant;

use crate::crypto::SecretKey128;

/// スクランブル鍵の偶奇パリティ
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyParity {
    /// 偶数パリティ鍵
    Even,
    /// 奇数パリティ鍵
    Odd,
}

impl KeyParity {
    /// 偶奇パリティを反転する
    pub fn flip(self) -> Self {
        match self {
            Self::Even => Self::Odd,
            Self::Odd => Self::Even,
        }
    }
}

/// 鍵の取得元種別
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySource {
    /// 外部 vCAS RPC 経由で取得した鍵
    VcasRpc,
    /// ローカルの鍵生成器で作成した鍵
    LocalGenerator,
}

/// 観測メタデータ付きのスクランブル鍵情報
#[derive(Clone)]
pub struct KeyMaterial {
    /// 128 ビットスクランブル鍵本体
    pub key: SecretKey128,
    /// 鍵の取得元種別
    pub source: KeySource,
    /// 鍵を観測した経過ミリ秒時刻
    pub observed_at_ms: u64,
}

impl fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyMaterial")
            .field("key", &"<redacted>")
            .field("source", &self.source)
            .field("observed_at_ms", &self.observed_at_ms)
            .finish()
    }
}

/// 鍵スロットの状態を未設定と準備完了で区別する
#[derive(Clone, Debug)]
pub enum KeySlotState {
    /// 鍵が未設定の状態
    Unset,
    /// 有効な鍵マテリアルが設定済みの状態
    Ready(KeyMaterial),
}

// 偶奇ペア鍵の内部スロット
#[derive(Debug)]
struct KeyPairSlots {
    odd: KeySlotState,
    even: KeySlotState,
}

/// スレッド間で共有する偶奇スクランブル鍵ストア
#[derive(Clone)]
pub struct SharedKeyStore {
    inner: Arc<RwLock<KeyPairSlots>>,
}

impl fmt::Debug for SharedKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        f.debug_struct("SharedKeyStore")
            .field("odd", &guard.odd)
            .field("even", &guard.even)
            .finish()
    }
}

impl Default for SharedKeyStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SharedKeyStore {
    /// 両パリティ未設定の共有鍵ストアを作成する
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(KeyPairSlots {
                odd: KeySlotState::Unset,
                even: KeySlotState::Unset,
            })),
        }
    }

    /// OddとEvenのスクランブル鍵ペアを一括更新する
    pub fn set_pair(
        &self,
        odd: SecretKey128,
        even: SecretKey128,
        source: KeySource,
        observed_at_ms: u64,
    ) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.odd = KeySlotState::Ready(KeyMaterial {
            key: odd,
            source,
            observed_at_ms,
        });
        guard.even = KeySlotState::Ready(KeyMaterial {
            key: even,
            source,
            observed_at_ms,
        });
    }

    /// 指定パリティの現在の鍵スロット状態を取得する
    pub fn get(&self, parity: KeyParity) -> KeySlotState {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        match parity {
            KeyParity::Odd => guard.odd.clone(),
            KeyParity::Even => guard.even.clone(),
        }
    }

    /// 両パリティの鍵を未設定状態へ消去する
    pub fn clear(&self) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.odd = KeySlotState::Unset;
        guard.even = KeySlotState::Unset;
    }
}

/// ストリーム進行時刻の計測モード
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockMode {
    /// MMTP 短縮 NTP タイムスタンプに基づくメディア時刻
    Media,
    /// システムの単調実時間に基づくウォールクロック
    Wall,
}

/// メディア時刻または実時間から単調増加ミリ秒を算出するクロック
#[derive(Debug)]
pub struct StreamClock {
    mode: ClockMode,
    started_at: Instant,
    last_ntp_short: Option<u32>,
    accumulated_ntp_ticks: u128,
}

impl StreamClock {
    /// 指定モードでストリームクロックを初期化する
    pub fn new(mode: ClockMode) -> Self {
        Self {
            mode,
            started_at: Instant::now(),
            last_ntp_short: None,
            accumulated_ntp_ticks: 0,
        }
    }

    /// NTP短縮タイムスタンプまたは実時間から現在の経過ミリ秒を返す
    pub fn advance(&mut self, mmtp_timestamp_ntp_short: Option<u32>) -> u64 {
        match self.mode {
            ClockMode::Wall => self.started_at.elapsed().as_millis() as u64,
            ClockMode::Media => {
                if let Some(ts) = mmtp_timestamp_ntp_short {
                    if let Some(prev) = self.last_ntp_short {
                        let diff = ts.wrapping_sub(prev) as i32;
                        if diff > 0 {
                            self.accumulated_ntp_ticks += diff as u128;
                            self.last_ntp_short = Some(ts);
                        }
                    } else {
                        self.last_ntp_short = Some(ts);
                    }
                }
                ((self.accumulated_ntp_ticks * 1000) >> 16) as u64
            }
        }
    }
}

/// ローテーション判定のイベント通知フラグ
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RotationEvents {
    /// 次期 Ks のプリロードが発生したかを示すフラグ
    pub ks_preloaded: bool,
    /// アクティブ Ks パリティの切替が発生したかを示すフラグ
    pub ks_switched: bool,
    /// 次期 Kw のプリロードが発生したかを示すフラグ
    pub kw_preloaded: bool,
    /// アクティブ Kw の切替が発生したかを示すフラグ
    pub kw_switched: bool,
}

// 1から255の範囲でワーク鍵IDを指定回数循環加算する
fn advance_work_key_id(current: u8, steps: u64) -> u8 {
    let zero_based = u64::from(current.saturating_sub(1));
    (((zero_based + (steps % 255)) % 255) + 1) as u8
}

/// KsおよびKwの半周期プリロードと切替を管理する鍵ローテータ
pub struct KeyRotator {
    ks_period_ms: u64,
    ks_half_ms: u64,
    ks_next_switch_ms: u64,
    ks_preloaded_for_next: bool,
    active_parity: KeyParity,
    ks_even: SecretKey128,
    ks_odd: SecretKey128,
    kw_period_ms: u64,
    kw_half_ms: u64,
    kw_next_switch_ms: u64,
    active_kw_id: u8,
    active_kw_gen: u32,
    active_kw: SecretKey128,
    next_kw: Option<(u8, u32, SecretKey128)>,
    next_emm_first_emitted_ms: Option<u64>,
    kw_gen_seq: u32,
    emm_version: u8,
    ecm_version: u8,
}

impl fmt::Debug for KeyRotator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyRotator")
            .field("ks_period_ms", &self.ks_period_ms)
            .field("ks_next_switch_ms", &self.ks_next_switch_ms)
            .field("ks_preloaded_for_next", &self.ks_preloaded_for_next)
            .field("active_parity", &self.active_parity)
            .field("ks_even", &self.ks_even)
            .field("ks_odd", &self.ks_odd)
            .field("kw_period_ms", &self.kw_period_ms)
            .field("kw_next_switch_ms", &self.kw_next_switch_ms)
            .field("active_kw_id", &self.active_kw_id)
            .field("active_kw_gen", &self.active_kw_gen)
            .field("active_kw", &self.active_kw)
            .field(
                "next_kw_id",
                &self.next_kw.as_ref().map(|(id, gen, _)| (*id, *gen)),
            )
            .field("emm_version", &self.emm_version)
            .field("ecm_version", &self.ecm_version)
            .finish()
    }
}

impl KeyRotator {
    /// 初期Ksペアと初期KwをCSPRNGで生成しローテータを構築する
    pub fn new(ks_period_ms: u64, kw_period_ms: u64) -> Self {
        let safe_ks_period = ks_period_ms.max(1);
        let ks_half_ms = safe_ks_period / 2;
        let kw_half_ms = kw_period_ms / 2;
        Self {
            ks_period_ms: safe_ks_period,
            ks_half_ms,
            ks_next_switch_ms: safe_ks_period,
            ks_preloaded_for_next: false,
            active_parity: KeyParity::Even,
            ks_even: SecretKey128::random_csprng(),
            ks_odd: SecretKey128::random_csprng(),
            kw_period_ms,
            kw_half_ms,
            kw_next_switch_ms: kw_period_ms,
            active_kw_id: 1,
            active_kw_gen: 1,
            active_kw: SecretKey128::random_csprng(),
            next_kw: None,
            next_emm_first_emitted_ms: None,
            kw_gen_seq: 1,
            emm_version: 0,
            ecm_version: 0,
        }
    }

    // 次の単調増加ワーク鍵世代番号を払い出す
    fn next_kw_generation(&mut self) -> u32 {
        self.kw_gen_seq = self.kw_gen_seq.saturating_add(1);
        self.kw_gen_seq
    }

    // 非アクティブ側パリティの新規KsをCSPRNGで生成する
    fn regenerate_inactive_ks(&mut self) {
        match self.active_parity {
            KeyParity::Even => self.ks_odd = SecretKey128::random_csprng(),
            KeyParity::Odd => self.ks_even = SecretKey128::random_csprng(),
        }
    }

    /// 現在時刻に基づきKsとKwのプリロードおよび切替を実行する
    pub fn tick(&mut self, now_ms: u64) -> RotationEvents {
        self.tick_inner(now_ms, false)
    }

    /// 初回EMM送出後の半周期猶予を守りながらKsとKwの切替を実行する
    pub fn tick_with_emm_grace(&mut self, now_ms: u64) -> RotationEvents {
        self.tick_inner(now_ms, true)
    }

    /// プリロード済み次期KwのEMM初回送出時刻を記録する
    pub fn mark_next_emm_emitted(&mut self, elapsed_ms: u64) {
        if self.next_kw.is_some() && self.next_emm_first_emitted_ms.is_none() {
            self.next_emm_first_emitted_ms = Some(elapsed_ms);
        }
    }

    // 猶予強制フラグに応じてKsとKwのローテーションを進める
    fn tick_inner(&mut self, now_ms: u64, enforce_emm_grace: bool) -> RotationEvents {
        let mut events = RotationEvents {
            ks_preloaded: false,
            ks_switched: false,
            kw_preloaded: false,
            kw_switched: false,
        };

        if now_ms >= self.ks_next_switch_ms {
            let extra_periods = (now_ms - self.ks_next_switch_ms) / self.ks_period_ms;
            let total_switches = extra_periods + 1;
            if total_switches == 1 {
                if !self.ks_preloaded_for_next {
                    self.regenerate_inactive_ks();
                    events.ks_preloaded = true;
                }
                self.active_parity = self.active_parity.flip();
            } else {
                self.ks_even = SecretKey128::random_csprng();
                self.ks_odd = SecretKey128::random_csprng();
                if total_switches % 2 == 1 {
                    self.active_parity = self.active_parity.flip();
                }
                events.ks_preloaded = true;
            }
            events.ks_switched = true;
            self.ks_preloaded_for_next = false;
            self.ks_next_switch_ms = self
                .ks_next_switch_ms
                .saturating_add(total_switches.saturating_mul(self.ks_period_ms));
        }

        let ks_preload_at = self.ks_next_switch_ms.saturating_sub(self.ks_half_ms);
        if !self.ks_preloaded_for_next && now_ms >= ks_preload_at {
            self.regenerate_inactive_ks();
            self.ks_preloaded_for_next = true;
            events.ks_preloaded = true;
        }

        if self.kw_period_ms > 0 {
            if now_ms >= self.kw_next_switch_ms {
                if enforce_emm_grace {
                    let grace_ms = self.kw_half_ms.max(1);
                    if let Some((next_id, next_gen, next_key)) = self.next_kw.as_ref() {
                        let grace_ok = self
                            .next_emm_first_emitted_ms
                            .is_some_and(|emitted| now_ms.saturating_sub(emitted) >= grace_ms);
                        if grace_ok {
                            self.active_kw_id = *next_id;
                            self.active_kw_gen = *next_gen;
                            self.active_kw = next_key.clone();
                            self.next_kw = None;
                            self.next_emm_first_emitted_ms = None;
                            events.kw_switched = true;
                            if let Some(extra_periods) =
                                (now_ms - self.kw_next_switch_ms).checked_div(self.kw_period_ms)
                            {
                                let total_switches = extra_periods + 1;
                                self.kw_next_switch_ms = self.kw_next_switch_ms.saturating_add(
                                    total_switches.saturating_mul(self.kw_period_ms),
                                );
                            }
                        }
                    } else {
                        let next_id = advance_work_key_id(self.active_kw_id, 1);
                        let next_gen = self.next_kw_generation();
                        self.next_kw = Some((next_id, next_gen, SecretKey128::random_csprng()));
                        self.next_emm_first_emitted_ms = None;
                        self.bump_emm_version();
                        self.kw_next_switch_ms = now_ms.saturating_add(grace_ms);
                        events.kw_preloaded = true;
                    }
                } else if let Some(extra_periods) =
                    (now_ms - self.kw_next_switch_ms).checked_div(self.kw_period_ms)
                {
                    let total_switches = extra_periods + 1;
                    if total_switches == 1 {
                        if let Some((next_id, next_gen, next_key)) = self.next_kw.take() {
                            self.active_kw_id = next_id;
                            self.active_kw_gen = next_gen;
                            self.active_kw = next_key;
                        } else {
                            self.active_kw_id = advance_work_key_id(self.active_kw_id, 1);
                            self.active_kw_gen = self.next_kw_generation();
                            self.active_kw = SecretKey128::random_csprng();
                            self.bump_emm_version();
                            events.kw_preloaded = true;
                        }
                    } else {
                        self.next_kw = None;
                        self.active_kw_id = advance_work_key_id(self.active_kw_id, total_switches);
                        self.active_kw_gen = self.next_kw_generation();
                        self.active_kw = SecretKey128::random_csprng();
                        self.bump_emm_version();
                        events.kw_preloaded = true;
                    }
                    self.next_emm_first_emitted_ms = None;
                    events.kw_switched = true;
                    self.kw_next_switch_ms = self
                        .kw_next_switch_ms
                        .saturating_add(total_switches.saturating_mul(self.kw_period_ms));
                }
            }

            let kw_preload_at = self.kw_next_switch_ms.saturating_sub(self.kw_half_ms);
            if self.next_kw.is_none() && now_ms >= kw_preload_at {
                let next_id = advance_work_key_id(self.active_kw_id, 1);
                let next_gen = self.next_kw_generation();
                self.next_kw = Some((next_id, next_gen, SecretKey128::random_csprng()));
                self.next_emm_first_emitted_ms = None;
                self.bump_emm_version();
                events.kw_preloaded = true;
            }
        }

        if events.ks_preloaded || events.kw_switched {
            self.bump_ecm_version();
        }

        events
    }

    /// EMM バージョン番号を 0 から 31 の範囲で更新して返す
    pub fn bump_emm_version(&mut self) -> u8 {
        self.emm_version = (self.emm_version + 1) & 0x1F;
        self.emm_version
    }

    /// ECM バージョン番号を 0 から 31 の範囲で更新して返す
    pub fn bump_ecm_version(&mut self) -> u8 {
        self.ecm_version = (self.ecm_version + 1) & 0x1F;
        self.ecm_version
    }

    /// 現在の EMM バージョン番号を返す
    pub fn emm_version(&self) -> u8 {
        self.emm_version
    }

    /// 現在の ECM バージョン番号を返す
    pub fn ecm_version(&self) -> u8 {
        self.ecm_version
    }

    /// 現在アクティブなパリティを返す
    pub fn active_parity(&self) -> KeyParity {
        self.active_parity
    }

    /// 現在アクティブなKsへの参照を返す
    pub fn active_ks(&self) -> &SecretKey128 {
        match self.active_parity {
            KeyParity::Even => &self.ks_even,
            KeyParity::Odd => &self.ks_odd,
        }
    }

    /// Odd側Ksへの参照を返す
    pub fn ks_odd(&self) -> &SecretKey128 {
        &self.ks_odd
    }

    /// Even側Ksへの参照を返す
    pub fn ks_even(&self) -> &SecretKey128 {
        &self.ks_even
    }

    /// 現在アクティブなKwのIDと鍵参照を返す
    pub fn active_work_key(&self) -> (u8, &SecretKey128) {
        (self.active_kw_id, &self.active_kw)
    }

    /// 現在アクティブなKwの世代番号を返す
    pub fn active_work_key_generation(&self) -> u32 {
        self.active_kw_gen
    }

    /// プリロード済みの次期KwがあればIDと鍵参照を返す
    pub fn next_work_key(&self) -> Option<(u8, &SecretKey128)> {
        self.next_kw.as_ref().map(|(id, _, key)| (*id, key))
    }

    /// プリロード済みの次期Kwがあれば世代番号を返す
    pub fn next_work_key_generation(&self) -> Option<u32> {
        self.next_kw.as_ref().map(|(_, gen, _)| *gen)
    }

    /// 現在有効なすべてのKw一覧を返す
    pub fn all_valid_work_keys(&self) -> Vec<(u8, SecretKey128)> {
        let mut list = Vec::with_capacity(2);
        list.push((self.active_kw_id, self.active_kw.clone()));
        if let Some((id, _, key)) = &self.next_kw {
            list.push((*id, key.clone()));
        }
        list
    }

    /// 現在有効なすべてのKwを世代番号付きで返す
    pub fn all_valid_work_keys_with_gen(&self) -> Vec<(u8, u32, SecretKey128)> {
        let mut list = Vec::with_capacity(2);
        list.push((
            self.active_kw_id,
            self.active_kw_gen,
            self.active_kw.clone(),
        ));
        if let Some((id, gen, key)) = &self.next_kw {
            list.push((*id, *gen, key.clone()));
        }
        list
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_key_store_lifecycle_and_redaction() {
        let store = SharedKeyStore::new();
        assert!(matches!(store.get(KeyParity::Even), KeySlotState::Unset));
        assert!(matches!(store.get(KeyParity::Odd), KeySlotState::Unset));

        let odd = SecretKey128::from_hex("11111111111111111111111111111111").unwrap();
        let even = SecretKey128::from_hex("22222222222222222222222222222222").unwrap();
        store.set_pair(odd.clone(), even.clone(), KeySource::VcasRpc, 1234);

        match store.get(KeyParity::Odd) {
            KeySlotState::Ready(mat) => {
                assert_eq!(mat.key, odd);
                assert_eq!(mat.source, KeySource::VcasRpc);
                assert_eq!(mat.observed_at_ms, 1234);
                let dbg = format!("{:?}", mat);
                assert!(dbg.contains("<redacted>"));
                assert!(!dbg.contains("1111"));
            }
            KeySlotState::Unset => panic!("Odd鍵が準備完了であるべき"),
        }

        match store.get(KeyParity::Even) {
            KeySlotState::Ready(mat) => assert_eq!(mat.key, even),
            KeySlotState::Unset => panic!("Even鍵が準備完了であるべき"),
        }

        store.clear();
        assert!(matches!(store.get(KeyParity::Even), KeySlotState::Unset));
        assert!(matches!(store.get(KeyParity::Odd), KeySlotState::Unset));
    }

    #[test]
    fn stream_clock_media_wraparound_and_retrograde() {
        let mut clock = StreamClock::new(ClockMode::Media);
        assert_eq!(clock.advance(None), 0);

        // 開始点 65535.0秒
        let start = 0xFFFF_0000u32;
        assert_eq!(clock.advance(Some(start)), 0);

        // ラップアラウンドして +2.0秒 経過
        let wrapped = 0x0001_0000u32;
        assert_eq!(clock.advance(Some(wrapped)), 2000);

        // 逆行タイムスタンプは無視される
        assert_eq!(clock.advance(Some(0xFFFF_8000u32)), 2000);

        // +0.5秒 経過
        assert_eq!(clock.advance(Some(0x0001_8000u32)), 2500);

        // 同一タイムスタンプとNoneでは進まない
        assert_eq!(clock.advance(Some(0x0001_8000u32)), 2500);
        assert_eq!(clock.advance(None), 2500);

        // 微小ステップ積算で丸め落ちしないことを確認する
        let mut fine = StreamClock::new(ClockMode::Media);
        let mut ts = 0u32;
        fine.advance(Some(ts));
        for _ in 0..1024 {
            ts = ts.wrapping_add(64);
            fine.advance(Some(ts));
        }
        assert_eq!(fine.advance(None), 1000);
    }

    #[test]
    fn stream_clock_wall_is_monotonic() {
        let mut clock = StreamClock::new(ClockMode::Wall);
        let t1 = clock.advance(None);
        let t2 = clock.advance(Some(0x1234_5678));
        assert!(t2 >= t1);
    }

    #[test]
    fn key_rotator_half_period_preload_and_switch_boundaries() {
        let mut rot = KeyRotator::new(5000, 10_000);
        assert_eq!(rot.active_parity(), KeyParity::Even);
        assert_eq!(rot.active_work_key().0, 1);
        assert!(rot.next_work_key().is_none());
        assert_eq!(rot.all_valid_work_keys().len(), 1);

        let initial_even = rot.ks_even().clone();
        let initial_odd = rot.ks_odd().clone();
        let initial_kw = rot.active_work_key().1.clone();

        // 半周期直前はイベントなし
        assert_eq!(
            rot.tick(2499),
            RotationEvents {
                ks_preloaded: false,
                ks_switched: false,
                kw_preloaded: false,
                kw_switched: false,
            }
        );

        // Ks半周期で非アクティブOdd側がプリロードされる
        assert_eq!(
            rot.tick(2500),
            RotationEvents {
                ks_preloaded: true,
                ks_switched: false,
                kw_preloaded: false,
                kw_switched: false,
            }
        );
        assert_eq!(rot.active_parity(), KeyParity::Even);
        assert_eq!(*rot.ks_even(), initial_even);
        let preloaded_odd = rot.ks_odd().clone();
        assert_ne!(preloaded_odd, initial_odd);

        // 切替直前は重複プリロードしない
        assert_eq!(
            rot.tick(4999),
            RotationEvents {
                ks_preloaded: false,
                ks_switched: false,
                kw_preloaded: false,
                kw_switched: false,
            }
        );

        // t=5000でKs切替とKw半周期プリロードが同時に起きる
        assert_eq!(
            rot.tick(5000),
            RotationEvents {
                ks_preloaded: false,
                ks_switched: true,
                kw_preloaded: true,
                kw_switched: false,
            }
        );
        assert_eq!(rot.active_parity(), KeyParity::Odd);
        assert_eq!(*rot.active_ks(), preloaded_odd);
        assert_eq!(rot.active_work_key().0, 1);
        assert_eq!(*rot.active_work_key().1, initial_kw);
        let (next_id, next_kw) = rot.next_work_key().unwrap();
        assert_eq!(next_id, 2);
        let preloaded_kw2 = next_kw.clone();
        assert_eq!(rot.all_valid_work_keys().len(), 2);

        // t=7500で非アクティブEven側がプリロードされる
        assert_eq!(
            rot.tick(7500),
            RotationEvents {
                ks_preloaded: true,
                ks_switched: false,
                kw_preloaded: false,
                kw_switched: false,
            }
        );
        let preloaded_even = rot.ks_even().clone();
        assert_ne!(preloaded_even, initial_even);

        // t=10000でKsとKwが両方切り替わる
        assert_eq!(
            rot.tick(10_000),
            RotationEvents {
                ks_preloaded: false,
                ks_switched: true,
                kw_preloaded: false,
                kw_switched: true,
            }
        );
        assert_eq!(rot.active_parity(), KeyParity::Even);
        assert_eq!(*rot.active_ks(), preloaded_even);
        assert_eq!(rot.active_work_key().0, 2);
        assert_eq!(*rot.active_work_key().1, preloaded_kw2);
        assert!(rot.next_work_key().is_none());
        assert_eq!(rot.all_valid_work_keys().len(), 1);
    }

    #[test]
    fn key_rotator_fixed_kw_and_work_key_id_wraparound() {
        let mut fixed = KeyRotator::new(1000, 0);
        let ev = fixed.tick(50_000);
        assert!(ev.ks_switched);
        assert!(!ev.kw_preloaded);
        assert!(!ev.kw_switched);
        assert_eq!(fixed.active_work_key().0, 1);
        assert!(fixed.next_work_key().is_none());

        let mut wrap = KeyRotator::new(1000, 1000);
        // 254回切替でID 255に到達する
        let _ = wrap.tick(254_000);
        assert_eq!(wrap.active_work_key().0, 255);
        // 次期プリロードはID 1へ循環する
        let pre = wrap.tick(254_500);
        assert!(pre.kw_preloaded);
        assert_eq!(wrap.next_work_key().unwrap().0, 1);
        let sw = wrap.tick(255_000);
        assert!(sw.kw_switched);
        assert_eq!(wrap.active_work_key().0, 1);
    }

    #[test]
    fn key_rotator_debug_redacts_keys() {
        let rot = KeyRotator::new(5000, 60_000);
        let dbg = format!("{:?}", rot);
        assert!(dbg.contains("SecretKey128(<redacted>)"));
    }

    #[test]
    fn key_rotator_emm_grace_and_version_bumps() {
        let mut rot = KeyRotator::new(5000, 10_000);
        assert_eq!(rot.active_work_key_generation(), 1);
        assert_eq!(rot.ecm_version(), 0);
        assert_eq!(rot.emm_version(), 0);

        // t=2500 で Ks 非アクティブ側プリロードにより ECM 版数が進む
        let ev1 = rot.tick_with_emm_grace(2500);
        assert!(ev1.ks_preloaded);
        assert_eq!(rot.ecm_version(), 1);

        // t=5000 で Kw2 プリロードにより EMM 版数が進み、まだ未送出
        let ev2 = rot.tick_with_emm_grace(5000);
        assert!(ev2.kw_preloaded);
        assert_eq!(rot.emm_version(), 1);
        assert_eq!(rot.next_work_key_generation(), Some(2));

        // t=9000 で初回 EMM 送出を記録すると猶予は t=14000 まで延長される
        rot.mark_next_emm_emitted(9000);
        let ev3 = rot.tick_with_emm_grace(10_000);
        assert!(!ev3.kw_switched);
        assert_eq!(rot.active_work_key().0, 1);

        let ev4 = rot.tick_with_emm_grace(13_999);
        assert!(!ev4.kw_switched);
        assert_eq!(rot.active_work_key().0, 1);

        let ev5 = rot.tick_with_emm_grace(14_000);
        assert!(ev5.kw_switched);
        assert_eq!(rot.active_work_key().0, 2);
        assert_eq!(rot.active_work_key_generation(), 2);
    }
}
