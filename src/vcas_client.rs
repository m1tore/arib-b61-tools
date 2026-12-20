use std::error::Error;
use std::fmt;
use std::io::{self, ErrorKind};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use zeroize::Zeroize;

use crate::crypto::SecretKey128;
use crate::vcas_proto::{
    decode_ecm_res_payload, decode_gen_ecm_res_payload, decode_gen_emm_res_payload,
    decode_init_res_payload, encode_ecm_req_payload, encode_gen_ecm_req_payload,
    encode_gen_emm_req_payload, read_frame, write_frame, VcasCmd, VcasFrame, VcasProtoError,
    VcasStatus, VCAS_MAX_PAYLOAD_LEN,
};

/// 再接続バックオフの初期待機時間
const INITIAL_BACKOFF: Duration = Duration::from_millis(100);

/// 再接続バックオフの最大待機時間
const MAX_BACKOFF: Duration = Duration::from_millis(5000);

/// vCAS TCP RPC クライアントエラー
#[derive(Debug)]
pub enum VcasClientError {
    /// 再接続バックオフ待機中につき送信を抑制した
    Backoff,
    /// TCP ソケットの接続または送受信エラー
    Io(io::Error),
    /// vCAS RPC フレームのエンコードまたはデコードエラー
    Proto(VcasProtoError),
    /// vCAS サーバが正常以外のステータスを返却した
    RemoteStatus(VcasStatus),
}

impl fmt::Display for VcasClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Backoff => write!(f, "vCAS サーバ再接続のバックオフ待機中です"),
            Self::Io(err) => write!(f, "vCAS TCP 通信エラーが発生しました: {err}"),
            Self::Proto(err) => write!(f, "vCAS RPC プロトコルエラーが発生しました: {err}"),
            Self::RemoteStatus(status) => {
                write!(f, "vCAS サーバがエラーステータスを返しました: {status:?}")
            }
        }
    }
}

impl Error for VcasClientError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Proto(err) => Some(err),
            Self::Backoff | Self::RemoteStatus(_) => None,
        }
    }
}

impl From<io::Error> for VcasClientError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<VcasProtoError> for VcasClientError {
    fn from(err: VcasProtoError) -> Self {
        match err {
            VcasProtoError::Io(io_err) => Self::Io(io_err),
            other => Self::Proto(other),
        }
    }
}

/// 外部 CAS サーバから取得した ECM 生成結果
#[derive(Clone, PartialEq, Eq)]
pub struct GenEcmResult {
    /// ECM セクションのバージョン番号
    pub ecm_version: u8,
    /// 奇数パリティ Ks が現在アクティブかどうか
    pub is_odd_active: bool,
    /// 偶数パリティスクランブル鍵
    pub ks_even: SecretKey128,
    /// 奇数パリティスクランブル鍵
    pub ks_odd: SecretKey128,
    /// 生成された ECM ペイロード本体
    pub ecm_bytes: Vec<u8>,
}

impl fmt::Debug for GenEcmResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GenEcmResult")
            .field("ecm_version", &self.ecm_version)
            .field("is_odd_active", &self.is_odd_active)
            .field("ks_even", &self.ks_even)
            .field("ks_odd", &self.ks_odd)
            .field("ecm_len", &self.ecm_bytes.len())
            .finish()
    }
}

/// vCAS TCP RPC クライアント
#[derive(Debug)]
pub struct VcasClient {
    addr: String,
    timeout: Duration,
    stream: Option<TcpStream>,
    cached_cas_info: Option<(u16, [u8; 6])>,
    backoff_delay: Duration,
    next_retry_at: Option<Instant>,
}

impl VcasClient {
    /// 指定された接続先アドレスとタイムアウトでクライアントを生成する
    pub fn new(addr: String, timeout: Duration) -> Self {
        Self {
            addr,
            timeout,
            stream: None,
            cached_cas_info: None,
            backoff_delay: INITIAL_BACKOFF,
            next_retry_at: None,
        }
    }

    /// 接続先アドレス文字列を返す
    pub fn addr(&self) -> &str {
        &self.addr
    }

    /// キャッシュ済みの CA システム ID と CAS モジュール ID を返す
    pub fn cached_cas_info(&self) -> Option<(u16, [u8; 6])> {
        self.cached_cas_info
    }

    /// 再接続バックオフ状態を初期値へリセットする
    pub fn reset_backoff(&mut self) {
        self.backoff_delay = INITIAL_BACKOFF;
        self.next_retry_at = None;
    }

    /// サーバへ接続し INIT 応答から CAS 情報を取得してキャッシュする
    pub fn ensure_connected_and_init(&mut self) -> Result<(u16, [u8; 6]), VcasClientError> {
        self.ensure_connected_and_init_inner(true)
    }

    /// 接続と INIT を実行し必要時のみバックオフ状態を初期化する
    fn ensure_connected_and_init_inner(
        &mut self,
        reset_backoff_on_ok: bool,
    ) -> Result<(u16, [u8; 6]), VcasClientError> {
        if self.stream.is_some() {
            if let Some(info) = self.cached_cas_info {
                return Ok(info);
            }
        }

        if let Some(retry_at) = self.next_retry_at {
            if Instant::now() < retry_at {
                return Err(VcasClientError::Backoff);
            }
        }

        let info = self.connect_and_init_once()?;
        if reset_backoff_on_ok {
            self.reset_backoff();
        }
        Ok(info)
    }

    /// サービスIDと ECM ペイロードを送信してスクランブル鍵ペアを取得する
    pub fn request_ecm(
        &mut self,
        service_id: u16,
        ecm_payload: &[u8],
    ) -> Result<(SecretKey128, SecretKey128), VcasClientError> {
        let request = VcasFrame {
            cmd: VcasCmd::EcmReq,
            status: VcasStatus::Ok,
            payload: encode_ecm_req_payload(service_id, ecm_payload)?,
        };
        let mut response = self.send_with_single_reconnect(&request, VcasCmd::EcmRes)?;
        if response.status != VcasStatus::Ok {
            response.payload.zeroize();
            return Err(VcasClientError::RemoteStatus(response.status));
        }

        let decoded = decode_ecm_res_payload(&response.payload);
        response.payload.zeroize();
        let (mut raw_odd, mut raw_even) = decoded?;

        let ks_odd = SecretKey128::new(raw_odd);
        let ks_even = SecretKey128::new(raw_even);
        raw_odd.zeroize();
        raw_even.zeroize();

        Ok((ks_odd, ks_even))
    }

    /// EMM ペイロードを送信して処理ステータスを返す
    pub fn request_emm(&mut self, emm_payload: &[u8]) -> Result<VcasStatus, VcasClientError> {
        let request = VcasFrame {
            cmd: VcasCmd::EmmReq,
            status: VcasStatus::Ok,
            payload: emm_payload.to_vec(),
        };
        let response = self.send_with_single_reconnect(&request, VcasCmd::EmmRes)?;

        match response.status {
            VcasStatus::Ok | VcasStatus::IgnoredNotAddressed => Ok(response.status),
            other => Err(VcasClientError::RemoteStatus(other)),
        }
    }

    /// サービスIDと経過ミリ秒を渡して外部 CAS サーバに ECM 生成を依頼する
    pub fn request_gen_ecm(
        &mut self,
        service_id: u16,
        elapsed_ms: u64,
    ) -> Result<GenEcmResult, VcasClientError> {
        let request = VcasFrame {
            cmd: VcasCmd::GenEcmReq,
            status: VcasStatus::Ok,
            payload: encode_gen_ecm_req_payload(service_id, elapsed_ms),
        };
        let mut response = self.send_with_single_reconnect(&request, VcasCmd::GenEcmRes)?;
        if response.status != VcasStatus::Ok {
            response.payload.zeroize();
            return Err(VcasClientError::RemoteStatus(response.status));
        }
        let decoded = decode_gen_ecm_res_payload(&response.payload);
        response.payload.zeroize();
        let mut res = decoded?;
        let ks_even = SecretKey128::new(res.ks_even);
        let ks_odd = SecretKey128::new(res.ks_odd);
        res.ks_even.zeroize();
        res.ks_odd.zeroize();
        Ok(GenEcmResult {
            ecm_version: res.ecm_version,
            is_odd_active: res.is_odd_active,
            ks_even,
            ks_odd,
            ecm_bytes: res.ecm_bytes,
        })
    }

    /// 経過ミリ秒を指定して外部 CAS サーバに EMM セクション群の生成を依頼する
    pub fn request_gen_emm(&mut self, elapsed_ms: u64) -> Result<Vec<Vec<u8>>, VcasClientError> {
        let request = VcasFrame {
            cmd: VcasCmd::GenEmmReq,
            status: VcasStatus::Ok,
            payload: encode_gen_emm_req_payload(elapsed_ms),
        };
        let response = self.send_with_single_reconnect(&request, VcasCmd::GenEmmRes)?;
        if response.status != VcasStatus::Ok {
            return Err(VcasClientError::RemoteStatus(response.status));
        }
        let sections = decode_gen_emm_res_payload(&response.payload)?;
        Ok(sections)
    }

    /// 既存接続での切断検知時に 1 回だけ即再接続を試みてフレームを送受信する
    fn send_with_single_reconnect(
        &mut self,
        request: &VcasFrame,
        expected_cmd: VcasCmd,
    ) -> Result<VcasFrame, VcasClientError> {
        if request.payload.len() > VCAS_MAX_PAYLOAD_LEN {
            return Err(VcasClientError::Proto(VcasProtoError::PayloadTooLarge {
                len: request.payload.len(),
                max: VCAS_MAX_PAYLOAD_LEN,
            }));
        }

        let was_connected = self.stream.is_some();
        if !was_connected {
            self.ensure_connected_and_init_inner(false)?;
        }

        let response = match self.exchange_on_current_stream(request) {
            Ok(response) => response,
            Err(VcasClientError::Io(first_err)) => {
                self.stream = None;
                if !was_connected {
                    self.enter_backoff();
                    return Err(VcasClientError::Io(first_err));
                }

                self.connect_and_init_once()?;
                match self.exchange_on_current_stream(request) {
                    Ok(response) => response,
                    Err(VcasClientError::Io(second_err)) => {
                        self.drop_connection_and_backoff();
                        return Err(VcasClientError::Io(second_err));
                    }
                    Err(other) => {
                        self.drop_connection_and_backoff();
                        return Err(other);
                    }
                }
            }
            Err(other) => {
                self.drop_connection_and_backoff();
                return Err(other);
            }
        };

        if response.cmd != expected_cmd {
            let actual = response.cmd;
            let mut bad_payload = response.payload;
            bad_payload.zeroize();
            self.drop_connection_and_backoff();
            return Err(VcasClientError::Proto(VcasProtoError::UnexpectedCommand {
                expected: expected_cmd,
                actual,
            }));
        }

        self.reset_backoff();
        Ok(response)
    }

    /// 現在の TCP ストリーム上でフレーム送信と応答受信を 1 往復行う
    fn exchange_on_current_stream(
        &mut self,
        request: &VcasFrame,
    ) -> Result<VcasFrame, VcasClientError> {
        let stream = self.stream.as_mut().ok_or_else(|| {
            VcasClientError::Io(io::Error::new(
                ErrorKind::NotConnected,
                "vCAS サーバへ未接続です",
            ))
        })?;
        write_frame(stream, request)?;
        let response = read_frame(stream)?;
        Ok(response)
    }

    /// 新規 TCP 接続と INIT ハンドシェイクを 1 回試行する
    fn connect_and_init_once(&mut self) -> Result<(u16, [u8; 6]), VcasClientError> {
        let mut stream = match self.connect_tcp() {
            Ok(s) => s,
            Err(err) => {
                self.stream = None;
                self.enter_backoff();
                return Err(VcasClientError::Io(err));
            }
        };

        let init_req = VcasFrame {
            cmd: VcasCmd::InitReq,
            status: VcasStatus::Ok,
            payload: Vec::new(),
        };

        let init_result = (|| -> Result<(u16, [u8; 6]), VcasClientError> {
            write_frame(&mut stream, &init_req)?;
            let mut response = read_frame(&mut stream)?;
            if response.cmd != VcasCmd::InitRes {
                let actual = response.cmd;
                response.payload.zeroize();
                return Err(VcasClientError::Proto(VcasProtoError::UnexpectedCommand {
                    expected: VcasCmd::InitRes,
                    actual,
                }));
            }
            if response.status != VcasStatus::Ok {
                return Err(VcasClientError::RemoteStatus(response.status));
            }
            let info = decode_init_res_payload(&response.payload)?;
            Ok(info)
        })();

        match init_result {
            Ok(info) => {
                if let Some(expected_info) = self.cached_cas_info {
                    if info != expected_info {
                        self.cached_cas_info = None;
                        self.drop_connection_and_backoff();
                        return Err(VcasClientError::Io(io::Error::new(
                            ErrorKind::InvalidData,
                            "再接続先 vCAS サーバの CAS 識別情報が一致しません",
                        )));
                    }
                }
                self.stream = Some(stream);
                self.cached_cas_info = Some(info);
                Ok(info)
            }
            Err(err) => {
                self.stream = None;
                self.enter_backoff();
                Err(err)
            }
        }
    }

    /// タイムアウト付きで TCP 接続を確立しソケットオプションを設定する
    fn connect_tcp(&self) -> io::Result<TcpStream> {
        let addrs: Vec<_> = self.addr.to_socket_addrs()?.collect();
        if addrs.is_empty() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "接続先ソケットアドレスを解決できませんでした",
            ));
        }

        let effective_timeout = if self.timeout.is_zero() {
            Duration::from_millis(1)
        } else {
            self.timeout
        };

        let mut last_err = None;
        for sock_addr in addrs {
            match TcpStream::connect_timeout(&sock_addr, effective_timeout) {
                Ok(stream) => {
                    stream.set_nodelay(true)?;
                    stream.set_read_timeout(Some(effective_timeout))?;
                    stream.set_write_timeout(Some(effective_timeout))?;
                    return Ok(stream);
                }
                Err(err) => {
                    last_err = Some(err);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| {
            io::Error::new(
                ErrorKind::ConnectionRefused,
                "vCAS サーバへの TCP 接続に失敗しました",
            )
        }))
    }

    /// 接続を破棄して指数バックオフ状態へ移行する
    fn drop_connection_and_backoff(&mut self) {
        self.stream = None;
        self.enter_backoff();
    }

    /// 次回接続試行時刻を設定し指数バックオフ間隔を更新する
    fn enter_backoff(&mut self) {
        let delay = self.backoff_delay;
        self.next_retry_at = Some(Instant::now() + delay);
        self.backoff_delay = delay.saturating_mul(2).min(MAX_BACKOFF);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, RwLock};
    use std::thread;

    use crate::cas::{build_part3_ecm_payload, build_part3_emm_payload, VcasState};
    use crate::vcas_server::VcasServerHandle;

    fn make_emulator() -> (
        Arc<RwLock<VcasState>>,
        [u8; 6],
        u8,
        SecretKey128,
        SecretKey128,
    ) {
        let cas_id = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        let broadcaster_id = 0x20;
        let km = SecretKey128::from_hex("0123456789abcdef0123456789abcdef").unwrap();
        let kw = SecretKey128::from_hex("fedcba9876543210fedcba9876543210").unwrap();
        let mut raw_state = VcasState::new(0x0005, cas_id, broadcaster_id, km.clone());
        raw_state.register_service(999, broadcaster_id, true);
        let state = Arc::new(RwLock::new(raw_state));
        (state, cas_id, broadcaster_id, km, kw)
    }

    #[test]
    fn client_server_init_emm_ecm_roundtrip() {
        let (state, cas_id, broadcaster_id, km, kw) = make_emulator();
        let cancel = Arc::new(AtomicBool::new(false));
        let server = VcasServerHandle::spawn("127.0.0.1:0", state, cancel).unwrap();
        let addr = server.local_addr().to_string();

        let mut client = VcasClient::new(addr.clone(), Duration::from_secs(2));
        assert_eq!(client.addr(), addr);
        assert_eq!(client.cached_cas_info(), None);

        let info = client.ensure_connected_and_init().unwrap();
        assert_eq!(info, (0x0005, cas_id));
        assert_eq!(client.cached_cas_info(), Some((0x0005, cas_id)));

        let ks_odd = SecretKey128::new([0x31; 16]);
        let ks_even = SecretKey128::new([0x42; 16]);
        let ecm = build_part3_ecm_payload(broadcaster_id, 1, &kw, &ks_odd, &ks_even, 7, 999);
        assert!(matches!(
            client.request_ecm(999, &ecm),
            Err(VcasClientError::RemoteStatus(VcasStatus::UnknownWorkKey))
        ));

        let other_emm = build_part3_emm_payload([0xFF; 6], broadcaster_id, &km, 1, 1, 1, &kw);
        assert_eq!(
            client.request_emm(&other_emm).unwrap(),
            VcasStatus::IgnoredNotAddressed
        );

        let emm = build_part3_emm_payload(cas_id, broadcaster_id, &km, 1, 1, 1, &kw);
        assert_eq!(client.request_emm(&emm).unwrap(), VcasStatus::Ok);

        let (dec_odd, dec_even) = client.request_ecm(999, &ecm).unwrap();
        assert_eq!(dec_odd, ks_odd);
        assert_eq!(dec_even, ks_even);

        let mut tampered_emm = emm;
        tampered_emm[10] ^= 0x01;
        assert!(matches!(
            client.request_emm(&tampered_emm),
            Err(VcasClientError::RemoteStatus(VcasStatus::AuthFailed))
        ));

        server.stop_and_join();
    }

    #[test]
    fn multiple_clients_concurrent_requests() {
        let (state, cas_id, broadcaster_id, km, kw) = make_emulator();
        {
            let mut guard = state.write().unwrap();
            let emm = build_part3_emm_payload(cas_id, broadcaster_id, &km, 3, 1, 1, &kw);
            guard.process_emm(&emm).unwrap();
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let server = VcasServerHandle::spawn("127.0.0.1:0", state, cancel).unwrap();
        let addr = server.local_addr().to_string();

        let mut handles = Vec::new();
        for worker_id in 0u8..4 {
            let addr_clone = addr.clone();
            let kw_clone = kw.clone();
            handles.push(thread::spawn(move || {
                let mut client = VcasClient::new(addr_clone, Duration::from_secs(2));
                assert_eq!(
                    client.ensure_connected_and_init().unwrap(),
                    (0x0005, cas_id)
                );
                for seq in 0u64..4 {
                    let odd = SecretKey128::new([worker_id.wrapping_add(seq as u8); 16]);
                    let even = SecretKey128::new([worker_id.wrapping_add(0x40 + seq as u8); 16]);
                    // 並行クライアント間でリプレイ拒否が衝突しないよう同一連番を使う
                    let ecm = build_part3_ecm_payload(
                        broadcaster_id,
                        3,
                        &kw_clone,
                        &odd,
                        &even,
                        100,
                        999,
                    );
                    let (got_odd, got_even) = client.request_ecm(999, &ecm).unwrap();
                    assert_eq!(got_odd, odd);
                    assert_eq!(got_even, even);
                }
            }));
        }

        for h in handles {
            h.join().unwrap();
        }
        server.stop_and_join();
    }

    #[test]
    fn disconnect_backoff_and_reconnect_after_reset_backoff() {
        let (state1, cas_id, broadcaster_id, km, kw) = make_emulator();
        {
            let mut guard = state1.write().unwrap();
            let emm = build_part3_emm_payload(cas_id, broadcaster_id, &km, 1, 1, 1, &kw);
            guard.process_emm(&emm).unwrap();
        }
        let cancel1 = Arc::new(AtomicBool::new(false));
        let server1 = VcasServerHandle::spawn("127.0.0.1:0", state1, cancel1).unwrap();
        let bound_addr = server1.local_addr().to_string();

        let mut client = VcasClient::new(bound_addr.clone(), Duration::from_millis(500));
        assert_eq!(
            client.ensure_connected_and_init().unwrap(),
            (0x0005, cas_id)
        );

        let ks_odd = SecretKey128::new([0x55; 16]);
        let ks_even = SecretKey128::new([0x66; 16]);
        let ecm = build_part3_ecm_payload(broadcaster_id, 1, &kw, &ks_odd, &ks_even, 10, 999);
        assert_eq!(
            client.request_ecm(999, &ecm).unwrap(),
            (ks_odd.clone(), ks_even.clone())
        );

        server1.stop_and_join();

        let err = client.request_ecm(999, &ecm).unwrap_err();
        assert!(matches!(err, VcasClientError::Io(_)));

        let start = Instant::now();
        let backoff_err = client.request_ecm(999, &ecm).unwrap_err();
        assert!(matches!(backoff_err, VcasClientError::Backoff));
        assert!(
            start.elapsed() < Duration::from_millis(50),
            "バックオフ中は待機せず即座に返却すべき"
        );

        let (state2, _, _, _, _) = make_emulator();
        {
            let mut guard = state2.write().unwrap();
            let emm = build_part3_emm_payload(cas_id, broadcaster_id, &km, 1, 1, 1, &kw);
            guard.process_emm(&emm).unwrap();
        }
        let cancel2 = Arc::new(AtomicBool::new(false));
        let server2 = VcasServerHandle::spawn(&bound_addr, state2, cancel2).unwrap();

        client.reset_backoff();
        let (got_odd, got_even) = client.request_ecm(999, &ecm).unwrap();
        assert_eq!(got_odd, ks_odd);
        assert_eq!(got_even, ks_even);

        server2.stop_and_join();
    }

    #[test]
    fn transparent_single_reconnect_when_new_server_is_already_listening() {
        let (state1, cas_id, broadcaster_id, km, kw) = make_emulator();
        {
            let mut guard = state1.write().unwrap();
            let emm = build_part3_emm_payload(cas_id, broadcaster_id, &km, 1, 1, 1, &kw);
            guard.process_emm(&emm).unwrap();
        }
        let cancel1 = Arc::new(AtomicBool::new(false));
        let server1 = VcasServerHandle::spawn("127.0.0.1:0", state1, cancel1).unwrap();
        let bound_addr = server1.local_addr().to_string();

        let mut client = VcasClient::new(bound_addr.clone(), Duration::from_millis(500));
        client.ensure_connected_and_init().unwrap();

        server1.stop_and_join();

        let (state2, _, _, _, _) = make_emulator();
        {
            let mut guard = state2.write().unwrap();
            let emm = build_part3_emm_payload(cas_id, broadcaster_id, &km, 1, 1, 1, &kw);
            guard.process_emm(&emm).unwrap();
        }
        let cancel2 = Arc::new(AtomicBool::new(false));
        let server2 = VcasServerHandle::spawn(&bound_addr, state2, cancel2).unwrap();

        let ks_odd = SecretKey128::new([0x77; 16]);
        let ks_even = SecretKey128::new([0x88; 16]);
        let ecm = build_part3_ecm_payload(broadcaster_id, 1, &kw, &ks_odd, &ks_even, 20, 999);
        let (got_odd, got_even) = client.request_ecm(999, &ecm).unwrap();
        assert_eq!(got_odd, ks_odd);
        assert_eq!(got_even, ks_even);

        server2.stop_and_join();
    }

    #[test]
    fn exponential_backoff_doubles_and_caps_at_5000ms() {
        let mut client = VcasClient::new("127.0.0.1:1".to_string(), Duration::from_millis(50));
        let expected_next = [200, 400, 800, 1600, 3200, 5000, 5000];
        for ms in expected_next {
            client.enter_backoff();
            assert_eq!(client.backoff_delay, Duration::from_millis(ms));
            assert!(client.next_retry_at.is_some());
        }
        client.reset_backoff();
        assert_eq!(client.backoff_delay, INITIAL_BACKOFF);
        assert!(client.next_retry_at.is_none());
    }

    #[test]
    fn client_requests_gen_emm_and_gen_ecm_roundtrip() {
        use crate::cas::split_emm_section_payloads;

        let (state, _, _, _, _) = make_emulator();
        let cancel = Arc::new(AtomicBool::new(false));
        let server = VcasServerHandle::spawn("127.0.0.1:0", state, cancel).unwrap();

        let mut client =
            VcasClient::new(server.local_addr().to_string(), Duration::from_millis(500));
        let sections = client.request_gen_emm(0).unwrap();
        assert!(!sections.is_empty());
        for sec in &sections {
            for item in split_emm_section_payloads(sec).unwrap() {
                assert_eq!(client.request_emm(item).unwrap(), VcasStatus::Ok);
            }
        }

        let gen = client.request_gen_ecm(999, 0).unwrap();
        assert_eq!(gen.ecm_version, 0);
        let (got_odd, got_even) = client.request_ecm(999, &gen.ecm_bytes).unwrap();
        assert_eq!(got_odd, gen.ks_odd);
        assert_eq!(got_even, gen.ks_even);

        // 同一 elapsed_ms 再要求では同一バージョンかつ同一暗号文が返る
        let gen_repeat = client.request_gen_ecm(999, 0).unwrap();
        assert_eq!(gen_repeat.ecm_version, gen.ecm_version);
        assert_eq!(gen_repeat.ecm_bytes, gen.ecm_bytes);

        server.stop_and_join();
    }

    #[test]
    fn client_handles_not_entitled_multiple_sids_and_oversized_ecm() {
        use crate::cas::split_emm_section_payloads;
        use crate::vcas_proto::VCAS_MAX_PAYLOAD_LEN;

        let cas_id = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        let km = SecretKey128::from_hex("0123456789abcdef0123456789abcdef").unwrap();
        let mut raw_state = VcasState::new(0x0005, cas_id, 1, km);
        raw_state.register_service(101, 1, true);
        raw_state.register_service(102, 2, true);
        raw_state.register_service(103, 2, false);
        let state = Arc::new(RwLock::new(raw_state));

        let cancel = Arc::new(AtomicBool::new(false));
        let server = VcasServerHandle::spawn("127.0.0.1:0", state, cancel).unwrap();
        let mut client =
            VcasClient::new(server.local_addr().to_string(), Duration::from_millis(500));

        for blocked_sid in [998u16, 103u16] {
            assert!(matches!(
                client.request_gen_ecm(blocked_sid, 0),
                Err(VcasClientError::RemoteStatus(VcasStatus::NotEntitled))
            ));
            assert!(matches!(
                client.request_ecm(blocked_sid, &[0u8; 84]),
                Err(VcasClientError::RemoteStatus(VcasStatus::NotEntitled))
            ));
        }

        let sections = client.request_gen_emm(0).unwrap();
        assert_eq!(sections.len(), 2);
        for sec in &sections {
            for item in split_emm_section_payloads(sec).unwrap() {
                assert_eq!(client.request_emm(item).unwrap(), VcasStatus::Ok);
            }
        }

        let ecm_101 = client.request_gen_ecm(101, 0).unwrap();
        let ecm_102 = client.request_gen_ecm(102, 0).unwrap();
        assert_eq!(
            client.request_ecm(101, &ecm_101.ecm_bytes).unwrap(),
            (ecm_101.ks_odd.clone(), ecm_101.ks_even.clone())
        );
        assert_eq!(
            client.request_ecm(102, &ecm_102.ecm_bytes).unwrap(),
            (ecm_102.ks_odd.clone(), ecm_102.ks_even.clone())
        );

        // 上限超過ECMは送信前に弾かれ接続はバックオフへ移行しない
        let oversized = vec![0xAA; VCAS_MAX_PAYLOAD_LEN - 1];
        assert!(matches!(
            client.request_ecm(101, &oversized),
            Err(VcasClientError::Proto(
                VcasProtoError::PayloadTooLarge { .. }
            ))
        ));
        assert!(client.stream.is_some());
        assert_eq!(
            client.request_ecm(101, &ecm_101.ecm_bytes).unwrap(),
            (ecm_101.ks_odd, ecm_101.ks_even)
        );

        server.stop_and_join();
    }

    #[test]
    fn drops_connection_on_oversized_response_frame_and_rejects_mismatched_reconnect_identity() {
        use std::io::Write;
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use crate::vcas_proto::{encode_init_res_payload, VCAS_MAGIC, VCAS_PROTO_VERSION};

        // 受信側フレーム長超過ではストリーム破棄かつバックオフへ移行する
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server_thread = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let init_req = read_frame(&mut stream).unwrap();
            assert_eq!(init_req.cmd, VcasCmd::InitReq);
            write_frame(
                &mut stream,
                &VcasFrame {
                    cmd: VcasCmd::InitRes,
                    status: VcasStatus::Ok,
                    payload: encode_init_res_payload(0x0005, [0x01, 0x02, 0x03, 0x04, 0x05, 0x06]),
                },
            )
            .unwrap();

            let ecm_req = read_frame(&mut stream).unwrap();
            assert_eq!(ecm_req.cmd, VcasCmd::EcmReq);
            let [len_hi, len_lo] = ((VCAS_MAX_PAYLOAD_LEN + 1) as u16).to_be_bytes();
            let oversized_header = [
                VCAS_MAGIC,
                VCAS_PROTO_VERSION,
                VcasCmd::EcmRes.as_u8(),
                VcasStatus::Ok.as_u8(),
                len_hi,
                len_lo,
            ];
            stream.write_all(&oversized_header).unwrap();
        });

        let mut client = VcasClient::new(addr.to_string(), Duration::from_secs(2));
        assert!(matches!(
            client.request_ecm(999, &[0u8; 84]),
            Err(VcasClientError::Proto(VcasProtoError::PayloadTooLarge {
                len,
                max: VCAS_MAX_PAYLOAD_LEN
            })) if len == VCAS_MAX_PAYLOAD_LEN + 1
        ));
        assert!(client.stream.is_none());
        assert!(client.next_retry_at.is_some());
        server_thread.join().unwrap();

        // 再接続時に CAS 識別情報が変化した場合はリクエストをリプレイせずエラー返却する
        let (state1, cas_id, broadcaster_id, km, kw) = make_emulator();
        {
            let mut guard = state1.write().unwrap();
            let emm = build_part3_emm_payload(cas_id, broadcaster_id, &km, 1, 1, 1, &kw);
            guard.process_emm(&emm).unwrap();
        }
        let cancel1 = Arc::new(AtomicBool::new(false));
        let server1 = VcasServerHandle::spawn("127.0.0.1:0", state1, cancel1).unwrap();
        let bound_addr = server1.local_addr().to_string();

        let mut reconnect_client = VcasClient::new(bound_addr.clone(), Duration::from_millis(500));
        reconnect_client.ensure_connected_and_init().unwrap();
        server1.stop_and_join();

        let mismatch_listener = TcpListener::bind(&bound_addr).unwrap();
        let ecm_calls = Arc::new(AtomicUsize::new(0));
        let ecm_calls_clone = Arc::clone(&ecm_calls);
        let mismatch_thread = thread::spawn(move || {
            let (mut stream, _) = mismatch_listener.accept().unwrap();
            let init_req = read_frame(&mut stream).unwrap();
            assert_eq!(init_req.cmd, VcasCmd::InitReq);
            write_frame(
                &mut stream,
                &VcasFrame {
                    cmd: VcasCmd::InitRes,
                    status: VcasStatus::Ok,
                    payload: encode_init_res_payload(0x9999, [0xAA; 6]),
                },
            )
            .unwrap();
            if read_frame(&mut stream).is_ok() {
                ecm_calls_clone.fetch_add(1, Ordering::SeqCst);
            }
        });

        let ks_odd = SecretKey128::new([0x11; 16]);
        let ks_even = SecretKey128::new([0x22; 16]);
        let ecm = build_part3_ecm_payload(broadcaster_id, 1, &kw, &ks_odd, &ks_even, 1, 999);
        let err = reconnect_client.request_ecm(999, &ecm).unwrap_err();
        assert!(matches!(err, VcasClientError::Io(_)));
        assert!(reconnect_client.stream.is_none());
        assert_eq!(reconnect_client.cached_cas_info(), None);
        mismatch_thread.join().unwrap();
        assert_eq!(ecm_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn enters_exponential_backoff_when_server_closes_after_init() {
        use crate::vcas_proto::encode_init_res_payload;
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let init_count = Arc::new(AtomicUsize::new(0));
        let init_count_thread = Arc::clone(&init_count);

        let server_thread = thread::spawn(move || {
            while !stop_thread.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
                        if let Ok(req) = read_frame(&mut stream) {
                            if req.cmd == VcasCmd::InitReq {
                                init_count_thread.fetch_add(1, Ordering::SeqCst);
                                let _ = write_frame(
                                    &mut stream,
                                    &VcasFrame {
                                        cmd: VcasCmd::InitRes,
                                        status: VcasStatus::Ok,
                                        payload: encode_init_res_payload(
                                            0x0005,
                                            [0x01, 0x02, 0x03, 0x04, 0x05, 0x06],
                                        ),
                                    },
                                );
                                let _ = read_frame(&mut stream);
                            }
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let mut client = VcasClient::new(addr.to_string(), Duration::from_secs(1));
        assert!(matches!(
            client.request_ecm(999, &[0u8; 84]),
            Err(VcasClientError::Io(_))
        ));
        assert_eq!(client.backoff_delay, Duration::from_millis(200));
        assert!(matches!(
            client.request_ecm(999, &[0u8; 84]),
            Err(VcasClientError::Backoff)
        ));
        assert_eq!(init_count.load(Ordering::SeqCst), 1);

        thread::sleep(Duration::from_millis(120));
        assert!(matches!(
            client.request_ecm(999, &[0u8; 84]),
            Err(VcasClientError::Io(_))
        ));
        assert_eq!(client.backoff_delay, Duration::from_millis(400));
        assert_eq!(init_count.load(Ordering::SeqCst), 2);
        assert!(matches!(
            client.request_ecm(999, &[0u8; 84]),
            Err(VcasClientError::Backoff)
        ));

        stop.store(true, Ordering::Release);
        server_thread.join().unwrap();
    }

    #[test]
    fn returns_unexpected_command_on_mismatched_known_response() {
        use crate::vcas_proto::encode_init_res_payload;
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server_thread = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let init_req = read_frame(&mut stream).unwrap();
            assert_eq!(init_req.cmd, VcasCmd::InitReq);
            write_frame(
                &mut stream,
                &VcasFrame {
                    cmd: VcasCmd::InitRes,
                    status: VcasStatus::Ok,
                    payload: encode_init_res_payload(0x0005, [0x01, 0x02, 0x03, 0x04, 0x05, 0x06]),
                },
            )
            .unwrap();
            let _req = read_frame(&mut stream).unwrap();
            write_frame(
                &mut stream,
                &VcasFrame {
                    cmd: VcasCmd::EmmRes,
                    status: VcasStatus::Ok,
                    payload: Vec::new(),
                },
            )
            .unwrap();
        });

        let mut client = VcasClient::new(addr.to_string(), Duration::from_secs(2));
        let err = client.request_ecm(999, &[0u8; 84]).unwrap_err();
        assert!(matches!(
            err,
            VcasClientError::Proto(VcasProtoError::UnexpectedCommand {
                expected: VcasCmd::EcmRes,
                actual: VcasCmd::EmmRes,
            })
        ));
        assert!(client.stream.is_none());
        assert!(client.next_retry_at.is_some());
        server_thread.join().unwrap();
    }

    #[test]
    fn rejects_mismatched_cas_identity_after_backoff() {
        use crate::vcas_proto::encode_init_res_payload;
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let (state1, cas_id, broadcaster_id, km, kw) = make_emulator();
        {
            let mut guard = state1.write().unwrap();
            let emm = build_part3_emm_payload(cas_id, broadcaster_id, &km, 1, 1, 1, &kw);
            guard.process_emm(&emm).unwrap();
        }
        let cancel1 = Arc::new(AtomicBool::new(false));
        let server1 = VcasServerHandle::spawn("127.0.0.1:0", state1, cancel1).unwrap();
        let bound_addr = server1.local_addr().to_string();

        let mut client = VcasClient::new(bound_addr.clone(), Duration::from_millis(500));
        client.ensure_connected_and_init().unwrap();
        server1.stop_and_join();

        let ks_odd = SecretKey128::new([0x11; 16]);
        let ks_even = SecretKey128::new([0x22; 16]);
        let ecm = build_part3_ecm_payload(broadcaster_id, 1, &kw, &ks_odd, &ks_even, 1, 999);

        // 停止中に失敗してバックオフへ移行させ、キャッシュ済み CAS 識別情報を保持したままにする
        assert!(matches!(
            client.request_ecm(999, &ecm),
            Err(VcasClientError::Io(_))
        ));
        assert!(client.stream.is_none());
        assert_eq!(client.cached_cas_info(), Some((0x0005, cas_id)));

        let listener2 = TcpListener::bind(&bound_addr).unwrap();
        let ecm_calls = Arc::new(AtomicUsize::new(0));
        let ecm_calls_thread = Arc::clone(&ecm_calls);
        let server2_thread = thread::spawn(move || {
            let (mut stream, _) = listener2.accept().unwrap();
            let init_req = read_frame(&mut stream).unwrap();
            assert_eq!(init_req.cmd, VcasCmd::InitReq);
            write_frame(
                &mut stream,
                &VcasFrame {
                    cmd: VcasCmd::InitRes,
                    status: VcasStatus::Ok,
                    payload: encode_init_res_payload(0x9999, [0xBB; 6]),
                },
            )
            .unwrap();
            if read_frame(&mut stream).is_ok() {
                ecm_calls_thread.fetch_add(1, Ordering::SeqCst);
            }
        });

        // バックオフ経過後の再接続でも別サーバの識別情報変化を拒否して ECM を送信しない
        thread::sleep(Duration::from_millis(120));
        let err = client.request_ecm(999, &ecm).unwrap_err();
        assert!(matches!(
            err,
            VcasClientError::Io(ref io_err) if io_err.kind() == ErrorKind::InvalidData
        ));
        assert!(client.stream.is_none());
        assert_eq!(client.cached_cas_info(), None);
        assert!(client.next_retry_at.is_some());
        server2_thread.join().unwrap();
        assert_eq!(ecm_calls.load(Ordering::SeqCst), 0);
    }
}
