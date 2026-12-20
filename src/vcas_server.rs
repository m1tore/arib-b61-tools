use std::io::{ErrorKind, Read};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use zeroize::Zeroize;

use crate::cas::{CasError, EmmProcessOutcome, VcasState, EMM_MAX_SECTION_PAYLOAD};
use crate::vcas_proto::{
    decode_ecm_req_payload, decode_gen_ecm_req_payload, decode_gen_emm_req_payload,
    encode_ecm_res_payload, encode_gen_ecm_res_payload, encode_gen_emm_res_payload,
    encode_init_res_payload, parse_frame_header, write_frame, VcasCmd, VcasFrame, VcasStatus,
    VCAS_HEADER_LEN,
};

/// リスナの非ブロッキング accept ポーリング間隔
const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(20);

/// 接続ワーカーのソケット読み取りタイムアウト
const CLIENT_READ_TIMEOUT: Duration = Duration::from_millis(100);

/// 接続ワーカーのソケット書き込みタイムアウト
const CLIENT_WRITE_TIMEOUT: Duration = Duration::from_millis(500);

/// 単一フレーム全体の最大受信許容時間
const CLIENT_FRAME_DEADLINE: Duration = Duration::from_secs(5);

/// 同時受付する TCP 接続数の上限
const MAX_CONCURRENT_CONNECTIONS: usize = 64;

/// 無通信接続を切断する既定のアイドル上限時間
const DEFAULT_CLIENT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// vCAS サーバが受け付けるコマンド範囲を規定するロール
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VcasServerRole {
    /// 送受信双方のコマンドを受け付ける
    #[default]
    Full,
    /// 復号側コマンド INIT と EMM と ECM のみを受け付ける
    DecodeOnly,
    /// 暗号化側コマンド INIT と GEN_EMM と GEN_ECM のみを受け付ける
    EncodeOnly,
}

/// vCAS TCP RPC サーバの制御ハンドル
#[derive(Debug)]
pub struct VcasServerHandle {
    local_addr: SocketAddr,
    internal_stop: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

impl VcasServerHandle {
    /// 指定アドレスで vCAS TCP サーバを起動する
    pub fn spawn(
        bind_addr: &str,
        state: Arc<RwLock<VcasState>>,
        cancel: Arc<AtomicBool>,
    ) -> Result<Self, std::io::Error> {
        Self::spawn_with_idle_timeout(bind_addr, state, cancel, DEFAULT_CLIENT_IDLE_TIMEOUT)
    }

    /// 受け付けロールを指定して vCAS TCP サーバを起動する
    pub fn spawn_with_role(
        bind_addr: &str,
        state: Arc<RwLock<VcasState>>,
        cancel: Arc<AtomicBool>,
        role: VcasServerRole,
    ) -> Result<Self, std::io::Error> {
        Self::spawn_with_options(bind_addr, state, cancel, DEFAULT_CLIENT_IDLE_TIMEOUT, role)
    }

    /// アイドル切断上限とロールを指定して vCAS TCP サーバを起動する
    pub fn spawn_with_options(
        bind_addr: &str,
        state: Arc<RwLock<VcasState>>,
        cancel: Arc<AtomicBool>,
        idle_timeout: Duration,
        role: VcasServerRole,
    ) -> Result<Self, std::io::Error> {
        let listener = TcpListener::bind(bind_addr)?;
        let local_addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;

        let internal_stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&internal_stop);

        let accept_thread = thread::Builder::new()
            .name("vcas-server-accept".to_string())
            .spawn(move || {
                accept_loop(listener, state, cancel, thread_stop, idle_timeout, role);
            })?;

        Ok(Self {
            local_addr,
            internal_stop,
            accept_thread: Some(accept_thread),
        })
    }

    /// アイドル切断上限を指定して vCAS TCP サーバを起動する
    fn spawn_with_idle_timeout(
        bind_addr: &str,
        state: Arc<RwLock<VcasState>>,
        cancel: Arc<AtomicBool>,
        idle_timeout: Duration,
    ) -> Result<Self, std::io::Error> {
        Self::spawn_with_options(bind_addr, state, cancel, idle_timeout, VcasServerRole::Full)
    }

    /// 待ち受け中のローカルソケットアドレスを返す
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// サーバへ停止を通知してすべてのスレッド終了を待機する
    pub fn stop_and_join(mut self) {
        self.shutdown_inner();
    }

    /// 内部停止フラグを立てて受付スレッドを結合する
    fn shutdown_inner(&mut self) {
        self.internal_stop.store(true, Ordering::Release);
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for VcasServerHandle {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

/// 外部キャンセルまたはハンドル停止要求を確認する
fn should_stop(cancel: &AtomicBool, internal_stop: &AtomicBool) -> bool {
    cancel.load(Ordering::Acquire) || internal_stop.load(Ordering::Acquire)
}

/// 接続受付ループを実行し終了時に全ワーカーを結合する
fn accept_loop(
    listener: TcpListener,
    state: Arc<RwLock<VcasState>>,
    cancel: Arc<AtomicBool>,
    internal_stop: Arc<AtomicBool>,
    idle_timeout: Duration,
    role: VcasServerRole,
) {
    let mut workers: Vec<JoinHandle<()>> = Vec::new();

    while !should_stop(&cancel, &internal_stop) {
        match listener.accept() {
            Ok((stream, _peer_addr)) => {
                workers.retain(|handle| !handle.is_finished());
                if workers.len() >= MAX_CONCURRENT_CONNECTIONS {
                    let _ = stream.shutdown(Shutdown::Both);
                    drop(stream);
                    continue;
                }

                let worker_state = Arc::clone(&state);
                let worker_cancel = Arc::clone(&cancel);
                let worker_stop = Arc::clone(&internal_stop);

                if let Ok(handle) = thread::Builder::new()
                    .name("vcas-server-conn".to_string())
                    .spawn(move || {
                        handle_connection(
                            stream,
                            worker_state,
                            worker_cancel,
                            worker_stop,
                            idle_timeout,
                            role,
                        );
                    })
                {
                    workers.push(handle);
                }
            }
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                thread::sleep(ACCEPT_POLL_INTERVAL);
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(_) => {
                if !should_stop(&cancel, &internal_stop) {
                    thread::sleep(ACCEPT_POLL_INTERVAL);
                }
            }
        }
    }

    for worker in workers {
        let _ = worker.join();
    }
}

/// 停止要求と受信デッドラインを監視しつつ指定バイト数を読み切る
fn read_exact_interruptible(
    stream: &mut TcpStream,
    buf: &mut [u8],
    deadline: Instant,
    cancel: &AtomicBool,
    internal_stop: &AtomicBool,
) -> Result<(), ()> {
    let mut offset = 0;
    while offset < buf.len() {
        if should_stop(cancel, internal_stop) || Instant::now() >= deadline {
            return Err(());
        }
        match stream.read(&mut buf[offset..]) {
            Ok(0) => return Err(()),
            Ok(n) => offset += n,
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(_) => return Err(()),
        }
    }
    Ok(())
}

/// 停止要求と受信デッドラインを監視しつつ vCAS フレームを 1 件読み取る
fn read_frame_interruptible(
    stream: &mut TcpStream,
    deadline: Instant,
    cancel: &AtomicBool,
    internal_stop: &AtomicBool,
) -> Result<VcasFrame, ()> {
    let mut header = [0u8; VCAS_HEADER_LEN];
    read_exact_interruptible(stream, &mut header, deadline, cancel, internal_stop)?;
    let (cmd, status, payload_len) = parse_frame_header(&header).map_err(|_| ())?;
    let mut payload = vec![0u8; payload_len];
    if read_exact_interruptible(stream, &mut payload, deadline, cancel, internal_stop).is_err() {
        payload.zeroize();
        return Err(());
    }
    Ok(VcasFrame {
        cmd,
        status,
        payload,
    })
}

/// 単一クライアント TCP 接続のフレーム送受信を処理する
fn handle_connection(
    mut stream: TcpStream,
    state: Arc<RwLock<VcasState>>,
    cancel: Arc<AtomicBool>,
    internal_stop: Arc<AtomicBool>,
    idle_timeout: Duration,
    role: VcasServerRole,
) {
    if stream.set_nonblocking(false).is_err() {
        return;
    }
    let _ = stream.set_nodelay(true);
    let read_timeout = CLIENT_READ_TIMEOUT.min(idle_timeout.max(Duration::from_millis(1)));
    if stream.set_read_timeout(Some(read_timeout)).is_err() {
        return;
    }
    if stream
        .set_write_timeout(Some(CLIENT_WRITE_TIMEOUT))
        .is_err()
    {
        return;
    }

    let frame_timeout = CLIENT_FRAME_DEADLINE.min(idle_timeout);
    let mut last_activity = Instant::now();
    let mut peek_buf = [0u8; 1];
    while !should_stop(&cancel, &internal_stop) {
        if last_activity.elapsed() >= idle_timeout {
            break;
        }
        match stream.peek(&mut peek_buf) {
            Ok(0) => break,
            Ok(_) => {}
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                if last_activity.elapsed() >= idle_timeout {
                    break;
                }
                continue;
            }
            Err(_) => break,
        }

        let deadline = Instant::now() + frame_timeout;
        let mut request =
            match read_frame_interruptible(&mut stream, deadline, &cancel, &internal_stop) {
                Ok(frame) => frame,
                Err(()) => break,
            };

        let mut response = dispatch_frame(&request, &state, role);
        if request.cmd == VcasCmd::GenEcmReq {
            request.payload.zeroize();
        }
        let write_result = write_frame(&mut stream, &response);
        if matches!(response.cmd, VcasCmd::EcmRes | VcasCmd::GenEcmRes) {
            response.payload.zeroize();
        }
        if write_result.is_err() {
            break;
        }
        last_activity = Instant::now();
    }
    let _ = stream.shutdown(Shutdown::Both);
}

/// CAS 処理エラーを vCAS RPC ステータスへ変換する
fn map_cas_error(err: CasError) -> VcasStatus {
    match err {
        CasError::AuthFailed
        | CasError::ServiceMismatch { .. }
        | CasError::ReplayDetected
        | CasError::RollbackDetected => VcasStatus::AuthFailed,
        CasError::UnknownWorkKey(_) => VcasStatus::UnknownWorkKey,
        CasError::NotEntitled(_) => VcasStatus::NotEntitled,
        CasError::InvalidPayloadLength
        | CasError::InvalidAssociatedLength
        | CasError::UnsupportedProtocol(_) => VcasStatus::InvalidPayload,
    }
}

/// ロールで禁止された要求コマンドに対応する応答コマンドを返す
fn rejected_response_cmd(cmd: VcasCmd, role: VcasServerRole) -> Option<VcasCmd> {
    match (role, cmd) {
        (VcasServerRole::DecodeOnly, VcasCmd::GenEmmReq) => Some(VcasCmd::GenEmmRes),
        (VcasServerRole::DecodeOnly, VcasCmd::GenEcmReq) => Some(VcasCmd::GenEcmRes),
        (VcasServerRole::EncodeOnly, VcasCmd::EmmReq) => Some(VcasCmd::EmmRes),
        (VcasServerRole::EncodeOnly, VcasCmd::EcmReq) => Some(VcasCmd::EcmRes),
        _ => None,
    }
}

/// 受信フレームを CAS エミュレータへ振り分けて応答フレームを生成する
fn dispatch_frame(
    request: &VcasFrame,
    state: &RwLock<VcasState>,
    role: VcasServerRole,
) -> VcasFrame {
    if let Some(res_cmd) = rejected_response_cmd(request.cmd, role) {
        return VcasFrame {
            cmd: res_cmd,
            status: VcasStatus::UnsupportedCmd,
            payload: Vec::new(),
        };
    }

    match request.cmd {
        VcasCmd::InitReq => match state.read() {
            Ok(guard) => VcasFrame {
                cmd: VcasCmd::InitRes,
                status: VcasStatus::Ok,
                payload: encode_init_res_payload(guard.ca_system_id(), guard.cas_module_id()),
            },
            Err(_) => VcasFrame {
                cmd: VcasCmd::InitRes,
                status: VcasStatus::InternalError,
                payload: Vec::new(),
            },
        },
        VcasCmd::EcmReq => match decode_ecm_req_payload(&request.payload) {
            Ok((service_id, ecm_body)) => match state.write() {
                Ok(mut guard) => match guard.process_ecm(service_id, ecm_body) {
                    Ok((ks_odd, ks_even)) => VcasFrame {
                        cmd: VcasCmd::EcmRes,
                        status: VcasStatus::Ok,
                        payload: encode_ecm_res_payload(ks_odd.as_bytes(), ks_even.as_bytes()),
                    },
                    Err(err) => VcasFrame {
                        cmd: VcasCmd::EcmRes,
                        status: map_cas_error(err),
                        payload: Vec::new(),
                    },
                },
                Err(_) => VcasFrame {
                    cmd: VcasCmd::EcmRes,
                    status: VcasStatus::InternalError,
                    payload: Vec::new(),
                },
            },
            Err(_) => VcasFrame {
                cmd: VcasCmd::EcmRes,
                status: VcasStatus::InvalidPayload,
                payload: Vec::new(),
            },
        },
        VcasCmd::EmmReq => match state.write() {
            Ok(mut guard) => match guard.process_emm(&request.payload) {
                Ok(EmmProcessOutcome::Updated { .. }) => VcasFrame {
                    cmd: VcasCmd::EmmRes,
                    status: VcasStatus::Ok,
                    payload: Vec::new(),
                },
                Ok(EmmProcessOutcome::IgnoredNotAddressed) => VcasFrame {
                    cmd: VcasCmd::EmmRes,
                    status: VcasStatus::IgnoredNotAddressed,
                    payload: Vec::new(),
                },
                Err(err) => VcasFrame {
                    cmd: VcasCmd::EmmRes,
                    status: map_cas_error(err),
                    payload: Vec::new(),
                },
            },
            Err(_) => VcasFrame {
                cmd: VcasCmd::EmmRes,
                status: VcasStatus::InternalError,
                payload: Vec::new(),
            },
        },
        VcasCmd::GenEcmReq => match decode_gen_ecm_req_payload(&request.payload) {
            Ok((service_id, elapsed_ms)) => match state.write() {
                Ok(mut guard) => match guard.generate_ecm_managed_at(service_id, elapsed_ms) {
                    Ok(gen_ecm) => match encode_gen_ecm_res_payload(
                        gen_ecm.ecm_version,
                        gen_ecm.is_odd_active,
                        gen_ecm.ks_even.as_bytes(),
                        gen_ecm.ks_odd.as_bytes(),
                        &gen_ecm.payload,
                    ) {
                        Ok(payload) => VcasFrame {
                            cmd: VcasCmd::GenEcmRes,
                            status: VcasStatus::Ok,
                            payload,
                        },
                        Err(_) => VcasFrame {
                            cmd: VcasCmd::GenEcmRes,
                            status: VcasStatus::InternalError,
                            payload: Vec::new(),
                        },
                    },
                    Err(err) => VcasFrame {
                        cmd: VcasCmd::GenEcmRes,
                        status: map_cas_error(err),
                        payload: Vec::new(),
                    },
                },
                Err(_) => VcasFrame {
                    cmd: VcasCmd::GenEcmRes,
                    status: VcasStatus::InternalError,
                    payload: Vec::new(),
                },
            },
            Err(_) => VcasFrame {
                cmd: VcasCmd::GenEcmRes,
                status: VcasStatus::InvalidPayload,
                payload: Vec::new(),
            },
        },
        VcasCmd::GenEmmReq => match decode_gen_emm_req_payload(&request.payload) {
            Ok(elapsed_ms) => match state.write() {
                Ok(mut guard) => {
                    match guard.generate_emm_sections_all_at(elapsed_ms, EMM_MAX_SECTION_PAYLOAD) {
                        Ok((_emm_version, sections)) => {
                            match encode_gen_emm_res_payload(&sections) {
                                Ok(payload) => VcasFrame {
                                    cmd: VcasCmd::GenEmmRes,
                                    status: VcasStatus::Ok,
                                    payload,
                                },
                                Err(_) => VcasFrame {
                                    cmd: VcasCmd::GenEmmRes,
                                    status: VcasStatus::InternalError,
                                    payload: Vec::new(),
                                },
                            }
                        }
                        Err(err) => VcasFrame {
                            cmd: VcasCmd::GenEmmRes,
                            status: map_cas_error(err),
                            payload: Vec::new(),
                        },
                    }
                }
                Err(_) => VcasFrame {
                    cmd: VcasCmd::GenEmmRes,
                    status: VcasStatus::InternalError,
                    payload: Vec::new(),
                },
            },
            Err(_) => VcasFrame {
                cmd: VcasCmd::GenEmmRes,
                status: VcasStatus::InvalidPayload,
                payload: Vec::new(),
            },
        },
        other => VcasFrame {
            cmd: other,
            status: VcasStatus::UnsupportedCmd,
            payload: Vec::new(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::cas::{build_part3_ecm_payload, build_part3_emm_payload};
    use crate::crypto::SecretKey128;
    use crate::vcas_proto::{
        decode_ecm_res_payload, decode_gen_ecm_res_payload, decode_gen_emm_res_payload,
        decode_init_res_payload, encode_ecm_req_payload, read_frame,
    };

    fn test_state() -> (
        Arc<RwLock<VcasState>>,
        [u8; 6],
        u8,
        SecretKey128,
        SecretKey128,
    ) {
        let cas_id = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
        let broadcaster_id = 0x10;
        let km = SecretKey128::from_hex("00112233445566778899aabbccddeeff").unwrap();
        let kw = SecretKey128::from_hex("112233445566778899aabbccddeeff00").unwrap();
        let mut raw_state = VcasState::new(0x0005, cas_id, broadcaster_id, km.clone());
        raw_state.register_service(999, broadcaster_id, true);
        let state = Arc::new(RwLock::new(raw_state));
        (state, cas_id, broadcaster_id, km, kw)
    }

    #[test]
    fn loopback_init_emm_ecm_and_error_statuses() {
        let (state, cas_id, broadcaster_id, km, kw) = test_state();
        let cancel = Arc::new(AtomicBool::new(false));
        let server = VcasServerHandle::spawn("127.0.0.1:0", state, cancel).unwrap();
        let addr = server.local_addr();

        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        write_frame(
            &mut stream,
            &VcasFrame {
                cmd: VcasCmd::InitReq,
                status: VcasStatus::Ok,
                payload: Vec::new(),
            },
        )
        .unwrap();
        let init_res = read_frame(&mut stream).unwrap();
        assert_eq!(init_res.cmd, VcasCmd::InitRes);
        assert_eq!(init_res.status, VcasStatus::Ok);
        assert_eq!(
            decode_init_res_payload(&init_res.payload).unwrap(),
            (0x0005, cas_id)
        );

        let ks_odd = SecretKey128::new([0xA1; 16]);
        let ks_even = SecretKey128::new([0xB2; 16]);
        let ecm = build_part3_ecm_payload(broadcaster_id, 1, &kw, &ks_odd, &ks_even, 1, 999);
        let ecm_req_payload = encode_ecm_req_payload(999, &ecm).unwrap();

        write_frame(
            &mut stream,
            &VcasFrame {
                cmd: VcasCmd::EcmReq,
                status: VcasStatus::Ok,
                payload: ecm_req_payload.clone(),
            },
        )
        .unwrap();
        let ecm_unknown = read_frame(&mut stream).unwrap();
        assert_eq!(ecm_unknown.cmd, VcasCmd::EcmRes);
        assert_eq!(ecm_unknown.status, VcasStatus::UnknownWorkKey);
        assert!(ecm_unknown.payload.is_empty());

        let other_emm = build_part3_emm_payload([0x99; 6], broadcaster_id, &km, 1, 1, 1, &kw);
        write_frame(
            &mut stream,
            &VcasFrame {
                cmd: VcasCmd::EmmReq,
                status: VcasStatus::Ok,
                payload: other_emm,
            },
        )
        .unwrap();
        let emm_ignored = read_frame(&mut stream).unwrap();
        assert_eq!(emm_ignored.cmd, VcasCmd::EmmRes);
        assert_eq!(emm_ignored.status, VcasStatus::IgnoredNotAddressed);

        let emm = build_part3_emm_payload(cas_id, broadcaster_id, &km, 1, 1, 1, &kw);
        write_frame(
            &mut stream,
            &VcasFrame {
                cmd: VcasCmd::EmmReq,
                status: VcasStatus::Ok,
                payload: emm,
            },
        )
        .unwrap();
        let emm_ok = read_frame(&mut stream).unwrap();
        assert_eq!(emm_ok.cmd, VcasCmd::EmmRes);
        assert_eq!(emm_ok.status, VcasStatus::Ok);

        write_frame(
            &mut stream,
            &VcasFrame {
                cmd: VcasCmd::EcmReq,
                status: VcasStatus::Ok,
                payload: ecm_req_payload,
            },
        )
        .unwrap();
        let ecm_ok = read_frame(&mut stream).unwrap();
        assert_eq!(ecm_ok.cmd, VcasCmd::EcmRes);
        assert_eq!(ecm_ok.status, VcasStatus::Ok);
        let (dec_odd, dec_even) = decode_ecm_res_payload(&ecm_ok.payload).unwrap();
        assert_eq!(dec_odd, *ks_odd.as_bytes());
        assert_eq!(dec_even, *ks_even.as_bytes());

        write_frame(
            &mut stream,
            &VcasFrame {
                cmd: VcasCmd::InitRes,
                status: VcasStatus::Ok,
                payload: Vec::new(),
            },
        )
        .unwrap();
        let unsupported = read_frame(&mut stream).unwrap();
        assert_eq!(unsupported.status, VcasStatus::UnsupportedCmd);

        drop(stream);
        server.stop_and_join();
    }

    #[test]
    fn handles_multiple_concurrent_clients() {
        let (state, cas_id, broadcaster_id, km, kw) = test_state();
        {
            let mut guard = state.write().unwrap();
            let emm = build_part3_emm_payload(cas_id, broadcaster_id, &km, 2, 1, 1, &kw);
            guard.process_emm(&emm).unwrap();
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let server = VcasServerHandle::spawn("127.0.0.1:0", state, cancel).unwrap();
        let addr = server.local_addr();

        let mut client_threads = Vec::new();
        for idx in 0u8..4 {
            let kw_clone = kw.clone();
            client_threads.push(thread::spawn(move || {
                let mut stream = TcpStream::connect(addr).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                for seq in 0u64..5 {
                    let odd = SecretKey128::new([idx.wrapping_add(seq as u8); 16]);
                    let even = SecretKey128::new([idx.wrapping_add(0x50 + seq as u8); 16]);
                    // 並行クライアント間でリプレイ拒否が衝突しないよう同一連番を使う
                    let ecm = build_part3_ecm_payload(
                        broadcaster_id,
                        2,
                        &kw_clone,
                        &odd,
                        &even,
                        100,
                        999,
                    );
                    write_frame(
                        &mut stream,
                        &VcasFrame {
                            cmd: VcasCmd::EcmReq,
                            status: VcasStatus::Ok,
                            payload: encode_ecm_req_payload(999, &ecm).unwrap(),
                        },
                    )
                    .unwrap();
                    let res = read_frame(&mut stream).unwrap();
                    assert_eq!(res.cmd, VcasCmd::EcmRes);
                    assert_eq!(res.status, VcasStatus::Ok);
                    let (dec_odd, dec_even) = decode_ecm_res_payload(&res.payload).unwrap();
                    assert_eq!(dec_odd, *odd.as_bytes());
                    assert_eq!(dec_even, *even.as_bytes());
                }
            }));
        }

        for handle in client_threads {
            handle.join().unwrap();
        }
        server.stop_and_join();
    }

    #[test]
    fn closes_connections_over_concurrency_limit() {
        let (state, _, _, _, _) = test_state();
        let cancel = Arc::new(AtomicBool::new(false));
        let server = VcasServerHandle::spawn("127.0.0.1:0", state, cancel).unwrap();
        let addr = server.local_addr();

        let mut idle = Vec::new();
        for _ in 0..MAX_CONCURRENT_CONNECTIONS {
            idle.push(TcpStream::connect(addr).unwrap());
            thread::sleep(Duration::from_millis(5));
        }
        thread::sleep(Duration::from_millis(200));

        let mut extra = TcpStream::connect(addr).unwrap();
        extra
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let result = read_frame(&mut extra);
        assert!(result.is_err(), "上限超過の接続は応答なしで閉じられるべき");

        drop(idle);
        server.stop_and_join();
    }

    #[test]
    fn stops_promptly_on_cancel_even_with_idle_client() {
        let (state, _, _, _, _) = test_state();
        let cancel = Arc::new(AtomicBool::new(false));
        let server = VcasServerHandle::spawn("127.0.0.1:0", state, Arc::clone(&cancel)).unwrap();
        let _idle_client = TcpStream::connect(server.local_addr()).unwrap();

        let start = Instant::now();
        cancel.store(true, Ordering::Release);
        server.stop_and_join();
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "キャンセル後に 1 秒未満で停止すべき"
        );
    }

    #[test]
    fn disconnects_idle_connection_after_idle_timeout() {
        let (state, cas_id, _, _, _) = test_state();
        let cancel = Arc::new(AtomicBool::new(false));
        let server = VcasServerHandle::spawn_with_idle_timeout(
            "127.0.0.1:0",
            state,
            cancel,
            Duration::from_millis(250),
        )
        .unwrap();
        let addr = server.local_addr();

        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        let init_req = VcasFrame {
            cmd: VcasCmd::InitReq,
            status: VcasStatus::Ok,
            payload: Vec::new(),
        };
        write_frame(&mut stream, &init_req).unwrap();
        let first_res = read_frame(&mut stream).unwrap();
        assert_eq!(
            decode_init_res_payload(&first_res.payload).unwrap(),
            (0x0005, cas_id)
        );

        thread::sleep(Duration::from_millis(120));
        write_frame(&mut stream, &init_req).unwrap();
        let second_res = read_frame(&mut stream).unwrap();
        assert_eq!(second_res.status, VcasStatus::Ok);

        let idle_start = Instant::now();
        let eof_result = read_frame(&mut stream);
        assert!(
            eof_result.is_err(),
            "アイドル上限超過後はサーバ側から切断されるべき"
        );
        assert!(
            idle_start.elapsed() < Duration::from_secs(1),
            "アイドル上限超過から 1 秒以内に切断されるべき"
        );

        server.stop_and_join();
    }

    #[test]
    fn gen_emm_and_gen_ecm_roundtrip_and_invalid_payloads() {
        use crate::cas::split_emm_section_payloads;
        use crate::vcas_proto::{encode_gen_ecm_req_payload, encode_gen_emm_req_payload};

        let (state, _cas_id, _broadcaster_id, _km, _kw) = test_state();
        let cancel = Arc::new(AtomicBool::new(false));
        let server = VcasServerHandle::spawn("127.0.0.1:0", state, cancel).unwrap();

        let mut stream = TcpStream::connect(server.local_addr()).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        write_frame(
            &mut stream,
            &VcasFrame {
                cmd: VcasCmd::GenEmmReq,
                status: VcasStatus::Ok,
                payload: encode_gen_emm_req_payload(0),
            },
        )
        .unwrap();
        let gen_emm_res = read_frame(&mut stream).unwrap();
        assert_eq!(gen_emm_res.cmd, VcasCmd::GenEmmRes);
        assert_eq!(gen_emm_res.status, VcasStatus::Ok);
        let sections = decode_gen_emm_res_payload(&gen_emm_res.payload).unwrap();
        assert!(!sections.is_empty());
        for sec in &sections {
            for item in split_emm_section_payloads(sec).unwrap() {
                write_frame(
                    &mut stream,
                    &VcasFrame {
                        cmd: VcasCmd::EmmReq,
                        status: VcasStatus::Ok,
                        payload: item.to_vec(),
                    },
                )
                .unwrap();
                let emm_res = read_frame(&mut stream).unwrap();
                assert_eq!(emm_res.status, VcasStatus::Ok);
            }
        }

        write_frame(
            &mut stream,
            &VcasFrame {
                cmd: VcasCmd::GenEcmReq,
                status: VcasStatus::Ok,
                payload: encode_gen_ecm_req_payload(999, 0),
            },
        )
        .unwrap();
        let gen_ecm_res = read_frame(&mut stream).unwrap();
        assert_eq!(gen_ecm_res.cmd, VcasCmd::GenEcmRes);
        assert_eq!(gen_ecm_res.status, VcasStatus::Ok);
        let decoded_gen_ecm = decode_gen_ecm_res_payload(&gen_ecm_res.payload).unwrap();

        // 同一 elapsed_ms の再要求ではバージョンと暗号文が安定して一致する
        write_frame(
            &mut stream,
            &VcasFrame {
                cmd: VcasCmd::GenEcmReq,
                status: VcasStatus::Ok,
                payload: encode_gen_ecm_req_payload(999, 0),
            },
        )
        .unwrap();
        let gen_ecm_res_repeat = read_frame(&mut stream).unwrap();
        assert_eq!(gen_ecm_res_repeat.status, VcasStatus::Ok);
        let decoded_repeat = decode_gen_ecm_res_payload(&gen_ecm_res_repeat.payload).unwrap();
        assert_eq!(decoded_repeat.ecm_version, decoded_gen_ecm.ecm_version);
        assert_eq!(decoded_repeat.ecm_bytes, decoded_gen_ecm.ecm_bytes);

        write_frame(
            &mut stream,
            &VcasFrame {
                cmd: VcasCmd::EcmReq,
                status: VcasStatus::Ok,
                payload: encode_ecm_req_payload(999, &decoded_gen_ecm.ecm_bytes).unwrap(),
            },
        )
        .unwrap();
        let ecm_res = read_frame(&mut stream).unwrap();
        assert_eq!(ecm_res.status, VcasStatus::Ok);
        assert_eq!(
            decode_ecm_res_payload(&ecm_res.payload).unwrap(),
            (decoded_gen_ecm.ks_odd, decoded_gen_ecm.ks_even)
        );

        write_frame(
            &mut stream,
            &VcasFrame {
                cmd: VcasCmd::EcmReq,
                status: VcasStatus::Ok,
                payload: vec![0x00],
            },
        )
        .unwrap();
        let bad_ecm_req_len = read_frame(&mut stream).unwrap();
        assert_eq!(bad_ecm_req_len.cmd, VcasCmd::EcmRes);
        assert_eq!(bad_ecm_req_len.status, VcasStatus::InvalidPayload);

        write_frame(
            &mut stream,
            &VcasFrame {
                cmd: VcasCmd::GenEmmReq,
                status: VcasStatus::Ok,
                payload: vec![1; 7],
            },
        )
        .unwrap();
        let bad_emm_len = read_frame(&mut stream).unwrap();
        assert_eq!(bad_emm_len.cmd, VcasCmd::GenEmmRes);
        assert_eq!(bad_emm_len.status, VcasStatus::InvalidPayload);

        write_frame(
            &mut stream,
            &VcasFrame {
                cmd: VcasCmd::GenEcmReq,
                status: VcasStatus::Ok,
                payload: vec![0u8; 9],
            },
        )
        .unwrap();
        let bad_ecm_len = read_frame(&mut stream).unwrap();
        assert_eq!(bad_ecm_len.cmd, VcasCmd::GenEcmRes);
        assert_eq!(bad_ecm_len.status, VcasStatus::InvalidPayload);

        drop(stream);
        server.stop_and_join();
    }

    #[test]
    fn rejects_not_entitled_and_isolates_multiple_services() {
        use crate::cas::split_emm_section_payloads;
        use crate::vcas_proto::{encode_gen_ecm_req_payload, encode_gen_emm_req_payload};

        let cas_id = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
        let km = SecretKey128::from_hex("00112233445566778899aabbccddeeff").unwrap();
        let mut raw_state = VcasState::new(0x0005, cas_id, 1, km);
        raw_state.register_service(101, 1, true);
        raw_state.register_service(102, 2, true);
        raw_state.register_service(103, 2, false);
        let state = Arc::new(RwLock::new(raw_state));

        let cancel = Arc::new(AtomicBool::new(false));
        let server = VcasServerHandle::spawn("127.0.0.1:0", state, cancel).unwrap();
        let mut stream = TcpStream::connect(server.local_addr()).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        // 未登録SIDと非視聴許可SIDは NotEntitled を返す
        for blocked_sid in [998u16, 103u16] {
            write_frame(
                &mut stream,
                &VcasFrame {
                    cmd: VcasCmd::GenEcmReq,
                    status: VcasStatus::Ok,
                    payload: encode_gen_ecm_req_payload(blocked_sid, 0),
                },
            )
            .unwrap();
            let gen_ecm_res = read_frame(&mut stream).unwrap();
            assert_eq!(gen_ecm_res.cmd, VcasCmd::GenEcmRes);
            assert_eq!(gen_ecm_res.status, VcasStatus::NotEntitled);

            write_frame(
                &mut stream,
                &VcasFrame {
                    cmd: VcasCmd::EcmReq,
                    status: VcasStatus::Ok,
                    payload: encode_ecm_req_payload(blocked_sid, &[0u8; 84]).unwrap(),
                },
            )
            .unwrap();
            let ecm_res = read_frame(&mut stream).unwrap();
            assert_eq!(ecm_res.cmd, VcasCmd::EcmRes);
            assert_eq!(ecm_res.status, VcasStatus::NotEntitled);
        }

        // 複数事業者が同一 CAS_module_ID を使う場合は別セクションへ分離されて返る
        write_frame(
            &mut stream,
            &VcasFrame {
                cmd: VcasCmd::GenEmmReq,
                status: VcasStatus::Ok,
                payload: encode_gen_emm_req_payload(0),
            },
        )
        .unwrap();
        let gen_emm_res = read_frame(&mut stream).unwrap();
        assert_eq!(gen_emm_res.status, VcasStatus::Ok);
        let sections = decode_gen_emm_res_payload(&gen_emm_res.payload).unwrap();
        assert_eq!(sections.len(), 2);
        for sec in &sections {
            let items = split_emm_section_payloads(sec).unwrap();
            assert_eq!(items.len(), 1);
            write_frame(
                &mut stream,
                &VcasFrame {
                    cmd: VcasCmd::EmmReq,
                    status: VcasStatus::Ok,
                    payload: items[0].to_vec(),
                },
            )
            .unwrap();
            assert_eq!(read_frame(&mut stream).unwrap().status, VcasStatus::Ok);
        }

        for sid in [101u16, 102u16] {
            write_frame(
                &mut stream,
                &VcasFrame {
                    cmd: VcasCmd::GenEcmReq,
                    status: VcasStatus::Ok,
                    payload: encode_gen_ecm_req_payload(sid, 0),
                },
            )
            .unwrap();
            let gen_ecm_res = read_frame(&mut stream).unwrap();
            assert_eq!(gen_ecm_res.status, VcasStatus::Ok);
            let gen = decode_gen_ecm_res_payload(&gen_ecm_res.payload).unwrap();

            write_frame(
                &mut stream,
                &VcasFrame {
                    cmd: VcasCmd::EcmReq,
                    status: VcasStatus::Ok,
                    payload: encode_ecm_req_payload(sid, &gen.ecm_bytes).unwrap(),
                },
            )
            .unwrap();
            let ecm_res = read_frame(&mut stream).unwrap();
            assert_eq!(ecm_res.status, VcasStatus::Ok);
            assert_eq!(
                decode_ecm_res_payload(&ecm_res.payload).unwrap(),
                (gen.ks_odd, gen.ks_even)
            );
        }

        drop(stream);
        server.stop_and_join();
    }

    #[test]
    fn stops_promptly_on_slow_drip_client() {
        use crate::vcas_proto::{VCAS_MAGIC, VCAS_PROTO_VERSION};
        use std::io::Write;

        let (state, _, _, _, _) = test_state();
        let cancel = Arc::new(AtomicBool::new(false));
        let server = VcasServerHandle::spawn("127.0.0.1:0", state, cancel).unwrap();
        let addr = server.local_addr();

        let drip_stop = Arc::new(AtomicBool::new(false));
        let drip_stop_thread = Arc::clone(&drip_stop);
        let drip_thread = thread::spawn(move || {
            let mut stream = TcpStream::connect(addr).unwrap();
            let header = [
                VCAS_MAGIC,
                VCAS_PROTO_VERSION,
                VcasCmd::EmmReq.as_u8(),
                VcasStatus::Ok.as_u8(),
                0x00,
                0x64,
            ];
            if stream.write_all(&header).is_err() {
                return;
            }
            for _ in 0..100 {
                if drip_stop_thread.load(Ordering::Acquire) {
                    break;
                }
                if stream.write_all(&[0xAA]).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
        });

        thread::sleep(Duration::from_millis(150));
        let stop_start = Instant::now();
        server.stop_and_join();
        assert!(
            stop_start.elapsed() < Duration::from_secs(1),
            "Slow-drip 接続中でも 1 秒未満で停止すべき"
        );
        drip_stop.store(true, Ordering::Release);
        drip_thread.join().unwrap();
    }

    #[test]
    fn disconnects_slow_client_after_frame_deadline() {
        use crate::vcas_proto::{VCAS_MAGIC, VCAS_PROTO_VERSION};
        use std::io::Write;

        let (state, _, _, _, _) = test_state();
        let cancel = Arc::new(AtomicBool::new(false));
        let server = VcasServerHandle::spawn_with_options(
            "127.0.0.1:0",
            state,
            cancel,
            Duration::from_millis(300),
            VcasServerRole::Full,
        )
        .unwrap();
        let mut stream = TcpStream::connect(server.local_addr()).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        let header = [
            VCAS_MAGIC,
            VCAS_PROTO_VERSION,
            VcasCmd::EmmReq.as_u8(),
            VcasStatus::Ok.as_u8(),
            0x00,
            0xC8,
        ];
        stream.write_all(&header).unwrap();

        let start = Instant::now();
        let mut disconnected = false;
        for _ in 0..40 {
            if stream.write_all(&[0x55]).is_err() {
                disconnected = true;
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert!(
            disconnected || read_frame(&mut stream).is_err(),
            "フレーム受信デッドライン超過後は切断されるべき"
        );
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "デッドライン超過から速やかに切断されるべき"
        );
        server.stop_and_join();
    }

    #[test]
    fn enforces_command_matrix_for_all_server_roles() {
        use crate::vcas_proto::{encode_gen_ecm_req_payload, encode_gen_emm_req_payload};

        let roles = [
            (VcasServerRole::Full, true, true, true, true, true),
            (VcasServerRole::DecodeOnly, true, true, true, false, false),
            (VcasServerRole::EncodeOnly, true, false, false, true, true),
        ];

        for (role, allow_init, allow_emm, allow_ecm, allow_gen_emm, allow_gen_ecm) in roles {
            let (state, _cas_id, _bid, _km, _kw) = test_state();
            let cancel = Arc::new(AtomicBool::new(false));
            let server =
                VcasServerHandle::spawn_with_role("127.0.0.1:0", state, cancel, role).unwrap();
            let mut stream = TcpStream::connect(server.local_addr()).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();

            let requests = [
                (VcasCmd::InitReq, VcasCmd::InitRes, Vec::new(), allow_init),
                (
                    VcasCmd::GenEmmReq,
                    VcasCmd::GenEmmRes,
                    encode_gen_emm_req_payload(0),
                    allow_gen_emm,
                ),
                (
                    VcasCmd::GenEcmReq,
                    VcasCmd::GenEcmRes,
                    encode_gen_ecm_req_payload(999, 0),
                    allow_gen_ecm,
                ),
                (VcasCmd::EmmReq, VcasCmd::EmmRes, vec![0u8; 4], allow_emm),
                (
                    VcasCmd::EcmReq,
                    VcasCmd::EcmRes,
                    encode_ecm_req_payload(999, &[0u8; 4]).unwrap(),
                    allow_ecm,
                ),
            ];

            for (req_cmd, expected_res_cmd, payload, allowed) in requests {
                write_frame(
                    &mut stream,
                    &VcasFrame {
                        cmd: req_cmd,
                        status: VcasStatus::Ok,
                        payload,
                    },
                )
                .unwrap();
                let res = read_frame(&mut stream).unwrap();
                assert_eq!(res.cmd, expected_res_cmd, "role={role:?} cmd={req_cmd:?}");
                if allowed {
                    assert_ne!(
                        res.status,
                        VcasStatus::UnsupportedCmd,
                        "role={role:?} cmd={req_cmd:?} should be allowed"
                    );
                } else {
                    assert_eq!(
                        res.status,
                        VcasStatus::UnsupportedCmd,
                        "role={role:?} cmd={req_cmd:?} should be rejected"
                    );
                    assert!(res.payload.is_empty());
                }
            }

            drop(stream);
            server.stop_and_join();
        }
    }
}
