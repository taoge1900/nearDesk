//! Headless client of the existing authenticated NearDesk port-forward path.
//! Tool requests carry no password. Login uses saved credentials or the peer's normal approval flow.
use crate::{
    client::{self, Client, Data, Interface, LoginConfigHandler},
    kcp_stream::KcpStream,
};
use async_trait::async_trait;
use base::message_proto::{
    login_response, message, misc, Hash, Message, PeerInfo, TestDelay, WindowsSession,
};
use hbb_common::{
    config::LocalConfig,
    futures::{SinkExt, StreamExt},
    protobuf::Message as _,
    rendezvous_proto::ConnType,
    tokio,
    tokio_util::codec::{BytesCodec, Framed},
    Stream,
};
use std::{
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

#[derive(Clone)]
struct Headless {
    handler: Arc<RwLock<LoginConfigHandler>>,
    sender: tokio::sync::mpsc::UnboundedSender<Data>,
    profile: Option<std::sync::mpsc::SyncSender<PeerInfo>>,
    ssh_peer_pin: Option<Vec<u8>>,
    login_detail: Arc<Mutex<Option<String>>>,
    cancelled: Arc<tokio::sync::Notify>,
}

struct SshLogin {
    reply: Option<std::sync::mpsc::SyncSender<PeerInfo>>,
    public: String,
    pin: Option<Vec<u8>>,
}

#[async_trait]
impl Interface for Headless {
    fn send(&self, data: Data) {
        let _ = self.sender.send(data);
    }
    fn msgbox(&self, kind: &str, title: &str, text: &str, _link: &str) {
        // handle_hash offers password entry before the peer has answered. It also sends
        // an empty-password login so the peer can apply its normal approval policy.
        // Only a successful peer LoginResponse can open the tunnel.
        if matches!(kind, "input-password" | "wait-remote-accept-nook") {
            *self.login_detail.lock().unwrap() = Some("Waiting for the remote side to approve the NearDesk session".into());
            return;
        }
        let detail = if !text.is_empty() { text } else if !title.is_empty() { title } else { kind };
        *self.login_detail.lock().unwrap() = Some(format!(
            "NearDesk login needs attention: {detail}. Pair this device in NearDesk first."
        ));
        // Insecure transport, rejected credentials and 2FA still require local UI
        // attention. The Agent never approves these prompts on the caller's behalf.
        self.cancelled.notify_one();
    }
    fn handle_login_error(&self, error: &str) -> bool {
        if error == client::LOGIN_MSG_NO_PASSWORD_ACCESS {
            self.msgbox("wait-remote-accept-nook", "", "", "");
            return true;
        }
        *self.login_detail.lock().unwrap() = Some(format!("NearDesk login refused: {error}"));
        false
    }
    fn handle_peer_info(&self, info: PeerInfo) {
        if let Some(profile) = &self.profile { let _ = profile.try_send(info); }
        *self.login_detail.lock().unwrap() = None;
    }
    fn set_multiple_windows_session(&self, _sessions: Vec<WindowsSession>) {
        self.msgbox("", "", "Select a Windows user session in NearDesk", "");
    }
    async fn handle_hash(&self, password: &str, hash: Hash, peer: &mut Stream) -> bool {
        client::handle_hash(self.handler.clone(), password, hash, self, peer).await
    }
    async fn handle_login_from_ui(
        &self,
        _user: String,
        _os_password: String,
        _password: String,
        _remember: bool,
        _peer: &mut Stream,
    ) {
    }
    async fn handle_test_delay(&self, delay: TestDelay, peer: &mut Stream) {
        // The host drains its outstanding probe before switching to raw forwarding.
        client::handle_test_delay(delay, peer).await;
    }
    fn get_lch(&self) -> Arc<RwLock<LoginConfigHandler>> {
        self.handler.clone()
    }
}

// UDP/IPv6 streams borrow their I/O from KcpStream. Returning just Stream from
// login drops that owner and closes the channel before the Agent can handshake.
// Keep all connection guards with the stream through the last forwarded byte.
struct NativeTunnel {
    stream: Stream,
    _kcp: Option<KcpStream>,
    _health: Option<tokio::sync::mpsc::UnboundedSender<()>>,
}

#[cfg(windows)]
pub(crate) async fn standby_dial(id: &str, pin: &[u8]) -> hbb_common::ResultType<(
    Stream, Option<KcpStream>, Option<tokio::sync::mpsc::UnboundedSender<()>>, client::TransportKind,
)> {
    let (sender, _receiver) = tokio::sync::mpsc::unbounded_channel();
    let mut handler = LoginConfigHandler::default();
    handler.initialize(id.into(), ConnType::PORT_FORWARD, None, false, None, None, None);
    let ui = Headless { handler: Arc::new(RwLock::new(handler)), sender, profile: None,
        ssh_peer_pin: None, login_detail: Default::default(), cancelled: Default::default() };
    let key = crate::get_key(false).await;
    let token = LocalConfig::get_option("access_token");
    let dial = Box::pin(Client::start(id, &key, &token, ConnType::PORT_FORWARD, ui));
    // The park's dial uses the same punch path, whose retry ladder now covers a
    // measured 30-60 s peer silent window; the outer timeout must not cut it short.
    let ((stream, direct, identity, kcp, kind), (feedback, server)) = tokio::time::timeout(
        Duration::from_secs(55), crate::agent_bridge::standby::PARKING.scope((), dial)).await??;
    if !direct || !stream.is_secured() || identity.as_deref() != Some(pin) {
        hbb_common::anyhow::bail!("standby peer identity was not verified");
    }
    Ok((stream, kcp, client::hc_connection(feedback, server, &token).await, kind))
}

/// The signaling server can finish without returning a peer address. This is
/// before NearDesk login, pairing and Agent request dispatch.
async fn negotiate<T, F, Fut>(deadline: tokio::time::Instant, mut start: F) -> Result<T, String>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, String>>,
{
    let error = match start().await {
        Ok(transport) => return Ok(transport),
        Err(error) => error,
    };
    if !matches!(error.as_str(),
        "Failed to connect via rendezvous server" | "Failed to connect via rendezvous server: Please try later")
        || deadline.saturating_duration_since(tokio::time::Instant::now()) < Duration::from_secs(3)
    {
        return Err(error);
    }
    // Leave the outer login deadline enough time to deliver the original diagnostic.
    match tokio::time::timeout_at(deadline - Duration::from_millis(100), start()).await {
        Ok(result) => result,
        Err(_) => Err(format!("{error} (second negotiation timed out)")),
    }
}

async fn open_tunnel(
    id: &str,
    port: u16,
    network_failure: Option<&std::sync::atomic::AtomicBool>,
    interface: &Headless,
    receiver: &mut tokio::sync::mpsc::UnboundedReceiver<Data>,
    key: &str,
    token: &str,
    deadline: tokio::time::Instant,
) -> Result<NativeTunnel, String> {
    let dial = negotiate(deadline, || async {
        let connect = Box::pin(Client::start(id, key, token, ConnType::PORT_FORWARD, interface.clone()));
        // Background work must not take the parked interactive transport; see
        // agent_bridge::standby::BACKGROUND.
        #[cfg(windows)]
        let connect = crate::agent_bridge::standby::BACKGROUND.scope((), connect);
        connect.await.map_err(|error| error.to_string())
    });
    let ((stream, direct, pk, kcp, _kind), (feedback, rendezvous)) =
        if let Some(failure) = network_failure {
            let result = tokio::time::timeout_at(deadline - Duration::from_millis(250), dial).await;
            if interface.login_detail.lock().unwrap().is_none() && match &result {
                Err(_) => true,
                Ok(Err(reason)) => crate::agent_bridge::ssh::dial_unavailable(reason),
                Ok(Ok(_)) => false,
            } {
                failure.store(true, std::sync::atomic::Ordering::Release);
            }
            result.map_err(|_| "NearDesk transport timed out")??
        } else {
            dial.await?
        };
    interface.update_direct(Some(direct));
    if interface.ssh_peer_pin.as_ref().is_some_and(|pin| pk.as_ref() != Some(pin)) {
        return Err("SSH 对端设备身份与配对记录不符".into());
    }
    if !direct {
        return Err("Agent native connection requires a direct NearDesk path".into());
    }
    if !stream.is_secured() {
        return Err("Agent native connection requires an authenticated NearDesk transport".into());
    }
    let tunnel = NativeTunnel {
        stream,
        _kcp: kcp,
        _health: client::hc_connection(feedback, rendezvous, token).await,
    };
    interface.handler.write().unwrap().port_forward = ("127.0.0.1".into(), i32::from(port));
    finish_login(tunnel, interface, receiver).await
}

async fn finish_login(
    mut tunnel: NativeTunnel,
    interface: &Headless,
    receiver: &mut tokio::sync::mpsc::UnboundedReceiver<Data>,
) -> Result<NativeTunnel, String> {
    // The outer connection deadline also bounds waiting for peer approval. The
    // local socket is not exposed until login succeeds, so no prebuffer is needed.
    loop {
        tokio::select! {
            frame = tunnel.stream.next() => {
                let bytes = frame.ok_or("NearDesk peer closed during login")?
                    .map_err(|error| format!("NearDesk login: {error}"))?;
                interface.update_received(true);
                let message = Message::parse_from_bytes(&bytes).map_err(|error| error.to_string())?;
                match message.union {
                    Some(message::Union::Hash(hash)) => {
                        if !interface.handle_hash("", hash, &mut tunnel.stream).await {
                            return Err("NearDesk login was cancelled".into());
                        }
                    }
                    Some(message::Union::LoginResponse(response)) => match response.union {
                        Some(login_response::Union::Error(error)) => {
                            if !interface.handle_login_error(&error) {
                                return Err(format!("NearDesk login refused: {error}"));
                            }
                        }
                        Some(login_response::Union::PeerInfo(info)) => {
                            interface.handle_peer_info(info);
                            tunnel.stream.set_raw();
                            return Ok(tunnel);
                        }
                        _ => {}
                    },
                    Some(message::Union::TestDelay(delay)) => {
                        interface.handle_test_delay(delay, &mut tunnel.stream).await;
                    }
                    Some(message::Union::Misc(value)) => {
                        if let Some(misc::Union::CloseReason(reason)) = value.union {
                            return Err(format!("NearDesk peer closed: {reason}"));
                        }
                    }
                    _ => {}
                }
            }
            data = receiver.recv() => match data {
                Some(Data::Message(message)) => tunnel.stream.send(&message).await.map_err(|error| error.to_string())?,
                Some(Data::Close) | None => return Err("NearDesk login was cancelled".into()),
                _ => {}
            },
        }
    }
}

/// Blocking boundary, invoked only by the Agent's dedicated controller thread.
pub(crate) fn connect(
    peer: &neardesk_agent::native::Peer,
    budget: Duration,
) -> Result<std::net::TcpStream, String> {
    connect_port(&peer.id, peer.agent_port, budget, None)
}

pub(crate) fn connect_port(
    id: &str, port: u16, budget: Duration,
    network_failure: Option<Arc<std::sync::atomic::AtomicBool>>,
) -> Result<std::net::TcpStream, String> {
    connect_native(id, port, budget, network_failure, None)
}

pub(crate) fn connect_ssh_port(id: &str, port: u16, failure: Arc<std::sync::atomic::AtomicBool>, pin: Vec<u8>) -> Result<std::net::TcpStream, String> {
    connect_native(id, port, Duration::from_secs(15), Some(failure), Some(SshLogin { reply: None, public: String::new(), pin: Some(pin) }))
}

/// A multiplex login returns authenticated peer information without opening a remote TCP channel.
pub(crate) fn ssh_peer_info_with_key(id: &str, failure: Arc<std::sync::atomic::AtomicBool>, key: String, pin: Option<Vec<u8>>) -> Result<PeerInfo, String> {
    let (reply, info) = std::sync::mpsc::sync_channel(1);
    drop(connect_native(id, 0, Duration::from_secs(15), Some(failure), Some(SshLogin { reply: Some(reply), public: key, pin }))?);
    info.try_recv().map_err(|_| "对方未返回终端信息".into())
}

#[cfg(windows)]
pub(crate) fn tail_certificate(id: &str, ip: std::net::IpAddr, pin: &[u8], public: String) -> Result<PeerInfo,String> {
    let id = id.to_owned();
    let pin = pin.to_vec();
    // This API is also called from FFI hosts which own a Tokio runtime.
    std::thread::Builder::new().name("neardesk-tail-cert".into()).spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
        rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(8),async {
                let socket = tokio::net::TcpStream::connect((ip,crate::agent_bridge::standby::CERT_PORT)).await.map_err(|e| e.to_string())?;
                let local = socket.local_addr().map_err(|e| e.to_string())?;
                let stream = crate::agent_bridge::standby::pinned_inner(Stream::from(socket,local), &id, &pin).await.map_err(|e| e.to_string())?;
                let (sender,mut receiver) = tokio::sync::mpsc::unbounded_channel();
                let (profile,reply) = std::sync::mpsc::sync_channel(1);
                let mut handler = LoginConfigHandler::default();
                handler.initialize(id,ConnType::PORT_FORWARD,None,false,None,None,None);
                handler.ssh_login = true;
                handler.ssh_login_key = public;
                handler.ssh_verified_key = Some(pin.clone());
                handler.port_forward_multiplex = true;
                handler.port_forward = ("127.0.0.1".into(),0);
                let ui = Headless { handler: Arc::new(RwLock::new(handler)), sender, profile: Some(profile),
                    ssh_peer_pin: Some(pin), login_detail: Default::default(), cancelled: Default::default() };
                finish_login(NativeTunnel { stream, _kcp:None, _health:None }, &ui, &mut receiver).await?;
                reply.try_recv().map_err(|_| "缺少对端证书响应".into())
            }).await.map_err(|_| "Tailscale certificate timed out".to_owned())?
        })
    }).map_err(|e| e.to_string())?.join().map_err(|_| "Tailscale certificate worker stopped".to_owned())?
}

fn connect_native(id: &str, port: u16, budget: Duration,
    network_failure: Option<Arc<std::sync::atomic::AtomicBool>>,
    ssh: Option<SshLogin>,
) -> Result<std::net::TcpStream, String> {
    let id = id.to_owned();
    let (result, receive) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new().name("neardesk-agent-tunnel".into()).spawn(move || {
        // The runtime belongs to this dedicated thread and lives until the tunnel closes.
        let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
            Ok(runtime) => runtime,
            Err(error) => { let _ = result.send(Err(error.to_string())); return; }
        };
        runtime.block_on(async move {
            let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel();
            let mut handler = LoginConfigHandler::default();
            handler.initialize(id.clone(), ConnType::PORT_FORWARD, None, false, None, None, None);
            let (profile, ssh_peer_pin) = match ssh {
                Some(ssh) => {
                    handler.ssh_login = ssh.pin.is_some();
                    handler.ssh_login_key = ssh.public;
                    (ssh.reply, ssh.pin)
                }
                None => (None, None),
            };
            handler.port_forward_multiplex = profile.is_some();
            let interface = Headless { handler: Arc::new(RwLock::new(handler)), sender, profile, ssh_peer_pin, login_detail: Arc::new(Mutex::new(None)), cancelled: Arc::new(tokio::sync::Notify::new()) };
            let deadline = tokio::time::Instant::now() + budget;
            let connected = tokio::time::timeout_at(deadline, async {
                // Use the same rendezvous credentials as GUI sessions; the pinned Agent key
                // authenticates the separate Agent channel after this tunnel is established.
                let token = LocalConfig::get_option("access_token");
                let key = crate::get_key(false).await;
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.map_err(|e| e.to_string())?;
                let local = tokio::net::TcpStream::connect(listener.local_addr().map_err(|e| e.to_string())?).await.map_err(|e| e.to_string())?;
                let expected = local.local_addr().map_err(|e| e.to_string())?;
                let forward = loop {
                    let (socket, address) = listener.accept().await.map_err(|e| e.to_string())?;
                    if address == expected { break socket; }
                };
                let forward = Framed::new(forward, BytesCodec::new());
                let stream = tokio::select! {
                    result = open_tunnel(&id, port, network_failure.as_deref(), &interface, &mut receiver, &key, &token, deadline) => result?,
                    _ = interface.cancelled.notified() => {
                        return Err(interface.login_detail.lock().unwrap().clone()
                            .unwrap_or_else(|| "NearDesk native login did not complete".into()));
                    }
                };
                let local = local.into_std().map_err(|e| e.to_string())?;
                local.set_nonblocking(false).map_err(|e| e.to_string())?;
                Ok((local, forward, stream))
            }).await;
            match connected {
                Ok(Ok((local, forward, stream))) => {
                    if result.send(Ok(local)).is_ok() {
                        if let Err(error) = forward_tunnel(forward, stream).await {
                            hbb_common::log::debug!("Agent native tunnel ended: {error}");
                        }
                    }
                }
                Ok(Err(error)) => { let _ = result.send(Err(error)); }
                Err(_) => {
                    let detail = interface.login_detail.lock().unwrap().clone();
                    let message = detail.map(|detail| format!("NearDesk native connection timed out: {detail}"))
                        .unwrap_or_else(|| "NearDesk native connection timed out".into());
                    let _ = result.send(Err(message));
                }
            }
        });
    }).map_err(|e| e.to_string())?;
    receive
        .recv_timeout(budget + Duration::from_secs(1))
        .map_err(|e| format!("NearDesk native connection: {e}"))?
}

// Keep byte counts and failure context in the Agent adapter without changing GUI forwarding.
async fn forward_tunnel(
    mut local: Framed<tokio::net::TcpStream, BytesCodec>,
    mut tunnel: NativeTunnel,
) -> Result<(), String> {
    let remote = &mut tunnel.stream;
    let (mut sent, mut received) = (0usize, 0usize);
    let result: Result<&str, String> = loop {
        tokio::select! {
            frame = local.next() => match frame {
                Some(Ok(bytes)) => {
                    let count = bytes.len();
                    if let Err(error) = remote.send_bytes(bytes.into()).await {
                        break Err(format!("write to peer: {error}"));
                    }
                    sent += count;
                }
                Some(Err(error)) => break Err(format!("read from local Agent: {error}")),
                None => break Ok("local Agent closed"),
            },
            frame = remote.next() => match frame {
                Some(Ok(bytes)) => {
                    let count = bytes.len();
                    if let Err(error) = local.send(bytes).await {
                        break Err(format!("write to local Agent: {error}"));
                    }
                    received += count;
                }
                Some(Err(error)) => break Err(format!("read from peer: {error}")),
                None => break Ok("peer closed"),
            },
        }
    };
    let reason = match &result { Ok(reason) => *reason, Err(error) => error.as_str() };
    hbb_common::log::info!("Agent native forwarding ended: {reason}; sent={sent}, received={received}");
    result.map(|_| ())
}

#[cfg(all(test, windows))]
#[path = "agent_native/desktop_measurement.rs"]
mod desktop_measurement;

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::futures::FutureExt;

    #[cfg(windows)]
    #[test]
    fn background_dial_fits_default_windows_thread_stack() {
        // Construct only. No device, saved identity or network access needed.
        let standby = standby_dial("test", &[]);
        let bytes = std::mem::size_of_val(&standby);
        assert!(bytes < 64 * 1024, "standby dial future occupies {} bytes", bytes);
    }

    #[tokio::test]
    #[ignore = "measures three consecutive transports to one explicitly selected saved test contact"]
    async fn paired_contact_transport_without_login() {
        use hbb_common::config::{PeerConfig, APP_NAME};

        let id = std::env::var("NEARDESK_TEST_CONTACT_ID").expect("select a saved test contact");
        assert!((6..=16).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_digit()));
        assert_eq!(std::env::var("RUSTDESK_APP_NAME").as_deref(), Ok("NearDesk"));
        *APP_NAME.write().unwrap() = "NearDesk".into();
        hbb_common::init_log(false, &std::env::temp_dir().join("e2e").to_string_lossy());
        assert!(PeerConfig::exists(&id), "test contact must already be saved");

        let key = crate::get_key(false).await;
        let token = LocalConfig::get_option("access_token");
        // A soak of rapid reconnects: the peer answers the punch only after building
        // a WebRTC answer, so a run of sessions can exhaust its answerers. Let the
        // test turn offers off to prove that is what stalls the later attempts.
        let webrtc_off = std::env::var("NEARDESK_TEST_WEBRTC").as_deref() == Ok("0");
        if webrtc_off {
            LocalConfig::set_option("enable-webrtc".to_owned(), "N".to_owned());
        }
        let attempts: usize = std::env::var("NEARDESK_TEST_ATTEMPTS").ok()
            .and_then(|value| value.parse().ok()).unwrap_or(3);
        let gap_ms: u64 = std::env::var("NEARDESK_TEST_GAP_MS").ok()
            .and_then(|value| value.parse().ok()).unwrap_or(2000);
        let mut outcomes = Vec::new();
        for attempt in 1..=attempts {
            let mut handler = LoginConfigHandler::default();
            handler.initialize(id.clone(), ConnType::DEFAULT_CONN, None, false, None, None, None);
            let (sender, _receiver) = tokio::sync::mpsc::unbounded_channel();
            let interface = Headless {
                profile: None,
                ssh_peer_pin: None,
                handler: Arc::new(RwLock::new(handler)),
                sender,
                login_detail: Arc::new(Mutex::new(None)),
                cancelled: Arc::new(tokio::sync::Notify::new()),
            };
            let start = std::time::Instant::now();
            // Client::start finishes the transport handshake. Dropping its result here
            // sends neither a LoginRequest nor a response to the password challenge.
            let result = tokio::time::timeout(Duration::from_secs(75),
                Client::start(&id, &key, &token, ConnType::DEFAULT_CONN, interface)).await;
            let (state, transport, detail) = match result {
                Ok(Ok(((stream, direct, _, _kcp, kind), _))) if direct && stream.is_secured() => {
                    if crate::nearlink_transport::mode() == crate::nearlink_transport::Mode::Only
                        && kind != crate::client::TransportKind::Nearlink {
                        ("unexpected_transport", kind.label(), String::new())
                    } else {
                        ("secure_direct", kind.label(), String::new())
                    }
                }
                Ok(Ok(_)) => ("unverified_transport", "", String::new()),
                Ok(Err(error)) => {
                    let text = error.to_string();
                    if text.contains("via rendezvous server") {
                        ("signaling_failed", "", text)
                    } else {
                        ("transport_failed", "", text)
                    }
                }
                Err(_) => ("timed_out", "", String::new()),
            };
            println!("paired-transport {}", serde_json::json!({
                "attempt": attempt, "state": state, "transport": transport,
                "elapsed_ms": start.elapsed().as_millis(), "error": detail,
            }));
            outcomes.push(state);
            tokio::time::sleep(Duration::from_millis(gap_ms)).await;
        }
        if webrtc_off {
            LocalConfig::set_option("enable-webrtc".to_owned(), "Y".to_owned());
        }
        assert!(outcomes.iter().all(|state| *state == "secure_direct"), "{outcomes:?}");
    }

    // Reproduces the 2026-11-25 rendezvous mislabel on a controlled signaling endpoint: the
    // punch response carries `is_local: true` with 192.168.43.6, a private address on another
    // network, while the peer itself is real and reachable over IPv6. The candidate filter must
    // drop the foreign IPv4 address and the connection must still be established on the
    // surviving IPv6 path. The endpoint is a local proxy in front of the real rendezvous server
    // (it rewrites only the punch response), so the peer sees an ordinary punch and answers with
    // its live IPv6 endpoint and signed key.
    //
    // Run explicitly with the peer online:
    //   NEARDESK_E2E_PEER=<id> NEARDESK_E2E_RENDEZVOUS=<proxy host:port> \
    //     cargo test --release --lib --features hwcodec,vram,flutter \
    //     agent_native::tests::forged_foreign_private_punch_response_is_filtered \
    //     -- --ignored --exact --nocapture
    #[tokio::test]
    #[ignore = "requires a live peer behind a rewriting signaling endpoint"]
    async fn forged_foreign_private_punch_response_is_filtered() {
        use hbb_common::config::APP_NAME;

        let peer = std::env::var("NEARDESK_E2E_PEER").expect("select the peer to verify");
        let rendezvous = std::env::var("NEARDESK_E2E_RENDEZVOUS").expect("select the signaling endpoint");
        *APP_NAME.write().unwrap() = "NearDesk".into();
        // A role of its own keeps the connection log out of the production tray/UI files, so the
        // filter decision and the winning transport can be read back after the run.
        hbb_common::init_log(false, "e2e");
        let key = crate::get_key(false).await;
        let target = format!("{peer}@{rendezvous}?key={key}");
        let mut handler = LoginConfigHandler::default();
        handler.initialize(target, ConnType::DEFAULT_CONN, None, false, None, None, None);
        // initialize() normalizes the id: the server key is kept in other_server, not in the id.
        let connect_id = handler.get_id().to_owned();
        assert_eq!(connect_id, format!("{peer}@{rendezvous}"));
        let (sender, _receiver) = tokio::sync::mpsc::unbounded_channel();
        let interface = Headless {
            profile: None,
            ssh_peer_pin: None,
            handler: Arc::new(RwLock::new(handler)),
            sender,
            login_detail: Arc::new(Mutex::new(None)),
            cancelled: Arc::new(tokio::sync::Notify::new()),
        };
        let start = std::time::Instant::now();
        let result = tokio::time::timeout(Duration::from_secs(30),
            Client::start(&connect_id, &key, "", ConnType::DEFAULT_CONN, interface)).await;
        let (state, transport) = match result {
            Ok(Ok(((stream, direct, _, _kcp, kind), _))) if direct && stream.is_secured() => {
                ("secure_direct", kind.label())
            }
            Ok(Ok(_)) => ("unverified_transport", ""),
            Ok(Err(error)) if error.to_string().contains("via rendezvous server") => ("signaling_failed", ""),
            Ok(Err(_)) => ("transport_failed", ""),
            Err(_) => ("timed_out", ""),
        };
        println!("forged-filter {}", serde_json::json!({
            "state": state, "transport": transport, "elapsed_ms": start.elapsed().as_millis(),
        }));
        assert_eq!(state, "secure_direct");
    }

    #[tokio::test]
    async fn retry_only_an_unresolved_rendezvous_before_login_within_budget() {
        for (first, budget, attempts) in [
            ("Failed to connect via rendezvous server: Please try later", 8, 2),
            ("Failed to connect via rendezvous server", 1, 1),
            ("NearDesk login refused: permission denied", 8, 1),
            ("peer identity mismatch", 8, 1),
            ("UDP candidate search timed out", 8, 1),
        ] {
            let mut calls = 0;
            let result = negotiate(tokio::time::Instant::now() + Duration::from_secs(budget), || {
                calls += 1;
                std::future::ready(if calls == 1 { Err(first.to_owned()) } else { Ok(()) })
            }).await;
            assert_eq!(calls, attempts);
            assert_eq!(result.is_ok(), attempts == 2);
        }
    }

    fn headless() -> (Headless, tokio::sync::mpsc::UnboundedReceiver<Data>) {
        let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
        (Headless {
            profile: None,
            ssh_peer_pin: None,
            handler: Arc::new(RwLock::new(LoginConfigHandler::default())),
            sender,
            login_detail: Arc::new(Mutex::new(None)),
            cancelled: Arc::new(tokio::sync::Notify::new()),
        }, receiver)
    }

    #[test]
    fn password_prompt_waits_for_peer_without_granting_consent() {
        let (interface, mut receiver) = headless();
        interface.msgbox("input-password", "Password Required", "", "");
        assert!(interface.cancelled.notified().now_or_never().is_none());
        assert!(receiver.try_recv().is_err());
        assert!(interface.login_detail.lock().unwrap().is_some());
        assert!(interface.handle_login_error(client::LOGIN_MSG_NO_PASSWORD_ACCESS));
        assert!(interface.cancelled.notified().now_or_never().is_none());
        interface.handle_peer_info(PeerInfo::new());
        assert!(interface.login_detail.lock().unwrap().is_none());
    }

    #[test]
    fn peer_rejection_is_terminal_even_after_an_approval_notice() {
        for error in [client::LOGIN_MSG_PASSWORD_EMPTY, client::LOGIN_MSG_PASSWORD_WRONG,
            client::REQUIRE_2FA, client::LOGIN_MSG_2FA_WRONG, "No permission of IP tunneling"] {
            let (interface, mut receiver) = headless();
            assert!(interface.handle_login_error(client::LOGIN_MSG_NO_PASSWORD_ACCESS));
            assert!(!interface.handle_login_error(error));
            assert!(interface.login_detail.lock().unwrap().as_deref().unwrap().contains(error));
            assert!(receiver.try_recv().is_err());
        }
    }

    #[tokio::test]
    async fn tunnel_preserves_binary_bytes_in_both_directions() {
        use hbb_common::{tcp::FramedStream, tokio::io::{AsyncReadExt, AsyncWriteExt}};
        async fn pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let client = tokio::net::TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
            let (server, _) = listener.accept().await.unwrap();
            (client, server)
        }
        let (mut caller, local) = pair().await;
        let (remote, mut host) = pair().await;
        let address = remote.local_addr().unwrap();
        let mut remote = Stream::Tcp(FramedStream::from(remote, address));
        remote.set_raw();
        let tunnel = tokio::spawn(forward_tunnel(Framed::new(local, BytesCodec::new()),
            NativeTunnel { stream: remote, _kcp: None, _health: None }));
        tokio::time::timeout(Duration::from_secs(2), async {
            let request = b"\0native\xffrequest";
            caller.write_all(request).await.unwrap();
            let mut received = vec![0; request.len()];
            host.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, request);
            let response = b"\xffnative\0response";
            host.write_all(response).await.unwrap();
            let mut received = vec![0; response.len()];
            caller.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, response);
        }).await.unwrap();
        drop(caller);
        tokio::time::timeout(Duration::from_secs(1), tunnel).await.unwrap().unwrap().unwrap();
    }

    #[tokio::test]
    async fn login_keeps_kcp_alive_until_agent_disconnects() {
        use base::message_proto::LoginResponse;
        use hbb_common::{bytes::Bytes, tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::UdpSocket}};
        let client = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let server = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        client.connect(server.local_addr().unwrap()).await.unwrap();
        server.connect(client.local_addr().unwrap()).await.unwrap();
        let (client, server) = tokio::join!(
            KcpStream::connect(client, Duration::from_secs(5)),
            KcpStream::accept(server, Duration::from_secs(5), None),
        );
        let (kcp, stream) = client.unwrap();
        let (_server_kcp, mut server) = server.unwrap();
        let (health, mut health_receiver) = tokio::sync::mpsc::unbounded_channel();
        let (interface, mut receiver) = headless();
        let mut reply = LoginResponse::new();
        reply.set_peer_info(PeerInfo::new());
        let mut message = Message::new();
        message.set_login_response(reply);
        server.send(&message).await.unwrap();
        server.set_raw();
        let session = tokio::time::timeout(Duration::from_secs(2), finish_login(
            NativeTunnel { stream, _kcp: Some(kcp), _health: Some(health) },
            &interface, &mut receiver,
        )).await.unwrap().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut agent = tokio::net::TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (local, _) = listener.accept().await.unwrap();
        let forwarding = tokio::spawn(forward_tunnel(Framed::new(local, BytesCodec::new()), session));
        // Data must still flow after the login function has returned, in repeated
        // exchanges, while the transport and rendezvous owners stay alive.
        tokio::time::timeout(Duration::from_secs(5), async {
            for nonce in 0..3u8 {
                let request = [0, 255, nonce, 42];
                agent.write_all(&request).await.unwrap();
                let mut received = Vec::new();
                while received.len() < request.len() {
                    received.extend_from_slice(&server.next().await.unwrap().unwrap());
                }
                assert_eq!(received, request);
                server.send_bytes(Bytes::from(received)).await.unwrap();
                let mut echoed = [0; 4];
                agent.read_exact(&mut echoed).await.unwrap();
                assert_eq!(echoed, request);
                assert!(matches!(health_receiver.try_recv(), Err(tokio::sync::mpsc::error::TryRecvError::Empty)));
            }
        }).await.expect("KCP must survive login and forward Agent bytes");
        drop(agent);
        tokio::time::timeout(Duration::from_secs(2), forwarding).await.unwrap().unwrap().unwrap();
        assert!(health_receiver.recv().await.is_none());
    }

    #[tokio::test]
    async fn host_latency_probe_is_answered_before_raw_forwarding() {
        use hbb_common::{protobuf::Message as _, tcp::FramedStream};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(address).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let mut client = Stream::Tcp(FramedStream::from(client, address));
        let mut server = Stream::Tcp(FramedStream::from(server, address));
        let (interface, _) = headless();
        let mut probe = TestDelay { time: 123456, last_delay: 27, ..Default::default() };
        interface.handle_test_delay(probe.clone(), &mut client).await;
        let reply = tokio::time::timeout(Duration::from_secs(1), server.next())
            .await.expect("host probe must be answered").unwrap().unwrap();
        let reply = base::message_proto::Message::parse_from_bytes(&reply).unwrap();
        assert_eq!(reply.test_delay(), &probe);
        // A client-originated probe must not enter an echo loop.
        probe.from_client = true;
        interface.handle_test_delay(probe, &mut client).await;
        assert!(tokio::time::timeout(Duration::from_millis(30), server.next()).await.is_err());
    }

    #[test]
    fn local_security_prompts_still_cancel_without_approving() {
        for kind in ["insecure-connection-nocancel-hasclose", "input-2fa", "re-input-password"] {
            let (interface, mut receiver) = headless();
            interface.msgbox(kind, "Attention required", "", "");
            assert!(interface.cancelled.notified().now_or_never().is_some());
            assert!(receiver.try_recv().is_err());
            assert!(interface.login_detail.lock().unwrap().as_deref().unwrap().contains("Attention required"));
        }
    }
}
