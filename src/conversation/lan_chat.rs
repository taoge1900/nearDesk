//! Password-free, text-only LAN conversations. This channel never creates a LoginRequest,
//! grants access, or consumes the temporary password. Both ephemeral keys and device IDs
//! are bound to the paired identities before text enters a contact's history.
use super::{outbox, KIND_MARKDOWN, STATUS_SENT};
use base::message_proto::{message, Message};
use hbb_common::{
    anyhow::{anyhow, bail},
    config::{self, Config, LanPeers},
    protobuf::Message as _,
    sodiumoxide::crypto::{kx, secretbox, sign},
    tokio, ResultType, Stream,
};
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Mutex,
    time::Duration,
};

const MAX_TEXT: usize = 32768;
const MAX_FRAME: usize = MAX_TEXT * 6 + 2048;
const CHAT_PORT: u16 = (config::RENDEZVOUS_PORT + 3) as u16;
const BUDGET: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Hello {
    version: u32,
    from: String,
    to: String,
    name: String,
    platform: String,
    key: Vec<u8>,
    identity: Vec<u8>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum Frame {
    Hello(Hello),
    Ready { to: String, key: Vec<u8>, proof: Vec<u8> },
    Text { id: String, text: String, proof: Vec<u8> },
    Ack { id: String, error: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delivery {
    hello: Hello,
    ip: String,
    id: String,
    text: String,
    responder_key: Vec<u8>,
    proof: Vec<u8>,
}

#[derive(Default)]
pub(crate) struct Session {
    hello: Option<(Hello, kx::PublicKey)>,
    pending: bool,
    reply_key: Option<secretbox::Key>,
}

fn parse(raw: &str) -> ResultType<Frame> {
    if raw.len() > MAX_FRAME {
        bail!("LAN chat frame too large");
    }
    Ok(serde_json::from_str(raw)?)
}

pub(crate) fn valid_text(id: &str, text: &str) -> ResultType<()> {
    uuid::Uuid::parse_str(id)?;
    if text.trim().is_empty() || text.chars().count() > MAX_TEXT {
        bail!("消息不能为空，且不超过 32768 个字符");
    }
    Ok(())
}

fn validate_hello(hello: &Hello, local_id: &str) -> ResultType<()> {
    if !matches!(hello.version, 2 | 3)
        || hello.to != local_id
        || hello.from == local_id
        || !crate::common::is_valid_untrusted_peer_id(&hello.from)
        || hello.from.len() > 128
        || hello.name.chars().count() > 128
        || hello.platform.len() > 64
        || hello.key.len() != kx::PUBLICKEYBYTES
        || hello.identity.len() != sign::PUBLICKEYBYTES
    {
        bail!("Invalid LAN chat identity");
    }
    Ok(())
}

fn signing_key() -> ResultType<sign::SecretKey> {
    sign::SecretKey::from_slice(&Config::get_key_pair().0)
        .ok_or_else(|| anyhow!("本机设备身份不可用"))
}

fn contact_key(peer: &str) -> ResultType<sign::PublicKey> {
    super::contacts::verified_chat_key(peer)?
        .and_then(|key| sign::PublicKey::from_slice(&key))
        .ok_or_else(|| anyhow!("请先在 NearDesk 验证此联系人"))
}

fn transcript(hello: &Hello, responder_key: &[u8], message: Option<(&str, &str)>) -> ResultType<Vec<u8>> {
    Ok(serde_json::to_vec(&("NearDesk LAN chat v2", hello, responder_key, message))?)
}

fn verify(key: &sign::PublicKey, proof: &[u8], data: &[u8]) -> ResultType<()> {
    let signature = sign::Signature::from_bytes(proof).map_err(|_| anyhow!("无效的设备签名"))?;
    if !sign::verify_detached(&signature, data, key) { bail!("联系人身份验证失败"); }
    Ok(())
}

impl Delivery {
    fn verify(&self, expected: &sign::PublicKey) -> ResultType<()> {
        if self.hello.identity != expected.0 { bail!("联系人身份验证失败"); }
        if self.responder_key.len() != kx::PUBLICKEYBYTES { bail!("Invalid chat key"); }
        verify(expected, &self.proof, &transcript(&self.hello, &self.responder_key, Some((&self.id, &self.text)))?)
    }
}

fn on_subnet(peer: Ipv4Addr, local: Ipv4Addr, mask: Ipv4Addr) -> bool {
    let mask = u32::from(mask);
    let peer = u32::from(peer);
    let local = u32::from(local);
    mask != 0
        && peer != local
        && peer & mask == local & mask
        && peer & !mask != !mask
        && peer & !mask != 0
}

pub(crate) fn is_lan(ip: &str) -> bool {
    let Ok(IpAddr::V4(peer)) = ip.parse() else {
        return false;
    };
    if peer.is_loopback() || peer.is_unspecified() || peer.is_multicast() || peer.is_broadcast() {
        return false;
    }
    default_net::get_interfaces().into_iter().any(|interface| {
        interface
            .ipv4
            .into_iter()
            .any(|local| on_subnet(peer, local.addr, local.netmask))
    })
}

fn enabled() -> bool {
    config::option2bool(
        "enable-lan-discovery",
        &Config::get_option("enable-lan-discovery"),
    ) && !config::option2bool("stop-service", &Config::get_option("stop-service"))
}

async fn write_frame(stream: &mut Stream, frame: &Frame) -> ResultType<()> {
    let mut message = Message::new();
    message.set_lan_chat(serde_json::to_string(frame)?);
    stream.send(&message).await
}

impl Session {
    pub(crate) fn active(&self) -> bool {
        self.hello.is_some() || self.pending
    }

    async fn accept_frame(
        &mut self,
        frame: Frame,
        stream: &mut Stream,
        ip: &str,
        local_id: &str,
        signer: &sign::SecretKey,
    ) -> ResultType<Option<Delivery>> {
        match frame {
            Frame::Hello(hello) if !self.active() => {
                validate_hello(&hello, local_id)?;
                let peer_key = kx::PublicKey::from_slice(&hello.key)
                    .ok_or_else(|| anyhow!("Invalid chat key"))?;
                let (public, secret) = kx::gen_keypair();
                let (receive, send) = kx::server_session_keys(&public, &secret, &peer_key)
                    .map_err(|_| anyhow!("Invalid chat key exchange"))?;
                let proof = sign::sign_detached(&transcript(&hello, &public.0, None)?, signer);
                write_frame(
                    stream,
                    &Frame::Ready {
                        to: hello.from.clone(),
                        key: public.0.to_vec(),
                        proof: proof.as_ref().to_vec(),
                    },
                )
                .await?;
                stream.set_key(secretbox::Key(receive.0));
                self.reply_key = Some(secretbox::Key(send.0));
                self.hello = Some((hello, public));
                Ok(None)
            }
            Frame::Text { id, text, proof } if !self.pending => {
                valid_text(&id, &text)?;
                if proof.len() != sign::SIGNATUREBYTES { bail!("无效的设备签名"); }
                let (hello, responder_key) = self
                    .hello
                    .take()
                    .ok_or_else(|| anyhow!("Chat handshake required"))?;
                self.pending = true;
                // Each direction has its own key, so framing counters never reuse a nonce.
                stream.set_key(
                    self.reply_key
                        .take()
                        .ok_or_else(|| anyhow!("Missing reply key"))?,
                );
                Ok(Some(Delivery {
                    hello,
                    ip: ip.into(),
                    id,
                    text,
                    responder_key: responder_key.0.to_vec(),
                    proof,
                }))
            }
            _ => bail!("Invalid LAN chat sequence"),
        }
    }
}

pub(crate) async fn acknowledge(stream: &mut Stream, id: String, error: String) -> ResultType<()> {
    write_frame(stream, &Frame::Ack { id, error }).await
}

/// Runs in the interactive user's connection manager, never in the SYSTEM profile.
/// A repeated delivery ID folds to the same history entry and does not grant reverse access.
pub(crate) fn receive(delivery: Delivery) -> (String, String) {
    let id = delivery.id.clone();
    let result = (|| -> ResultType<()> {
        validate_hello(&delivery.hello, &Config::get_id())?;
        valid_text(&delivery.id, &delivery.text)?;
        delivery.verify(&contact_key(&delivery.hello.from)?)?;
        save_received(&delivery)?;
        Ok(())
    })();
    (id, result.err().map(|e| e.to_string()).unwrap_or_default())
}

fn save_received(delivery: &Delivery) -> ResultType<()> {
    static SAVE: Mutex<()> = Mutex::new(());
    let _guard = SAVE.lock().unwrap();
    if !outbox::receive(&delivery.hello.from, &delivery.id, &delivery.text, delivery.hello.version == 3)? {
        return Ok(());
    }
    // Store discovery/display metadata only. In particular, this is not an authenticated
    // incoming-contact marker and does not write a password, alias, or permission grant.
    let mut peers = LanPeers::load().peers;
    if let Some(peer) = peers.iter_mut().find(|peer| peer.id == delivery.hello.from) {
        peer.ip_mac.insert(delivery.ip.clone(), String::new());
        peer.online = true;
    } else {
        peers.push(config::DiscoveryPeer {
            id: delivery.hello.from.clone(),
            hostname: delivery
                .hello
                .name
                .chars()
                .filter(|c| !c.is_control())
                .collect(),
            platform: delivery.hello.platform.clone(),
            username: String::new(),
            ip_mac: std::collections::HashMap::from([(delivery.ip.clone(), String::new())]),
            online: true,
        });
    }
    LanPeers::store(&peers);
    Ok(())
}

async fn read_frame(stream: &mut Stream) -> ResultType<Frame> {
    loop {
        let bytes = stream
            .next()
            .await
            .ok_or_else(|| anyhow!("对方关闭了文字连接，请确认双方已更新 NearDesk"))??;
        let message = Message::parse_from_bytes(&bytes)?;
        match message.union {
            Some(message::Union::LanChat(raw)) => return parse(&raw),
            _ => bail!("对方未支持局域网文字聊天，请更新双方 NearDesk"),
        }
    }
}

async fn exchange(
    address: SocketAddr,
    hello: Hello,
    secret: kx::SecretKey,
    expected_peer: &sign::PublicKey,
    signer: &sign::SecretKey,
    id: &str,
    text: &str,
    recipient_key: Option<&str>,
) -> ResultType<()> {
    let socket = tokio::net::TcpStream::connect(address).await?;
    let mut stream = chat_stream(socket)?;
    write_frame(&mut stream, &Frame::Hello(hello.clone())).await?;
    let (receive_key, message_proof) = match read_frame(&mut stream).await? {
        Frame::Ready { to, key, proof } if to == hello.from => {
            let key = kx::PublicKey::from_slice(&key).ok_or_else(|| anyhow!("Invalid chat key"))?;
            verify(expected_peer, &proof, &transcript(&hello, &key.0, None)?)?;
            let public =
                kx::PublicKey::from_slice(&hello.key).ok_or_else(|| anyhow!("Missing chat key"))?;
            let (receive, send) = kx::client_session_keys(&public, &secret, &key)
                .map_err(|_| anyhow!("Invalid chat key exchange"))?;
            stream.set_key(secretbox::Key(send.0));
            let proof = sign::sign_detached(&transcript(&hello, &key.0, Some((id, text)))?, signer);
            (secretbox::Key(receive.0), proof)
        }
        _ => bail!("Invalid chat handshake reply"),
    };
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    if let Some(key) = recipient_key {
        crate::contact_access::allow_agent_chat_delivery(&hello.to, key).await.map_err(|e| anyhow!(e))?;
    }
    write_frame(
        &mut stream,
        &Frame::Text {
            id: id.into(),
            text: text.into(),
            proof: message_proof.as_ref().to_vec(),
        },
    )
    .await?;
    stream.set_key(receive_key);
    match read_frame(&mut stream).await? {
        Frame::Ack {
            id: reply_id,
            error,
        } if reply_id == id => {
            if !error.is_empty() {
                bail!(error);
            }
            Ok(())
        }
        _ => bail!("Missing chat delivery acknowledgement"),
    }
}

fn chat_stream(socket: tokio::net::TcpStream) -> ResultType<Stream> {
    socket.set_nodelay(true)?;
    let local = socket.local_addr()?;
    let mut stream = Stream::from(socket, local);
    if let Stream::Tcp(value) = &mut stream {
        value.codec_mut().set_max_packet_length(MAX_FRAME + 1024);
    }
    stream.set_send_timeout(5000);
    Ok(stream)
}

struct IpcTask(tokio::task::JoinHandle<ResultType<()>>);
impl Drop for IpcTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
async fn deliver(delivery: Delivery) -> ResultType<(String, String)> {
    let expected = delivery.id.clone();
    let (send, queue) = tokio::sync::mpsc::unbounded_channel();
    let (replies, mut receive) = tokio::sync::mpsc::unbounded_channel();
    let _task = IpcTask(tokio::spawn(crate::server::start_ipc(queue, replies)));
    send.send(crate::ipc::Data::LanChat(delivery))?;
    wait_for_delivery_ack(&mut receive, &expected).await
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
async fn wait_for_delivery_ack(
    receive: &mut tokio::sync::mpsc::UnboundedReceiver<crate::ipc::Data>,
    expected: &str,
) -> ResultType<(String, String)> {
    while let Some(data) = receive.recv().await {
        if let crate::ipc::Data::LanChatAck(id, error) = data {
            if id != expected { bail!("Unexpected chat delivery acknowledgement"); }
            return Ok((id, error));
        }
        // The existing CM may announce clipboard readiness before handling our message.
        // It is not a chat receipt and does not grant this text channel clipboard access.
    }
    bail!("Could not save message in the interactive user's inbox")
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
async fn serve(socket: tokio::net::TcpStream, ip: String) -> ResultType<()> {
    let mut stream = chat_stream(socket)?;
    let mut session = Session::default();
    for _ in 0..2 {
        let bytes = stream
            .next()
            .await
            .ok_or_else(|| anyhow!("Chat connection closed"))??;
        let message = Message::parse_from_bytes(&bytes)?;
        let Some(message::Union::LanChat(raw)) = message.union else {
            bail!("Text-only LAN channel");
        };
        if !enabled() || !is_lan(&ip) {
            bail!("LAN discovery is unavailable");
        }
        if let Some(delivery) = session
            .accept_frame(parse(&raw)?, &mut stream, &ip, &Config::get_id(), &signing_key()?)
            .await?
        {
            let key = sign::PublicKey::from_slice(&delivery.hello.identity)
                .ok_or_else(|| anyhow!("无效的设备身份"))?;
            delivery.verify(&key)?;
            crate::contact_access::allow_lan_chat(&delivery.hello.from, &key.0)
                .map_err(|e| anyhow!(e))?;
            let (id, error) = deliver(delivery).await?;
            return acknowledge(&mut stream, id, error).await;
        }
    }
    bail!("Incomplete chat message")
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(crate) async fn listen() {
    let capacity = std::sync::Arc::new(tokio::sync::Semaphore::new(32));
    loop {
        if !enabled() {
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        }
        let listener = match tokio::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, CHAT_PORT)).await
        {
            Ok(listener) => listener,
            Err(error) => {
                hbb_common::log::warn!("LAN chat listener: {error}");
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        while enabled() {
            let Ok(Ok((socket, address))) =
                tokio::time::timeout(Duration::from_secs(1), listener.accept()).await
            else {
                continue;
            };
            let ip = address.ip().to_string();
            if !is_lan(&ip) {
                continue;
            }
            let Ok(permit) = capacity.clone().try_acquire_owned() else {
                continue;
            };
            tokio::spawn(async move {
                let _permit = permit;
                match tokio::time::timeout(BUDGET, serve(socket, ip)).await {
                    Ok(Ok(())) => (),
                    Ok(Err(error)) => hbb_common::log::debug!("LAN chat ended: {error}"),
                    Err(_) => hbb_common::log::debug!("LAN chat timed out"),
                }
            });
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SendRequest {
    peer: String,
    text: String,
}

pub(crate) fn has_contact_key(peer: &str) -> bool { contact_key(peer).is_ok() }

fn route(peer: &str) -> Option<(Vec<SocketAddr>, sign::PublicKey)> {
    let key = contact_key(peer).ok()?;
    let addresses: Vec<_> = LanPeers::load().peers.into_iter()
        .filter(|entry| entry.id == peer)
        .flat_map(|peer| peer.ip_mac.into_keys())
        .filter(|ip| is_lan(ip))
        .filter_map(|ip| ip.parse::<IpAddr>().ok())
        .map(|ip| SocketAddr::new(ip, CHAT_PORT))
        .take(4).collect();
    (!addresses.is_empty()).then_some((addresses, key))
}

pub(crate) fn deliver_queued(peer: &str, id: &str) -> ResultType<bool> {
    let Some((addresses, key)) = route(peer) else { return Ok(false); };
    send_record(peer, id, addresses, key)?;
    Ok(true)
}

fn send_record(peer: &str, id: &str, addresses: Vec<SocketAddr>, key: sign::PublicKey) -> ResultType<()> {
    let Some(row) = outbox::prepare(peer, id, true)? else { return Ok(()); };
    if row.recipient_key.as_ref().is_some_and(|expected| *expected != hex::encode(key.0)) {
        bail!("联系人设备身份已改变");
    }
    let to = peer.to_owned();
    std::thread::Builder::new().name("neardesk-lan-chat".into()).spawn(move || -> ResultType<()> {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        runtime.block_on(async { tokio::time::timeout(BUDGET, async move {
            let signer = signing_key()?;
            let mut last = anyhow!("联系人暂时不可用");
            for address in addresses {
                let (public, secret) = kx::gen_keypair();
                let hello = Hello {
                    // The signed hello binds the sender's formatting choice. Older peers
                    // still accept the byte-identical version 2 plain-text exchange.
                    version: if row.kind == KIND_MARKDOWN { 3 } else { 2 },
                    identity: signer.public_key().0.to_vec(), from: Config::get_id(),
                    to: to.clone(),
                    #[cfg(target_os = "ios")]
                    name: crate::hostname(),
                    #[cfg(not(target_os = "ios"))]
                    name: crate::whoami_hostname(),
                    platform: std::env::consts::OS.into(), key: public.0.to_vec(),
                };
                match exchange(address, hello, secret, &key, &signer, &row.id, &row.text, row.recipient_key.as_deref()).await {
                    Ok(()) => return Ok(()),
                    Err(error) => last = error,
                }
            }
            Err(last)
        }).await })??;
        Ok(())
    })?.join().map_err(|_| anyhow!("文字消息发送线程已结束"))??;
    outbox::confirm(peer, id)
}

// Older native clients may still call this key. Both entry points use the durable queue.
pub(crate) fn query(key: &str) -> Option<String> {
    let raw = key.strip_prefix("lan-chat-send:")?;
    let result = (|| -> ResultType<serde_json::Value> {
        if raw.len() > MAX_FRAME { bail!("Message too large"); }
        let request: SendRequest = serde_json::from_str(raw)?;
        let Some((addresses, key)) = route(&request.peer) else {
            return Ok(serde_json::json!({"available": false}));
        };
        let row = outbox::enqueue(&request.peer, request.text, false)?;
        send_record(&request.peer, &row.id, addresses, key)?;
        Ok(serde_json::json!({"available": true, "id": row.id, "status": STATUS_SENT}))
    })();
    Some(result.unwrap_or_else(|error| serde_json::json!({"available": true, "error": error.to_string()})).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hello() -> Hello {
        Hello {
            version: 2,
            from: "12345678".into(),
            to: "87654321".into(),
            name: "desktop".into(),
            platform: "windows".into(),
            key: vec![1; 32],
            identity: vec![2; sign::PUBLICKEYBYTES],
        }
    }
    #[test]
    fn identity_and_frame_limits_fail_closed() {
        let mut h = hello();
        assert!(validate_hello(&h, "87654321").is_ok());
        assert!(validate_hello(&h, "other").is_err());
        h.from = "../escape".into();
        assert!(validate_hello(&h, "87654321").is_err());
        assert!(parse(r#"{"kind":"Text","id":"x","text":"hi","file":"a"}"#).is_err());
        assert!(parse(&"x".repeat(MAX_FRAME + 1)).is_err());
        let id = uuid::Uuid::new_v4().to_string();
        assert!(valid_text(&id, "你好").is_ok());
        assert!(valid_text(&id, &"x".repeat(MAX_TEXT + 1)).is_err());
        assert!(valid_text("", "hi").is_err());
    }
    #[test]
    fn only_neighbor_addresses_are_in_scope() {
        let local = "192.168.0.96".parse().unwrap();
        let mask = "255.255.255.0".parse().unwrap();
        assert!(on_subnet("192.168.0.130".parse().unwrap(), local, mask));
        for ip in [
            "192.168.1.130",
            "192.168.0.0",
            "192.168.0.255",
            "192.168.0.96",
            "8.8.8.8",
        ] {
            assert!(!on_subnet(ip.parse().unwrap(), local, mask), "{ip}");
        }
        assert!(!on_subnet(
            "8.8.8.8".parse().unwrap(),
            local,
            Ipv4Addr::UNSPECIFIED
        ));
    }
    #[tokio::test]
    async fn encrypted_text_session_cannot_be_upgraded_or_reused() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let id = uuid::Uuid::new_v4().to_string();
        let client_id = id.clone();
        let before = hbb_common::password_security::temporary_password();
        let (receiver, receiver_secret) = sign::gen_keypair();
        let (sender, sender_secret) = sign::gen_keypair();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let local = socket.local_addr().unwrap();
            let mut stream = Stream::from(socket, local);
            let mut session = Session::default();
            assert!(!session.active());
            let frame = read_frame(&mut stream).await.unwrap();
            assert!(session
                .accept_frame(frame, &mut stream, "192.168.0.96", "87654321", &receiver_secret)
                .await
                .unwrap()
                .is_none());
            assert!(session.active());
            let frame = read_frame(&mut stream).await.unwrap();
            let delivery = session
                .accept_frame(frame, &mut stream, "192.168.0.96", "87654321", &receiver_secret)
                .await
                .unwrap()
                .unwrap();
            assert!(session.pending);
            assert_eq!(delivery.text, "hello 飞控");
            delivery.verify(&sender).unwrap();
            let mut changed = delivery.clone();
            changed.text.push('!');
            assert!(changed.verify(&sender).is_err());
            assert!(delivery.verify(&sign::gen_keypair().0).is_err());
            assert!(session
                .accept_frame(
                    Frame::Hello(hello()),
                    &mut stream,
                    "192.168.0.96",
                    "87654321",
                    &receiver_secret,
                )
                .await
                .is_err());
            acknowledge(&mut stream, delivery.id, String::new())
                .await
                .unwrap();
        });
        let (public, secret) = kx::gen_keypair();
        let mut h = hello();
        h.key = public.0.to_vec();
        h.identity = sender.0.to_vec();
        tokio::time::timeout(
            Duration::from_secs(3),
            exchange(addr, h, secret, &receiver, &sender_secret, &client_id, "hello 飞控", None),
        )
        .await
        .unwrap()
        .unwrap();
        server.await.unwrap();
        assert!(before == hbb_common::password_security::temporary_password());
    }

    #[tokio::test]
    async fn text_listener_rejects_advanced_requests_without_authorizing() {
        for message in [
            {
                let mut m = Message::new();
                m.set_login_request(Default::default());
                m
            },
            {
                let mut m = Message::new();
                m.set_file_action(Default::default());
                m
            },
            {
                let mut m = Message::new();
                m.set_terminal_action(Default::default());
                m
            },
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                assert!(serve(socket, "192.168.0.96".into())
                    .await
                    .unwrap_err()
                    .to_string()
                    .contains("Text-only"));
            });
            let socket = tokio::net::TcpStream::connect(addr).await.unwrap();
            let mut stream = chat_stream(socket).unwrap();
            stream.send(&message).await.unwrap();
            assert!(tokio::time::timeout(Duration::from_secs(2), stream.next())
                .await
                .unwrap()
                .is_none());
            server.await.unwrap();
        }
    }
    #[tokio::test]
    async fn cm_bootstrap_notifications_do_not_replace_the_saved_message_receipt() {
        use crate::ipc::Data;
        let (send, mut receive) = tokio::sync::mpsc::unbounded_channel();
        #[cfg(windows)]
        send.send(Data::ClipboardFile(clipboard::ClipboardFile::MonitorReady)).unwrap();
        send.send(Data::ClickTime(0)).unwrap();
        send.send(Data::LanChatAck("expected".into(), String::new())).unwrap();
        let reply = wait_for_delivery_ack(&mut receive, "expected").await.unwrap();
        assert_eq!(reply, ("expected".into(), String::new()));
        send.send(Data::LanChatAck("wrong".into(), String::new())).unwrap();
        assert!(wait_for_delivery_ack(&mut receive, "expected").await.is_err());
        drop(send);
        assert!(wait_for_delivery_ack(&mut receive, "expected").await.is_err());
    }

    #[test]
    #[ignore = "requires two installed NearDesk instances and an explicitly selected LAN peer"]
    fn installed_peer_lan_chat() {
        *config::APP_NAME.write().unwrap() = "NearDesk".into();
        let peer = std::env::var("NEARDESK_CHAT_TEST_PEER").expect("select the installed peer ID");
        let local = crate::ipc::get_id();
        assert!(!local.is_empty() && local != peer);
        let password = crate::ipc::get_config("temporary-password")
            .unwrap()
            .unwrap_or_default();
        assert!(
            !password.is_empty(),
            "temporary password must be enabled for this regression"
        );
        let token = uuid::Uuid::new_v4();
        std::thread::sleep(Duration::from_secs(4));
        for number in 1..=3 {
            let request = serde_json::json!({"peer": peer, "text": format!("[NearDesk 1.5.45 LAN test {token}] message {number}")});
            let result: serde_json::Value =
                serde_json::from_str(&query(&format!("lan-chat-send:{request}")).unwrap()).unwrap();
            assert_eq!(result["status"], STATUS_SENT, "{result}");
            std::thread::sleep(Duration::from_secs(5));
        }
        std::thread::sleep(Duration::from_secs(6));
        assert!(
            password
                == crate::ipc::get_config("temporary-password")
                    .unwrap()
                    .unwrap_or_default(),
            "receiving LAN text rotated the local password"
        );
        println!(
            "Three reconnected text deliveries acknowledged; local temporary password unchanged"
        );
    }
}
