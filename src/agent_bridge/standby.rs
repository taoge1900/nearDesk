//! A parked, paired direct transport. Activation starts a fresh normal NearDesk login.
use super::{ssh, ssh_trust};
use crate::client::connection_status;
use base::message_proto::{message, Message, PublicKey};
use hbb_common::{
    anyhow::{anyhow, bail}, config::{Config, LocalConfig, PeerConfig},
    protobuf::Message as _, sodiumoxide::crypto::sign, tcp::FramedStream, tokio,
    tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::{TcpListener, TcpStream}, sync::watch},
    ResultType, Stream,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet}, fs, net::Ipv4Addr, path::PathBuf,
    sync::{Arc, Mutex, OnceLock}, time::{Duration, Instant, SystemTime},
};

const LIMIT: usize = 4;
mod priority;
mod preflight;
mod tcp_bridge;
#[cfg(test)]
use preflight::finish_activation;
#[cfg(test)]
mod activation_tests;
#[cfg(test)]
pub(super) mod relay_fixture;
pub(crate) use priority::{focus, returned_online};
const HEARTBEAT: Duration = Duration::from_secs(25);
const OPEN: &[u8] = b"NearDesk standby open 1";
const OPEN_NATIVE: &[u8] = b"NearDesk standby open nearlink 1";
const READY_NATIVE: &[u8] = b"NearDesk standby ready nearlink 1";
const READY: &[u8] = b"NearDesk standby ready 1";
const PING: &[u8] = b"ping";
const PONG: &[u8] = b"pong";
const DOMAIN: &[u8] = b"NearDesk standby v1\0";
fn proof_domain(role: u32) -> Option<&'static [u8]> {
    match role {
        0 => Some(DOMAIN),
        super::peer_relay::REQUEST => Some(b"NearDesk device relay request v1\0"),
        super::peer_relay::DELIVER => Some(b"NearDesk device relay delivery v1\0"),
        _ => None,
    }
}
tokio::task_local! { pub(crate) static PARKING: (); }
tokio::task_local! { pub(crate) static CERTIFICATE_ONLY: (); }
/// Marks background agent/port-forward connects that must not consume the parked
/// transport. The park exists for the desk's manual connections; a background sync
/// polling the same peer used to take the only ticket and, when its session then
/// failed, leave the next manual connect with no parked path (measured 2026-11-26:
/// first connect succeeded, the immediate second and third found no ticket and got
/// no punch response for the length of the peer's silent window).
tokio::task_local! { pub(crate) static BACKGROUND: (); }
pub(crate) const CERT_PORT: u16 = 41121;

pub(crate) fn certificate_message(msg: &Message) -> bool {
    use base::message_proto::login_request;
    match &msg.union {
        Some(message::Union::TestDelay(_)) => true,
        Some(message::Union::LoginRequest(lr)) => lr.ssh_login && !lr.ssh_pair
            && ssh::public_key(&lr.ssh_login_key).as_ref() == Some(&lr.ssh_login_key)
            && matches!(&lr.union, Some(login_request::Union::PortForward(p)) if p.multiplex && p.host == "127.0.0.1" && p.port == 0),
        _ => false,
    }
}

pub(crate) async fn serve_certificates(server: crate::server::ServerPtr) {
    let permits = Arc::new(tokio::sync::Semaphore::new(4));
    loop {
        let ip = tokio::task::spawn_blocking(|| hbb_common::webrtc::tailscale_ips().ok()?.into_iter()
            .filter(|ip| ssh::tail_ip(*ip)).min_by_key(|ip| ip.is_ipv6())).await.ok().flatten();
        if let Some(ip) = ip.filter(|_| !stopped() && !Config::is_proxy()) {
            if let Ok(listener) = TcpListener::bind((ip, CERT_PORT)).await {
                let mut recheck = tokio::time::interval_at(tokio::time::Instant::now()+Duration::from_secs(60),Duration::from_secs(60));
                loop {
                    tokio::select! {
                        _ = recheck.tick() => {
                            if stopped() || Config::is_proxy() || !tokio::task::spawn_blocking(move ||
                                hbb_common::webrtc::tailscale_ips().is_ok_and(|ips| ips.contains(&ip))).await.unwrap_or(false) { break; }
                        }
                        incoming = listener.accept() => {
                            let Ok((socket, addr)) = incoming else { break };
                            if !ssh::tail_ip(addr.ip()) || stopped() || Config::is_proxy() { continue; }
                            let Ok(permit) = permits.clone().try_acquire_owned() else { continue };
                            let Ok(local) = socket.local_addr() else { continue };
                            let server = server.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                let session = crate::server::create_tcp_connection(server,Stream::from(socket,local),addr,true,Default::default());
                                let _ = tokio::time::timeout(Duration::from_secs(18), CERTIFICATE_ONLY.scope((),session)).await;
                            });
                        }
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(30)).await;
    }
}

pub(crate) fn proof(challenge: &[u8], public: &[u8], sealed: &[u8]) -> Vec<u8> {
    if PARKING.try_with(|_| ()).is_err() { return Vec::new(); }
    signed_proof(super::peer_relay::role(), challenge, public, sealed)
}

fn signed_proof(role: u32, challenge: &[u8], public: &[u8], sealed: &[u8]) -> Vec<u8> {
    let (secret, _) = Config::get_key_pair();
    let Some(key) = sign::SecretKey::from_slice(&secret) else { return Vec::new() };
    let id = Config::get_id();
    let Some(domain) = proof_domain(role) else { return Vec::new() };
    let body = [domain, challenge, public, sealed, id.as_bytes()].concat();
    [sign::sign_detached(&body, &key).as_ref(), id.as_bytes()].concat()
}

fn verified(role: u32, challenge: &[u8], public: &[u8], sealed: &[u8], proof: &[u8], key: &[u8]) -> Option<String> {
    let id = std::str::from_utf8(proof.get(sign::SIGNATUREBYTES..)?).ok()?;
    if !ssh::valid_id(id) { return None; }
    let sig = sign::Signature::from_bytes(&proof[..sign::SIGNATUREBYTES]).ok()?;
    let pk = sign::PublicKey::from_slice(key)?;
    sign::verify_detached(&sig, &[proof_domain(role)?, challenge, public, sealed, id.as_bytes()].concat(), &pk).then(|| id.to_owned())
}

pub(crate) fn accept_proof(challenge: &[u8], packet: &PublicKey) -> ResultType<(String, Vec<u8>)> {
    let proof = packet.standby_proof.as_ref();
    let id = std::str::from_utf8(proof.get(sign::SIGNATUREBYTES..).ok_or_else(|| anyhow!("invalid standby proof"))?)?;
    let key = ssh_trust::service_peer_key(id).ok_or_else(|| anyhow!("standby contact is not paired"))?;
    Ok((verified(packet.device_relay, challenge, &packet.asymmetric_value, &packet.symmetric_value, proof, &key)
        .ok_or_else(|| anyhow!("invalid standby signature"))?, key))
}

async fn expect(stream: &mut Stream, frame: &[u8], timeout: Duration) -> ResultType<()> {
    let reply = tokio::time::timeout(timeout, stream.next()).await?.ok_or_else(|| anyhow!("standby closed"))??;
    if reply.as_ref() != frame { bail!("unexpected standby reply"); }
    Ok(())
}

/// How many unacknowledged bytes the bridge leaves in the stream before it stops reading the
/// session socket.
///
/// The stream's own budget must fit one whole frame, so left alone the relay would move the
/// server's entire encoded queue onto it. That queue is invisible to the server's ageing, the
/// pictures arrive later than the client's queue accepts, and the data whose acknowledgements
/// would drain it is already out of the server's hands. The limit also covers bytes on the wire,
/// so it must stay above the path's bandwidth-delay product to keep the pipe full: half a
/// mebibyte is four times the product of a 50 Mbps link at 25 ms and roughly 100 ms of queued
/// video at the top of the quality range.
const BRIDGE_QUEUE_LIMIT: usize = 512 * 1024;
const DESKTOP_BRIDGE_QUEUE_LIMIT: usize = 64 * 1024;

/// How long the outbound queue may stay full before the peer is treated as gone.
///
/// While the bridge is not sending, the stream's own send deadline cannot fire; without this a
/// peer that stopped acknowledging would hold the session open forever instead of letting the
/// client reconnect. Longer than the 5 s send deadline because a full queue alone is congestion,
/// not evidence that the path died.
const BRIDGE_STALL_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) async fn bridge(mut local: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin, mut outer: Stream) {
    if let Stream::Tcp(tcp) = &mut outer {
        if let Err(error) = tcp_bridge::forward(local, tcp).await {
            hbb_common::log::info!("standby TCP bridge closed: {error}");
        }
        return;
    }
    let mut buf = vec![0; tcp_bridge::CHUNK];
    let mut stalled = None;
    let pacing = match &outer {
        Stream::Nearlink(link) => Some((link.desktop_pacing(), link.ack_progress())),
        _ => None,
    };
    loop {
        let desktop = pacing.as_ref().is_some_and(|(flag, _)| flag.load(std::sync::atomic::Ordering::Relaxed));
        let limit = if desktop { DESKTOP_BRIDGE_QUEUE_LIMIT } else { BRIDGE_QUEUE_LIMIT };
        let can_read = outer.queued_bytes() < limit;
        let remaining = if can_read {
            stalled = None;
            Duration::ZERO
        } else {
            BRIDGE_STALL_TIMEOUT.saturating_sub(stalled.get_or_insert_with(Instant::now).elapsed())
        };
        if !can_read && remaining.is_zero() {
            hbb_common::log::info!("standby bridge closed: peer stopped acknowledging for {BRIDGE_STALL_TIMEOUT:?}");
            break;
        }
        tokio::select! {
            read = local.read(&mut buf), if can_read => match read {
                Ok(n) if n > 0 => if let Err(error) = outer.send_raw(buf[..n].to_vec()).await {
                    hbb_common::log::info!("standby bridge closed: send to peer failed: {error}");
                    break;
                },
                Ok(_) => {
                    hbb_common::log::info!("standby bridge closed: local side ended");
                    break;
                }
                Err(error) => {
                    hbb_common::log::info!("standby bridge closed: local read failed: {error}");
                    break;
                }
            },
            // Keep reading the peer while the opposite direction waits for ACKs.
            // Inbound data and partial ACKs never extend the stall deadline.
            _ = async {
                if let Some((_, ack)) = &pacing {
                    let _ = tokio::time::timeout(remaining, ack.notified()).await;
                }
            }, if !can_read => (),
            read = outer.next() => match read {
                Some(Ok(b)) if !b.is_empty() && b.len() <= buf.len() =>
                    if let Err(error) = local.write_all(&b).await {
                        hbb_common::log::info!("standby bridge closed: local write failed: {error}");
                        break;
                    },
                Some(Ok(_)) => {
                    hbb_common::log::info!("standby bridge closed: unexpected peer frame");
                    break;
                }
                Some(Err(error)) => {
                    hbb_common::log::info!("standby bridge closed: peer stream error: {error}");
                    break;
                }
                None => {
                    hbb_common::log::info!("standby bridge closed: peer stream ended");
                    break;
                }
            },
        }
    }
}

struct Incoming(String);
fn incoming() -> &'static Mutex<BTreeSet<String>> {
    static ACTIVE: OnceLock<Mutex<BTreeSet<String>>> = OnceLock::new();
    ACTIVE.get_or_init(Default::default)
}
impl Drop for Incoming {
    fn drop(&mut self) { incoming().lock().unwrap().remove(&self.0); }
}

async fn wait_for_activation(outer: &mut Stream, native: bool, greeting: Option<&[u8]>, allowed: impl Fn() -> bool) -> ResultType<bool> {
    let native = native && matches!(outer, Stream::Nearlink(_));
    outer.set_send_timeout(5000);
    let ready = if native { READY_NATIVE } else { READY };
    outer.send_raw([ready, greeting.unwrap_or_default()].concat()).await?;
    loop {
        let frame = tokio::time::timeout(HEARTBEAT * 2, outer.next()).await?.ok_or_else(|| anyhow!("standby closed"))??;
        if !allowed() { bail!("standby withdrawn"); }
        if frame.as_ref() == OPEN { return Ok(false); }
        if native && frame.as_ref() == OPEN_NATIVE { return Ok(true); }
        if frame.as_ref() != PING { bail!("unexpected standby frame"); }
        outer.send_raw(PONG.to_vec()).await?;
    }
}

pub(crate) async fn accept(mut outer: Stream, id: &str, key: &[u8], native: bool, preflight: bool)
    -> ResultType<(Stream, Option<preflight::Greeting>)> {
    let guard = {
        let mut active = incoming().lock().unwrap();
        if active.len() >= 16 || !active.insert(id.to_owned()) { bail!("standby already reserved"); }
        Incoming(id.to_owned())
    };
    let prepared = if preflight { Some(preflight::Greeting::new(id, key)?) } else { None };
    let greeting = prepared.as_ref().map(|p| p.bytes.as_slice());
    let direct = wait_for_activation(&mut outer, native, greeting, || {
        !stopped() && ssh_trust::service_trusts(&guard.0, key)
            && prepared.as_ref().is_none_or(|p| p.current())
    }).await?;
    if direct {
        return Ok((outer, prepared));
    }
    // Use a socket pair so the existing desktop/SSH protocol owns its framing and encryption.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let inner = TcpStream::connect(addr).await?;
    let expected = inner.local_addr()?;
    let proxy = loop {
        let (socket, peer) = listener.accept().await?;
        if peer == expected { break socket; }
    };
    inner.set_nodelay(true)?;
    proxy.set_nodelay(true)?;
    let path = connection_status::label(&outer, "TCP").await;
    if let Stream::Nearlink(link) = &outer { link.mark_desktop_bridge(); }
    tokio::spawn(bridge(proxy, outer));
    Ok((Stream::Tcp(FramedStream::from(inner, addr).with_network_path(path)), prepared))
}

fn stopped() -> bool {
    hbb_common::config::option2bool("stop-service", &Config::get_option("stop-service"))
}

#[derive(Serialize, Deserialize)]
struct Ticket {
    port: u16, token: String, transport: String, updated: u64,
    #[serde(default)]
    desktop_activation: bool,
    #[serde(default)]
    ipv6: Option<bool>,
    // An older worker doesn't support a health check. Never consume its OPEN.
    #[serde(default)]
    peer_key: String,
    #[serde(default)]
    relay_allowed: Option<bool>, // None means no support even for receiving a delivery.
}
fn now() -> u64 { SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_secs() }
fn dir() -> PathBuf { Config::path("ssh-client/standby") }
fn file(id: &str) -> PathBuf { dir().join(format!("{}.json", hex::encode(id))) }
fn ticket(id: &str) -> Option<Ticket> {
    if !ssh::valid_id(id) { return None; }
    let t: Ticket = serde_json::from_slice(&fs::read(file(id)).ok()?).ok()?;
    (t.port > 0 && t.token.len() == 64 && now().checked_sub(t.updated)? <= 42).then_some(t)
}
pub(crate) fn state(id: &str) -> serde_json::Value {
    ticket(id).map(|t| serde_json::json!({"state":"ready","transport":t.transport,"observed_at":t.updated}))
        .unwrap_or_else(|| serde_json::json!({"state":"cold"}))
}

pub(crate) fn ready_contacts() -> BTreeMap<String, String> {
    let mut ready = BTreeMap::new();
    if let Ok(files) = fs::read_dir(dir()) {
        for entry in files.flatten() {
            let path = entry.path();
            if path.extension().and_then(|v| v.to_str()) != Some("json") { continue; }
            let Some(id) = path.file_stem().and_then(|n| n.to_str())
                .and_then(|n| hex::decode(n).ok()).and_then(|v| String::from_utf8(v).ok()) else { continue };
            if let Some(t) = ticket(&id) {
                ready.insert(id, connection_status::with_family(&t.transport, t.ipv6).to_owned());
            }
        }
    }
    ready
}

pub(super) fn offers_relay(id: &str, pin: &[u8]) -> bool {
    eligible(id).is_some_and(|(t, _)| t.relay_allowed == Some(true) && t.peer_key == hex::encode(pin))
}

pub(super) fn has_helper(target: &str) -> bool {
    ready_contacts().keys().any(|id| id != target && eligible(id).is_some_and(|(t, _)| t.relay_allowed == Some(true)))
}

// Look up an existing reservation outside PARKING. Only a new dial creates a park.
// An endpoint may receive a delivery without offering its own bandwidth.
pub(super) async fn open_relay(id: &str, pin: &[u8], role: u32) -> ResultType<Stream> {
    let (t, _) = eligible(id).filter(|(t, _)| preflight::supports_role(t.relay_allowed, role) && t.peer_key == hex::encode(pin))
        .ok_or_else(|| anyhow!("no parked helper"))?;
    let token: [u8; 32] = hex::decode(t.token)?.try_into().map_err(|_| anyhow!("invalid ticket"))?;
    let mut socket = TcpStream::connect((Ipv4Addr::LOCALHOST, t.port)).await?;
    socket.set_nodelay(true)?;
    socket.write_all(&token).await?;
    let mut stream = Stream::from(socket, (Ipv4Addr::LOCALHOST, t.port).into());
    let bytes = stream.next().await.ok_or_else(|| anyhow!("parked helper closed"))??;
    if bytes.len() > 1024 || !preflight::supports_role(preflight::relay_offer(&bytes), role) { bail!("missing helper offer"); }
    let (ephemeral, prepared) = verify_greeting(&bytes, id, pin)?;
    if !prepared { bail!("missing parked greeting"); }
    let challenge = Message::parse_from_bytes(&bytes)?;
    let (asymmetric_value, symmetric_value, key) = crate::create_symmetric_key_msg(ephemeral);
    let mut reply = Message::new();
    reply.set_public_key(PublicKey {
        standby_proof: signed_proof(role, &challenge.signed_id().id, &asymmetric_value, &symmetric_value).into(),
        device_relay: role,
        asymmetric_value, symmetric_value, ..Default::default()
    });
    stream.send(&reply).await?;
    stream.set_key(key);
    Ok(stream)
}

// A replaced contact can start a new worker while the old one exits. Only
// withdraw the reservation this worker actually published.
struct TicketGuard(String, [u8; 32]);
static TICKET_WRITER: Mutex<()> = Mutex::new(());
impl Drop for TicketGuard {
    fn drop(&mut self) {
        let Ok(_lock) = TICKET_WRITER.lock() else { return };
        if ticket(&self.0).is_some_and(|t| t.token == hex::encode(self.1)) {
            let _ = fs::remove_file(file(&self.0));
        }
    }
}

pub(crate) async fn pinned_inner(mut stream: Stream, id: &str, pin: &[u8]) -> ResultType<Stream> {
    let bytes = stream.next().await.ok_or_else(|| anyhow!("standby peer closed"))??;
    answer_greeting(stream, id, pin, &bytes).await
}

fn verify_greeting(bytes: &[u8], id: &str, pin: &[u8]) -> ResultType<([u8;32], bool)> {
    let pk = sign::PublicKey::from_slice(pin).ok_or_else(|| anyhow!("invalid standby peer key"))?;
    let msg = Message::parse_from_bytes(bytes)?;
    let Some(message::Union::SignedId(signed)) = msg.union else { bail!("expected peer signature"); };
    let (actual, ephemeral, _) = crate::decode_id_pk_dtls(&signed.id, &pk)?;
    if actual != id { bail!("standby peer identity changed"); }
    Ok((ephemeral, signed.standby_version == preflight::VERSION))
}

async fn answer_greeting(mut stream: Stream, id: &str, pin: &[u8], bytes: &[u8]) -> ResultType<Stream> {
    let (ephemeral, prepared) = verify_greeting(bytes, id, pin)?;
    let (asymmetric_value, symmetric_value, key) = crate::create_symmetric_key_msg(ephemeral);
    let mut reply = Message::new();
    reply.set_public_key(PublicKey { asymmetric_value, symmetric_value, standby_preflight: prepared, ..Default::default() });
    stream.send(&reply).await?;
    stream.set_key(key);
    if prepared { expect(&mut stream, preflight::CONFIRMED, ACTIVATION_TIMEOUT).await?; }
    Ok(stream)
}

/// Give a parked contact one normal RTT for its signed greeting. A missing
/// ticket starts direct dialing immediately. A stale one must not serialize
/// dialing behind the full activation timeout. Only the winner reaches login.
const ACTIVATION_HEAD_START: Duration = Duration::from_millis(120);
const ACTIVATION_TIMEOUT: Duration = Duration::from_secs(3);

// Both the park dial and any concurrent direct dial must prove possession of
// the same paired key. Scope it to this dial, never to all sessions for an ID.
tokio::task_local! { static PAIRED_KEY: Vec<u8>; }

pub(crate) async fn recover<T>(pin: &[u8], dial: impl std::future::Future<Output = ResultType<T>>) -> ResultType<T> {
    PAIRED_KEY.scope(pin.to_vec(), dial).await
}

pub(crate) fn paired_handshake(key: Option<&[u8]>) -> ResultType<bool> {
    match PAIRED_KEY.try_with(|expected| key == Some(expected.as_slice())) {
        Ok(true) => Ok(true),
        Ok(false) => bail!("Standby device identity changed or could not be verified"),
        Err(_) => Ok(false),
    }
}

pub(crate) async fn with_fallback<T>(
    parked: impl std::future::Future<Output = Option<T>>,
    direct: impl std::future::Future<Output = ResultType<T>>,
) -> ResultType<T> {
    race(parked, direct, ACTIVATION_HEAD_START).await
}

async fn race<T>(
    parked: impl std::future::Future<Output = Option<T>>,
    direct: impl std::future::Future<Output = ResultType<T>>,
    head_start: Duration,
) -> ResultType<T> {
    let parked = async { tokio::time::timeout(ACTIVATION_TIMEOUT, parked).await.ok().flatten() };
    tokio::pin!(parked, direct);
    // Poll in this task to retain the connection policy and cancellation scope.
    if !head_start.is_zero() {
        match tokio::time::timeout(head_start, &mut parked).await {
            Ok(Some(connected)) => return Ok(connected),
            Ok(None) => return direct.await,
            Err(_) => {}
        }
    }
    tokio::select! {
        biased;
        result = &mut parked => match result {
            Some(connected) => Ok(connected),
            None => direct.await,
        },
        result = &mut direct => match result {
            Ok(connected) => Ok(connected),
            Err(error) => parked.await.ok_or(error),
        },
    }
}

fn eligible(id: &str) -> Option<(Ticket, crate::client::TransportKind)> {
    use crate::client::TransportKind;
    if PARKING.try_with(|_| ()).is_ok() { return None; }
    let ticket = ticket(id)?;
    let kind = [TransportKind::Udp, TransportKind::Tcp, TransportKind::Ipv6, TransportKind::WebRtc, TransportKind::Nearlink]
        .into_iter().find(|k| k.label() == ticket.transport)?;
    if crate::nearlink_transport::mode() == crate::nearlink_transport::Mode::Only && kind != TransportKind::Nearlink { return None; }
    let enabled = match kind {
        TransportKind::Tcp => crate::client::tcp_punch_allowed(),
        TransportKind::Udp => crate::get_udp_punch_enabled() && !crate::is_udp_disabled(),
        TransportKind::Ipv6 => crate::get_ipv6_punch_enabled() && !crate::is_udp_disabled(),
        TransportKind::WebRtc => crate::get_webrtc_enabled(),
        TransportKind::Nearlink => crate::nearlink_transport::mode() != crate::nearlink_transport::Mode::Off,
        _ => false,
    };
    enabled.then_some((ticket, kind))
}

// Native transfer is strictly in-process. The ticket token ties a request to
// this particular owner, never a new listener that happens to reuse its port.
type Request = tokio::sync::oneshot::Sender<Stream>;
struct NativeRoute {
    id: String,
    pin: Vec<u8>,
    requests: tokio::sync::mpsc::Sender<Request>,
}
/// cbindgen:ignore
type Offers = BTreeMap<[u8;32], NativeRoute>;
fn offers() -> &'static Mutex<Offers> {
    static OFFERS: OnceLock<Mutex<Offers>> = OnceLock::new();
    OFFERS.get_or_init(Default::default)
}

struct Offer([u8;32]);
impl Drop for Offer {
    fn drop(&mut self) { offers().lock().unwrap().remove(&self.0); }
}

fn offer(token: [u8;32], id: &str, pin: &[u8]) -> (Offer, tokio::sync::mpsc::Receiver<Request>) {
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    offers().lock().unwrap().insert(token, NativeRoute { id: id.into(), pin: pin.into(), requests: tx });
    (Offer(token), rx)
}

fn request_native(token: &[u8], id: &str, pin: &[u8]) -> Option<tokio::sync::oneshot::Receiver<Stream>> {
    let routes = offers().lock().unwrap();
    let route = routes.get(token)?;
    if route.id != id || route.pin != pin { return None; }
    let (tx, rx) = tokio::sync::oneshot::channel();
    route.requests.try_send(tx).ok()?;
    Some(rx)
}

pub(crate) async fn connect<T>(
    id: &str,
    desktop: bool,
    direct: impl std::future::Future<Output = ResultType<T>>,
    connected: impl FnOnce(Stream, Vec<u8>, crate::client::TransportKind) -> T,
) -> ResultType<T> {
    if PARKING.try_with(|_| ()).is_ok() || !ssh::valid_id(id) { return direct.await; }
    let ready = eligible(id);
    // A double click can beat the in-flight park by only a few milliseconds.
    // In that case never hold up the direct dial waiting for a ticket.
    let pending = ready.is_none();
    if pending && (!desktop || !priority::just_selected(id)) { return direct.await; }
    let id_owned = id.to_owned();
    let lookup = tokio::task::spawn_blocking(move || {
        if pending {
            // No synchronous service round trip on a cold click. Activation
            // rechecks current pairing and revocation after publication.
            return ssh_trust::saved_pin(&PeerConfig::load(&id_owned));
        }
        let cfg = ssh_trust::paired_config(&id_owned).ok()?;
        ssh_trust::saved_pin(&cfg)
    });
    let Ok(Some(pin)) = lookup.await else {
        // A local ticket can only constrain a normal signed handshake. It
        // cannot authorize a login or substitute for the service trust list.
        if let Some(expected) = ready.as_ref().and_then(|(t,_)| hex::decode(&t.peer_key).ok()).filter(|k| k.len() == 32) {
            paired_handshake(Some(&expected))?;
            return recover(&expected, direct).await;
        }
        return direct.await;
    };
    paired_handshake(Some(&pin))?;
    let direct = PAIRED_KEY.scope(pin.clone(), direct);
    let parked = async {
        let (ticket, kind) = match ready {
            Some(route) => route,
            None => {
                let mut route = None;
                for ms in [20, 30, 50, 80, 120, 180, 240, 280] {
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                    route = eligible(id);
                    if route.is_some() { break; }
                }
                let route = route?;
                let id = id.to_owned();
                let current = tokio::task::spawn_blocking(move || ssh_trust::saved_pin(&ssh_trust::paired_config(&id).ok()?)).await.ok()??;
                if current != pin { return None; }
                route
            }
        };
        if !ticket.peer_key.is_empty() && ticket.peer_key != hex::encode(&pin) { return None; }
        let token = hex::decode(&ticket.token).ok()?;
        let request = if desktop && kind == crate::client::TransportKind::Nearlink {
            request_native(&token, id, &pin)
        } else { None };
        let stream = if let Some(rx) = request {
            rx.await.ok()?
        } else {
            let mut socket = TcpStream::connect((Ipv4Addr::LOCALHOST, ticket.port)).await.ok()?;
            socket.set_nodelay(true).ok()?;
            if desktop && ticket.desktop_activation && kind == crate::client::TransportKind::Nearlink {
                socket.write_all(&desktop_request(&token)).await.ok()?;
            } else {
                socket.write_all(&token).await.ok()?;
            }
            let addr = socket.local_addr().ok()?;
            let path = connection_status::with_family(kind.label(), ticket.ipv6);
            let route = Stream::Tcp(FramedStream::from(socket, addr).with_network_path(path));
            pinned_inner(route, id, &pin).await.ok()?
        };
        hbb_common::log::info!("Reused standby for {id} ({})", kind.label());
        Some(connected(stream, pin, kind))
    };
    if pending { race(parked, direct, Duration::ZERO).await } else { with_fallback(parked, direct).await }
}

fn desktop_request(token: &[u8]) -> [u8; 32] {
    use hbb_common::sha2::{Digest, Sha256};
    Sha256::new().chain_update(b"NearDesk standby desktop v1").chain_update(token).finalize().into()
}

fn probe_request(token: &[u8]) -> [u8; 32] {
    use hbb_common::sha2::{Digest, Sha256};
    Sha256::new().chain_update(b"NearDesk standby check v1").chain_update(token).finalize().into()
}

/// Ask the process that owns a parked, authenticated stream to prove a round trip.
/// The worker keeps the stream parked and checks the remote trust list on PING.
pub(crate) async fn probe(id: &str, expected: &[u8]) -> bool {
    let id = id.to_owned();
    let expected = expected.to_vec();
    let lookup = tokio::task::spawn_blocking(move || {
        let (ticket, _) = eligible(&id)?;
        if ticket.peer_key != hex::encode(&expected) || expected.len() != 32 { return None; }
        let cfg = ssh_trust::paired_config(&id).ok()?;
        (ssh_trust::saved_pin(&cfg)? == expected).then_some(ticket)
    });
    let Ok(Some(ticket)) = lookup.await else { return false; };
    let Ok(token) = hex::decode(ticket.token) else { return false; };
    let Ok(mut local) = TcpStream::connect((Ipv4Addr::LOCALHOST, ticket.port)).await else { return false; };
    local.write_all(&probe_request(&token)).await.is_ok() && matches!(local.read_u8().await, Ok(1))
}

async fn check_parked(outer: &mut Stream, local: &mut TcpStream) -> ResultType<()> {
    outer.send_raw(PING.to_vec()).await?;
    expect(outer, PONG, Duration::from_secs(5)).await?;
    // A recovered primary can cancel the local probe while PONG is in flight.
    let _ = local.write_u8(1).await;
    Ok(())
}

fn publish(id: &str, port: u16, token: &[u8], kind: &str, pin: &[u8], ipv6: Option<bool>, relay_allowed: Option<bool>) -> ResultType<()> {
    let _lock = TICKET_WRITER.lock().map_err(|_| anyhow!("standby storage unavailable"))?;
    let t = Ticket { port, token: hex::encode(token), transport: kind.into(), ipv6, updated: now(), peer_key: hex::encode(pin), relay_allowed, desktop_activation: true };
    neardesk_update::atomic_write(&file(id), &serde_json::to_vec(&t)?).map_err(|e| anyhow!("{e}"))
}

async fn park(id: &str, pin: &[u8], cancel: &mut watch::Receiver<bool>, permit: priority::Admission) -> ResultType<()> {
    let (mut outer, kcp, health, kind) = tokio::select! {
        dial = PAIRED_KEY.scope(pin.to_vec(), crate::port_forward::agent_native::standby_dial(id, pin)) => dial?,
        _ = cancel.changed() => bail!("contact removed"),
    };
    outer.set_send_timeout(5000);
    let ready = tokio::time::timeout(Duration::from_secs(3), outer.next()).await?
        .ok_or_else(|| anyhow!("standby closed"))??;
    let (native, greeting) = preflight::parse_ready(&ready, &outer, id, pin)?;
    let relay_allowed = greeting.and_then(preflight::relay_offer);
    drop(permit);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let port = listener.local_addr()?.port();
    let mut token = [0u8; 32];
    hbb_common::sodiumoxide::randombytes::randombytes_into(&mut token);
    let ticket = TicketGuard(id.into(), token);
    let probe = probe_request(&token);
    let mut native_offer = native.then(|| offer(token, id, pin));
    let mut path = connection_status::LivePath::new(&outer, kind.label()).await;
    if *cancel.borrow() { bail!("contact removed"); }
    publish(id, port, &token, kind.label(), pin, connection_status::family(path.label), relay_allowed)?;
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + HEARTBEAT, HEARTBEAT);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            biased;
            _ = cancel.changed() => bail!("contact removed"),
            _ = tick.tick() => {
                outer.send_raw(PING.to_vec()).await?;
                expect(&mut outer, PONG, Duration::from_secs(5)).await?;
                if *cancel.borrow() { bail!("contact removed"); }
                path.changed(&outer);
                publish(id, port, &token, kind.label(), pin, connection_status::family(path.label), relay_allowed)?;
            },
            remote = outer.next() => { let _ = remote; bail!("standby peer closed"); }
            request = async {
                match native_offer.as_mut() {
                    Some((_, rx)) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                let Some(request) = request else { bail!("native offer withdrawn") };
                if request.is_closed() { continue; }
                outer.send_raw(OPEN_NATIVE.to_vec()).await?;
                drop(ticket);
                drop(native_offer);
                let outer = tokio::time::timeout(ACTIVATION_TIMEOUT, preflight::activate(outer, id, pin, greeting)).await??;
                if *cancel.borrow() { bail!("contact removed"); }
                let Stream::Nearlink(link) = &outer else { bail!("native route changed") };
                let closed = link.closed();
                if request.send(outer).is_ok() && health.is_some() {
                    tokio::spawn(async move { closed.await; drop(health); });
                }
                return Ok(());
            }
            result = listener.accept() => {
                let (mut local, _) = result?;
                let mut supplied = [0u8;32];
                if !matches!(tokio::time::timeout(Duration::from_millis(350), local.read_exact(&mut supplied)).await, Ok(Ok(_))) { continue; }
                if hbb_common::sodiumoxide::utils::memcmp(&probe, &supplied) {
                    check_parked(&mut outer, &mut local).await?;
                    continue;
                }
                let desktop = hbb_common::sodiumoxide::utils::memcmp(&desktop_request(&token), &supplied);
                if !desktop && !hbb_common::sodiumoxide::utils::memcmp(&token, &supplied) { continue; }
                if *cancel.borrow() { bail!("contact removed"); }
                local.set_nodelay(true)?;
                outer.send_raw(OPEN.to_vec()).await?;
                drop(ticket);
                if let Some(bytes) = greeting { preflight::forward_greeting(&mut local, bytes).await?; }
                // The outer Link stays in this process. Only an authorized desktop
                // can send the host offer, never park, probe, file or SSH activation.
                if let Stream::Nearlink(link) = &outer {
                    if desktop && link.link().peer_identity().as_slice() == pin {
                        link.mark_desktop_bridge();
                        crate::nearlink_transport::desktop_paths::controller(link.desktop_paths());
                    }
                }
                tokio::spawn(async move {
                    let _owners = (kcp, health);
                    bridge(local, outer).await;
                });
                return Ok(());
            }
        }
    }
}

async fn worker(id: String, pin: Vec<u8>, mut cancel: watch::Receiver<bool>,
    mut wake: watch::Receiver<bool>, permits: Arc<tokio::sync::Semaphore>) {
    let mut delay = 3;
    loop {
        if *cancel.borrow() { return; }
        let Some(permit) = priority::admit(&mut cancel, &mut wake, &permits).await else { return };
        let result = park(&id, &pin, &mut cancel, permit).await;
        if let Err(error) = &result {
            hbb_common::log::warn!("standby park for {id} ended: {error}");
        }
        if result.is_ok() { delay = 1; }
        if *cancel.borrow() { return; }
        // An explicit selection or an offline -> online edge supersedes an
        // offline backoff. A device without standby still needs an upgrade.
        let unsupported = result.as_ref().err().is_some_and(|e| e.to_string().contains("does not offer standby"));
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(delay)) => (),
            Ok(()) = wake.changed(), if !unsupported && delay > 1 => { delay = 3; continue; },
            _ = cancel.changed() => return,
        }
        // A failed park that merely took long used to reset the delay too, so a peer that
        // timed out for 25 s was retried almost immediately. Reset only on success.
        // Offline peers and peers without standby support will not change on a seconds
        // scale, and every retry costs rendezvous connections plus dial sockets; those
        // states back off far harder than a transient stall.
        let terminal = result.as_ref().err().map(|error| error.to_string()).is_some_and(|error| {
            error.contains("offline") || error.contains("does not offer standby")
        });
        if terminal {
            delay = 300;
        } else {
            // The parked transport is the interactive fast path, so a transient peer stall
            // must cost seconds rather than the three minutes the old 180 s cap allowed.
            delay = (delay * 2).min(30);
        }
    }
}

fn selected(focus: Option<&str>) -> BTreeMap<String, Vec<u8>> {
    if stopped() || Config::is_proxy() || hbb_common::config::is_incoming_only() { return BTreeMap::new(); }
    let Ok(paired) = ssh_trust::contacts(false) else { return BTreeMap::new() };
    let favorites = LocalConfig::get_fav();
    let recent: BTreeMap<_,_> = PeerConfig::peers(None).into_iter().map(|(id,t,_)|(id,t)).collect();
    prioritize(paired, &favorites, &recent, focus)
}

fn prioritize(
    paired: BTreeMap<String, ssh_trust::SshContact>, favorites: &[String], recent: &BTreeMap<String, SystemTime>,
    focus: Option<&str>,
) -> BTreeMap<String, Vec<u8>> {
    let mut peers: Vec<_> = paired.into_iter().filter(|(_, contact)| contact.windows).collect();
    peers.sort_by_key(|(id,_)| (focus != Some(id.as_str()), favorites.iter().position(|p| p == id).unwrap_or(usize::MAX),
        std::cmp::Reverse(recent.get(id).copied()), id.clone()));
    peers.into_iter().filter_map(|(id,c)| Some((id,hex::decode(c.key).ok()?)))
        .filter(|(_,key)| key.len() == 32).take(LIMIT).collect()
}

async fn manage() {
    let mut workers = BTreeMap::<String,(Vec<u8>,watch::Sender<bool>,watch::Sender<bool>)>::new();
    let permits = Arc::new(tokio::sync::Semaphore::new(2));
    let mut hints = priority::Hints::new(dir());
    loop {
        let focus = hints.active();
        let desired = tokio::task::spawn_blocking({
            let focus = focus.clone();
            move || selected(focus.as_deref())
        }).await.unwrap_or_default();
        workers.retain(|id,(key,cancel,_)| {
            if desired.get(id) == Some(key) { return true; }
            cancel.send_replace(true);
            false
        });
        for (id,key) in desired {
            if !workers.contains_key(&id) {
                let (cancel,rx) = watch::channel(false);
                let (wake, priority) = watch::channel(focus.as_ref() == Some(&id));
                tokio::spawn(worker(id.clone(),key.clone(),rx,priority,permits.clone()));
                workers.insert(id,(key,cancel,wake));
            }
        }
        let changed = hints.wait().await;
        let focus = hints.active();
        for (id, (_,_,wake)) in &workers {
            let focused = focus.as_ref() == Some(id);
            if changed.contains(id) { wake.send_replace(focused); }
            else if !focused { wake.send_if_modified(|v| { *v = false; false }); }
        }
    }
}

pub(crate) fn start() {
    if crate::get_app_name() != "NearDesk" || !crate::platform::is_installed() { return; }
    let result = std::thread::Builder::new().name("neardesk-standby".into()).spawn(|| {
        let dir = dir();
        if fs::create_dir_all(&dir).is_err() { return; }
        if crate::platform::windows::set_path_permission_for_ssh_dir(&dir).is_err() { return; }
        loop {
            if let Ok(_owner) = neardesk_update::Lease::acquire(&dir.join("owner.lock")) {
                if let Ok(runtime) = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build() {
                    runtime.block_on(manage());
                }
            }
            std::thread::sleep(Duration::from_secs(30));
        }
    });
    if let Err(error) = result { hbb_common::log::warn!("standby: {error}"); }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn standby_pin_rejects_changed_or_unverified_keys_only_inside_this_dial() {
        assert!(!paired_handshake(None).unwrap());
        PAIRED_KEY.scope(vec![1; 32], async {
            assert!(paired_handshake(Some(&[1; 32])).unwrap());
            assert!(paired_handshake(Some(&[2; 32])).is_err());
            assert!(paired_handshake(None).is_err());
        }).await;
        assert!(!paired_handshake(Some(&[2; 32])).unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn standby_only_starts_an_extra_dial_when_needed() {
        let start = tokio::time::Instant::now();
        let fast = with_fallback(async { Some(1) }, async { panic!("unneeded dial") }).await;
        assert_eq!(fast.unwrap(), 1);
        let cold = with_fallback(async { None }, async { Ok(2) }).await;
        assert_eq!(cold.unwrap(), 2);
        assert_eq!(start.elapsed(), Duration::ZERO);

        let stalled = with_fallback(std::future::pending(), async { Ok(3) }).await;
        assert_eq!(stalled.unwrap(), 3);
        assert_eq!(start.elapsed(), ACTIVATION_HEAD_START);
    }

    #[tokio::test(start_paused = true)]
    async fn double_click_can_catch_a_late_ticket_without_delaying_direct() {
        let start = tokio::time::Instant::now();
        let slow = || async { tokio::time::sleep(Duration::from_millis(40)).await; Some(1) };
        assert_eq!(race(slow(), async { Ok(2) }, Duration::ZERO).await.unwrap(), 2);
        assert_eq!(start.elapsed(), Duration::ZERO);
        let direct = async {
            assert_eq!(start.elapsed(), Duration::ZERO);
            tokio::time::sleep(Duration::from_secs(1)).await;
            Ok(2)
        };
        assert_eq!(race(slow(), direct, Duration::ZERO).await.unwrap(), 1);
        assert_eq!(start.elapsed(), Duration::from_millis(40));
    }

    #[tokio::test(start_paused = true)]
    async fn standby_preserves_the_remaining_attempt_and_the_direct_error() {
        let slow = |answer| async move {
            tokio::time::sleep(ACTIVATION_HEAD_START * 2).await;
            answer
        };
        let direct_error = || async { Err(anyhow!("direct failed")) };
        assert_eq!(with_fallback(slow(Some(1)), direct_error()).await.unwrap(), 1);
        assert_eq!(with_fallback(slow(None), async {
            tokio::time::sleep(ACTIVATION_HEAD_START * 2).await;
            Ok(2)
        }).await.unwrap(), 2);
        let start = tokio::time::Instant::now();
        let error = with_fallback(std::future::pending(), direct_error()).await.unwrap_err();
        assert_eq!(error.to_string(), "direct failed");
        assert_eq!(start.elapsed(), ACTIVATION_TIMEOUT);
    }

    #[test]
    fn standby_slots_go_to_supported_favorites_then_recent_computers() {
        let paired: BTreeMap<_,_> = ["tablet", "older", "fourth", "first", "second", "third"].into_iter()
            .map(|id| (id.to_string(), ssh_trust::SshContact {
                windows: id != "tablet", key: hex::encode([1u8; 32]), ..Default::default()
            })).collect();
        let favorites = ["tablet".into(), "fourth".into()];
        let recent = ["older", "third", "second", "first"].into_iter().enumerate()
            .map(|(i, id)| (id.to_string(), SystemTime::UNIX_EPOCH + Duration::from_secs(i as u64))).collect();
        let focused = prioritize(paired.clone(), &favorites, &recent, Some("older"));
        assert!(focused.contains_key("older") && focused.contains_key("fourth"));
        assert_eq!(focused.len(), LIMIT);
        assert_eq!(prioritize(paired.clone(), &favorites, &recent, Some("unpaired")),
            prioritize(paired.clone(), &favorites, &recent, None));
        let selected = prioritize(paired, &favorites, &recent, None);
        assert_eq!(selected.keys().map(String::as_str).collect::<Vec<_>>(),
            ["first", "fourth", "second", "third"]);
    }

    #[test]
    fn standby_proof_binds_both_session_keys_and_host_challenge() {
        let (pk, sk) = sign::gen_keypair();
        let request = [DOMAIN, b"challenge", b"public", b"sealed", b"peer-01"].concat();
        let sig = sign::sign_detached(&request, &sk);
        let proof = [sig.as_ref(), b"peer-01"].concat();
        assert_eq!(verified(0, b"challenge", b"public", b"sealed", &proof, &pk.0).as_deref(), Some("peer-01"));
        assert!(verified(1, b"challenge", b"public", b"sealed", &proof, &pk.0).is_none());
        assert!(verified(2, b"challenge", b"public", b"sealed", &proof, &pk.0).is_none());
        assert!(verified(0, b"different", b"public", b"sealed", &proof, &pk.0).is_none());
        assert!(verified(0, b"challenge", b"other", b"sealed", &proof, &pk.0).is_none());
        assert!(verified(0, b"challenge", b"public", b"other", &proof, &pk.0).is_none());
        assert!(verified(0, b"challenge", b"public", b"sealed", b"short", &pk.0).is_none());
    }

    #[tokio::test]
    async fn native_offer_is_single_use_and_delivers_the_original_encrypted_link() {
        use hbb_common::{nearlink_engine::{Identity, Link, SessionId}, nearlink_stream::NearlinkStream};
        let a = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let b = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = b.local_addr().unwrap();
        let budget = Duration::from_secs(5);
        let accepting = std::thread::spawn(move || Link::accept(b, &Identity::generate(), budget).unwrap());
        let caller = Link::handshake(a, address, &Identity::generate(), budget, SessionId::random()).unwrap();
        let mut parked = Stream::Nearlink(NearlinkStream::open_with_service_slice(caller, Duration::from_millis(2)).unwrap());
        let mut host = Stream::Nearlink(NearlinkStream::open_with_service_slice(accepting.join().unwrap(), Duration::from_millis(2)).unwrap());
        assert_eq!(connection_status::label(&parked, "Nearlink").await, "Nearlink/IPv4");
        assert_eq!(connection_status::label(&host, "TCP").await, "Nearlink/IPv4");
        tokio::time::timeout(budget, async {
            let (guard, mut rx) = offer([19;32], "one", &[1;32]);
            assert!(request_native(&[18;32], "one", &[1;32]).is_none());
            assert!(request_native(&[19;32], "other", &[1;32]).is_none());
            assert!(request_native(&[19;32], "one", &[2;32]).is_none());
            let reply = request_native(&[19;32], "one", &[1;32]).unwrap();
            assert!(request_native(&[19;32], "one", &[1;32]).is_none());
            let take = async {
                expect(&mut parked, READY_NATIVE, budget).await.unwrap();
                let request = rx.recv().await.unwrap();
                parked.send_raw(OPEN_NATIVE.to_vec()).await.unwrap();
                drop(guard);
                assert!(request.send(parked).is_ok());
            };
            let (ok, ()) = tokio::join!(wait_for_activation(&mut host, true, None, || true), take);
            assert!(ok.unwrap());
            assert!(request_native(&[19;32], "one", &[1;32]).is_none());
            let mut viewer = reply.await.unwrap();
            let Stream::Nearlink(link) = &viewer else { panic!("lost native lanes") };
            let closed = link.closed();
            viewer.send_raw(b"control".to_vec()).await.unwrap();
            expect(&mut host, b"control", budget).await.unwrap();
            host.send_raw(b"response".to_vec()).await.unwrap();
            expect(&mut viewer, b"response", budget).await.unwrap();
            drop(viewer);
            closed.await;
        }).await.unwrap();
    }

    #[tokio::test]
    async fn parked_encrypted_stream_carries_heartbeats_then_session_bytes() {
        async fn pair() -> (TcpStream, TcpStream) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
            (client, listener.accept().await.unwrap().0)
        }
        let (mut app, local) = pair().await;
        let (a, b) = pair().await;
        let a_addr = a.local_addr().unwrap();
        let b_addr = b.local_addr().unwrap();
        let mut peer = Stream::from(b, b_addr);
        let mut outer = Stream::from(a, a_addr);
        let key = hbb_common::sodiumoxide::crypto::secretbox::gen_key();
        peer.set_key(key.clone());
        outer.set_key(key);
        let pump = tokio::spawn(async move {
            assert!(!wait_for_activation(&mut outer, true, None, || true).await.unwrap());
            bridge(local, outer).await;
        });
        expect(&mut peer, READY, HEARTBEAT).await.unwrap();
        let (mut check, mut worker) = pair().await;
        assert_ne!(probe_request(&[1;32]), [1;32]);
        assert_ne!(desktop_request(&[1;32]), [1;32]);
        assert_ne!(desktop_request(&[1;32]), probe_request(&[1;32]));
        check_parked(&mut peer, &mut worker).await.unwrap();
        assert_eq!(check.read_u8().await.unwrap(), 1);
        peer.send_raw(OPEN.to_vec()).await.unwrap();
        let bytes = vec![71u8; 90000];
        app.write_all(&bytes).await.unwrap();
        let mut got = Vec::new();
        while got.len() < bytes.len() { got.extend_from_slice(&peer.next().await.unwrap().unwrap()); }
        assert_eq!(got, bytes);
        peer.send_raw(b"reply".to_vec()).await.unwrap();
        let mut reply = [0;5]; app.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply,b"reply");
        drop(app);
        tokio::time::timeout(Duration::from_secs(2), pump).await.unwrap().unwrap();
    }
}
