//! Switching a session's transport to nearLink.
//!
//! `hbb_common::nearlink_stream` makes a nearlink link *usable* as a `Stream`; this module makes one
//! *exist* for a session, which is the part that turns that adapter into a transport the product
//! actually runs on.
//!
//! # What is borrowed and what is replaced
//!
//! RustDesk's rendezvous is kept — deliberately, and only as a **directory**. It answers one
//! question, "what address is that machine at", and it answers it with an address the machine's own
//! NAT observed. Everything that makes a path is nearlink's: the punching, the handshake, the
//! session keys. RustDesk's own session authentication (`secure_connection`) still runs on top, so
//! this adds a transport rather than replacing the layer that decides *who* the peer is.
//!
//! # Fixed-port and rendezvous UDP paths
//!
//! Both ends must be able to send *first*. A path through a NAT exists only after this end has sent
//! something out through it, so an end that can only listen is unreachable no matter how well the
//! other end punches — the engine's `accept_with_probe` documents the measurement (a sniffer saw
//! zero packets while the far end transmitted hard for twenty seconds). The rendezvous tells each
//! side the other's public *IP*, but not the source port of the other's nearlink socket, and there
//! is no dedicated mapping field. The fixed-port arm probes the configured destination. If another
//! session holds the caller's usual source port, a reachable listener can reply to its new source.
//! On a confirmed rendezvous UDP path, capable peers can also run NearLink on the socket that opened
//! the mapping. Older peers continue on KCP. See [`mapped_udp`].
//!
//! # Switches
//!
//! | `NEARDESK_TRANSPORT` | behaviour |
//! |---|---|
//! | unset — the default | nearlink raced first; legacy direct transports remain as fallbacks |
//! | `nearlink` | the same as unset: named so a deployment can pin the default |
//! | `nearlink-strict`, `nearlink-only` | nearlink only: no legacy direct transport, no relay fallback |
//! | `off`, `rustdesk`, `legacy` | legacy direct transports |
//! | anything else | the default, with a warning — an unknown name is never read as "off" |
//!
//! The switch is *policy*; whether this machine is composed with nearlink at all is *structure*, and
//! it comes first — see [`crate::transport_composition`] and [`mode`] below. A build whose
//! composition does not mount nearlink cannot have it switched on from outside, and says so in the
//! log rather than pretending.
//!
//! Preferring nearlink costs a peer without it nothing: the nearlink attempt is one parallel arm of
//! the connection race, so beside a peer that never answers it fails quietly while the legacy arms
//! connect — never in front of them.
//!
//! `NEARDESK_NEARLINK_PORT` overrides the port (default [`DEFAULT_PORT`]).
//!
//! Two policies outrank the switch, both because they exist to *hide the peer's address* and a
//! direct path would defeat them: a force-relay connection policy, and a proxy. The switch is
//! rejected by `connection_policy` rather than bypassed. WebSocket signaling is separate:
//! it may use direct WebRTC without a session relay.

mod device_identity;
mod fixed_port;
pub(crate) mod mapped_udp;
pub(crate) mod desktop_paths;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hbb_common::{anyhow::anyhow, log, ResultType};
use hbb_common::nearlink_engine::{Identity, Link};

/// The default listener port and preferred source port for outgoing sessions.
///
/// 21520 is unassigned and outside every range the OS picks from for ephemeral ports on the
/// platforms this ships on, which matters: a fixed port that collides with the ephemeral range
/// would fail intermittently, in the field, for reasons no log would explain.
pub const DEFAULT_PORT: u16 = 21520;

/// The floor a nearlink attempt gets, whatever the legacy punch timeout came out as.
///
/// The legacy timeout is derived from how long the punch took, and can be as low as one second —
/// sized for a TCP SYN, not for "open a mapping, exchange handshakes, agree keys". A nearlink
/// attempt cut off before its handshake could complete would look exactly like a network that does
/// not work.
const MIN_BUDGET: Duration = Duration::from_millis(4000);

/// Which transport a session should be built on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// RustDesk's own transports. Nothing in this module touches a session.
    Off,
    /// nearlink raced first, legacy direct transports kept as fallbacks.
    Prefer,
    /// nearlink only. A failure here fails the connection, which is the point: it is what makes
    /// "the session ran over nearlink" a claim that cannot be satisfied by a fallback.
    Only,
}

/// Reads the switch. Called on both ends of every connection attempt; the environment cannot change
/// under a running process, and a cache would only add a way for the two ends to disagree.
///
/// Two answers are combined, and they are different kinds of answer:
///
/// - **Whether this machine is composed with nearlink at all** — a fact about the build and its
///   composition file, read through [`crate::transport_composition`]. A transport this machine is not
///   made of cannot be switched on from outside, so this is checked first and the environment
///   variable is not even consulted. It is logged when the variable *was* set, because a switch that
///   does nothing is worse than one that is absent: the person who set it would otherwise be left
///   believing the session ran over nearlink.
/// - **Which way to prefer it** — `Prefer` is the default (the product decision "always use
///   nearLink", 2026-10-02): an unset variable races nearlink first with the legacy transports and
///   the relay kept as fallbacks. The variable is how a deployment *deviates* from that:
///   `off`/`rustdesk` for RustDesk's own transports, `nearlink-strict` for the no-fallback mode.
///
/// Note that the two ends are different machines: if one is composed with nearlink and the other is
/// not, the dialling end is simply not answered, and the connection falls back (or fails, under
/// `Only`). That is the honest consequence of a per-machine composition, and it is why the report
/// says what is mounted.
pub fn mode() -> Mode {
    if !crate::transport_composition::transport_available("nearlink") {
        if std::env::var("NEARDESK_TRANSPORT").is_ok() {
            log::warn!(
                "NEARDESK_TRANSPORT is set, but this machine's transport composition does not mount \
                 nearlink; the session will use RustDesk's own transports"
            );
        }
        return Mode::Off;
    }
    match std::env::var("NEARDESK_TRANSPORT") {
        Ok(v) => match v.trim().to_ascii_lowercase().as_str() {
            "nearlink" => Mode::Prefer,
            "nearlink-strict" | "nearlink-only" => Mode::Only,
            "off" | "rustdesk" | "legacy" => Mode::Off,
            "" => Mode::Prefer,
            other => {
                log::warn!(
                    "NEARDESK_TRANSPORT={other:?} is not a known transport; keeping the default: \
                     nearLink preferred, legacy transports as fallbacks"
                );
                Mode::Prefer
            }
        },
        Err(_) => Mode::Prefer,
    }
}

/// The configured listener port and preferred source port for outgoing sessions.
pub fn port() -> u16 {
    std::env::var("NEARDESK_NEARLINK_PORT")
        .ok()
        .and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|p| *p != 0)
        .unwrap_or(DEFAULT_PORT)
}

/// This device's nearlink identity: the *same* Ed25519 key `Config::get_key_pair` already uses.
///
/// Not a fresh key. A nearlink link authenticated by a key nobody has seen before would prove only
/// that the handshake happened, which the peer could already tell from the traffic; binding it to
/// the device's long-term key is what makes the engine's `peer_identity` a trust anchor the session
/// layer can check against the rendezvous answer.
///
/// The adapter encodes the existing sodium seed and public key as PKCS#8 v2; ring validates
/// their consistency. No key generation, configuration write or identity rotation occurs here.
pub fn identity() -> ResultType<Identity> {
    let (sk, pk) = hbb_common::config::Config::get_key_pair();
    device_identity::from_key_pair(&sk, &pk)
}

/// The addresses to try for a peer.
///
/// The rendezvous knows the peer's public *IP*; the port is the convention (see the module doc),
/// so the reported port is discarded rather than dialled — the reported port belongs to the peer's
/// rendezvous socket and has nothing listening on it for us.
///
/// `peer_lan` are private addresses the peer itself announced on its last authenticated login.
/// They are the only addresses that can describe the path inside the peer's own network, which is
/// the shortest route when both ends share a subnet or when one router's LAN sits upstream of the
/// other's. They are raced beside the public answer rather than chosen over it: an address that
/// stopped existing costs its own probe and nothing else, and the handshake still decides which
/// machine answers.
pub fn candidates(
    peer_v4: Option<SocketAddr>,
    peer_v6: Option<SocketAddr>,
    peer_lan: &[IpAddr],
) -> Vec<SocketAddr> {
    let port = port();
    let mut out = Vec::new();
    let mut push = |ip: IpAddr| {
        if !crate::connection_policy::usable_direct_ip(ip) {
            return;
        }
        let addr = SocketAddr::new(ip, port);
        if !out.contains(&addr) {
            out.push(addr);
        }
    };
    // IPv6 first: it is the path with no NAT in it, so when both are offered it is the one worth
    // the attempt, and the IPv4 attempt (if any) is still raced behind it.
    if let Some(a) = peer_v6 {
        push(a.ip());
    }
    if let Some(a) = peer_v4 {
        push(a.ip());
    }
    for ip in peer_lan {
        push(*ip);
    }
    out
}

/// Cancels all blocking socket workers when the async dial loses the transport race.
struct StopDial(Arc<AtomicBool>);

impl Drop for StopDial {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

pub async fn dial(candidates: Vec<SocketAddr>, expected_peer: Vec<u8>, budget: Duration) -> ResultType<Link> {
    let identity = identity()?;
    let started = Instant::now();
    let stop = StopDial(Arc::new(AtomicBool::new(false)));
    let worker_stop = stop.0.clone();
    let (environment, link) = hbb_common::tokio::task::spawn_blocking(move || {
        let environment = base::nearlink_policy::local_environment(crate::common::verified_ipv6());
        let policy = dial_policy(budget, &environment);
        let budget = policy.connect_budget().min(Duration::from_millis(policy.direct_timeout_ms));
        let link = dial_blocking(&candidates, &identity, Some(&expected_peer), budget,
            worker_stop, policy.punch_interval());
        (environment, link)
    }).await?;
    let (success, elapsed) = (link.is_ok(), started.elapsed());
    hbb_common::tokio::task::spawn_blocking(move || base::dial_record::record_dial(&environment, success, elapsed));
    link
}

// The product's 4 s handshake allowance predates the strategy SDK's 1.5 s
// defaults. Preserve it until a layer explicitly requests a different budget.
fn dial_policy(budget: Duration, environment: &base::nearlink_policy::NetworkEnvironment) -> base::nearlink_policy::StrategyParams {
    let ms = budget.as_millis().min(u64::MAX as u128) as u64;
    base::nearlink_policy::product_params_for(base::nearlink_policy::StrategyParams {
        direct_timeout_ms: ms, connect_budget_ms: ms, ..Default::default()
    }, environment)
}

fn dial_blocking(
    candidates: &[SocketAddr],
    identity: &Identity,
    expected_peer: Option<&[u8]>,
    budget: Duration,
    stop: Arc<AtomicBool>,
    punch_interval: Duration,
) -> ResultType<Link> {
    let _stop_workers = StopDial(stop.clone());
    if candidates.is_empty() {
        return Err(anyhow!("no nearLink candidate addresses"));
    }
    let (tx, rx) = std::sync::mpsc::channel::<ResultType<Link>>();
    // Task 23 ②: the strategy layer's `punch_interval_ms` decides this attempt's probe cadence.
    // Read here, per attempt, so an adaptation an agent wrote while the product runs applies to the
    // next dial instead of the next restart.
    log::info!("nearLink: dialling with the strategy layer's punch cadence {punch_interval:?}");
    let mut started = 0;
    let mut bind_errors = Vec::new();
    for candidate in candidates {
        let socket = match fixed_port::bind_caller(candidate, port()) {
            Ok(s) => s,
            Err(e) => {
                // One family failing to bind (no IPv6 on this host, most often) must not cancel the
                // attempt in the other family, which is the one that will work.
                log::debug!("nearLink: skipping {candidate}: {e}");
                bind_errors.push(format!("{candidate}: {e}"));
                continue;
            }
        };
        let (candidate, identity) = (*candidate, identity.clone());
        let (tx, stop) = (tx.clone(), stop.clone());
        std::thread::spawn(move || {
            let result = Link::connect_with_cadence_until(
                socket, candidate, &identity, budget, punch_interval,
                &|| stop.load(Ordering::Acquire),
            ).map_err(|e| anyhow!("{candidate}: {e}"));
            let _ = tx.send(result);
        });
        started += 1;
    }
    drop(tx);
    if started == 0 {
        return Err(anyhow!(
            "cannot bind the nearLink port in any candidate's address family: {}",
            bind_errors.join(", ")
        ));
    }

    let deadline = Instant::now() + budget;
    let mut last: Option<hbb_common::anyhow::Error> = None;
    let mut identity_mismatch = false;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match rx.recv_timeout(remaining) {
            Ok(Ok(link)) => {
                if let Some(expected) = expected_peer.filter(|e| e.len() == 32) {
                    let got = link.peer_identity();
                    if got[..] != expected[..] {
                        // A cached LAN address may have been reassigned. Reject this
                        // link, but let another candidate prove the signed identity.
                        identity_mismatch = true;
                        continue;
                    }
                }
                return Ok(link);
            }
            Ok(Err(e)) => last = Some(e),
            Err(_) => break,
        }
    }
    if identity_mismatch {
        return Err(anyhow!("nearLink peer identity mismatch"));
    }
    Err(last.unwrap_or_else(|| anyhow!("no nearLink path to {candidates:?} within {budget:?}")))
}

/// Listens for a nearlink link from a peer we know the address of, probing it so our own NAT opens.
///
/// `probe_targets` is not optional in practice: it is the half of the punch that this end has to
/// perform. An end that only listens is invisible behind a NAT, which is the case this exists for.
pub fn accept_blocking(
    probe_targets: &[SocketAddr],
    identity: &Identity,
    budget: Duration,
) -> ResultType<Link> {
    let family_of = |a: &SocketAddr| match a {
        SocketAddr::V4(_) => 4,
        SocketAddr::V6(_) => 6,
    };
    let families: Vec<u8> = if probe_targets.is_empty() {
        vec![4]
    } else {
        let mut f: Vec<u8> = probe_targets.iter().map(family_of).collect();
        f.sort_unstable();
        f.dedup();
        f
    };
    let (tx, rx) = std::sync::mpsc::channel::<ResultType<Link>>();
    let stop = Arc::new(AtomicBool::new(false));
    // The controlled end is half of the punch, so the strategy layer's cadence has to reach this
    // side too — otherwise the same network is probed at one rate when this machine dials and
    // another when it is dialled (task 23 ②). Read per attempt, like the dialling side.
    let policy = dial_policy(budget, &base::nearlink_policy::local_environment(crate::common::verified_ipv6()));
    let budget = policy.connect_budget().min(Duration::from_millis(policy.direct_timeout_ms));
    let punch_interval = policy.punch_interval();
    log::info!("nearLink: listening with the strategy layer's punch cadence {punch_interval:?}");
    let mut started = 0;
    for family in families {
        let probe: Vec<SocketAddr> = probe_targets
            .iter()
            .filter(|a| family_of(a) == family)
            .copied()
            .collect();
        let socket = match fixed_port::bind(&probe.first().copied().unwrap_or_else(|| {
            if family == 6 {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port())
            } else {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port())
            }
        }), port()) {
            Ok(s) => s,
            Err(e) => {
                log::debug!("nearLink: not listening on the {family} family: {e}");
                continue;
            }
        };
        let identity = identity.clone();
        let (tx, stop) = (tx.clone(), stop.clone());
        std::thread::spawn(move || {
            let should_stop = {
                let stop = stop.clone();
                move || stop.load(Ordering::SeqCst)
            };
            let result = Link::accept_with_probe_cadence(
                socket,
                &identity,
                budget,
                &probe,
                &should_stop,
                punch_interval,
            )
            .map_err(|e| anyhow!("listening on the {family} family: {e}"));
            if result.is_ok() {
                stop.store(true, Ordering::SeqCst);
            }
            let _ = tx.send(result);
        });
        started += 1;
    }
    drop(tx);
    if started == 0 {
        return Err(anyhow!("nearLink is not listening: no address family could be bound"));
    }

    let deadline = Instant::now() + budget;
    let mut last: Option<hbb_common::anyhow::Error> = None;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match rx.recv_timeout(remaining) {
            Ok(Ok(link)) => return Ok(link),
            Ok(Err(e)) => last = Some(e),
            Err(_) => break,
        }
    }
    // Shut the losers down as soon as the answer is decided: they hold the port, and the next thing
    // that usually happens is that the same program restarts and binds it again.
    stop.store(true, Ordering::SeqCst);
    Err(last.unwrap_or_else(|| anyhow!("no nearLink link arrived within {budget:?}")))
}

/// The budget a nearlink attempt gets, given the legacy punch timeout.
pub fn budget_for(legacy_timeout_ms: u64) -> Duration {
    Duration::from_millis(legacy_timeout_ms).max(MIN_BUDGET)
}

/// How long the controlled end waits for the caller's link before falling back to the legacy
/// transports.
///
/// It has to outlast the caller's attempt, or the two ends give up on different clocks: the caller
/// still dialling while this end has already gone back to the old path is a round where the two
/// halves are trying different things.
pub const ACCEPT_BUDGET: Duration = MIN_BUDGET;

pub async fn open_stream(link: Link) -> ResultType<hbb_common::nearlink_stream::NearlinkStream> {
    let policy = crate::common::network_policy(base::nearlink_policy::StrategyParams {
        service_slice_ms: 25, ..Default::default()
    }).await;
    hbb_common::nearlink_stream::NearlinkStream::open_with_service_slice(link, policy.service_slice())
}

/// The controlled end of a session: accept the caller's nearlink link and hand it to the server as
/// the session's transport.
///
/// `caller_v4`/`caller_v6` are the addresses the rendezvous reported for the caller — its public
/// *IP*, with a port that belongs to a different socket and is therefore replaced by the convention.
/// Both are probed: this end must send, or its NAT drops the caller's packets, and only one of the
/// two families will actually carry.
#[cfg(not(target_os = "ios"))]
pub async fn accept_for_session(
    caller_v4: SocketAddr,
    caller_v6: SocketAddr,
    server: crate::server::ServerPtr,
    meta: crate::server::ConnectionMeta,
) -> ResultType<()> {
    // The caller announces no addresses of its own before login, so only the public answer is
    // known here. The dialling end is the one that can add the peer's announced LAN address.
    let probes = candidates(Some(caller_v4), Some(caller_v6), &[]);
    if probes.is_empty() {
        return Err(anyhow!("the rendezvous reported no caller address to probe"));
    }
    let identity = identity()?;
    let link = hbb_common::tokio::task::spawn_blocking(move || {
        accept_blocking(&probes, &identity, ACCEPT_BUDGET)
    })
    .await??;
    log::info!(
        "nearLink: accepted a link from {} (local {}, {:?})",
        link.peer_addr(),
        link.local_addr(),
        link.metrics()
    );
    let stream = open_stream(link).await?;
    for addr in [caller_v4, caller_v6] {
        desktop_paths::remember_alternate(&stream, addr);
    }
    // `secure` is true, and not only because the link is already AEAD: the session layer's own
    // handshake is what binds the RustDesk id to this connection, and skipping it here would make
    // the transport switch a way around authentication rather than a way to carry it.
    crate::server::create_tcp_connection(
        server,
        hbb_common::Stream::Nearlink(stream),
        caller_v4,
        true,
        meta,
    )
        .await
}

/// Whether a connection policy forbids a direct path, in which case a direct transport is not ours
/// to choose. Returns the reason for the log.
pub fn blocked_by_policy(force_relay: bool, is_proxy: bool) -> Option<&'static str> {
    if force_relay {
        Some("the connection policy requires a relay")
    } else if is_proxy {
        Some("a proxy is configured, and a direct path would bypass it")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;

    #[test]
    fn a_rustdesk_seed_and_its_public_key_make_the_same_nearlink_identity() {
        let mut seed = [0u8; 32];
        for (i, byte) in seed.iter_mut().enumerate() { *byte = i as u8; }
        let (pk, sk) = hbb_common::sodiumoxide::crypto::sign::keypair_from_seed(
            &hbb_common::sodiumoxide::crypto::sign::Seed(seed),
        );
        let identity = device_identity::from_key_pair(&sk.0, &pk.0).unwrap();
        assert_eq!(identity.public_key(), pk.0);
    }

    #[test]
    fn a_candidate_keeps_the_peers_ip_and_uses_our_port_convention() {
        let peer = "203.0.113.7:51234".parse().unwrap();
        let peer_v6 = "[2001:db8::7]:51234".parse().unwrap();
        let got = candidates(Some(peer), Some(peer_v6), &[]);
        assert_eq!(got.len(), 2);
        // v6 first: the path without NAT in it is the one worth the attempt.
        assert_eq!(got[0], SocketAddr::new("2001:db8::7".parse().unwrap(), port()));
        assert_eq!(got[1], SocketAddr::new("203.0.113.7".parse().unwrap(), port()));
        assert_ne!(got[0].port(), 51234, "the rendezvous port must not be dialled");
    }

    #[test]
    fn an_announced_lan_address_is_raced_beside_the_public_answer() {
        // A home with two routers, or two hosts on one subnet: the peer's private address is
        // the shortest path and the public answer cannot describe it. Both stay candidates.
        let peer = "203.0.113.7:51234".parse().unwrap();
        let lan: Vec<IpAddr> = vec!["192.168.3.13".parse().unwrap()];
        let got = candidates(Some(peer), None, &lan);
        assert_eq!(got.len(), 2);
        assert!(got.contains(&SocketAddr::new("203.0.113.7".parse().unwrap(), port())));
        assert!(got.contains(&SocketAddr::new("192.168.3.13".parse().unwrap(), port())));
        // The same address from both sources is one candidate, not two workers on it.
        let got = candidates(None, None, &lan);
        assert_eq!(got.len(), 1);
        let duplicated = vec![lan[0], lan[0]];
        assert_eq!(candidates(None, None, &duplicated).len(), 1);
    }

    #[test]
    fn an_unspecified_peer_address_is_not_a_candidate() {
        // 0.0.0.0:0 is what a rendezvous answer looks like when the target never registered one.
        // Dialling it would be a packet to nowhere that still burns the attempt's budget.
        let got = candidates(
            Some("0.0.0.0:0".parse().unwrap()),
            Some("[::]:0".parse().unwrap()),
            &[],
        );
        assert!(got.is_empty(), "got {got:?}");
    }

    #[test]
    fn the_switch_defaults_to_preferred_nearlink_and_has_an_explicit_off() {
        // The default is the product decision "always use nearLink" (2026-10-02): unset races
        // nearlink first, in parallel with the legacy transports, so a peer without nearlink is
        // never delayed by the preference. The parser still keeps the modes from being confused:
        // `nearlink` and `nearlink-strict` must not behave the same, or "it ran over nearlink"
        // would be a claim a relay fallback could satisfy — and `off` must exist, or the default
        // would not be a default but a mandate.
        std::env::set_var("NEARDESK_TRANSPORT", "nearlink");
        assert_eq!(mode(), Mode::Prefer);
        std::env::set_var("NEARDESK_TRANSPORT", "nearlink-strict");
        assert_eq!(mode(), Mode::Only);
        std::env::set_var("NEARDESK_TRANSPORT", " NEARLINK ");
        assert_eq!(mode(), Mode::Prefer, "the switch is case- and space-tolerant");
        std::env::set_var("NEARDESK_TRANSPORT", "");
        assert_eq!(mode(), Mode::Prefer, "an empty value says nothing, so it gets the default");
        std::env::set_var("NEARDESK_TRANSPORT", "off");
        assert_eq!(mode(), Mode::Off);
        std::env::set_var("NEARDESK_TRANSPORT", "rustdesk");
        assert_eq!(mode(), Mode::Off);
        std::env::set_var("NEARDESK_TRANSPORT", "webrtc");
        assert_eq!(mode(), Mode::Prefer, "an unknown value is never read as off; it gets the default");
        std::env::remove_var("NEARDESK_TRANSPORT");
        assert_eq!(mode(), Mode::Prefer, "the default is nearLink preferred");
    }

    #[test]
    fn a_relay_policy_outranks_the_switch() {
        // A direct transport under a force-relay policy would leak the very address the policy
        // exists to hide, so the policy has to win — this asserts it is not merely documented.
        assert!(blocked_by_policy(true, false).is_some());
        assert!(blocked_by_policy(false, true).is_some());
        assert!(blocked_by_policy(false, false).is_none());
    }

    #[test]
    fn the_attempt_budget_never_falls_below_what_a_handshake_needs() {
        assert_eq!(budget_for(1000), MIN_BUDGET);
        assert_eq!(budget_for(0), MIN_BUDGET);
        assert_eq!(budget_for(9000), Duration::from_millis(9000));
    }

    #[test]
    fn stale_lan_response_cannot_win_or_cancel_the_verified_path() {
        let budget = Duration::from_secs(3);
        let remote = Identity::generate();
        let expected = remote.public_key().to_owned();
        let mut peers = Vec::new();
        let mut candidates = Vec::new();
        for (delay, identity) in [(0, Identity::generate()), (120, remote)] {
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            candidates.push(socket.local_addr().unwrap());
            peers.push(std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(delay));
                Link::accept(socket, &identity, budget).unwrap()
            }));
        }
        let result = dial_blocking(&candidates, &Identity::generate(), Some(&expected), budget,
            Arc::new(AtomicBool::new(false)), Duration::from_millis(30)).unwrap();
        assert_eq!(result.peer_identity()[..], expected[..]);
        for peer in peers { drop(peer.join().unwrap()); }
    }

    /// The two-armed punch itself, on loopback: two sockets, each probing toward the other, end up
    /// with a link they can talk over in both directions.
    ///
    /// What is tested here is the mechanism both ends depend on — *each side must send*, or the
    /// other's probes are dropped. The fixed-port convention that lets each side know where to send
    /// is a deployment fact rather than a mechanism, so the ports are passed explicitly here.
    #[test]
    fn two_ends_that_both_probe_end_up_with_a_link() {
        let a = UdpSocket::bind("127.0.0.1:0").expect("bind a");
        let b = UdpSocket::bind("127.0.0.2:0").expect("bind b");
        let a_where = a.local_addr().unwrap();
        let b_where = b.local_addr().unwrap();

        let identity_a = Identity::generate();
        let identity_b = Identity::generate();
        let budget = Duration::from_secs(5);

        let caller = std::thread::spawn({
            let identity_a = identity_a.clone();
            move || Link::connect(a, b_where, &identity_a, budget)
        });
        let accepted = Link::accept_with_probe(b, &identity_b, budget, &[a_where], &|| false);

        let caller = caller.join().expect("caller thread").expect("caller link");
        let accepted = accepted.expect("accepted link");
        assert_eq!(caller.peer_identity(), identity_b.public_key());
        assert_eq!(accepted.peer_identity(), identity_a.public_key());

        // A round trip in both directions, so the assertion covers the links rather than the
        // handshake that made them.
        caller.send(b"from-caller").expect("send from caller");
        let got = accepted
            .recv(Duration::from_secs(5))
            .expect("recv on accepted")
            .expect("payload");
        assert_eq!(got, b"from-caller");
        accepted.send(b"from-accepted").expect("send from accepted");
        let got = caller
            .recv(Duration::from_secs(5))
            .expect("recv on caller")
            .expect("payload");
        assert_eq!(got, b"from-accepted");
    }

    /// Task 23 ②: a tuned `punch_interval_ms` reaches the actual punch, so the rate a peer sees
    /// changes. The bait socket stands in for a peer that never answers: only the opening probes are
    /// sent, and how many arrive within a fixed budget is what the interval decides.
    #[test]
    fn a_tuned_punch_interval_changes_the_probe_rate_a_peer_sees() {
        struct EnvGuard {
            key: &'static str,
            old: Option<String>,
        }
        impl EnvGuard {
            fn set(key: &'static str, value: String) -> Self {
                let old = std::env::var(key).ok();
                std::env::set_var(key, value);
                Self { key, old }
            }
        }
        impl Drop for EnvGuard {
            fn drop(&mut self) {
                match self.old.take() {
                    Some(old) => std::env::set_var(self.key, old),
                    None => std::env::remove_var(self.key),
                }
            }
        }

        let scratch = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("nearlink-cadence-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&scratch);
        let layers = scratch.join("strategy").join("layers");
        std::fs::create_dir_all(&layers).expect("layers directory");
        let write_layer = |interval_ms: u64| {
            let layer = format!(
                r#"{{"version":1,"rules":[{{"id":"tune","when":{{}},"params":{{"punch_interval_ms":{interval_ms}}},"why":"manual","source":"local_agent"}}]}}"#
            );
            std::fs::write(layers.join("10-tune.json"), layer).expect("write the layer");
        };
        // Both variables are process-wide; the guard restores whatever the developer's shell had.
        let _data = EnvGuard::set("NEARLINK_DATA_DIR", scratch.to_string_lossy().into_owned());
        let free_port = UdpSocket::bind("127.0.0.1:0")
            .and_then(|socket| socket.local_addr())
            .expect("a free local port")
            .port();
        let _port = EnvGuard::set("NEARDESK_NEARLINK_PORT", free_port.to_string());

        let bait = UdpSocket::bind("127.0.0.1:0").expect("bait socket");
        let peer = bait.local_addr().expect("bait address");
        let budget = Duration::from_millis(500);
        let mut probes = |punch_interval_ms: u64| -> usize {
            write_layer(punch_interval_ms);
            let bait = bait.try_clone().expect("bait clone");
            let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let stop = Arc::new(AtomicBool::new(false));
            let counter = std::thread::spawn({
                let count = count.clone();
                let stop = stop.clone();
                move || {
                    bait.set_read_timeout(Some(Duration::from_millis(20))).ok();
                    let mut buffer = [0u8; 64];
                    while !stop.load(Ordering::SeqCst) {
                        if bait.recv_from(&mut buffer).is_ok() {
                            count.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                }
            });
            let identity = Identity::generate();
            let environment = base::nearlink_policy::local_environment(crate::common::verified_ipv6());
            assert!(
                dial_blocking(&[peer], &identity, None, budget, Arc::new(AtomicBool::new(false)),
                    base::nearlink_policy::params(&environment).punch_interval()).is_err(),
                "a peer that never answers cannot produce a link"
            );
            stop.store(true, Ordering::SeqCst);
            counter.join().expect("counter thread");
            count.load(Ordering::SeqCst)
        };

        let fast = probes(40);
        // The abandoned dialling thread must release the conventional port before the next attempt
        // binds it; the remaining probe round plus the read timeout is well inside this.
        std::thread::sleep(Duration::from_millis(900));
        let slow = probes(400);
        drop((_data, _port));
        let _ = std::fs::remove_dir_all(&scratch);

        assert!(fast >= 6, "40 ms should send many probes within 500 ms, saw {fast}");
        assert!(slow <= 3, "400 ms sends at most a couple, saw {slow}");
    }
}
