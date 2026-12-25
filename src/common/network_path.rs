use hbb_common::{
    config::{use_ws, Config},
    log,
    rendezvous_proto::NatType,
};
use std::{
    net::{IpAddr, SocketAddr, UdpSocket},
    sync::Mutex,
};

// Serialize a route change with completion of a probe started on the previous route.
static SOURCE: Mutex<Option<IpAddr>> = Mutex::new(None);

fn source(server: &str) -> Option<IpAddr> {
    // A UDP connect only asks the kernel for its source address. No DNS or packet.
    let target = server.parse::<SocketAddr>().ok()?;
    let socket = UdpSocket::bind(Config::get_any_listen_addr(target.is_ipv4())).ok()?;
    socket.connect(target).ok()?;
    Some(socket.local_addr().ok()?.ip())
}

pub(crate) fn refresh(server: &str) {
    if Config::is_proxy() || use_ws() || server != Config::get_rendezvous_server() {
        return;
    }
    let mut last = SOURCE.lock().unwrap();
    let Some(current) = source(server) else {
        return;
    };
    let previous = last
        .replace(current)
        .or_else(|| Config::get_option("local-ip-addr").parse().ok());
    if previous.is_none() || previous == Some(current) {
        return;
    }
    Config::set_nat_type(NatType::UNKNOWN_NAT as _);
    drop(last);
    log::info!("Rendezvous source changed, refreshing network probes");
    crate::client::connection_status::network_changed();
    super::test_nat_type();
}

pub(super) fn record(server: &str, local: Option<SocketAddr>, nat: NatType) -> bool {
    let Some(local) = local else { return false };
    let mut last = SOURCE.lock().unwrap();
    if source(server).is_some_and(|current| current != local.ip()) {
        log::debug!("Discarding NAT result from previous network");
        return false;
    }
    *last = Some(local.ip());
    Config::set_option("local-ip-addr".to_owned(), local.ip().to_string());
    Config::set_nat_type(nat as _);
    true
}
