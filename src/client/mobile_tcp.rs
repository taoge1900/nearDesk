use hbb_common::{
    socket_client::connect_tcp_local,
    tokio::time::{sleep, Duration, Instant},
    ResultType, Stream,
};
use std::net::SocketAddr;

// An early RST can arrive before the peer reopens its mapping. Keep the same
// rendezvous port and deadline, and never interrupt a handshake in progress.
pub(super) async fn punch(
    peer: SocketAddr,
    local: SocketAddr,
    budget_ms: u64,
) -> ResultType<Stream> {
    let deadline = Instant::now() + Duration::from_millis(budget_ms);
    let mut result = connect_tcp_local(peer, Some(local), budget_ms).await;
    for delay in [150, 300, 600, 1200] {
        let delay = Duration::from_millis(delay);
        if result.is_ok() || Instant::now() + delay >= deadline {
            break;
        }
        sleep(delay).await;
        let left = deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as u64;
        if left == 0 {
            break;
        }
        result = connect_tcp_local(peer, Some(local), left).await;
    }
    result
}
