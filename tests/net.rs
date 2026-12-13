#[path = "support/net.rs"]
mod net;

#[test]
fn concurrent_loopback() -> stellio::Result<()> {
    net::exercise(stellio::Strategy::ALL[0])
}

#[test]
fn poll_batches() -> stellio::Result<()> {
    net::burst(stellio::Strategy::ALL[0])
}

#[test]
fn cancelled_waits_release_the_listener() -> stellio::Result<()> {
    net::cancel(stellio::Strategy::ALL[0])
}
