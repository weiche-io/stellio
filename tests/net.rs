#[path = "support/net.rs"]
mod net;

#[test]
fn concurrent_loopback() -> std::io::Result<()> {
    net::exercise()
}

#[test]
fn poll_batches() -> std::io::Result<()> {
    net::burst()
}

#[test]
fn cancelled_waits_release_the_listener() -> std::io::Result<()> {
    net::cancel()
}

#[test]
fn udp_boundaries_and_retirement() -> std::io::Result<()> {
    net::datagrams()
}

#[test]
fn poll_socket_keeps_independent_waiters() -> std::io::Result<()> {
    use std::{future::poll_fn, io, net::UdpSocket, time::Duration};
    use stellio::{Runtime, net::PollSocket, time::timeout};

    Runtime::new()?.block_on(async {
        let udp = UdpSocket::bind("[::1]:0")?;
        udp.set_nonblocking(true)?;
        let addr = udp.local_addr()?;
        let mut input = PollSocket::new(udp);
        let mut output = input.clone();
        let mut buf = [0; 4];
        let read = poll_fn(|cx| input.poll_read(cx, |s| s.recv(&mut buf)));
        let write = async {
            poll_fn(|cx| output.poll_writable(cx)).await?;
            poll_fn(|cx| output.poll_write(cx, |s| s.send_to(b"ping", addr))).await
        };
        // waiting on the write half must not replace the pending read waker.
        let (received, sent) =
            timeout(Duration::from_secs(2), async { futures::try_join!(read, write) })
                .await??;
        assert_eq!((received, sent, &buf), (4, 4, b"ping"));
        Ok::<_, io::Error>(())
    })?
}
