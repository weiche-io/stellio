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

#[cfg(feature = "tokio")]
#[test]
fn tokio_traits_share_the_stellio_ring_and_preserve_half_close() -> std::io::Result<()> {
    use std::{future::poll_fn, io::IoSlice, pin::Pin, time::Duration};
    use stellio::{
        Runtime,
        net::{TcpListener, TcpStream},
        time::timeout,
    };
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    Runtime::new()?.block_on(timeout(Duration::from_secs(2), async {
        let listener = TcpListener::bind("[::1]:0".parse().unwrap())?;
        let mut client = TcpStream::connect(listener.local_addr()?).await?;
        let (server, _) = listener.accept().await?;
        let mut stream = Pin::new(&mut client);
        let mut empty = ReadBuf::new(&mut []);
        poll_fn(|cx| stream.as_mut().poll_read(cx, &mut empty)).await?;
        let parts = [IoSlice::new(b"one"), IoSlice::new(b"two")];
        let n = poll_fn(|cx| stream.as_mut().poll_write_vectored(cx, &parts)).await?;
        // finish any short write before FIN and keep the read half usable.
        stream.write_all(&b"onetwo"[n..]).await?;
        poll_fn(|cx| stream.as_mut().poll_shutdown(cx)).await?;
        let mut input = [0; 6];
        server.read_exact(&mut input).await?;
        assert_eq!(&input, b"onetwo");
        assert_eq!(server.read(&mut input).await?, 0);
        let mut data = [0; 2];
        let mut read = ReadBuf::new(&mut data);
        read.put_slice(b"x");
        let mut pending =
            Box::pin(poll_fn(|cx| stream.as_mut().poll_read(cx, &mut read)));
        // a pending read must append to an existing prefix after a readiness wake.
        assert!(futures::poll!(&mut pending).is_pending());
        server.write_all(b"y").await?;
        pending.await?;
        assert_eq!(read.filled(), b"xy");
        Ok::<_, std::io::Error>(())
    }))??
}
