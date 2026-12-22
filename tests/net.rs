#[path = "support/net.rs"]
mod net;

#[test]
fn concurrent_loopback() -> std::io::Result<()> {
    net::exercise()
}

#[test]
fn tcp_command_batches() -> std::io::Result<()> {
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

#[test]
fn owned_buffers_survive_short_sends_and_half_close() -> std::io::Result<()> {
    use bytes::{Bytes, BytesMut};
    use std::{io, net::Shutdown, time::Duration};
    use stellio::{
        Driver, Runtime,
        net::{TcpListener, TcpStream},
        time::timeout,
    };

    for driver in [Driver::Multishot, Driver::BpfSplice, Driver::Splice] {
        Runtime::builder().capacity(2).prefer(driver).build()?.block_on(
            timeout(Duration::from_secs(4), async {
                let listener = TcpListener::bind("[::1]:0".parse().unwrap())?;
                let client = TcpStream::connect(listener.local_addr()?).await?;
                let (server, _) = listener.accept().await?;
                let mut buf = BytesMut::with_capacity(32);
                buf.extend_from_slice(b"head");
                let address = buf.as_ptr();
                let mut recv = Box::pin(client.recv(buf));
                server.write_all(b"x").await?;
                // queued data still needs a turn and a CQE before ownership returns.
                assert!(futures::poll!(&mut recv).is_pending());
                let (n, buf) = recv.await.unwrap();
                assert_eq!((buf.as_ptr(), n, &buf[..]), (address, 1, &b"headx"[..]));
                let parts: Vec<_> =
                    (0..137).map(|i| Bytes::from(vec![i; 8192])).collect();
                let write = async {
                    let (sent, empty) = client.send_vectored(parts).await.unwrap();
                    // a gather reports cumulative progress across all submissions.
                    assert_eq!(sent, 137 * 8192);
                    assert!(empty.is_empty());
                    client.shutdown(Shutdown::Write).await
                };
                let read = async {
                    let mut stripe = [0; 8192];
                    for i in 0..137 {
                        server.read_exact(&mut stripe).await?;
                        // partial sends and iovec boundaries must not reorder bytes.
                        assert!(stripe.iter().all(|&b| b == i));
                    }
                    assert_eq!(server.read(&mut stripe).await?, 0);
                    server.write_all(b"tail").await
                };
                futures::try_join!(write, read)?;
                let mut tail = [0; 4];
                client.read_exact(&mut tail).await?;
                assert_eq!(&tail, b"tail");
                Ok::<_, io::Error>(())
            }),
        )???;
    }
    Ok(())
}

#[test]
fn peek_waits_for_a_fragmented_preface() -> std::io::Result<()> {
    use std::{io, os::fd::AsRawFd, time::Duration};
    use stellio::{
        Driver, Runtime,
        net::{TcpListener, TcpStream},
        time::timeout,
    };

    for driver in [Driver::Multishot, Driver::BpfSplice, Driver::Splice] {
        Runtime::builder().capacity(2).prefer(driver).build()?.block_on(
            timeout(Duration::from_secs(2), async {
                let listener = TcpListener::bind("[::1]:0".parse().unwrap())?;
                let client = TcpStream::connect(listener.local_addr()?).await?;
                let (server, _) = listener.accept().await?;
                client.write_all(b"P").await?;
                let mut buf = [0; 3];
                assert_eq!(server.peek(&mut buf).await?, 1);
                let low = 2i32;
                // SO_RCVLOWAT must defer a second peek until the prefix grows.
                let rc = unsafe {
                    libc::setsockopt(
                        server.as_raw_fd(),
                        libc::SOL_SOCKET,
                        libc::SO_RCVLOWAT,
                        (&raw const low).cast(),
                        4,
                    )
                };
                assert_eq!(rc, 0);
                let mut peek = Box::pin(server.peek(&mut buf));
                assert!(timeout(Duration::from_millis(5), &mut peek).await.is_err());
                client.write_all(b"RI").await?;
                assert_eq!(peek.await?, 3);
                assert_eq!(&buf, b"PRI");
                server.read_exact(&mut buf).await?;
                assert_eq!(&buf, b"PRI");
                Ok::<_, io::Error>(())
            }),
        )???;
    }
    Ok(())
}

#[test]
fn tcp_direction_and_issuer_are_exclusive_until_retirement() -> std::io::Result<()> {
    use bytes::BytesMut;
    use std::{
        io::{self, Write},
        time::Duration,
    };
    use stellio::{
        Runtime,
        net::TcpStream,
        time::{sleep, timeout},
    };

    let listener = std::net::TcpListener::bind("[::1]:0")?;
    let mut peer = std::net::TcpStream::connect(listener.local_addr()?)?;
    let stream = TcpStream::from_std(listener.accept()?.0)?;
    let mut home = Runtime::with_capacity(1)?;
    let mut away = Runtime::with_capacity(1)?;
    let mut rx = stream.recv(BytesMut::with_capacity(32));
    home.block_on(async {
        // a second reader must not race the one holding this direction.
        assert!(futures::poll!(&mut rx).is_pending());
        assert_eq!(
            stream.read(&mut [0]).await.unwrap_err().kind(),
            io::ErrorKind::ResourceBusy
        );
        sleep(Duration::from_millis(1)).await;
    })?;
    // replacing the issuer's waker would leave the foreign runtime asleep.
    let err = away
        .block_on(timeout(Duration::from_secs(1), &mut rx))??
        .0
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    drop(rx);
    home.block_on(timeout(Duration::from_secs(1), stream.settle()))???;
    let socket = stream.into_std()?;
    // the original operation cannot consume any bytes after a successful handoff.
    peer.write_all(b"handoff")?;
    away.block_on(async {
        let stream = TcpStream::from_std(socket)?;
        let mut data = [0; 7];
        stream.read_exact(&mut data).await?;
        assert_eq!(&data, b"handoff");
        let mut op = stream.recv(BytesMut::with_capacity(8));
        assert!(futures::poll!(&mut op).is_pending());
        // a live operation forbids duplicating the fd behind the new owner.
        assert_eq!(stream.into_std().unwrap_err().kind(), io::ErrorKind::ResourceBusy);
        Ok::<_, io::Error>(())
    })?
}

#[test]
fn receive_window_preserves_the_next_record() -> std::io::Result<()> {
    use bytes::BytesMut;
    use std::io::Write;
    use stellio::{Runtime, net::TcpStream};

    let listener = std::net::TcpListener::bind("[::1]:0")?;
    let mut peer = std::net::TcpStream::connect(listener.local_addr()?)?;
    peer.write_all(b"abcdef")?;
    let tcp = TcpStream::from_std(listener.accept()?.0)?;
    Runtime::new()?.block_on(async {
        let mut buf = BytesMut::with_capacity(4096);
        buf.extend_from_slice(b"head");
        let (n, buf) = tcp.recv_limit(buf, 0).await.unwrap();
        assert_eq!(n, 0);
        let (n, buf) = tcp.recv_limit(buf, 2).await.unwrap();
        assert_eq!((buf.as_ref(), n), (&b"headab"[..], 2));
        assert_eq!(tcp.peek(&mut [0; 128]).await?, 4);
        let mut next = [0; 1];
        tcp.read_exact(&mut next).await?;
        assert_eq!(&next, b"c");
        let mut tail = [0; 3];
        tcp.read_exact(&mut tail).await?;
        assert_eq!(&tail, b"def");
        Ok(())
    })?
}
