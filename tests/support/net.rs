//! run every endpoint on the same issuer, including the slow reader.
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr};
use std::rc::Rc;
use std::time::Duration;

use std::io::Result;
use stellio::net::{TcpListener, TcpStream};
use stellio::time::{sleep, timeout};
use stellio::{Runtime, spawn};

const V4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const V6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);

fn listener() -> io::Result<TcpListener> {
    TcpListener::bind((Ipv6Addr::UNSPECIFIED, 0).into())
}

fn addr(listener: &TcpListener, ip: IpAddr) -> io::Result<SocketAddr> {
    Ok((ip, listener.local_addr()?.port()).into())
}

pub fn exercise() -> Result<()> {
    // an uneven split across CPUs must work without padding to a power of two.
    let mut runtime = Runtime::with_capacity(7)?;
    runtime.block_on(async {
        let front = listener()?;
        let back = listener()?;
        let client_addr = addr(&front, V4)?;
        let upstream_addr = addr(&back, V6)?;
        let short = Duration::from_millis(2);
        // dropping an accept must leave the next connection in the backlog.
        assert_eq!(
            timeout(short, front.accept()).await.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        let proxy = spawn(async move {
            let (down, peer) = front.accept().await?;
            // wildcard listeners must only exchange bytes with our loopback peers.
            assert_eq!(peer.ip().to_canonical(), V4);
            let mut buf = [0; 6];
            down.read_exact(&mut buf).await?;
            assert_eq!(&buf, b"prefix");
            let up = TcpStream::connect(upstream_addr).await?;
            up.write_all(&buf).await?;
            down.relay(up).await
        });
        let server = spawn(async move {
            let (peer, addr) = back.accept().await?;
            assert_eq!(addr.ip(), V6);
            let mut buf = [0; 6];
            peer.read_exact(&mut buf).await?;
            // the client times out an idle read before the first reply.
            assert_eq!(&buf, b"prefix");
            sleep(Duration::from_millis(15)).await;
            peer.write_all(b"hello").await?;
            sleep(Duration::from_millis(8)).await;
            let mut stripe = [0; 32768];
            for i in 0..256 {
                peer.read_exact(&mut stripe).await?;
                // verify every byte after the sender hits backpressure.
                assert!(stripe.iter().all(|&v| v == i as u8));
            }
            assert_eq!(peer.read(&mut buf).await?, 0);
            peer.write_all(b"tail").await?;
            peer.shutdown(Shutdown::Write).await
        });
        let client = TcpStream::connect(client_addr).await?;
        client.write_all(b"prefix").await?;
        let mut buf = [0; 5];
        // after cancellation a fresh reader must see all bytes, including after peek.
        assert_eq!(
            timeout(short, client.read(&mut buf)).await.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert!(client.peek(&mut buf).await? > 0);
        client.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"hello");
        for i in 0..256 {
            client.write_all(&[i as u8; 32768]).await?;
        }
        client.shutdown(Shutdown::Write).await?;
        client.read_exact(&mut buf[..4]).await?;
        assert_eq!(&buf[..4], b"tail");
        assert_eq!(client.read(&mut buf).await?, 0);
        server.await.unwrap()?;
        let report = proxy.await.unwrap()?;
        // the replayed prefix is not part of the relay counter.
        assert_eq!((report.progress.upload, report.progress.download), (8 << 20, 9));
        Ok::<_, io::Error>(())
    })??;
    Ok(())
}

pub fn burst() -> Result<()> {
    let mut runtime = Runtime::with_capacity(4)?;
    runtime.block_on(async {
        let listener = listener()?;
        let address = addr(&listener, V6)?;
        // exceed the poll submission batch and interleave connects and accepts.
        let tasks: Vec<_> = (0..96u8)
            .map(|n| {
                spawn(async move {
                    let s = TcpStream::connect(address).await?;
                    s.write_all(&[n]).await?;
                    s.shutdown(Shutdown::Write).await?;
                    let mut answer = [0];
                    s.read_exact(&mut answer).await?;
                    assert_eq!(answer, [n]);
                    Ok::<_, io::Error>(())
                })
            })
            .collect();
        let mut servers = Vec::new();
        for _ in 0..tasks.len() {
            let (client, peer) = listener.accept().await?;
            assert_eq!(peer.ip(), V6);
            servers.push(spawn(async move {
                let mut buf = [0];
                client.read_exact(&mut buf).await?;
                client.write_all(&buf).await
            }));
        }
        for task in tasks.into_iter().chain(servers) {
            task.await.unwrap()?;
        }
        Ok::<_, io::Error>(())
    })??;
    Ok(())
}

/// a burst of cancelled accept operations must not pin the bound port.
pub fn cancel() -> Result<()> {
    let mut worker = Runtime::with_capacity(8)?;
    worker.block_on(async {
        let listener = Rc::new(TcpListener::bind((Ipv6Addr::LOCALHOST, 0).into())?);
        let addr = listener.local_addr()?;
        let mut tasks = Vec::new();
        for _ in 0..256 {
            let listener = listener.clone();
            tasks.push(spawn(async move { listener.accept().await }));
        }
        sleep(Duration::from_millis(4)).await;
        for task in &tasks {
            task.abort();
        }
        for task in tasks {
            // cancellation must not fabricate an accepted socket.
            assert!(task.await.is_err());
        }
        drop(listener);
        // after draining the cancellation CQEs the old port must be reusable.
        let probe = stellio::time::timeout(Duration::from_secs(2), async {
            loop {
                match TcpListener::bind(addr) {
                    Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                        sleep(Duration::from_millis(1)).await
                    }
                    result => break result,
                }
            }
        })
        .await??;
        drop(probe);
        // a failed connect must expose the CQE error.
        assert_eq!(
            TcpStream::connect(addr).await.unwrap_err().kind(),
            std::io::ErrorKind::ConnectionRefused
        );
        Ok::<_, std::io::Error>(())
    })??;
    Ok(())
}

/// keep datagram boundaries through cancellation and a dual-stack round trip.
pub fn datagrams() -> Result<()> {
    use stellio::net::UdpSocket;
    let mut worker = Runtime::with_capacity(4)?;
    worker.block_on(timeout(Duration::from_secs(3), async {
        let address = SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0));
        let server = UdpSocket::from_std(std::net::UdpSocket::bind(address)?)?;
        let bound = server.local_addr()?;
        let mut buffer = vec![0; 65535];
        for ip in [V4, V6] {
            let client = UdpSocket::bind((ip, 0).into())?;
            client.connect((ip, bound.port()).into())?;
            // a cancelled readiness wait must leave the next datagram intact.
            assert!(
                timeout(Duration::from_millis(2), server.recv_from(&mut buffer))
                    .await
                    .is_err()
            );
            for packet in [b"".as_slice(), b"x", &vec![0x5a; 65_507]] {
                assert_eq!(client.send(packet).await?, packet.len());
                let (n, source) = server.recv_from(&mut buffer).await?;
                // preserve the peer identity, even for mapped IPv4 addresses.
                assert_eq!(source.ip().to_canonical(), ip);
                assert_eq!(source.port(), client.local_addr()?.port());
                assert_eq!(&buffer[..n], packet);
                server.send_to(&buffer[..n], source).await?;
                assert_eq!(client.recv(&mut buffer).await?, packet.len());
                assert_eq!(&buffer[..packet.len()], packet);
            }
            // truncating a message must never leak its suffix into the next one.
            client.send(b"long").await?;
            client.send(b"next").await?;
            assert_eq!(server.recv_from(&mut buffer[..1]).await?.0, 1);
            let (n, _) = server.recv_from(&mut buffer).await?;
            assert_eq!(&buffer[..n], b"next");
        }
        // retire a submitted poll before another listener claims the same port.
        assert!(
            timeout(Duration::from_millis(2), server.recv_from(&mut buffer))
                .await
                .is_err()
        );
        server.close().await;
        UdpSocket::bind(bound)?;
        Ok::<_, io::Error>(())
    }))???;
    Ok(())
}
