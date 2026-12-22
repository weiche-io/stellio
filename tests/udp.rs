//! exercise provided-buffer ownership on every available worker driver.
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use stellio::Driver;

use stellio::net::UdpSocket;
use stellio::time::timeout;
use stellio::{Handle, Runtime};

const V4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const V6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);
const SHORT: Duration = Duration::from_millis(4);

#[test]
fn receive_and_recycle() -> io::Result<()> {
    for driver in [Driver::Multishot, Driver::BpfSplice, Driver::Splice] {
        Runtime::builder().capacity(1).prefer(driver).build()?.block_on(
            timeout(Duration::from_secs(5), async {
                eprintln!("udp driver {:?}", Handle::current().pressure().driver);
                for ip in [V4, V6] {
                    let server = UdpSocket::bind("[::]:0".parse().unwrap())?;
                    let addr = server.local_addr()?;
                    let mut server = server.into_multishot(2, 5)?;
                    let client = UdpSocket::bind((ip, 0).into())?;
                    client.connect((ip, addr.port()).into())?;
                    // cancelling a wait leaves the stream alive and the next packet intact.
                    assert!(timeout(SHORT, server.recv()).await.is_err());
                    for payload in [b"first".as_slice(), b"", b"longer", b"last"] {
                        client.send(payload).await?;
                    }
                    let mut burst = Vec::new();
                    let n = server.recv_batch(&mut burst).await?;
                    // the first two messages should share a turn and exhaust both bids.
                    assert_eq!(n, 2);
                    assert_eq!(burst[0].peer.ip().to_canonical(), ip);
                    assert_eq!(burst[0].peer.port(), client.local_addr()?.port());
                    assert_eq!(burst[0].payload(), b"first");
                    assert!(burst[1].payload().is_empty());
                    assert!(timeout(SHORT, server.recv()).await.is_err());
                    drop(burst.pop());
                    let truncated = server.recv().await?;
                    // recycling the newer bid must not overwrite a retained older frame.
                    assert!(truncated.truncated);
                    assert_eq!(truncated.payload(), b"longe");
                    drop(truncated);
                    let last = server.recv().await?;
                    assert_eq!(last.payload(), b"last");
                    assert!(!last.truncated);
                    server.send_to(last.payload(), last.peer).await?;
                    let mut reply = [0; 4];
                    assert_eq!(client.recv(&mut reply).await?, 4);
                    assert_eq!(&reply, b"last");
                    server.close().await;
                    UdpSocket::bind(addr)?;
                    // closing the socket releases its port without revoking live payloads.
                    assert_eq!(burst[0].payload(), b"first");
                }
                Ok::<_, io::Error>(())
            }),
        )???;
    }
    Ok(())
}

#[test]
fn close_armed_listener() -> io::Result<()> {
    let mut worker = Runtime::with_capacity(1)?;
    let bound = SocketAddr::from((Ipv6Addr::LOCALHOST, 0));
    worker.block_on(timeout(Duration::from_secs(5), async {
        for _ in 0..4 {
            let mut server = UdpSocket::bind(bound)?.into_multishot(4, 65536)?;
            let addr = server.local_addr()?;
            // retiring a submitted receive must drain its original CQE.
            assert!(timeout(SHORT, server.recv()).await.is_err());
            server.close().await;
            UdpSocket::bind(addr)?;
        }
        Ok::<_, io::Error>(())
    }))??
}

#[test]
fn segmented_batches_and_metadata() -> io::Result<()> {
    use std::num::NonZeroU16;
    use stellio::net::Transmit;
    Runtime::with_capacity(3)?.block_on(timeout(Duration::from_secs(5), async {
        let mut server =
            UdpSocket::bind("[::]:0".parse().unwrap())?.into_multishot(8, 65536)?;
        server.set_recv_metadata(true)?;
        for ip in [V4, V6] {
            let addr = SocketAddr::new(ip, server.local_addr()?.port());
            let client = UdpSocket::bind((ip, 0).into())?;
            client.connect(addr)?;
            let frame: Vec<u8> = (0..2500).map(|i| (i / 1000) as u8).collect();
            let batch = [
                Transmit {
                    peer: None,
                    payload: &frame,
                    segment_size: NonZeroU16::new(1000),
                },
                Transmit {
                    peer: Some(addr),
                    payload: b"plain",
                    segment_size: None,
                },
                Transmit { peer: None, payload: b"", segment_size: None },
            ];
            for gro in [false, true] {
                server.set_gro(gro)?;
                // GSO and ordinary entries must not leak control data across the batch.
                assert_eq!(client.send_batch(&batch).await?, 3);
                for expected in frame.chunks(if gro { 65536 } else { 1000 }) {
                    let packet = server.recv().await?;
                    assert_eq!(packet.payload(), expected);
                    assert_eq!(packet.segment_size, expected.len().min(1000));
                    assert_eq!(packet.peer.ip().to_canonical(), ip);
                    assert_eq!(packet.destination.map(|a| a.to_canonical()), Some(ip));
                    assert_eq!(packet.ecn, Some(0));
                    assert!(!packet.truncated);
                }
                let plain = server.recv().await?;
                assert_eq!(plain.payload(), b"plain");
                assert_eq!(plain.segment_size, 5);
                assert!(server.recv().await?.payload().is_empty());
                let reply = Transmit {
                    payload: plain.payload(),
                    peer: Some(plain.peer),
                    segment_size: None,
                };
                assert_eq!(server.send_batch(&[reply]).await?, 1);
                let mut data = [0; 5];
                assert_eq!(client.recv(&mut data).await?, 5);
                assert_eq!(&data, b"plain");
            }
        }
        server.close().await;
        Ok::<_, io::Error>(())
    }))??
}

#[test]
fn partial_batch_preserves_prefix() -> io::Result<()> {
    use stellio::net::Transmit;
    Runtime::with_capacity(1)?.block_on(timeout(Duration::from_secs(5), async {
        let target = UdpSocket::bind((V6, 0).into())?;
        let sender = UdpSocket::bind((V6, 0).into())?;
        let entry = Transmit {
            payload: b"x",
            peer: Some(target.local_addr()?),
            segment_size: None,
        };
        let too_long = vec![0; 65536];
        let batch = [entry, Transmit { payload: &too_long, ..entry }];
        // a failed suffix cannot cause a successful first packet to be resent.
        assert_eq!(sender.send_batch(&batch).await?, 1);
        assert_eq!(
            sender.send_batch(&batch[1..]).await.unwrap_err().raw_os_error(),
            Some(libc::EMSGSIZE)
        );
        let mut buf = [0; 1];
        assert_eq!(target.recv(&mut buf).await?, 1);
        assert!(timeout(SHORT, target.recv(&mut buf)).await.is_err());
        Ok::<_, io::Error>(())
    }))??
}

#[test]
fn protocol_socket_keeps_its_guard() -> io::Result<()> {
    use std::future::poll_fn;
    use std::os::fd::{AsRawFd, RawFd};
    use stellio::net::PollSocket;
    struct Bound(std::net::UdpSocket, futures_channel::oneshot::Sender<()>);
    impl Drop for Bound {
        fn drop(&mut self) {
            // a protocol guard may touch the same issuer during retirement.
            let _next = UdpSocket::bind((V6, 0).into())
                .unwrap()
                .into_multishot(2, 512)
                .unwrap();
        }
    }
    impl AsRawFd for Bound {
        fn as_raw_fd(&self) -> RawFd {
            self.0.as_raw_fd()
        }
    }
    Runtime::with_capacity(1)?.block_on(timeout(Duration::from_secs(5), async {
        let (guard, mut retired) = futures_channel::oneshot::channel();
        let udp = std::net::UdpSocket::bind((V6, 0))?;
        udp.set_nonblocking(true)?;
        let addr = udp.local_addr()?;
        let io = PollSocket::new(Bound(udp, guard));
        let mut rx = io.udp_receiver(8, 1500)?;
        let mut writer = io.clone();
        drop(io);
        let receive = poll_fn(|cx| rx.poll_recv(cx));
        let send = async {
            poll_fn(|cx| writer.poll_writable(cx)).await?;
            writer.get_ref().0.send_to(b"ping", addr)
        };
        let (packet, sent) = futures::try_join!(receive, send)?;
        // a writable poll must not replace the stream or its waker.
        assert_eq!((packet.payload(), sent), (b"ping".as_slice(), 4));
        assert!(!writer.get_ref().1.is_canceled());
        drop(writer);
        drop(rx);
        // dropping both wrappers must keep the application guard alive
        // through the original receive CQE, then release it before rebind.
        assert_eq!(retired.try_recv().unwrap(), None);
        assert!(retired.await.is_err());
        UdpSocket::bind(addr)?;
        assert_eq!(packet.payload(), b"ping");
        Ok::<_, io::Error>(())
    }))??
}

#[test]
fn simultaneous_listeners_and_worker_drop() -> io::Result<()> {
    use futures::future::try_join_all;
    for driver in [Driver::Multishot, Driver::BpfSplice, Driver::Splice] {
        let mut worker = Runtime::builder().capacity(1).prefer(driver).build()?;
        eprintln!("udp teardown on {:?}", worker.handle().pressure().driver);
        let (mut servers, retained) =
            worker.block_on(timeout(Duration::from_secs(5), async {
                let clients =
                    [UdpSocket::bind((V4, 0).into())?, UdpSocket::bind((V6, 0).into())?];
                let mut servers = Vec::new();
                // exceed both the command and CQE batches with independent groups.
                for i in 0..24 {
                    let client = &clients[i % 2];
                    let addr = (client.local_addr()?.ip(), 0);
                    let server = UdpSocket::bind(addr.into())?.into_multishot(4, 2048)?;
                    client.send_to(&[i as u8], server.local_addr()?).await?;
                    servers.push(server);
                }
                let packets = try_join_all(servers.iter_mut().map(|s| s.recv())).await?;
                Ok::<_, io::Error>((servers, packets))
            }))???;
        let addresses = servers
            .iter()
            .map(|s| s.local_addr())
            .collect::<io::Result<Vec<_>>>()?;
        // leave both queued cancellations and live receives on the same worker.
        servers.truncate(18);
        drop(worker);
        drop(servers);
        for (i, addr) in addresses.into_iter().enumerate() {
            // the first bind must succeed on every port, even with a retained packet.
            let _listener = UdpSocket::bind(addr)?;
            assert_eq!(retained[i].payload(), &[i as u8]);
        }
    }
    Ok(())
}

#[test]
fn worker_drop_skips_unsubmitted_receives_and_tasks() -> io::Result<()> {
    use futures::FutureExt;
    let mut worker = Runtime::with_capacity(1)?;
    let socket = std::net::UdpSocket::bind((V6, 0))?;
    let sender = std::net::UdpSocket::bind((V6, 0))?;
    let (armed, queued, task) =
        worker.block_on(timeout(Duration::from_secs(5), async {
            let mut armed = UdpSocket::bind((V6, 0).into())?.into_multishot(4, 512)?;
            sender.send_to(b"arm", armed.local_addr()?)?;
            armed.recv().await?;

            let mut queued =
                UdpSocket::from_std(socket.try_clone()?)?.into_multishot(4, 512)?;
            // queue a second receive without giving the worker a submission turn.
            assert!(queued.recv().now_or_never().is_none());
            sender.send_to(b"keep", socket.local_addr()?)?;
            Ok::<_, io::Error>((armed, queued, stellio::spawn(async {})))
        }))???;
    drop(worker);
    drop((armed, queued));
    // draining the armed listener must neither steal the other socket's
    // datagram nor run a task scheduled just before the root returned.
    let mut buf = [0; 4];
    assert_eq!(socket.recv(&mut buf)?, 4);
    assert_eq!(&buf, b"keep");
    assert_eq!(futures::executor::block_on(task), Err(stellio::JoinError));
    Ok(())
}

#[test]
fn recycle_wakes_a_parked_receiver() -> io::Result<()> {
    use stellio::{spawn, time::sleep};
    Runtime::with_capacity(1)?.block_on(timeout(Duration::from_secs(5), async {
        let mut server = UdpSocket::bind((V6, 0).into())?.into_multishot(1, 65536)?;
        let client = UdpSocket::bind((V6, 0).into())?;
        let addr = server.local_addr()?;
        client.send_to(&[0x5a; 65507], addr).await?;
        client.send_to(b"next", addr).await?;
        let held = server.recv().await?;
        // only another task can return the one credit after ENOBUFS.
        let release = spawn(async move {
            sleep(Duration::from_millis(10)).await;
            assert_eq!(held.payload(), &[0x5a; 65507]);
            drop(held);
        });
        let next = server.recv().await?;
        assert_eq!(next.payload(), b"next");
        release.await.unwrap();
        server.close().await;
        Ok::<_, io::Error>(())
    }))??
}
