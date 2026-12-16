//! exercise provided-buffer ownership on every available worker driver.
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use stellio::net::UdpSocket;
use stellio::time::timeout;
use stellio::{Runtime, issuer};

const V4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const V6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);
const SHORT: Duration = Duration::from_millis(4);

#[test]
fn receive_and_recycle() -> io::Result<()> {
    for index in [0, 1, 3] {
        Runtime::worker(1, index, 4)?.block_on(timeout(
            Duration::from_secs(5),
            async {
                eprintln!("udp driver {:?}", issuer().pressure().strategy);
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
            },
        ))???;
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
                    assert_eq!(packet.stride, expected.len().min(1000));
                    assert_eq!(packet.peer.ip().to_canonical(), ip);
                    assert_eq!(packet.destination.map(|a| a.to_canonical()), Some(ip));
                    assert_eq!(packet.ecn, Some(0));
                    assert!(!packet.truncated);
                }
                let plain = server.recv().await?;
                assert_eq!(plain.payload(), b"plain");
                assert_eq!(plain.stride, 5);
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
