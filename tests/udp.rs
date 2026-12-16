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
