//! exercise a single worker under mixed loopback traffic.
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, TcpStream};
use std::time::Duration;

use stellio::time::{sleep, timeout};
use stellio::{Runtime, relay, spawn, yield_now};

fn pair(ip: IpAddr) -> io::Result<(TcpStream, TcpStream)> {
    let listener = std::net::TcpListener::bind((Ipv6Addr::UNSPECIFIED, 0))?;
    let peer = TcpStream::connect((ip, listener.local_addr()?.port()))?;
    let (stream, address) = listener.accept()?;
    // the dual-stack listener must only relay bytes for our loopback peer.
    assert_eq!(address.ip().to_canonical(), ip);
    assert_eq!(address.port(), peer.local_addr()?.port());
    peer.set_read_timeout(Some(Duration::from_secs(2)))?;
    Ok((peer, stream))
}

struct Pair {
    client: TcpStream,
    down: TcpStream,
    origin: TcpStream,
    up: TcpStream,
}

impl Pair {
    fn new() -> io::Result<Self> {
        let (client, down) = pair(Ipv4Addr::LOCALHOST.into())?;
        let (origin, up) = pair(Ipv6Addr::LOCALHOST.into())?;
        Ok(Self { client, down, origin, up })
    }

    fn filled(tag: u8) -> io::Result<Self> {
        let mut p = Self::new()?;
        p.origin.write_all(&[tag; 8192])?;
        p.origin.shutdown(Shutdown::Write)?;
        p.client.write_all(&[!tag; 4096])?;
        p.client.shutdown(Shutdown::Write)?;
        Ok(p)
    }
}

pub fn exercise() -> io::Result<()> {
    for index in [0, 1, 3] {
        let mut worker = Runtime::worker(2, index, 4)?;
        worker.block_on(async {
            let issuer = stellio::issuer();
            let pressure = issuer.pressure();
            eprintln!(
                "worker {index} {:?} setup {:?}",
                pressure.strategy,
                issuer.setup_error()
            );
            // unavailable BPF drivers must report a working splice fallback.
            let expected = match (index, pressure.fallback) {
                (0, false) => stellio::Strategy::Multishot,
                (1, false) => stellio::Strategy::BpfSplice,
                _ => stellio::Strategy::Splice,
            };
            assert_eq!(pressure.strategy, expected);
            assert_eq!(pressure.fallback, issuer.setup_error().is_some());
        })?;
        transfer(&mut worker)?;
    }
    Ok(())
}

fn transfer(worker: &mut Runtime) -> io::Result<()> {
    let idle = Pair::new()?;
    let mut slow = Pair::new()?;
    let cancelled = Pair::new()?;
    let mut fast = Pair::filled(7)?;
    let mut next = Pair::filled(42)?;
    // leave an active receive after one direction has forwarded a payload.
    slow.client.write_all(b"prefix")?;
    let report = worker.block_on(async {
        let idle_task = spawn(relay(idle.down, idle.up));
        let slow_task = spawn(relay(slow.down, slow.up));
        sleep(Duration::from_millis(5)).await;

        // the remote waker must interrupt the ring without a timer or socket event.
        let (tx, rx) = futures_channel::oneshot::channel();
        let thread = std::thread::spawn(move || -> io::Result<()> {
            let mut prefix = [0u8; 6];
            slow.origin.read_exact(&mut prefix)?;
            // the ring must deliver data before we wake its waiting root.
            assert_eq!(&prefix, b"prefix");
            std::thread::sleep(Duration::from_millis(5));
            tx.send(()).unwrap();
            Ok(())
        });
        rx.await.unwrap();
        thread.join().unwrap().unwrap();

        // both slots are occupied. remove a queued pair before admission.
        let queued = relay(cancelled.down, cancelled.up);
        let err = timeout(Duration::from_millis(2), queued).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        let fast_task = spawn(relay(fast.down, fast.up));
        yield_now().await;
        idle_task.abort();
        assert!(idle_task.await.is_err());
        let report = fast_task.await.unwrap().unwrap();
        // the first freed slot must serve the queued connection while slow stays open.
        assert_eq!((report.upload, report.download), (4096, 8192));
        slow_task.abort();
        assert!(slow_task.await.is_err());
        report
    })?;
    // check contents outside the worker, even if a peer were to stall.
    check(&mut fast.client, 7, 8192)?;
    check(&mut fast.origin, !7, 4096)?;
    if let Some(lanes) = report.multishot {
        // the first idle transfer and the short prefix leave both groups free.
        for lane in lanes {
            assert_eq!(lane.available, 8);
            assert_eq!(lane.received, lane.recycled);
        }
    }
    let timed = Pair::new()?;
    worker.block_on(async {
        // timeout must abandon an admitted relay as well as an admission waiter.
        let err = timeout(Duration::from_millis(3), relay(timed.down, timed.up))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        let task = spawn(relay(next.down, next.up));
        let busy = spawn(async {
            loop {
                yield_now().await;
            }
        });
        let report = task.await.unwrap().unwrap();
        busy.abort();
        // a permanently runnable local future cannot starve socket completions.
        assert_eq!((report.upload, report.download), (4096, 8192));
    })?;
    check(&mut next.client, 42, 8192)?;
    check(&mut next.origin, !42, 4096)?;
    Ok(())
}

fn check(stream: &mut TcpStream, tag: u8, len: usize) -> io::Result<()> {
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes)?;
    // only a complete FIN and matching bytes exclude stale or crossed delivery.
    assert_eq!(bytes.len(), len);
    assert!(bytes.iter().all(|&byte| byte == tag));
    Ok(())
}

/// keep both leases in one slot, then reuse them after cancellation.
pub fn windows() -> io::Result<()> {
    use stellio::net::TcpStream;
    let mut worker = Runtime::with_capacity(2)?;
    let mut held = Pair::new()?;
    held.client.write_all(&[1; 8192])?;
    held.origin.write_all(&[2; 8192])?;
    worker.block_on(timeout(Duration::from_secs(5), async {
        let first = spawn(relay(held.down, held.up));
        let client = TcpStream::from_std(held.client)?;
        let origin = TcpStream::from_std(held.origin)?;
        for (socket, tag) in [(&client, 2), (&origin, 1)] {
            let mut data = [0; 8192];
            socket.read_exact(&mut data).await?;
            // both directions must have forwarded their second page before contention.
            assert_eq!(data, [tag; 8192]);
        }
        for credits in [1, 8] {
            let mut second = Pair::filled(3)?;
            let report = relay(second.down, second.up).await?;
            check(&mut second.client, 3, 8192)?;
            check(&mut second.origin, !3, 4096)?;
            if let Some(lanes) = report.multishot {
                // while held, only private pages are free. after cancellation both
                // groups must return with the nonzero cursors of the previous owner.
                for lane in lanes {
                    assert_eq!(lane.available, credits);
                    assert_eq!(lane.received, lane.recycled);
                }
            }
            if credits == 1 {
                first.abort();
                while stellio::issuer().pressure().running != 0 {
                    sleep(Duration::from_millis(1)).await;
                }
            }
        }
        Ok::<_, io::Error>(())
    }))??
}
