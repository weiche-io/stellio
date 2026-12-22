//! exercise a single worker under mixed loopback traffic.
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, TcpStream};
use std::time::Duration;
use stellio::Driver;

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

#[test]
fn cancelling_the_awakened_head_passes_its_slot_to_the_next_relay() -> io::Result<()> {
    let mut worker = Runtime::builder().capacity(1).driver(Driver::Splice).build()?;
    let handle = worker.handle();
    let held = handle.try_reserve().unwrap();
    let first = Pair::new()?;
    let second = Pair::filled(7)?;
    worker.block_on(async {
        let mut head = Box::pin(relay(first.down, first.up));
        // queue the second relay behind a waiter we can cancel before repolling.
        assert!(futures::poll!(&mut head).is_pending());
        let next = spawn(relay(second.down, second.up));
        yield_now().await;
        std::thread::spawn(move || drop(held)).join().unwrap();
        // neither a new reservation nor the second relay may take the head's slot.
        assert!(handle.try_reserve().is_none());
        yield_now().await;
        let load = handle.capacity();
        assert_eq!((load.reserved, load.running), (1, 0));

        drop(head);
        // cancellation must wake the next relay without another release.
        assert!(handle.try_reserve().is_none());
        let stats = timeout(Duration::from_secs(2), next).await?.unwrap()?;
        assert_eq!((stats.progress.upload, stats.progress.download), (4096, 8192));
        assert_eq!(handle.capacity().available(), 1);
        Ok(())
    })?
}

#[test]
fn shutdown_returns_assigned_slots_but_keeps_external_reservations() -> io::Result<()> {
    let mut worker = Runtime::builder().capacity(3).driver(Driver::Splice).build()?;
    let handle = worker.handle();
    let remote = handle.try_reserve().unwrap();
    let held = handle.try_reserve().unwrap();
    let active = Pair::new()?;
    let waiting = Pair::new()?;
    let _relays = worker.block_on(async {
        let active = spawn(relay(active.down, active.up));
        let waiting = spawn(relay(waiting.down, waiting.up));
        yield_now().await;
        // stop the issuer after assignment but before the next poll.
        drop(held);
        let load = handle.capacity();
        assert_eq!((load.reserved, load.running), (3, 1));
        (active, waiting)
    })?;
    drop(worker);
    // only the externally owned slot survives cancellation of the worker's tasks.
    let load = handle.capacity();
    assert_eq!((load.limit, load.reserved, load.available()), (0, 1, 0));
    assert_eq!(load.running, 0);
    assert!(handle.try_reserve().is_none());
    std::thread::spawn(move || drop(remote)).join().unwrap();
    // reclaiming the final slot cannot reopen the worker.
    assert_eq!(handle.capacity().reserved, 0);
    assert!(handle.try_reserve().is_none());
    Ok(())
}

#[test]
fn borrowed_io_reports_shutdown_when_polled_again() -> io::Result<()> {
    use futures::FutureExt;
    let mut worker = Runtime::builder().capacity(1).driver(Driver::Splice).build()?;
    let active = Pair::new()?;
    let first = Pair::new()?;
    let second = Pair::new()?;
    let mut running = Box::pin(relay(active.down, active.up));
    let mut assigned = Box::pin(relay(first.down, first.up));
    let mut queued = Box::pin(relay(second.down, second.up));
    let listener = stellio::net::TcpListener::bind("[::]:0".parse().unwrap())?;
    let mut accept = Box::pin(listener.accept());
    worker.block_on(async {
        // leave a relay and an accept registered, with two FIFO waiters.
        assert!(futures::poll!(&mut running).is_pending());
        assert!(futures::poll!(&mut assigned).is_pending());
        assert!(futures::poll!(&mut queued).is_pending());
        assert!(futures::poll!(&mut accept).is_pending());
    })?;
    worker.shutdown()?;
    // retirement assigns the only slot to the first waiter. even the
    // unassigned tail must fail immediately, before the head is polled.
    for result in [
        queued.now_or_never().unwrap().map(drop),
        assigned.now_or_never().unwrap().map(drop),
        running.now_or_never().unwrap().map(drop),
        accept.now_or_never().unwrap().map(drop),
    ] {
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    }
    assert_eq!(worker.handle().capacity().reserved, 0);
    Ok(())
}

#[test]
fn an_unpolled_relay_retains_its_final_sample_across_slot_reuse() -> io::Result<()> {
    use stellio::net::TcpStream;

    for driver in [Driver::Multishot, Driver::BpfSplice, Driver::Splice] {
        let mut worker = Runtime::builder().capacity(1).prefer(driver).build()?;
        let handle = worker.handle();
        let pair = Pair::filled(33)?;
        let next = Pair::new()?;
        worker.block_on(timeout(Duration::from_secs(2), async {
            let old = handle
                .try_reserve()
                .unwrap()
                .relay(TcpStream::from_std(pair.down)?, TcpStream::from_std(pair.up)?)?;
            // admission is synchronous. allow the ring to drain before the first poll.
            assert_eq!(old.admission().driver, handle.driver());
            assert_eq!(old.admission().concurrency, 1);
            while handle.capacity().running != 0 {
                sleep(Duration::from_millis(1)).await;
            }
            let mut live = handle
                .try_reserve()
                .unwrap()
                .relay(TcpStream::from_std(next.down)?, TcpStream::from_std(next.up)?)?;
            // a timer can stop observing without cancelling the live transfer.
            assert!(timeout(Duration::from_millis(1), &mut live).await.is_err());
            assert_eq!(live.progress().unwrap().upload, 0);
            let snapshot = old.progress().unwrap();
            assert_eq!((snapshot.upload, snapshot.download), (4096, 8192));
            assert!(snapshot.up_eof && snapshot.down_eof);
            assert_eq!(old.await?.progress, snapshot);
            next.client.shutdown(Shutdown::Write)?;
            next.origin.shutdown(Shutdown::Write)?;
            live.await?;
            Ok::<_, io::Error>(())
        }))???;
        // both reservations must have returned even with a reused slot.
        assert_eq!(handle.capacity().available(), 1);
    }
    Ok(())
}

#[test]
fn a_foreign_permit_cannot_spend_another_workers_slot() -> io::Result<()> {
    use stellio::net::TcpStream;

    let owner = Runtime::builder().capacity(1).driver(Driver::Splice).build()?;
    let mut other = Runtime::builder().capacity(1).driver(Driver::Splice).build()?;
    let permit = owner.handle().try_reserve().unwrap();
    let pair = Pair::filled(9)?;
    let err = other
        .block_on(async {
            permit
                .relay(TcpStream::from_std(pair.down)?, TcpStream::from_std(pair.up)?)
                .map(drop)
        })?
        .unwrap_err();
    // rejecting the handoff must restore the source slot and leave the target idle.
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(owner.handle().capacity().available(), 1);
    assert_eq!(other.handle().capacity().running, 0);
    Ok(())
}

#[test]
fn a_reset_releases_the_only_slot_without_retiring_the_ring() -> io::Result<()> {
    for driver in [Driver::Multishot, Driver::BpfSplice, Driver::Splice] {
        let mut worker = Runtime::builder().capacity(1).prefer(driver).build()?;
        let failed = Pair::new()?;
        // reset the client while the other direction still waits for input.
        socket2::SockRef::from(&failed.client).set_linger(Some(Duration::ZERO))?;
        drop(failed.client);
        let mut next = Pair::filled(17)?;
        worker.block_on(timeout(Duration::from_secs(2), async {
            let error = relay(failed.down, failed.up).await.unwrap_err();
            // a peer failure must leave the same ring usable with fresh buffers.
            assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
            let report = relay(next.down, next.up).await?;
            assert_eq!((report.progress.upload, report.progress.download), (4096, 8192));
            Ok::<_, io::Error>(())
        }))???;
        check(&mut next.client, 17, 8192)?;
        check(&mut next.origin, !17, 4096)?;
    }
    Ok(())
}

#[test]
fn startup_reports_the_selected_driver_and_any_fallback() -> io::Result<()> {
    use stellio::Driver::{BpfSplice, Multishot, Splice};

    let default = Runtime::with_capacity(1)?.handle();
    // standalone startup uses multishot when the kernel accepts it.
    assert_eq!(
        default.driver(),
        if default.setup_error().is_some() { Splice } else { Multishot }
    );
    for driver in [Multishot, BpfSplice, Splice] {
        let builder = Runtime::builder().capacity(1);
        let worker = builder.prefer(driver).build()?;
        let handle = worker.handle();
        // a strict request must never silently open a different ring.
        match builder.driver(driver).build() {
            Ok(strict) => {
                assert_eq!(strict.handle().driver(), driver);
                assert!(strict.handle().setup_error().is_none());
            }
            Err(_) => assert_ne!(driver, Splice),
        }
        let actual = if handle.setup_error().is_some() { Splice } else { driver };
        assert_eq!(handle.driver(), actual);
    }
    // reject invalid sizes before attempting either ring.
    for capacity in [0, stellio::MAX_RELAYS + 1] {
        let error = Runtime::builder().capacity(capacity).build().err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
    Ok(())
}

pub fn exercise() -> io::Result<()> {
    for driver in [Driver::Multishot, Driver::BpfSplice, Driver::Splice] {
        let mut worker = Runtime::builder().capacity(2).prefer(driver).build()?;
        let handle = worker.handle();
        eprintln!(
            "preferred {driver:?} actual {:?} setup {:?}",
            handle.driver(),
            handle.setup_error()
        );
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
        assert_eq!((report.progress.upload, report.progress.download), (4096, 8192));
        slow_task.abort();
        assert!(slow_task.await.is_err());
        report
    })?;
    // check contents outside the worker, even if a peer were to stall.
    check(&mut fast.client, 7, 8192)?;
    check(&mut fast.origin, !7, 4096)?;
    if let Some(lanes) = report.buffers {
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
        assert_eq!((report.progress.upload, report.progress.download), (4096, 8192));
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
            if let Some(lanes) = report.buffers {
                // while held, only private pages are free. after cancellation both
                // groups must return with the nonzero cursors of the previous owner.
                for lane in lanes {
                    assert_eq!(lane.available, credits);
                    assert_eq!(lane.received, lane.recycled);
                }
            }
            if credits == 1 {
                first.abort();
                while stellio::Handle::current().capacity().running != 0 {
                    sleep(Duration::from_millis(1)).await;
                }
            }
        }
        Ok::<_, io::Error>(())
    }))??
}

#[test]
fn session_replays_prefix_once_before_starting_the_relay() -> io::Result<()> {
    use stellio::net::{TcpListener, TcpStream};
    let mut worker = Runtime::with_capacity(1)?;
    let listener = TcpListener::bind("[::1]:0".parse().unwrap())?;
    let (mut peer, client) = pair(Ipv4Addr::LOCALHOST.into())?;
    peer.write_all(b"body")?;
    peer.shutdown(Shutdown::Write)?;
    worker.block_on(timeout(Duration::from_secs(2), async {
        let handle = stellio::Handle::current();
        let session = handle.try_reserve().unwrap().bind(TcpStream::from_std(client)?)?;
        let session = session.connect(listener.local_addr()?).await?;
        session.upstream().set_nodelay(true)?;
        let (server, _) = listener.accept().await?;
        let session = session.write_prefix(bytes::Bytes::from_static(b"header")).await?;
        // a bound session owns capacity without publishing a running transfer.
        assert_eq!(handle.capacity().running, 0);
        assert!(handle.try_reserve().is_none());
        let mut relay = session.relay()?;
        let mut data = [0; 10];
        server.read_exact(&mut data).await?;
        // only the body belongs to the transfer counters.
        assert_eq!(&data, b"headerbody");
        assert_eq!(relay.progress().unwrap().upload, 4);
        server.shutdown(Shutdown::Write).await?;
        let stats = (&mut relay).await?;
        assert_eq!(stats.progress.upload, 4);
        assert!(relay.progress().is_none());
        assert_eq!(handle.capacity().available(), 1);
        Ok::<_, io::Error>(())
    }))??
}
