use super::*;
use std::future::pending;
use std::net::{Ipv6Addr, Shutdown, TcpListener, TcpStream};
use std::time::Duration;

fn pair() -> io::Result<(TcpStream, TcpStream)> {
    let listener = TcpListener::bind((Ipv6Addr::UNSPECIFIED, 0))?;
    let peer = TcpStream::connect((Ipv6Addr::LOCALHOST, listener.local_addr()?.port()))?;
    Ok((peer, listener.accept()?.0))
}

struct OnDrop(Handle, RuntimeState);

impl Drop for OnDrop {
    fn drop(&mut self) {
        // a destructor can race a handoff before block_on returns.
        assert_eq!(self.0.state(), self.1);
        assert!(self.0.try_reserve().is_none());
    }
}

#[test]
fn failed_control_poll_retires_the_worker_before_returning() -> io::Result<()> {
    for driver in [Driver::Multishot, Driver::BpfSplice, Driver::Splice] {
        let mut runtime = Runtime::builder().capacity(3).prefer(driver).build()?;
        let handle = runtime.handle();
        let external = handle.try_reserve().unwrap();
        let (_client, down) = pair()?;
        let (_server, up) = pair()?;
        // inject an invalid control poll without closing any owned fd.
        runtime.worker.as_mut().unwrap().clock.control.fd[0] = -1;
        let mut task = None;
        let error = runtime
            .block_on(async {
                let _root = OnDrop(handle.clone(), RuntimeState::Failed);
                task = Some(spawn(relay(down, up)));
                yield_now().await;
                // one active slot and one free slot expose premature admission.
                assert_eq!(handle.capacity().running, 1);
                pending::<()>().await;
            })
            .unwrap_err();
        // the original kernel error must survive forced retirement.
        assert!(matches!(error.raw_os_error(), Some(libc::EBADF | libc::EIO)));
        let state = handle.capacity();
        assert_eq!((state.limit, state.running, state.reserved), (0, 0, 1));
        assert!(futures::executor::block_on(task.unwrap()).is_err());
        // a stopped issuer must reject even an immediately ready root.
        let err = runtime
            .block_on(async { panic!("polled a failed worker") })
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(runtime.shutdown().unwrap_err().kind(), io::ErrorKind::BrokenPipe);
        drop(runtime);
        std::thread::spawn(move || {
            drop(external);
            // neither dropping the runtime nor the last permit can disguise failure.
            assert_eq!(handle.state(), RuntimeState::Failed);
            assert_eq!(handle.capacity().reserved, 0);
            assert!(handle.try_reserve().is_none());
        })
        .join()
        .unwrap();
    }
    Ok(())
}

#[test]
fn shutdown_stops_admission_before_cancelling_tasks() -> io::Result<()> {
    let mut runtime = Runtime::builder().capacity(1).driver(Driver::Splice).build()?;
    let handle = runtime.handle();
    // a user error belongs to the root and leaves the driver usable.
    let result = runtime.block_on(async { Err::<(), _>(io::ErrorKind::Other) })?;
    assert_eq!(result, Err(io::ErrorKind::Other));
    assert_eq!(handle.state(), RuntimeState::Running);
    let guard = OnDrop(handle.clone(), RuntimeState::Draining);
    let mut task = None;
    runtime.block_on(async {
        task = Some(spawn(async move {
            drop(guard);
            panic!("polled during shutdown");
        }));
    })?;
    runtime.shutdown()?;
    runtime.shutdown()?;
    assert_eq!(handle.state(), RuntimeState::Closed);
    assert!(futures::executor::block_on(task.unwrap()).is_err());
    let err = runtime.block_on(async {}).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    Ok(())
}

#[test]
fn panicking_destructor_cannot_leave_a_worker_draining() -> io::Result<()> {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    struct PanicOnDrop;
    impl Drop for PanicOnDrop {
        fn drop(&mut self) {
            panic!("task destructor failed");
        }
    }

    let mut runtime = Runtime::builder().capacity(1).driver(Driver::Splice).build()?;
    let handle = runtime.handle();
    let _group = runtime.block_on(async {
        let guard = PanicOnDrop;
        let group = TaskGroup::new();
        group.spawn(async move { drop(guard) });
        group
    })?;
    let result = catch_unwind(AssertUnwindSafe(|| runtime.shutdown()));
    // propagate the user panic, but leave no live issuer or open gate behind.
    assert!(result.is_err());
    assert_eq!(handle.state(), RuntimeState::Failed);
    assert!(handle.try_reserve().is_none());
    assert_eq!(runtime.shutdown().unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    Ok(())
}

#[test]
fn stale_cancellation_cannot_shut_down_a_reused_slot() -> io::Result<()> {
    use std::io::Write;

    for driver in [Driver::Multishot, Driver::BpfSplice, Driver::Splice] {
        let mut runtime = Runtime::builder().capacity(1).prefer(driver).build()?;
        let handle = runtime.handle();
        runtime.block_on(time::timeout(Duration::from_secs(2), async {
            let (client, down) = pair()?;
            let (server, up) = pair()?;
            client.shutdown(Shutdown::Write)?;
            server.shutdown(Shutdown::Write)?;
            let mut old = Box::pin(relay(down, up));
            // let the ring finish without consuming the old future's result.
            assert!(futures::poll!(&mut old).is_pending());
            let key = current().relays.borrow().iter().next().unwrap().0;
            while handle.capacity().running != 0 {
                time::sleep(Duration::from_millis(1)).await;
            }
            current().pool.borrow().cancel(0, key);

            let (mut client, down) = pair()?;
            let (mut server, up) = pair()?;
            let mut next = Box::pin(relay(down, up));
            // capacity one forces reuse. both delayed cancellation and dropping
            // the old result must leave the new occupant's sockets usable.
            assert!(futures::poll!(&mut next).is_pending());
            assert_eq!(handle.capacity().running, 1);
            current().pool.borrow().cancel(0, key);
            drop(old);
            client.write_all(b"up")?;
            server.write_all(b"down")?;
            client.shutdown(Shutdown::Write)?;
            server.shutdown(Shutdown::Write)?;
            let stats = next.await?;
            assert_eq!((stats.progress.upload, stats.progress.download), (2, 4));
            Ok::<_, io::Error>(())
        }))???;
    }
    Ok(())
}

#[test]
fn ready_sockets_share_one_delivery_and_leave_no_stale_events() -> io::Result<()> {
    for driver in [Driver::Multishot, Driver::BpfSplice, Driver::Splice] {
        let mut runtime = Runtime::builder().capacity(1).prefer(driver).build()?;
        let socket = Rc::new(std::net::UdpSocket::bind("[::1]:0")?);
        for count in [16, 1] {
            runtime.block_on(async {
                // all polls can complete on submission. a full batch must wake
                // every waiter, and a lone poll must not wait for the next one.
                let waits =
                    (0..count).map(|_| operation::wait(socket.clone(), libc::POLLOUT));
                futures::future::try_join_all(waits).await
            })??;
            let control = &runtime.worker.as_ref().unwrap().clock.control;
            // a fresh turn must not replay events from the previous block_on.
            assert_eq!(control.events().len(), count);
            assert!(
                control
                    .events()
                    .iter()
                    .all(|e| e.result & i32::from(libc::POLLOUT) != 0)
            );
        }
    }
    Ok(())
}

#[test]
fn socket_cancellation_and_datagrams_share_the_batch() -> io::Result<()> {
    for driver in [Driver::Multishot, Driver::BpfSplice, Driver::Splice] {
        let mut runtime = Runtime::builder().capacity(1).prefer(driver).build()?;
        let handle = runtime.handle();
        runtime.block_on(time::timeout(Duration::from_secs(2), async {
            let socket = Rc::new(std::net::UdpSocket::bind("[::1]:0")?);
            let mut listener =
                super::super::net::UdpSocket::bind("[::1]:0".parse().unwrap())?
                    .into_multishot(8, 64)?;
            let permit = handle.try_reserve().unwrap();
            let mut idle = Box::pin(operation::shared(
                socket.clone(),
                request::Request::Poll(libc::POLLIN as u32),
                Some(permit),
            ));
            // the receive forces the idle poll onto the ring before we cancel.
            assert!(futures::poll!(&mut idle).is_pending());
            socket.send_to(b"start", listener.local_addr()?)?;
            assert_eq!(listener.recv().await?.payload(), b"start");
            drop(idle);
            assert!(handle.try_reserve().is_none());

            // combine a cancellation, its original poll and a UDP receive with
            // more ordinary waits than fit in one command or completion batch.
            socket.send_to(b"next", listener.local_addr()?)?;
            let waits = (0..35).map(|_| operation::wait(socket.clone(), libc::POLLOUT));
            let (packet, _, credit) = futures::try_join!(
                listener.recv(),
                futures::future::try_join_all(waits),
                handle.clone().reserve(),
            )?;
            // only the original terminal poll can return the setup credit.
            assert_eq!(packet.payload(), b"next");
            drop(credit);
            assert_eq!(handle.capacity().reserved, 0);
            Ok::<_, io::Error>(())
        }))???;
        // shutdown must accept cancel acknowledgements alongside UDP events.
        runtime.shutdown()?;
    }
    Ok(())
}

#[test]
fn starts_and_polls_have_independent_quotas() -> io::Result<()> {
    use super::super::{Interest, POLL_CANCEL};
    use std::os::fd::AsRawFd;

    for driver in [Driver::Multishot, Driver::BpfSplice, Driver::Splice] {
        let socket = std::net::UdpSocket::bind("[::1]:0")?;
        let (client, down) = pair()?;
        let (_b, up) = pair()?;
        let (second, down2) = pair()?;
        let (_d, up2) = pair()?;
        client.shutdown(Shutdown::Write)?;
        second.shutdown(Shutdown::Write)?;
        let mut runtime = Runtime::builder().capacity(2).prefer(driver).build()?;
        let worker = runtime.worker.as_mut().unwrap();
        let mut pool = worker.local.pool.borrow_mut();
        let first = pool.admit(1, [down, up])?;
        let last = pool.admit(2, [down2, up2])?;
        // the fixed ring is full even before its first turn. a rejected
        // start must not change the queue or overwrite either active slot.
        let (a, b) = pair()?;
        let error = pool.admit(3, [a, b]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(pool.running(), 2);
        let budget = Budget { starts: 1, cqes: 2, ..Budget::NORMAL };
        worker.clock.arm(None, true, budget)?;
        let control = &mut worker.clock.control;
        // three immediate polls, both control registrations and one duplex
        // start must still leave exactly two completions for this turn.
        control.count = 3;
        for (i, cmd) in control.polls[..3].iter_mut().rev().enumerate() {
            *cmd = Interest {
                tag: POLL_CANCEL + 1 + i as u64,
                fd: socket.as_raw_fd(),
                mask: libc::POLLOUT as u32,
                msg: 0,
            };
        }
        assert!(pool.turn(control, budget.starts)?.is_none());
        assert_eq!((control.count, control.armed, control.probe.taken), (0, 3, 2));
        assert_eq!(control.events().len(), 2);
        assert_eq!(control.events[0].tag, POLL_CANCEL + 1);
        assert_eq!(control.events[1].tag, POLL_CANCEL + 2);
        assert!(pool.has_backlog(0) && !pool.has_backlog(1));

        // the third poll survives a budget exit and a fresh accounting epoch.
        worker.clock.arm(None, true, budget)?;
        let control = &mut worker.clock.control;
        control.prepare(&mut pool.streams, None);
        pool.turn(control, 0)?;
        assert_eq!(control.events().len(), 1);
        assert_eq!(control.events[0].tag, POLL_CANCEL + 3);
        assert_eq!(control.probe.taken, 1);

        // both clients have sent FIN. hold back the next start and prove
        // only the oldest admission can have a completion on the ring.
        let deadline = Instant::now() + Duration::from_secs(2);
        worker
            .clock
            .arm(Some(deadline), false, Budget { cqes: 1, ..budget })?;
        let control = &mut worker.clock.control;
        control.prepare(&mut pool.streams, None);
        pool.turn(control, 0)?;
        assert_eq!(control.probe.taken, 1);
        assert_eq!(pool.progress(first)?.completions, 1);
        assert_eq!(pool.progress(last)?.completions, 0);
    }
    Ok(())
}

#[test]
fn idle_first_wave_cannot_park_before_later_starts() -> io::Result<()> {
    for driver in [Driver::Multishot, Driver::BpfSplice, Driver::Splice] {
        let n = Budget::NORMAL.starts;
        let mut runtime = Runtime::builder().capacity(n + 2).prefer(driver).build()?;
        runtime.block_on(time::timeout(Duration::from_millis(500), async {
            let mut idle = Vec::new();
            let mut peers = Vec::new();
            for _ in 0..=n {
                let (client, down) = pair()?;
                let (server, up) = pair()?;
                peers.push((client, server));
                let mut request = Box::pin(relay(down, up));
                // admit everything in the same root poll, before the first turn.
                assert!(futures::poll!(&mut request).is_pending());
                idle.push(request);
            }
            // dropping a queued request must retain its slot until it drains.
            drop(idle.pop());
            let local = current();
            assert!(local.pool.borrow().has_backlog(n));
            assert_eq!(local.handle.capacity().reserved, n + 1);

            let (client, down) = pair()?;
            let (server, up) = pair()?;
            client.shutdown(Shutdown::Write)?;
            server.shutdown(Shutdown::Write)?;
            relay(down, up).await?;
            // the first wave is still idle. both later slots must be reusable.
            let _a = local.handle.clone().reserve().await?;
            let _b = local.handle.clone().reserve().await?;
            assert!(!local.pool.borrow().has_backlog(0));
            Ok::<_, io::Error>(())
        }))???;
    }
    Ok(())
}

#[test]
fn retirement_closes_accepted_descriptors_behind_a_short_batch() -> io::Result<()> {
    use super::super::{Interest, POLL_CANCEL};
    use std::{
        io::Read,
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
    };

    for driver in [Driver::Multishot, Driver::BpfSplice, Driver::Splice] {
        let mut runtime = Runtime::builder().capacity(1).prefer(driver).build()?;
        let worker = runtime.worker.as_mut().unwrap();
        let listener = TcpListener::bind("[::1]:0")?;
        let mut peers = Vec::new();
        let control = &mut worker.clock.control;
        for (i, cmd) in control.polls[..4].iter_mut().enumerate() {
            peers.push(TcpStream::connect(listener.local_addr()?)?);
            *cmd = Interest {
                tag: (u64::from(io_uring::opcode::Accept::CODE) << 56)
                    | (POLL_CANCEL + 1 + i as u64),
                fd: listener.as_raw_fd(),
                ..Interest::default()
            };
        }
        // emulate a failed issuer immediately after collecting the first fd.
        control.count = 4;
        control.budget = 16;
        control.limit = 1;
        worker.local.pool.borrow_mut().turn(control, 0)?;
        assert_eq!(control.received, 1);
        let fd = control.events[0].result;
        assert!(fd >= 0);
        // the test takes only the delivered fd. the other CQEs belong to the ring.
        drop(unsafe { OwnedFd::from_raw_fd(fd) });
        worker.retire();
        drop(listener);
        for mut peer in peers {
            peer.set_read_timeout(Some(Duration::from_millis(200)))?;
            // an unclaimed installed descriptor would leave this peer open.
            match peer.read(&mut [0]) {
                Ok(0) => {}
                Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
                other => panic!("accepted socket survived retirement: {other:?}"),
            }
        }
    }
    Ok(())
}
