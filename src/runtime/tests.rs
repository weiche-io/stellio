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
    for index in [0, 1, 3] {
        let mut runtime = Runtime::for_worker(3, index, 4)?;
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
                assert_eq!(handle.pressure().running, 1);
                pending::<()>().await;
            })
            .unwrap_err();
        // the original kernel error must survive forced retirement.
        assert!(matches!(error.raw_os_error(), Some(libc::EBADF | libc::EIO)));
        let state = handle.pressure();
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
            assert_eq!(handle.pressure().reserved, 0);
            assert!(handle.try_reserve().is_none());
        })
        .join()
        .unwrap();
    }
    Ok(())
}

#[test]
fn shutdown_stops_admission_before_cancelling_tasks() -> io::Result<()> {
    let mut runtime = Runtime::for_worker(1, 3, 4)?;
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

    let mut runtime = Runtime::for_worker(1, 3, 4)?;
    let handle = runtime.handle();
    runtime.block_on(async {
        let guard = PanicOnDrop;
        spawn(async move { drop(guard) }).detach();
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

    for index in [0, 1, 3] {
        let mut runtime = Runtime::for_worker(1, index, 4)?;
        let handle = runtime.handle();
        runtime.block_on(time::timeout(Duration::from_secs(2), async {
            let (client, down) = pair()?;
            let (server, up) = pair()?;
            client.shutdown(Shutdown::Write)?;
            server.shutdown(Shutdown::Write)?;
            let mut old = Box::pin(relay(down, up));
            // let the ring finish without consuming the old future's result.
            assert!(futures::poll!(&mut old).is_pending());
            let key = *current().relays.borrow().keys().next().unwrap();
            while handle.pressure().running != 0 {
                time::sleep(Duration::from_millis(1)).await;
            }
            current().pool.borrow().cancel(0, key);

            let (mut client, down) = pair()?;
            let (mut server, up) = pair()?;
            let mut next = Box::pin(relay(down, up));
            // capacity one forces reuse. both delayed cancellation and dropping
            // the old result must leave the new occupant's sockets usable.
            assert!(futures::poll!(&mut next).is_pending());
            assert_eq!(handle.pressure().running, 1);
            current().pool.borrow().cancel(0, key);
            drop(old);
            client.write_all(b"up")?;
            server.write_all(b"down")?;
            client.shutdown(Shutdown::Write)?;
            server.shutdown(Shutdown::Write)?;
            let stats = next.await?;
            assert_eq!((stats.upload, stats.download), (2, 4));
            Ok::<_, io::Error>(())
        }))???;
    }
    Ok(())
}

#[test]
fn ready_sockets_share_one_delivery_and_leave_no_stale_events() -> io::Result<()> {
    for index in [0, 1, 3] {
        let mut runtime = Runtime::for_worker(1, index, 4)?;
        let socket = Rc::new(std::net::UdpSocket::bind("[::1]:0")?);
        for count in [16, 1] {
            runtime.block_on(async {
                // all polls can complete on submission. a full batch must wake
                // every waiter, and a lone poll must not wait for the next one.
                let waits =
                    (0..count).map(|_| readiness::wait(socket.clone(), libc::POLLOUT));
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
    for index in [0, 1, 3] {
        let mut runtime = Runtime::for_worker(1, index, 4)?;
        let handle = runtime.handle();
        runtime.block_on(time::timeout(Duration::from_secs(2), async {
            let socket = Rc::new(std::net::UdpSocket::bind("[::1]:0")?);
            let mut listener =
                super::super::net::UdpSocket::bind("[::1]:0".parse().unwrap())?
                    .into_multishot(8, 64)?;
            let permit = handle.try_reserve().unwrap();
            let mut idle = Box::pin(
                readiness::wait(socket.clone(), libc::POLLIN).holding(Some(permit)),
            );
            // the receive forces the idle poll onto the ring before we cancel.
            assert!(futures::poll!(&mut idle).is_pending());
            socket.send_to(b"start", listener.local_addr()?)?;
            assert_eq!(listener.recv().await?.payload(), b"start");
            drop(idle);
            assert!(handle.try_reserve().is_none());

            // combine a cancellation, its original poll and a UDP receive with
            // more ordinary waits than fit in one command or completion batch.
            socket.send_to(b"next", listener.local_addr()?)?;
            let waits = (0..35).map(|_| readiness::wait(socket.clone(), libc::POLLOUT));
            let (packet, _, credit) = futures::try_join!(
                listener.recv(),
                futures::future::try_join_all(waits),
                handle.clone().reserve(),
            )?;
            // only the original terminal poll can return the setup credit.
            assert_eq!(packet.payload(), b"next");
            drop(credit);
            assert_eq!(handle.pressure().reserved, 0);
            Ok::<_, io::Error>(())
        }))???;
        // shutdown must accept cancel acknowledgements alongside UDP events.
        runtime.shutdown()?;
    }
    Ok(())
}
