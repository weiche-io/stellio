use super::*;
use std::future::pending;
use std::net::{Ipv6Addr, TcpListener, TcpStream};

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
        let listener = TcpListener::bind((Ipv6Addr::UNSPECIFIED, 0))?;
        let addr = (Ipv6Addr::LOCALHOST, listener.local_addr()?.port());
        let _client = TcpStream::connect(addr)?;
        let _server = TcpStream::connect(addr)?;
        let down = listener.accept()?.0;
        let up = listener.accept()?.0;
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
