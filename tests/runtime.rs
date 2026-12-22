use std::cell::{Cell, RefCell};
use std::future::{pending, poll_fn};
use std::io;
use std::rc::Rc;
use std::task::Poll;
use std::time::{Duration, Instant};
use stellio::Driver;

use stellio::time::{sleep, sleep_until, timeout};
use stellio::{Runtime, Task, spawn, yield_now};

#[test]
fn local_tasks_and_borrowed_roots() -> io::Result<()> {
    let mut runtime = Runtime::new()?;
    let value = Rc::new(Cell::new(0));
    let mut borrowed = 0;
    let mut remaining = None;
    runtime.block_on(async {
        let local = value.clone();
        let child = spawn(async move {
            let inner = spawn(async { 21 });
            local.set(inner.await.unwrap() * 2);
        });
        child.await.unwrap();
        borrowed = value.get();
        let local = value.clone();
        remaining = Some(spawn(async move { local.set(9) }));
    })?;
    // the task handle keeps work alive across root boundaries.
    runtime.block_on(remaining.unwrap())?.unwrap();
    assert_eq!((borrowed, value.get()), (42, 9));
    Ok(())
}

#[test]
fn deadlines_and_cancellation() -> io::Result<()> {
    let mut runtime = Runtime::new()?;
    runtime.block_on(async {
        let start = Instant::now();
        let due = start + Duration::from_millis(8);
        let a = spawn(sleep_until(due));
        let b = spawn(sleep_until(due));
        let never = spawn(pending::<()>());
        let stale = spawn(sleep(Duration::from_secs(60)));
        yield_now().await;
        never.abort();
        stale.abort();
        // cancellation must wake tasks with neither an I/O event nor a deadline.
        assert_eq!(never.await, Err(stellio::JoinError));
        assert_eq!(stale.await, Err(stellio::JoinError));
        let err = timeout(Duration::from_millis(1), pending::<()>()).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        // equal deadlines must wake both tasks, never before the requested time.
        a.await.unwrap();
        b.await.unwrap();
        assert!(Instant::now() >= due);
        // a cooperative busy loop cannot starve the timer queue.
        timeout(Duration::from_millis(2), async {
            loop {
                yield_now().await;
            }
        })
        .await
        .unwrap_err();
    })
}

#[test]
fn retired_wakers_cannot_reschedule_a_later_root() -> io::Result<()> {
    let mut runtime = Runtime::new()?;
    let waker = runtime.block_on(poll_fn(|cx| Poll::Ready(cx.waker().clone())))?;
    let calls = Cell::new(0);
    let (send, recv) = futures_channel::oneshot::channel();
    let (start, started) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        started.recv().unwrap();
        waker.wake();
        std::thread::sleep(Duration::from_millis(5));
        send.send(42).unwrap();
    });
    let mut recv = std::pin::pin!(recv);
    let n = runtime.block_on(poll_fn(|cx| {
        calls.set(calls.get() + 1);
        let result = recv.as_mut().poll(cx);
        // start the sender only once the new root has registered its own waker.
        if calls.get() == 1 {
            start.send(()).unwrap();
        }
        result
    }))?;
    thread.join().unwrap();
    // the retired root's signal must not poll the current root spuriously.
    assert_eq!((n.unwrap(), calls.get()), (42, 2));
    Ok(())
}

#[test]
fn a_dropped_task_releases_its_local_state() -> io::Result<()> {
    let mut runtime = Runtime::new()?;
    let state = Rc::new(RefCell::new(0));
    runtime.block_on(async {
        let local = state.clone();
        let task = spawn(async move {
            *local.borrow_mut() = 1;
            pending::<()>().await;
            drop(local);
        });
        yield_now().await;
        drop(task);
        yield_now().await;
        // an aborted pending future must release its non-Send captures.
        assert_eq!(*state.borrow(), 1);
        assert_eq!(Rc::strong_count(&state), 1);
    })
}

#[path = "support/worker.rs"]
mod worker;

#[test]
fn multiplex_relay_tasks() -> io::Result<()> {
    worker::exercise()
}

#[test]
fn timer_bursts_and_fifo_progress() -> io::Result<()> {
    let mut worker = Runtime::new()?;
    worker.block_on(async {
        let at = Instant::now() + Duration::from_millis(5);
        let jobs: Vec<_> = (0..128).map(|_| spawn(sleep_until(at))).collect();
        let busy = spawn(async {
            loop {
                yield_now().await;
            }
        });
        // more simultaneous expirations than the task budget must all run.
        for job in jobs {
            job.await.unwrap();
        }
        busy.abort();
        assert!(busy.await.is_err());
    })
}

#[test]
fn abort_on_worker_drop_and_reject_nested_entry() -> io::Result<()> {
    let mut worker = Runtime::new()?;
    let mut second = Runtime::new()?;
    let mut job = None;
    worker.block_on(async {
        // a nested wait would block the issuer that owns the outer task.
        assert!(second.block_on(async {}).is_err());
        job = Some(spawn(pending::<()>()));
        yield_now().await;
    })?;
    drop(worker);
    // dropping the worker must report the same cancellation as an explicit abort.
    assert_eq!(second.block_on(job.unwrap())?, Err(stellio::JoinError));
    Ok(())
}

#[test]
fn an_expired_timer_precedes_a_backlog_of_new_connections() -> io::Result<()> {
    let mut runtime = Runtime::new()?;
    let started = Rc::new(Cell::new(0));
    let at = Instant::now() + Duration::from_millis(5);
    let (timer, connections) = runtime.block_on(async {
        let seen = started.clone();
        let timer = spawn(async move {
            sleep_until(at).await;
            seen.get()
        });
        yield_now().await;
        let mut connections = Vec::new();
        for _ in 0..256 {
            let started = started.clone();
            connections.push(spawn(async move { started.set(started.get() + 1) }));
        }
        (timer, connections)
    })?;
    // let the timer expire while the issuer is stopped. on resumption
    // it should bypass all fresh tasks, which must also finish in order.
    std::thread::sleep(at.saturating_duration_since(Instant::now()));
    assert_eq!(runtime.block_on(timer)?.unwrap(), 0);
    assert_eq!(started.get(), 256);
    runtime.block_on(futures::future::try_join_all(connections))?.unwrap();
    Ok(())
}

#[test]
fn a_permit_stays_charged_until_the_cancelled_slot_drains() -> io::Result<()> {
    use stellio::net::TcpStream;
    let mut runtime = Runtime::with_capacity(1)?;
    let listener = std::net::TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, 0))?;
    let address = (std::net::Ipv6Addr::LOCALHOST, listener.local_addr()?.port());
    let _client = std::net::TcpStream::connect(address)?;
    let _server = std::net::TcpStream::connect(address)?;
    let owner = runtime.block_on(async {
        let handle = stellio::Handle::current();
        let remote = handle.clone();
        let permit = std::thread::spawn(move || remote.try_reserve().unwrap())
            .join()
            .unwrap();
        let (done, released) = std::sync::mpsc::channel::<()>();
        let permit = permit.holding(done);
        let client = TcpStream::from_std(listener.accept()?.0)?;
        let server = TcpStream::from_std(listener.accept()?.0)?;
        let mut pending = Box::pin(permit.relay(client, server)?);
        // submit and let the kernel arm receives before cancelling the task.
        assert!(futures::poll!(&mut pending).is_pending());
        sleep(Duration::from_millis(2)).await;
        drop(pending);
        // the caller is gone but the worker has yet to reap the cancellation.
        assert!(handle.try_reserve().is_none());
        assert_eq!(handle.capacity().running, 1);
        assert_eq!(released.try_recv(), Err(std::sync::mpsc::TryRecvError::Empty));
        timeout(Duration::from_secs(2), async {
            while handle.capacity().reserved != 0 {
                sleep(Duration::from_millis(1)).await;
            }
        })
        .await?;
        // reuse must also release the application resource exactly once.
        assert_eq!(released.try_recv(), Err(std::sync::mpsc::TryRecvError::Disconnected));
        assert!(handle.try_reserve().is_some());
        Ok::<_, io::Error>(handle)
    })??;
    drop(runtime);
    // a stale directory entry must not admit work after worker shutdown.
    assert!(owner.try_reserve().is_none());
    Ok(())
}

#[test]
fn submitted_accept_progresses_with_a_busy_ready_queue() -> io::Result<()> {
    for driver in [Driver::Multishot, Driver::BpfSplice, Driver::Splice] {
        let listener = stellio::net::TcpListener::bind("[::1]:0".parse().unwrap())?;
        Runtime::builder()
            .capacity(1)
            .prefer(driver)
            .build()?
            .block_on(async {
                let mut accept = Box::pin(listener.accept());
                // arm the socket before introducing a continuously runnable task.
                assert!(futures::poll!(&mut accept).is_pending());
                sleep(Duration::from_millis(2)).await;
                let busy = spawn(async {
                    loop {
                        yield_now().await;
                    }
                });
                timeout(Duration::from_secs(1), async {
                    // cross an empty ring turn before producing the deferred CQE.
                    for _ in 0..128 {
                        yield_now().await;
                    }
                    let _peer = std::net::TcpStream::connect(listener.local_addr()?)?;
                    accept.await?;
                    Ok::<_, io::Error>(())
                })
                .await??;
                busy.abort();
                // the next turn can park for a deadline again.
                sleep(Duration::from_millis(1)).await;
                Ok::<_, io::Error>(())
            })??;
    }
    Ok(())
}

#[test]
fn setup_credit_survives_a_cancelled_send() -> io::Result<()> {
    let listener = std::net::TcpListener::bind("[::1]:0")?;
    let peer = std::net::TcpStream::connect(listener.local_addr()?)?;
    let socket = listener.accept()?.0;
    // bound the send queue so the idle peer holds the prefix write pending.
    socket2::SockRef::from(&socket).set_send_buffer_size(4096)?;
    socket2::SockRef::from(&peer).set_recv_buffer_size(4096)?;
    Runtime::with_capacity(1)?.block_on(async {
        let handle = stellio::Handle::current();
        let permit = handle.try_reserve().unwrap();
        let upstream = stellio::net::TcpStream::from_std(socket)?;
        let bytes = vec![0; 1024 * 1024];
        let _client = std::net::TcpStream::connect(listener.local_addr()?)?;
        let client = stellio::net::TcpStream::from_std(listener.accept()?.0)?;
        let setup = permit.bind(client)?.with_upstream(upstream);
        let mut prefix = Box::pin(setup.write_prefix(bytes.into()));
        // keep polling until the receiver window closes with a send in flight.
        assert!(timeout(Duration::from_millis(20), &mut prefix).await.is_err());
        drop(prefix);
        // cancellation does not free the credit until the original send retires.
        assert_eq!(handle.capacity().running, 0);
        assert!(handle.try_reserve().is_none());
        timeout(Duration::from_secs(1), async {
            while handle.capacity().reserved != 0 {
                sleep(Duration::from_millis(1)).await;
            }
        })
        .await?;
        assert!(handle.try_reserve().is_some());
        Ok(())
    })?
}

#[test]
fn burst_windows_survive_contention_and_cancellation() -> io::Result<()> {
    worker::windows()
}

#[test]
fn stale_wakes_cannot_poll_a_reused_task_slot() -> io::Result<()> {
    Runtime::with_capacity(1)?.block_on(async {
        let old = spawn(poll_fn(|cx| Poll::Ready(cx.waker().clone()))).await.unwrap();
        let calls = Rc::new(Cell::new(0));
        let seen = calls.clone();
        let next = spawn(poll_fn(move |_| {
            seen.set(seen.get() + 1);
            Poll::<()>::Pending
        }));
        yield_now().await;
        old.wake();
        yield_now().await;
        // the new occupant has not asked for a second poll.
        assert_eq!(calls.get(), 1);
        next.abort();
        assert_eq!(next.await, Err(stellio::JoinError));
    })
}

#[test]
fn abort_from_another_runtime_on_the_same_thread() -> io::Result<()> {
    let mut owner = Runtime::with_capacity(1)?;
    let mut other = Runtime::with_capacity(1)?;
    let mut job = None;
    owner.block_on(async {
        job = Some(spawn(pending::<()>()));
        yield_now().await;
    })?;
    let mut job = job.unwrap();
    other.block_on(async { job.abort() })?;
    owner.block_on(async {
        // the abort belongs to the inactive owner and precedes its next root.
        assert_eq!(futures::poll!(&mut job), Poll::Ready(Err(stellio::JoinError)));
    })
}

#[test]
fn panicking_tasks_retire_before_the_worker_is_reentered() -> io::Result<()> {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    let mut worker = Runtime::with_capacity(1)?;
    let mut job = None;
    let result = catch_unwind(AssertUnwindSafe(|| {
        worker.block_on(async {
            job = Some(spawn(async { panic!("task panic") }));
            yield_now().await;
        })
    }));
    // the panic propagates out of block_on and must release the sender.
    assert!(result.is_err());
    let mut job = job.unwrap();
    worker.block_on(async {
        assert_eq!(futures::poll!(&mut job), Poll::Ready(Err(stellio::JoinError)));
        // a fresh task must still be able to spawn and join on this worker.
        assert_eq!(spawn(async { 42 }).await, Ok(42));
    })
}

#[test]
fn cancellation_drops_the_future_outside_the_task_table() -> io::Result<()> {
    struct OnDrop(Rc<Cell<Option<Task<()>>>>);
    impl Drop for OnDrop {
        fn drop(&mut self) {
            self.0.set(Some(spawn(async {})));
        }
    }

    Runtime::with_capacity(1)?.block_on(async {
        let cleanup = Rc::new(Cell::new(None));
        let guard = OnDrop(cleanup.clone());
        let task = spawn(async move {
            pending::<()>().await;
            drop(guard);
        });
        yield_now().await;
        task.abort();
        let _ = task.await;
        // a destructor must be free to allocate another slot during retirement.
        cleanup.take().unwrap().await.unwrap();
    })
}

#[test]
fn dropping_the_owner_cancels_unpolled_and_parked_work() -> io::Result<()> {
    Runtime::with_capacity(1)?.block_on(async {
        let owner = Rc::new(());
        let first = owner.clone();
        let parked = spawn(async move {
            pending::<()>().await;
            drop(first);
        });
        yield_now().await;
        let second = owner.clone();
        let fresh = spawn(async move {
            drop(second);
            panic!("cancelled before first poll");
        });
        drop([parked, fresh]);
        yield_now().await;
        // neither a missing wake nor a queued first poll may retain the payload.
        assert_eq!(Rc::strong_count(&owner), 1);
    })
}
