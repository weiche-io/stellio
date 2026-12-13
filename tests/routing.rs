use std::io::{Read, Write};
use std::net::{Ipv6Addr, Shutdown, TcpStream};

use stellio::adaptive::{AdaptivePool, Goal, Policy};
use stellio::{Backend, Result, Strategy, Window, tcp};

fn pair() -> std::io::Result<(TcpStream, TcpStream)> {
    let listener = tcp::listen(0)?;
    let client =
        TcpStream::connect((Ipv6Addr::LOCALHOST, listener.local_addr()?.port()))?;
    let (relay, addr) = listener.accept()?;
    // the wildcard listener must only exchange bytes with its own test socket.
    assert_eq!(addr, client.local_addr()?);
    Ok((client, relay))
}

#[test]
fn retune_only_at_an_idle_boundary() -> Result<()> {
    let mut pool = Backend::User.pool_with_capacity(1)?;
    let (mut sender, down) = pair()?;
    let (mut receiver, up) = pair()?;
    sender.write_all(b"hello")?;
    sender.shutdown(Shutdown::Write)?;
    receiver.shutdown(Shutdown::Write)?;
    pool.relay(0, down, up)?;
    let large = Strategy::Splice(Backend::User, Window::Large);
    // changing strategy must neither steal the pending slot nor lose its payload.
    assert_eq!(pool.retune(large).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    let (_, report) = pool.wait_one()?.unwrap();
    assert_eq!(report?.upload, 5);
    let mut data = Vec::new();
    receiver.read_to_end(&mut data)?;
    assert_eq!(data, b"hello");
    pool.retune(large)?;
    // a compatible parameter can change. another ring ABI cannot.
    assert_eq!(pool.strategy(), large);
    assert!(pool.retune(Strategy::ALL[4]).is_err());
    Ok(())
}

#[test]
fn a_rejected_policy_keeps_the_batch_intact() -> Result<()> {
    let allowed = Strategy::Splice(Backend::User, Window::Large);
    let mut pool = AdaptivePool::with_strategies(1, &[allowed, allowed])?;
    let (sender, down) = pair()?;
    let (receiver, up) = pair()?;
    sender.shutdown(Shutdown::Write)?;
    receiver.shutdown(Shutdown::Write)?;
    pool.relay(42, down, up)?;
    // an unsupported strategy or an untrained frozen model cannot consume sockets.
    assert_eq!(pool.strategies(), &[allowed]);
    assert!(pool.drain(Policy::Fixed(Strategy::ALL[4])).is_err());
    assert!(pool.drain(Policy::Frozen(Goal::Throughput)).is_err());
    assert_eq!(pool.available(), 0);
    let mut batch = pool.drain(Goal::Cpu)?;
    let (key, report) = batch.reports.pop().unwrap();
    // an empty payload must make progress without teaching a zero rate.
    assert_eq!(key, 42);
    assert_eq!(report?.upload, 0);
    assert_eq!(pool.available(), 1);
    assert_eq!(batch.decision.strategy, allowed);
    assert!(batch.measured.is_none());
    assert_eq!(pool.scheduler.samples(allowed), 0);
    Ok(())
}

#[test]
fn transport_errors_are_not_training_samples() -> Result<()> {
    let allowed = Strategy::Splice(Backend::User, Window::Small);
    let mut pool = AdaptivePool::with_strategies(2, &[allowed])?;
    let (client, down) = pair()?;
    let (_idle, up) = pair()?;
    socket2::SockRef::from(&client).set_linger(Some(std::time::Duration::ZERO))?;
    drop(client);
    pool.relay(1, down, up)?;
    let mut batch = pool.drain(Goal::Throughput)?;
    // a reset must preserve the original error and not count as fast completion.
    assert!(batch.reports.pop().unwrap().1.is_err());
    assert!(batch.measured.is_none());
    assert_eq!(pool.scheduler.samples(allowed), 0);
    assert_eq!(pool.available(), 2);
    Ok(())
}
