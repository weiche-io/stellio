use std::io::{self, Read, Write};
use std::net::{Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use socket2::SockRef;
use stellio::{Backend, MAX_RELAYS, Pool, Result, tcp};

fn pair(front: &TcpListener) -> io::Result<(TcpStream, TcpStream)> {
    let addr = SocketAddr::from((Ipv6Addr::LOCALHOST, front.local_addr()?.port()));
    let client = TcpStream::connect(addr)?;
    let (relay, peer) = front.accept()?;
    // only route the intended peer on a dual-stack listener.
    assert_eq!(peer, client.local_addr()?);
    Ok((client, relay))
}

fn enqueue(
    listener: &TcpListener,
    pool: &mut Pool<usize>,
    key: usize,
) -> io::Result<(TcpStream, TcpStream)> {
    let (client, down) = pair(listener)?;
    let (server, up) = pair(listener)?;
    pool.relay(key, down, up)?;
    Ok((client, server))
}

#[test]
fn reset_reuse_and_drain() -> Result<()> {
    let listener = tcp::listen(0)?;
    let mut pool = Backend::User.pool()?;
    let (mut idle, mut slow) = enqueue(&listener, &mut pool, 10)?;
    let (broken, _other) = enqueue(&listener, &mut pool, 20)?;
    SockRef::from(&broken).set_linger(Some(Duration::ZERO))?;
    drop(broken);

    let (key, result) = pool.wait_one()?.unwrap();
    // the idle reverse socket would hang without a targeted cancel.
    assert_eq!(key, 20);
    assert_eq!(result.unwrap_err().source.raw_os_error(), Some(libc::ECONNRESET));
    assert_eq!(pool.available(), MAX_RELAYS - 1);

    for key in 21..25 {
        let (mut client, mut server) = enqueue(&listener, &mut pool, key)?;
        client.write_all(&key.to_le_bytes())?;
        client.shutdown(Shutdown::Write)?;
        server.shutdown(Shutdown::Write)?;
        let (completed, result) = pool.wait_one()?.unwrap();
        let mut data = Vec::new();
        server.read_to_end(&mut data)?;
        // the recycled tag must not pick up a late cancellation CQE.
        assert_eq!(completed, key);
        assert_eq!(data, key.to_le_bytes());
        assert_eq!(result?.upload, data.len() as u64);
    }

    idle.write_all(b"still here")?;
    idle.shutdown(Shutdown::Write)?;
    slow.shutdown(Shutdown::Write)?;
    let (key, report) = pool.drain()?.pop().unwrap();
    let mut data = Vec::new();
    slow.read_to_end(&mut data)?;
    // the original slot must survive repeated completions in its neighbor.
    assert_eq!(key, 10);
    assert_eq!(data, b"still here");
    assert_eq!(report?.upload, data.len() as u64);
    assert_eq!(pool.available(), MAX_RELAYS);
    assert!(pool.wait_one()?.is_none());
    assert!(pool.drain()?.is_empty());
    Ok(())
}
