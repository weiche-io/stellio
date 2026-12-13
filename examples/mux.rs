//! loopback throughput of a single relay ring. run in a subshell with
//! `ulimit -Sn 16384` for the sockets and pipes of the largest batch.
//! connection setup and BPF loading are outside the timed interval.
use std::io::{self, Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream,
};
use std::sync::Barrier;
use std::thread;
use std::time::{Duration, Instant};

use socket2::{Domain, Socket, Type};
use stellio::{Backend, MAX_RELAYS, Pool, Result, tcp};

const CHUNK: usize = 32 * 1024;
const V4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const V6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);

fn pair(listener: &TcpListener, ip: IpAddr) -> io::Result<(TcpStream, TcpStream)> {
    let peer = TcpStream::connect(SocketAddr::new(ip, listener.local_addr()?.port()))?;
    let (relay, address) = listener.accept()?;
    // wildcard test listeners must only exchange bytes with our own peers.
    assert_eq!(address.ip().to_canonical(), ip);
    assert_eq!(address.port(), peer.local_addr()?.port());
    let timeout = Some(Duration::from_secs(15));
    peer.set_read_timeout(timeout)?;
    peer.set_write_timeout(timeout)?;
    Ok((peer, relay))
}

// each stripe identifies the connection, direction and round. four peer
// threads drive all sessions, independently of the relay issuer.
fn traffic(
    peers: &[TcpStream],
    rounds: usize,
    send: bool,
    up: bool,
    go: &Barrier,
) -> io::Result<()> {
    let mut buf = [0; CHUNK];
    let mut stripe = std::array::from_fn::<_, CHUNK, _>(|i| (i % 251) as u8);
    go.wait();
    for round in 0..rounds {
        for (id, mut socket) in peers.iter().enumerate() {
            let tag = ((round * peers.len() + id) * 2 + usize::from(up)) as u64;
            stripe[..8].copy_from_slice(&tag.to_le_bytes());
            if send {
                socket.write_all(&stripe)?;
            } else {
                socket.read_exact(&mut buf)?;
                // byte counts alone would miss cross-slot routing errors.
                assert!(buf == stripe, "corrupt stripe {tag}");
            }
        }
    }
    for mut socket in peers {
        if send {
            socket.shutdown(Shutdown::Write)?;
        } else {
            // extra bytes after the last stripe would invalidate goodput.
            assert_eq!(socket.read(&mut buf)?, 0);
        }
    }
    Ok(())
}

fn measure(
    backend: Backend,
    pool: &mut Pool<usize>,
    width: usize,
    rounds: usize,
) -> Result<()> {
    let listener = tcp::listen(0)?;
    let mut clients = Vec::new();
    let mut origins = Vec::new();
    for id in 0..width {
        let (client, downstream) = pair(&listener, if id % 2 == 0 { V4 } else { V6 })?;
        let (origin, upstream) = pair(&listener, if id % 2 == 0 { V6 } else { V4 })?;
        pool.relay(id, downstream, upstream)?;
        clients.push(client);
        origins.push(origin);
    }
    drop(listener);

    let go = Barrier::new(5);
    let before = pool.enters();
    let (reports, elapsed) = thread::scope(|s| -> Result<_> {
        let a = s.spawn(|| traffic(&clients, rounds, true, true, &go));
        let b = s.spawn(|| traffic(&origins, rounds, false, true, &go));
        let c = s.spawn(|| traffic(&origins, rounds, true, false, &go));
        let d = s.spawn(|| traffic(&clients, rounds, false, false, &go));
        let start = Instant::now();
        go.wait();
        let reports = pool.drain()?;
        for peer in [a, b, c, d] {
            peer.join().unwrap()?;
        }
        Ok((reports, start.elapsed()))
    })?;

    let mut cqes = 0;
    let bytes = (rounds * CHUNK) as u64;
    let mut seen = vec![false; width];
    for (id, report) in reports {
        let report = report?;
        // count a transfer once, after both directions delivered every byte.
        assert!(!std::mem::replace(&mut seen[id], true));
        assert_eq!((report.upload, report.download), (bytes, bytes));
        cqes += report.completions;
    }
    // the next batch may reuse every slot, including the highest tag.
    assert!(seen.into_iter().all(|v| v));
    assert_eq!(pool.available(), MAX_RELAYS);
    let total = bytes * 2 * width as u64;
    let gbps = total as f64 * 8e-9 / elapsed.as_secs_f64();
    let enters = pool.enters() - before;
    println!(
        "{backend:?} n={width} bytes={total} time={elapsed:.2?} gbps={gbps:.3} cqes={cqes} enters={enters}"
    );
    Ok(())
}

// keep one upload open while new peers arrive. a refused connection must
// yield its own error, then the next transfer must finish before the idle one.
fn admissions(backend: Backend) -> Result<()> {
    let front = tcp::listen(0)?;
    let back = tcp::listen(0)?;
    let incoming = SocketAddr::new(V6, front.local_addr()?.port());
    let remote = SocketAddr::new(V4, back.local_addr()?.port());
    let reserved = Socket::new(Domain::IPV6, Type::STREAM, None)?;
    reserved.bind(&SocketAddr::new(V6, 0).into())?;
    let refused = reserved.local_addr()?.as_socket().unwrap();
    let mut idle = TcpStream::connect(incoming)?;
    let bad = TcpStream::connect(incoming)?;
    let idle_id = idle.local_addr()?;
    let bad_id = bad.local_addr()?;
    let mut gateway = backend.gateway(front, |peer| {
        // only route test clients to the two local destinations.
        assert!(peer.ip().is_loopback());
        Ok(if peer == bad_id { refused } else { remote })
    })?;
    let (peer, failure) = gateway.wait_one()?;
    // a refused handshake cannot be mistaken for a writable relay.
    assert_eq!(peer, bad_id);
    assert_eq!(failure.unwrap_err().source.raw_os_error(), Some(libc::ECONNREFUSED));
    let (mut slow_origin, addr) = back.accept()?;
    // wildcard listeners must only handle local test traffic.
    assert_eq!(addr.ip().to_canonical(), V4);
    let mut fast = TcpStream::connect(incoming)?;
    fast.write_all(b"ping")?;
    fast.shutdown(Shutdown::Write)?;
    let responder = thread::spawn(move || -> io::Result<()> {
        let (mut socket, addr) = back.accept()?;
        // the only expected origin connection comes from the local gateway.
        assert_eq!(addr.ip().to_canonical(), V4);
        let mut data = Vec::new();
        socket.read_to_end(&mut data)?;
        // wait for propagated FIN before sending the response.
        assert_eq!(data, b"ping");
        socket.write_all(b"pong")?;
        socket.shutdown(Shutdown::Write)
    });
    let (peer, result) = gateway.wait_one()?;
    let report = result?;
    responder.join().unwrap()?;
    let mut response = Vec::new();
    fast.read_to_end(&mut response)?;
    // the first client has yet to send a byte or close either half.
    assert_eq!(peer, fast.local_addr()?);
    assert_eq!((report.upload, report.download), (4, 4));
    assert_eq!(response, b"pong");

    idle.write_all(b"last")?;
    idle.shutdown(Shutdown::Write)?;
    slow_origin.shutdown(Shutdown::Write)?;
    let (peer, result) = gateway.wait_one()?;
    let report = result?;
    let mut received = Vec::new();
    slow_origin.read_to_end(&mut received)?;
    // neither a failed connect nor slot reuse may cancel the idle transfer.
    assert_eq!(peer, idle_id);
    assert_eq!((report.upload, report.download), (4, 0));
    assert_eq!(received, b"last");
    println!("{backend:?} admissions ok");
    Ok(())
}

fn main() -> Result<()> {
    for backend in [Backend::User, Backend::Bpf] {
        admissions(backend)?;
        let mut pool = backend.pool()?;
        for width in [1, 64, MAX_RELAYS] {
            measure(backend, &mut pool, width, 4096 / width)?;
        }
    }
    Ok(())
}

#[test]
fn simultaneous_transfers() -> Result<()> {
    let mut pool = Backend::User.pool()?;
    measure(Backend::User, &mut pool, 8, 4)
}

#[test]
fn concurrent_admissions() -> Result<()> {
    admissions(Backend::User)
}
