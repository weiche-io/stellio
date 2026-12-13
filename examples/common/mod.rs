use std::io::{self, Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream,
};
use std::sync::Barrier;
use std::time::Duration;

pub const CHUNK: usize = 32 * 1024;
pub const V4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
pub const V6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);

pub fn pair(listener: &TcpListener, ip: IpAddr) -> io::Result<(TcpStream, TcpStream)> {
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
pub fn traffic(
    peers: &[TcpStream],
    rounds: usize,
    send: bool,
    up: bool,
    go: &Barrier,
) -> io::Result<()> {
    let mut buf = [0; CHUNK];
    let mut stripe = std::array::from_fn::<_, CHUNK, _>(|i| (i % 251) as u8);
    go.wait();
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
