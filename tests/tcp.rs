use std::io::{Read, Write};
use std::net::{Ipv6Addr, Shutdown, SocketAddr, TcpStream};
use std::thread;
use std::time::Duration;

use socket2::{Domain, Socket, Type};
use stellio::{Backend, Op, Outcome, Result, tcp};

#[test]
fn setup_recovers_from_refusal() -> Result<()> {
    let reserved = Socket::new(Domain::IPV6, Type::STREAM, None)?;
    reserved.bind(&SocketAddr::from((Ipv6Addr::LOCALHOST, 0)).into())?;
    let address = reserved.local_addr()?.as_socket().unwrap();
    let listener = tcp::listen(0)?;
    let next = SocketAddr::from((Ipv6Addr::LOCALHOST, listener.local_addr()?.port()));
    Backend::User.run(async |io| {
        // the reserved socket has no listener. preserve its connect errno.
        let failure = io.connect(address).await.unwrap_err();
        assert_eq!(failure.source.raw_os_error(), Some(libc::ECONNREFUSED));
        // reopening on the same ring must not consume a stale completion.
        let client = io.connect(next).await?;
        let server = io.accept(&listener).await?;
        assert_eq!(server.peer_addr()?, client.local_addr()?);
        Ok(())
    })
}

#[test]
fn server_fin_before_client_upload() -> Result<()> {
    let front = tcp::listen(0)?;
    let back = tcp::listen(0)?;
    let addr = |port| SocketAddr::from((Ipv6Addr::LOCALHOST, port));
    let mut client = TcpStream::connect(addr(front.local_addr()?.port()))?;
    let timeout = Some(Duration::from_secs(4));
    client.set_read_timeout(timeout)?;
    Backend::User.run(async |io| {
        let downstream = io.accept(&front).await?;
        let upstream = io.connect(addr(back.local_addr()?.port())).await?;
        let (mut server, _) = back.accept()?;
        // both wildcard listeners must be paired with the intended peers.
        assert_eq!(downstream.peer_addr()?, client.local_addr()?);
        assert_eq!(server.peer_addr()?, upstream.local_addr()?);
        server.set_read_timeout(timeout)?;
        server.write_all(b"early")?;
        server.shutdown(Shutdown::Write)?;
        let peers = thread::spawn(move || -> std::io::Result<()> {
            let mut bytes = Vec::new();
            client.read_to_end(&mut bytes)?;
            // wait for server FIN before sending the first request byte.
            assert_eq!(bytes, b"early");
            client.write_all(b"late")?;
            client.shutdown(Shutdown::Write)?;
            bytes.clear();
            server.read_to_end(&mut bytes)?;
            // the still-open direction must reach EOF only after the upload.
            assert_eq!(bytes, b"late");
            Ok(())
        });
        let (up, down) = io
            .join(
                [Op::copy(&downstream, &upstream), Op::shutdown_write(&upstream)],
                [Op::copy(&upstream, &downstream), Op::shutdown_write(&downstream)],
            )
            .await?;
        peers.join().unwrap()?;
        // tags must preserve each direction's byte count and shutdown status.
        assert_eq!(
            up.results,
            [Outcome::Copied { bytes: 4, eof: true }, Outcome::WriteClosed]
        );
        assert_eq!(
            down.results,
            [Outcome::Copied { bytes: 5, eof: true }, Outcome::WriteClosed]
        );
        Ok(())
    })
}
