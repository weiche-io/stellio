//! exercise a TCP gateway with two real loopback peers and no external input.
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpStream};
use std::thread;
use std::time::Duration;

use socket2::SockRef;
use stellio::{Backend, Io, Op, Relay, Result, tcp};

const HELLO: &[u8] = b"ready\r\n";
const TRAILER: &[u8] = b"upload complete\r\n";
const UP: usize = 1024 * 1024 + 37;
const DOWN: usize = 2 * 1024 * 1024 + 13;

fn bytes(n: usize, seed: usize) -> Vec<u8> {
    (0..n).map(|i| ((i * seed + i / 251) % 251) as u8).collect()
}

// these blocking sockets belong only to the two test peers.
fn peer(socket: &TcpStream) -> io::Result<()> {
    let timeout = Some(Duration::from_secs(8));
    socket.set_read_timeout(timeout)?;
    socket.set_write_timeout(timeout)
}

fn client(mut socket: TcpStream) -> io::Result<()> {
    peer(&socket)?;
    let mut greeting = [0; HELLO.len()];
    socket.read_exact(&mut greeting)?;
    // a sequential relay would deadlock before the client sends anything.
    assert_eq!(greeting, HELLO);
    let upload = bytes(UP, 37);
    socket.write_all(&upload[..1])?;
    let mut received = vec![0; 4096];
    socket.read_exact(&mut received)?;
    // the client stops reading the response until its own upload drains.
    socket.write_all(&upload[1..])?;
    socket.shutdown(Shutdown::Write)?;
    socket.read_to_end(&mut received)?;
    // the trailer can arrive only if the reverse half survived client FIN.
    assert_eq!(received.len(), DOWN + TRAILER.len());
    assert!(received[..DOWN] == bytes(DOWN, 73));
    assert_eq!(&received[DOWN..], TRAILER);
    Ok(())
}

fn origin(mut socket: TcpStream) -> io::Result<()> {
    peer(&socket)?;
    socket.write_all(HELLO)?;
    let mut request = vec![0; 1];
    socket.read_exact(&mut request)?;
    let mut sender = socket.try_clone()?;
    let response = thread::spawn(move || sender.write_all(&bytes(DOWN, 73)));
    socket.read_to_end(&mut request)?;
    // check every byte after seeing the gateway propagate EOF.
    assert!(request == bytes(UP, 37));
    response.join().unwrap()?;
    socket.write_all(TRAILER)?;
    socket.shutdown(Shutdown::Write)
}

async fn sockets(
    io: &mut Io<'_>,
    inbound: IpAddr,
    outbound: IpAddr,
) -> Result<[TcpStream; 4]> {
    let front = tcp::listen(0)?;
    let back = tcp::listen(0)?;
    // allow a full buffer group to be queued before the first receive.
    SockRef::from(&front).set_recv_buffer_size(1024 * 1024)?;
    let client_socket =
        TcpStream::connect(SocketAddr::new(inbound, front.local_addr()?.port()))?;
    let downstream = io.accept(&front).await?;
    let upstream = io
        .connect(SocketAddr::new(outbound, back.local_addr()?.port()))
        .await?;
    let (origin_socket, _) = back.accept()?;
    // these dual-stack test listeners should only exchange data with our peers.
    assert_eq!(downstream.peer_addr()?.ip().to_canonical(), inbound);
    assert_eq!(origin_socket.peer_addr()?.ip().to_canonical(), outbound);
    assert_eq!(downstream.peer_addr()?.port(), client_socket.local_addr()?.port());
    assert_eq!(origin_socket.peer_addr()?.port(), upstream.local_addr()?.port());
    drop((front, back));
    // constrain both queues so a paused reader forces writable polling.
    SockRef::from(&downstream).set_send_buffer_size(8192)?;
    SockRef::from(&upstream).set_send_buffer_size(8192)?;
    Ok([client_socket, downstream, upstream, origin_socket])
}

async fn exercise(io: &mut Io<'_>, inbound: IpAddr, outbound: IpAddr) -> Result<Relay> {
    let [client_socket, downstream, upstream, origin_socket] =
        sockets(io, inbound, outbound).await?;
    let client = thread::spawn(move || client(client_socket));
    let origin = thread::spawn(move || origin(origin_socket));
    let report = io.relay(&downstream, &upstream).await?;
    client.join().unwrap()?;
    origin.join().unwrap()?;
    // a report counts drained bytes, including the greeting and late trailer.
    assert_eq!(report.upload, UP as u64);
    assert_eq!(report.download, (HELLO.len() + DOWN + TRAILER.len()) as u64);
    Ok(report)
}

async fn pressure(io: &mut Io<'_>, v4: IpAddr, v6: IpAddr) -> Result<()> {
    let [mut client, downstream, upstream, mut server] = sockets(io, v4, v6).await?;
    peer(&client)?;
    peer(&server)?;
    SockRef::from(&client).set_send_buffer_size(1024 * 1024)?;
    // queue more than eight 16 KiB buffers before entering the loop.
    let upload = bytes(512 * 1024 + 7, 91);
    client.write_all(&upload)?;
    client.shutdown(Shutdown::Write)?;
    server.write_all(HELLO)?;
    server.shutdown(Shutdown::Write)?;
    let peers = thread::spawn(move || -> io::Result<()> {
        // withhold the upload reader until the reverse FIN crosses the relay.
        let mut response = Vec::new();
        client.read_to_end(&mut response)?;
        assert_eq!(response, HELLO);
        let mut received = Vec::new();
        server.read_to_end(&mut received)?;
        // buffer reuse must preserve byte order across every group wrap.
        assert!(received == upload);
        Ok(())
    });
    let report = io.relay(&downstream, &upstream).await?;
    peers.join().unwrap()?;
    let [up, down] = report.multishot.as_ref().unwrap();
    // prove real exhaustion, successful rearm and multiple data CQEs per SQE.
    assert!(up.starved > 0 && up.shots > 1 && up.received > up.shots);
    // count both the BPF returns and the credits visible to the kernel.
    for stats in [up, down] {
        assert_eq!(stats.received, stats.recycled);
        assert_eq!(stats.available, 8);
    }
    println!("pressure {report:?}");
    Ok(())
}

async fn reset(io: &mut Io<'_>, v4: IpAddr, v6: IpAddr) -> Result<()> {
    let [client, downstream, upstream, _idle] = sockets(io, v4, v6).await?;
    SockRef::from(&client).set_linger(Some(Duration::ZERO))?;
    drop(client);
    let failure = io.relay(&downstream, &upstream).await.unwrap_err();
    // cancellation of the idle multishot must preserve the initial TCP reset.
    assert_eq!(failure.source.raw_os_error(), Some(libc::ECONNRESET));
    println!("reset cancelled the idle reverse receive");
    Ok(())
}

async fn cancel_idle_peer(io: &mut Io<'_>) -> Result<()> {
    let (idle, _writer) = io::pipe()?;
    let failure = io.join([Op::readable(&idle)], [Op::fsync(&idle)]).await.unwrap_err();
    // the waiting branch has no input. its cancellation must not hide EINVAL.
    assert_eq!((failure.branch, failure.operation), (Some(1), Some(0)));
    assert_eq!(failure.source.raw_os_error(), Some(libc::EINVAL));
    Ok(())
}

fn gateway(backend: Backend) -> Result<()> {
    let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    backend.run(async |io| {
        cancel_idle_peer(io).await?;
        if matches!(backend, Backend::Bpf) {
            pressure(io, v4, v6).await?;
            reset(io, v6, v4).await?;
        }
        for (client, server) in [(v4, v6), (v6, v4)] {
            let report = exercise(io, client, server).await?;
            println!("{backend:?} {client} -> {server} {report:?}");
        }
        Ok(())
    })
}

fn main() -> Result<()> {
    gateway(Backend::User)?;
    gateway(Backend::Bpf)
}

#[test]
fn tcp_gateway() -> Result<()> {
    gateway(Backend::User)
}
