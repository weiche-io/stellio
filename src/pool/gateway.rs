//! register listener and connect readiness alongside the live transfers.
use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};

use socket2::{Protocol, SockAddr, Socket, Type};

use super::super::Op;
use super::{Backend, Batch, Queue, Relay, Result, relay_plan, report};

enum Phase {
    Accept,
    Connect(SocketAddr, TcpStream, TcpStream),
    Relay(SocketAddr, TcpStream, TcpStream),
}

/// a single issuer that keeps accepting and routing while other sessions
/// are idle. connection setup uses nonblocking sockets and one-shot polls
/// on the same ring as data transfer. the route callback must not block.
pub struct Gateway<R> {
    queue: Queue<Phase>,
    listener: TcpListener,
    armed: bool,
    route: R,
}

impl Backend {
    /// route each accepted peer to a numeric upstream address in Rust.
    /// the listener consumes one free slot until capacity is reached.
    pub fn gateway<R>(self, listener: TcpListener, route: R) -> io::Result<Gateway<R>>
    where
        R: FnMut(SocketAddr) -> io::Result<SocketAddr>,
    {
        listener.set_nonblocking(true)?;
        Ok(Gateway {
            queue: Queue::new(self)?,
            listener,
            armed: false,
            route,
        })
    }
}

fn connect(remote: SocketAddr) -> io::Result<TcpStream> {
    let addr = SockAddr::from(remote);
    let socket = Socket::new(addr.domain(), Type::STREAM, Some(Protocol::TCP))?;
    socket.set_nonblocking(true)?;
    match socket.connect(&addr) {
        Ok(()) => (),
        // poll for the final result even if the handshake finished immediately.
        Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => (),
        Err(e) => return Err(e),
    }
    Ok(socket.into())
}

impl<R: FnMut(SocketAddr) -> io::Result<SocketAddr>> Gateway<R> {
    /// drive admissions and data until one session finishes or fails.
    /// returns its peer address and result. listener and ring errors are
    /// returned separately, as they affect the entire gateway.
    pub fn wait_one(&mut self) -> io::Result<(SocketAddr, Result<Relay>)> {
        loop {
            if !self.armed && !self.queue.free.is_empty() {
                let batch = Batch::compile(&[Op::readable(&self.listener)], &[]);
                self.queue.push(Phase::Accept, batch)?;
                self.armed = true;
            }
            self.queue.wait(1)?;
            let (phase, batch, enters) = self.queue.pop();
            match phase {
                Phase::Accept => {
                    self.armed = false;
                    batch.check().map_err(|e| e.source)?;
                    let (client, peer) = match self.listener.accept() {
                        Ok(pair) => pair,
                        // readiness can be stale after a reset in the accept queue.
                        Err(e)
                            if e.kind() == io::ErrorKind::WouldBlock
                                || e.kind() == io::ErrorKind::ConnectionAborted =>
                        {
                            continue;
                        }
                        Err(e) => return Err(e),
                    };
                    let upstream = match (self.route)(peer).and_then(connect) {
                        Ok(socket) => socket,
                        Err(e) => return Ok((peer, Err(e.into()))),
                    };
                    let batch = Batch::compile(&[Op::writable(&upstream)], &[]);
                    self.queue.push(Phase::Connect(peer, client, upstream), batch)?;
                }
                Phase::Connect(peer, client, upstream) => {
                    // POLLOUT also fires on refused connections. read SO_ERROR
                    // before starting either direction of the relay.
                    if let Err(e) = batch.check() {
                        return Ok((peer, Err(e)));
                    }
                    if let Some(e) = upstream.take_error()? {
                        return Ok((peer, Err(e.into())));
                    }
                    let batch = relay_plan(&client, &upstream)?;
                    self.queue.push(Phase::Relay(peer, client, upstream), batch)?;
                }
                Phase::Relay(peer, _client, _upstream) => {
                    return Ok((peer, report(batch, enters)));
                }
            }
        }
    }
}
