//! TCP: read just enough of the client's first bytes to pick a backend, connect to it from the client's own IP,
//! replay those bytes, then relay both directions. Small reads are copied through one per-worker buffer (cheaper
//! than splice's fixed cost for a few hundred bytes); once a direction carries bulk data it switches to splice(2)
//! and its payload stops entering user space. Pipes are taken from a per-worker pool only while data is in
//! flight, so idle connections hold nothing but their two sockets.

use std::io;
use std::net::SocketAddr;
use std::os::fd::RawFd;

use crate::mapping;
use crate::sniff::{self, Sniff};
use crate::sys::{self, Epoll, Fd};
use crate::worker::{Entry, HANDSHAKE_TIMEOUT, Worker, token};

/// Default pipe capacity (16 pages).
const PIPE_CAP: usize = 64 * 1024;
/// Largest read copied through the worker's buffer. A read that fills it marks the direction as bulk (splice from
/// then on); a splice that returns less than this switches it back to copying.
const COPY_CHUNK: usize = 16 * 1024;
const PIPE_POOL_MAX: usize = 1024;
/// Reads allowed before the first bytes must be routable. Real clients deliver a ClientHello or request head in
/// a few segments; a client trickling bytes would otherwise make every read re-parse the whole buffer.
pub const MAX_SNIFF_READS: u8 = 64;
/// Handshake timer entries kept per worker before dead ones (connections already relaying or closed) are dropped.
const HANDSHAKE_COMPACT: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Sniff,
    Connecting,
    Flushing,
    Relay,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Keep,
    Close,
    /// Close with RST so the peer learns the other side failed.
    Abort,
}

/// One direction of the relay: source socket -> (scratch buffer or pipe) -> destination socket.
#[derive(Default)]
struct Dir {
    /// Held only while `pending > 0` (or while the pool is full).
    pipe: Option<(Fd, Fd)>,
    /// Bytes sitting in the pipe.
    pending: usize,
    bulk: bool,
    eof: bool,
    done: bool,
}

pub struct Conn {
    client: Fd,
    backend: Option<Fd>,
    phase: Phase,
    peer: SocketAddr,
    /// Bytes read while sniffing; replayed to the backend before splicing starts.
    buf: Vec<u8>,
    reads: u8,
    sent: usize,
    client_rd: bool,
    client_wr: bool,
    backend_rd: bool,
    backend_wr: bool,
    /// The peer has closed or failed (EPOLLRDHUP/HUP/ERR seen): read on until EOF instead of trusting short reads.
    client_hup: bool,
    backend_hup: bool,
    up: Dir,
    down: Dir,
}

impl Worker {
    pub(crate) fn accept(&mut self, idx: usize, generation: u32) {
        let lfd = match self.slab.get_mut(idx, generation) {
            Some(Entry::TcpListen(l)) => l.fd.raw(),
            _ => return,
        };
        loop {
            let (client, peer) = match sys::accept(lfd) {
                Ok(Some(accepted)) => accepted,
                Ok(None) => return,
                Err(e) => match e.raw_os_error() {
                    Some(libc::EINTR | libc::ECONNABORTED | libc::EPROTO) => continue,
                    _ => {
                        self.warn(format_args!("accept: {e}"));
                        self.accept_retry = true;
                        return;
                    }
                },
            };
            sys::tune_tcp(client.raw());
            let raw = client.raw();
            let conn = Box::new(Conn {
                client,
                backend: None,
                phase: Phase::Sniff,
                peer: sys::unmap(peer),
                buf: Vec::new(),
                reads: 0,
                sent: 0,
                // TCP_DEFER_ACCEPT: the first bytes are normally queued already, so try reading right away.
                client_rd: true,
                client_wr: false,
                backend_rd: false,
                backend_wr: false,
                client_hup: false,
                backend_hup: false,
                up: Dir::default(),
                down: Dir::default(),
            });
            let (cidx, cgen) = self.slab.insert(Entry::Tcp(conn));
            if self.ep.add(raw, sys::EV_RW, token(cidx, cgen, 0)).is_err() {
                self.slab.remove(cidx);
                continue;
            }
            self.active += 1;
            self.handshake_timers.push_back((self.now + HANDSHAKE_TIMEOUT, cidx, cgen));
            let slab = &self.slab;
            Worker::compact(
                &mut self.handshake_timers,
                HANDSHAKE_COMPACT,
                |i, g| matches!(slab.get(i, g), Some(Entry::Tcp(c)) if c.phase != Phase::Relay),
            );
            self.tcp_event(cidx, cgen, 0, 0);
        }
    }

    pub(crate) fn tcp_event(&mut self, idx: usize, generation: u32, side: u64, mask: u32) {
        let Some(Entry::Tcp(c)) = self.slab.get_mut(idx, generation) else { return };
        let readable = mask & (libc::EPOLLIN | libc::EPOLLRDHUP | libc::EPOLLHUP | libc::EPOLLERR) as u32 != 0;
        let writable = mask & (libc::EPOLLOUT | libc::EPOLLHUP | libc::EPOLLERR) as u32 != 0;
        let hup = mask & (libc::EPOLLRDHUP | libc::EPOLLHUP | libc::EPOLLERR) as u32 != 0;
        if side == 0 {
            c.client_rd |= readable;
            c.client_wr |= writable;
            c.client_hup |= hup;
        } else {
            c.backend_rd |= readable;
            c.backend_wr |= writable;
            c.backend_hup |= hup;
        }
        let tok = token(idx, generation, 1);
        let outcome = drive(c, &self.ep, &mut self.table, &mut self.pipes, &mut self.buf, tok);
        if outcome != Outcome::Keep {
            self.close_tcp(idx, outcome);
        }
    }

    pub(crate) fn tcp_timeout(&mut self, idx: usize, generation: u32) {
        if let Some(Entry::Tcp(c)) = self.slab.get_mut(idx, generation)
            && c.phase != Phase::Relay
        {
            self.close_tcp(idx, Outcome::Close);
        }
    }

    fn close_tcp(&mut self, idx: usize, how: Outcome) {
        let Some(Entry::Tcp(mut c)) = self.slab.remove(idx) else { return };
        self.active -= 1;
        if how == Outcome::Abort {
            sys::linger0(c.client.raw());
            if let Some(b) = &c.backend {
                sys::linger0(b.raw());
            }
        }
        for dir in [&mut c.up, &mut c.down] {
            if let Some(pipe) = dir.pipe.take()
                && dir.pending == 0
                && self.pipes.len() < PIPE_POOL_MAX
            {
                self.pipes.push(pipe);
            }
        }
    }
}

fn drive(
    c: &mut Conn,
    ep: &Epoll,
    table: &mut mapping::Cached,
    pipes: &mut Vec<(Fd, Fd)>,
    scratch: &mut [u8],
    btok: u64,
) -> Outcome {
    loop {
        match c.phase {
            Phase::Sniff => return sniff(c, ep, table, scratch, btok),
            Phase::Connecting => {
                if !c.backend_wr {
                    return Outcome::Keep;
                }
                let backend = c.backend.as_ref().expect("connecting has a backend").raw();
                match sys::get_int(backend, libc::SOL_SOCKET, libc::SO_ERROR) {
                    Ok(0) => c.phase = Phase::Flushing,
                    _ => return Outcome::Close,
                }
            }
            Phase::Flushing => {
                let backend = c.backend.as_ref().expect("flushing has a backend").raw();
                while c.sent < c.buf.len() {
                    if !c.backend_wr {
                        return Outcome::Keep;
                    }
                    match sys::send(backend, &c.buf[c.sent..]) {
                        Ok(n) => c.sent += n,
                        Err(e) if sys::would_block(&e) => c.backend_wr = false,
                        Err(_) => return Outcome::Abort,
                    }
                }
                c.buf = Vec::new();
                c.phase = Phase::Relay;
            }
            Phase::Relay => {
                let client = c.client.raw();
                let backend = c.backend.as_ref().expect("relaying has a backend").raw();
                let up = pump(
                    &mut c.up,
                    client,
                    backend,
                    (&mut c.client_rd, c.client_hup),
                    &mut c.backend_wr,
                    pipes,
                    scratch,
                );
                let down = pump(
                    &mut c.down,
                    backend,
                    client,
                    (&mut c.backend_rd, c.backend_hup),
                    &mut c.client_wr,
                    pipes,
                    scratch,
                );
                return match (up, down) {
                    (Ok(()), Ok(())) if c.up.done && c.down.done => Outcome::Close,
                    (Ok(()), Ok(())) => Outcome::Keep,
                    _ => Outcome::Abort,
                };
            }
        }
    }
}

fn sniff(c: &mut Conn, ep: &Epoll, table: &mut mapping::Cached, scratch: &mut [u8], btok: u64) -> Outcome {
    let (proto, host) = loop {
        match sniff::detect(&c.buf) {
            Sniff::Found(proto, host) => break (proto, host),
            Sniff::Invalid => return Outcome::Close,
            Sniff::Incomplete if c.buf.len() >= sniff::MAX || c.reads >= MAX_SNIFF_READS => return Outcome::Close,
            Sniff::Incomplete if !c.client_rd => return Outcome::Keep,
            Sniff::Incomplete => {}
        }
        // Read into the worker's buffer so the connection keeps only the bytes that actually arrived.
        let room = (sniff::MAX - c.buf.len()).min(scratch.len());
        match sys::read(c.client.raw(), &mut scratch[..room]) {
            Ok(0) => return Outcome::Close,
            Ok(n) => {
                c.buf.extend_from_slice(&scratch[..n]);
                c.reads += 1;
            }
            Err(e) if sys::would_block(&e) => c.client_rd = false,
            Err(_) => return Outcome::Abort,
        }
    };
    let Some(target) = table.get().lookup(host.as_deref(), proto) else { return Outcome::Close };
    let Ok(backend) = sys::connect_from(c.peer, target) else { return Outcome::Close };
    if ep.add(backend.raw(), sys::EV_RW, btok).is_err() {
        return Outcome::Close;
    }
    c.backend = Some(backend);
    c.phase = Phase::Connecting;
    Outcome::Keep
}

fn pipe_of(d: &mut Dir, pool: &mut Vec<(Fd, Fd)>) -> io::Result<(RawFd, RawFd)> {
    if d.pipe.is_none() {
        d.pipe = Some(match pool.pop() {
            Some(pipe) => pipe,
            None => sys::pipe()?,
        });
    }
    let (r, w) = d.pipe.as_ref().expect("just set");
    Ok((r.raw(), w.raw()))
}

/// Moves as much as possible from `src` to `dst`. Readiness flags are edge-triggered state: cleared on EAGAIN,
/// set again by the next epoll event. A copy read that returns less than asked also clears the source flag
/// (the socket is drained, and edge-triggered epoll reports any newer data), saving the read that would only
/// return EAGAIN; but not once the peer has hung up, since a pending EOF raises no further event.
fn pump(
    d: &mut Dir,
    src: RawFd,
    dst: RawFd,
    (src_rd, src_hup): (&mut bool, bool),
    dst_wr: &mut bool,
    pool: &mut Vec<(Fd, Fd)>,
    scratch: &mut [u8],
) -> io::Result<()> {
    if d.done {
        return Ok(());
    }
    loop {
        let mut progress = false;
        if d.pending > 0 && *dst_wr {
            let (pipe_r, _) = pipe_of(d, pool)?;
            match sys::splice(pipe_r, dst, d.pending) {
                Ok(n) => {
                    d.pending -= n;
                    progress = n > 0;
                }
                Err(e) if sys::would_block(&e) => *dst_wr = false,
                Err(e) => return Err(e),
            }
        }
        if d.pending == 0 {
            if pool.len() < PIPE_POOL_MAX
                && let Some(pipe) = d.pipe.take()
            {
                pool.push(pipe);
            }
            if d.eof {
                sys::shutdown_write(dst);
                d.done = true;
                return Ok(());
            }
        }
        if !d.eof && *src_rd && !d.bulk && d.pending == 0 && *dst_wr {
            match sys::read(src, &mut scratch[..COPY_CHUNK]) {
                Ok(0) => {
                    d.eof = true;
                    progress = true;
                }
                Ok(n) => {
                    progress = true;
                    d.bulk = n == COPY_CHUNK;
                    if n < COPY_CHUNK && !src_hup {
                        *src_rd = false;
                    }
                    let sent = match sys::send(dst, &scratch[..n]) {
                        Ok(m) => m,
                        Err(e) if sys::would_block(&e) => 0,
                        Err(e) => return Err(e),
                    };
                    if sent < n {
                        // Destination full: park the rest in a pipe (empty, so 64 KB of room for at most 16 KB).
                        *dst_wr = false;
                        let (_, pipe_w) = pipe_of(d, pool)?;
                        let parked = sys::write(pipe_w, &scratch[sent..n])?;
                        if parked != n - sent {
                            return Err(io::Error::from_raw_os_error(libc::EIO));
                        }
                        d.pending = parked;
                    }
                }
                Err(e) if sys::would_block(&e) => *src_rd = false,
                Err(e) => return Err(e),
            }
        } else if !d.eof && *src_rd && d.pending < PIPE_CAP && (d.bulk || d.pending > 0) {
            let (_, pipe_w) = pipe_of(d, pool)?;
            match sys::splice(src, pipe_w, PIPE_CAP - d.pending) {
                Ok(0) => {
                    d.eof = true;
                    progress = true;
                }
                Ok(n) => {
                    d.pending += n;
                    d.bulk = n >= COPY_CHUNK;
                    progress = true;
                }
                // With data still in the pipe, EAGAIN may mean "pipe slots full" rather than "socket empty":
                // keep the flag and retry once the pipe drains.
                Err(e) if sys::would_block(&e) => *src_rd = d.pending > 0,
                Err(e) => return Err(e),
            }
        }
        if !progress {
            return Ok(());
        }
    }
}
