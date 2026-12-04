//! TCP: read just enough of the client's first bytes to pick a backend, connect to it from the client's own IP,
//! replay those bytes, then relay both directions. Small reads are copied through one per-worker buffer (cheaper
//! than splice's fixed cost for a few hundred bytes); once a direction carries bulk data it switches to splice(2)
//! and its payload stops entering user space. Pipes are taken from a per-worker pool only while data is in
//! flight, so idle connections hold nothing but their two sockets.
//!
//! Isolation between connections rests on one invariant: a pipe goes back to the pool only when it is known to be
//! empty (`pending == 0`, every splice in and out accounted for) and its connection ended cleanly.

use std::io;
use std::net::SocketAddr;
use std::os::fd::RawFd;
use std::time::{Duration, Instant};

use crate::mapping::{self, Proto};
use crate::sniff::{self, Sniff};
use crate::status::Refusal;
use crate::sys::{self, Epoll, Fd};
use crate::worker::{Entry, Worker, token};

/// Default pipe capacity (16 pages). Pipes can be smaller (the kernel shrinks new pipes once a user exceeds
/// `fs.pipe-user-pages-soft`); splice then simply moves less per call.
const PIPE_CAP: usize = 64 * 1024;
/// Largest read copied through the worker's buffer. A read that fills it marks the direction as bulk (splice from
/// then on); a splice that returns less than this switches it back to copying.
const COPY_CHUNK: usize = 16 * 1024;
/// Free pipes kept per worker. Small on purpose: every pipe, used or not, counts against the per-user pipe budget
/// (`fs.pipe-user-pages-soft`, 1024 full-size pipes), beyond which the kernel only hands out 2-page pipes.
const PIPE_POOL_MAX: usize = 64;
/// Moves through one direction per call before yielding to the event loop, so one fast connection cannot keep a
/// worker from its other connections and timers. Work left over is resumed on the next loop pass.
const PUMP_ROUNDS: usize = 16;
/// Connections accepted per listener event before yielding.
const ACCEPT_BUDGET: usize = 64;
/// File descriptors a connection may hold at most: two sockets and a pipe (two fds) per direction.
pub const CONN_FDS: usize = 6;
/// Reads allowed before the first bytes must be routable. Real clients deliver a ClientHello or request head in
/// a few segments; a client trickling bytes would otherwise make every read re-parse the whole buffer.
pub const MAX_SNIFF_READS: u8 = 64;
/// Once one side of a connection has failed, how long the other may go without taking any of what is still
/// waiting for it (nginx's `send_timeout` default; short in tests).
pub const STALLED_PEER_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 60 });

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Sniff,
    Connecting,
    Flushing,
    Relay,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Outcome {
    Keep,
    Close,
    /// Close with RST. Used when a relay fails, so the peer learns the other side failed, and for every
    /// connection the proxy refuses (unknown name, unroutable first bytes, timeout, backend down): a reset frees
    /// the socket at once, where a FIN would leave it in TIME_WAIT for a minute per refused connection.
    Abort,
}

/// Free pipes of one worker, and how many its connections currently hold.
pub struct PipePool {
    free: Vec<(Fd, Fd)>,
    held: usize,
    /// Pipes (free and held) the worker's descriptor share leaves room for, set before each connection runs. Beyond
    /// it no pipe is created and the direction keeps copying, so pipes never push a worker past its share.
    pub allowed: usize,
}

impl Default for PipePool {
    fn default() -> PipePool {
        PipePool { free: Vec::new(), held: 0, allowed: usize::MAX }
    }
}

impl PipePool {
    fn take(&mut self) -> io::Result<(Fd, Fd)> {
        if self.free.is_empty() && self.held >= self.allowed {
            return Err(io::Error::from_raw_os_error(libc::EMFILE));
        }
        let pipe = match self.free.pop() {
            Some(pipe) => pipe,
            None => sys::pipe()?,
        };
        self.held += 1;
        Ok(pipe)
    }

    /// Takes back a pipe a connection held. Only an empty pipe from a cleanly ended transfer may be reused.
    fn give(&mut self, pipe: (Fd, Fd), reusable: bool) {
        self.held -= 1;
        if reusable && self.free.len() < PIPE_POOL_MAX {
            self.free.push(pipe);
        }
    }

    pub fn fds(&self) -> usize {
        2 * (self.free.len() + self.held)
    }
}

/// One direction of the relay: source socket -> (copy, parked bytes, or pipe) -> destination socket.
/// At most one of `parked` and the pipe holds data at a time, so ordering is preserved.
#[derive(Default)]
struct Dir {
    /// Held only while `pending > 0`.
    pipe: Option<(Fd, Fd)>,
    /// Bytes sitting in the pipe.
    pending: usize,
    /// Copied bytes the destination has not taken yet (at most `COPY_CHUNK`), sent before anything else.
    parked: Vec<u8>,
    bulk: bool,
    eof: bool,
    done: bool,
    /// Bytes taken from the source so far (for `hostroute status`).
    moved: u64,
}

impl Dir {
    fn release(&mut self, pool: &mut PipePool, reusable: bool) {
        if let Some(pipe) = self.pipe.take() {
            pool.give(pipe, reusable && self.pending == 0);
        }
    }
}

pub struct Conn {
    client: Fd,
    backend: Option<Fd>,
    phase: Phase,
    /// The protocol of the listener it arrived on, the only one its first bytes may be.
    proto: Proto,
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
    /// The peer's socket is closed or failed (EPOLLHUP/ERR: reset or timed out, not just a FIN).
    client_gone: bool,
    backend_gone: bool,
    /// The peer's socket failed (EPOLLERR: a reset, or a keepalive or retransmission timeout).
    client_failed: bool,
    backend_failed: bool,
    /// One side failed, and the other was given `STALLED_PEER_TIMEOUT` to take what waits for it.
    on_notice: bool,
    /// Set when the backend could not be reached from the client's own address (address families differ).
    not_transparent: Option<SocketAddr>,
    /// The backend picked for it, once routed.
    target: Option<SocketAddr>,
    connect_started: Option<Instant>,
    /// Set when the backend accepted; taken by the worker for its connect-time statistics.
    connected_in: Option<Duration>,
    /// Why the proxy refused it, if it did (counted when it closes).
    refusal: Option<Refusal>,
    up: Dir,
    down: Dir,
}

/// Index of a protocol in the per-protocol counters: HTTP 0, TLS 1.
fn pi(proto: Proto) -> usize {
    if proto == Proto::Http { 0 } else { 1 }
}

impl Worker {
    pub(crate) fn accept(&mut self, idx: usize, generation: u32) {
        let (lfd, proto) = match self.slab.get_mut(idx, generation) {
            Some(Entry::TcpListen(l)) => (l.fd.raw(), l.proto),
            _ => return,
        };
        for _ in 0..ACCEPT_BUDGET {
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
            self.stats.accepted[pi(proto)] += 1;
            self.evict_handshakes();
            if self.fds_in_use() + CONN_FDS > self.fd_budget {
                let budget = self.fd_budget;
                self.warn(format_args!("at the file descriptor limit ({budget} per worker): refusing new connections"));
                self.stats.refuse(Refusal::DescriptorLimit, None);
                self.stats.unrelayed[pi(proto)] += 1;
                sys::linger0(client.raw());
                continue;
            }
            let raw = client.raw();
            let conn = Box::new(Conn {
                client,
                backend: None,
                phase: Phase::Sniff,
                proto,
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
                client_gone: false,
                backend_gone: false,
                client_failed: false,
                backend_failed: false,
                on_notice: false,
                not_transparent: None,
                target: None,
                connect_started: None,
                connected_in: None,
                refusal: None,
                up: Dir::default(),
                down: Dir::default(),
            });
            let (cidx, cgen) = self.slab.insert(Entry::Tcp(conn));
            if self.ep.add(raw, sys::EV_RW, token(cidx, cgen, 0)).is_err() {
                self.slab.remove(cidx);
                continue;
            }
            self.active += 1;
            self.tcp_conns += 1;
            self.handshaking += 1;
            self.handshake_timers.push_back((self.now, cidx, cgen));
            let slab = &self.slab;
            Worker::compact(
                &mut self.handshake_timers,
                self.limits.handshakes,
                |i, g| matches!(slab.get(i, g), Some(Entry::Tcp(c)) if c.phase != Phase::Relay),
            );
            self.tcp_event(cidx, cgen, 0, 0);
        }
        // Budget spent with connections possibly still queued: come back on the next loop pass.
        self.resume.push(token(idx, generation, 0));
    }

    /// Makes room for one more handshaking connection (`Limits::handshakes`) by resetting the oldest ones. Each
    /// holds up to `sniff::MAX` of buffer, so the limit bounds that memory. A real client finishes its handshake in
    /// milliseconds, so under a slowloris flood the oldest are the attacker's, and real clients keep getting through
    /// instead of being refused at the door. Handshake timers are queued in accept order, so the front of the queue
    /// is the oldest (entries of connections already relaying or closed are skipped).
    fn evict_handshakes(&mut self) {
        let mut evicted = 0;
        while self.handshaking >= self.limits.handshakes {
            let Some((_, idx, generation)) = self.handshake_timers.pop_front() else { break };
            if let Some(Entry::Tcp(c)) = self.slab.get_mut(idx, generation)
                && c.phase != Phase::Relay
            {
                c.refusal = Some(Refusal::HandshakeLimit);
                self.close_tcp(idx, Outcome::Abort);
                evicted += 1;
            }
        }
        if evicted > 0 {
            let limit = self.limits.handshakes;
            self.warn(format_args!(
                "{limit} connections still handshaking in one worker (slow or stalled clients): resetting the oldest; \
                 see max-handshakes in the settings file"
            ));
        }
    }

    pub(crate) fn tcp_event(&mut self, idx: usize, generation: u32, side: u64, mask: u32) {
        // Two descriptors per pipe, within what the worker's share leaves after everything else it holds.
        self.pipes.allowed = self.fd_budget.saturating_sub(self.fds_in_use() - self.pipes.fds()) / 2;
        let Some(Entry::Tcp(c)) = self.slab.get_mut(idx, generation) else { return };
        let readable = mask & (libc::EPOLLIN | libc::EPOLLRDHUP | libc::EPOLLHUP | libc::EPOLLERR) as u32 != 0;
        let writable = mask & (libc::EPOLLOUT | libc::EPOLLHUP | libc::EPOLLERR) as u32 != 0;
        let hup = mask & (libc::EPOLLRDHUP | libc::EPOLLHUP | libc::EPOLLERR) as u32 != 0;
        let gone = mask & (libc::EPOLLHUP | libc::EPOLLERR) as u32 != 0;
        let failed = mask & libc::EPOLLERR as u32 != 0;
        if side == 0 {
            c.client_rd |= readable;
            c.client_wr |= writable;
            c.client_hup |= hup;
            c.client_gone |= gone;
            c.client_failed |= failed;
        } else {
            c.backend_rd |= readable;
            c.backend_wr |= writable;
            c.backend_hup |= hup;
            c.backend_gone |= gone;
            c.backend_failed |= failed;
        }
        let tok = token(idx, generation, 1);
        let was_handshaking = c.phase != Phase::Relay;
        let (outcome, more) = drive(c, &self.ep, &mut self.table, &mut self.pipes, &mut self.buf, tok);
        if let (Some(took), Some(target)) = (c.connected_in.take(), c.target) {
            self.stats.backend(target).connected(took);
        }
        if was_handshaking && c.phase == Phase::Relay {
            self.handshaking -= 1;
            self.stats.relayed[pi(c.proto)] += 1;
            if let Some(target) = c.target {
                self.stats.backend(target).conns += 1;
            }
        }
        let fallback = c.not_transparent.take().map(|target| (c.peer, target));
        if let Some((peer, target)) = fallback {
            self.warn(format_args!(
                "{peer} reached backend {target} from the proxy's own address (different IP version): give the \
                 backend an address of the client's family so it sees client IPs"
            ));
        }
        if outcome != Outcome::Keep {
            self.close_tcp(idx, outcome);
        } else if more {
            self.resume.push(token(idx, generation, 0));
        }
    }

    pub(crate) fn tcp_timeout(&mut self, idx: usize, generation: u32) {
        if let Some(Entry::Tcp(c)) = self.slab.get_mut(idx, generation)
            && c.phase != Phase::Relay
        {
            c.refusal = Some(if c.phase == Phase::Sniff { Refusal::SlowClient } else { Refusal::BackendTimedOut });
            self.close_tcp(idx, Outcome::Abort);
        }
    }

    fn close_tcp(&mut self, idx: usize, how: Outcome) {
        let Some(Entry::Tcp(mut c)) = self.slab.remove(idx) else { return };
        self.active -= 1;
        self.tcp_conns -= 1;
        if c.phase != Phase::Relay {
            self.handshaking -= 1;
            self.stats.unrelayed[pi(c.proto)] += 1;
            match c.refusal {
                Some(why) => self.stats.refuse(why, c.target),
                None => self.stats.client_left += 1,
            }
        } else if how == Outcome::Close {
            self.stats.relay_closed += 1;
        } else {
            self.stats.relay_reset += 1;
        }
        if let Some(target) = c.target {
            let b = self.stats.backend(target);
            b.to_backend += c.up.moved;
            b.to_client += c.down.moved;
        }
        if how == Outcome::Abort {
            sys::linger0(c.client.raw());
            if let Some(b) = &c.backend {
                sys::linger0(b.raw());
            }
        }
        // After a failure nothing is known about what a pipe still holds: never reuse it.
        let clean = how == Outcome::Close;
        c.up.release(&mut self.pipes, clean);
        c.down.release(&mut self.pipes, clean);
    }
}

impl Worker {
    /// Adds what open TCP connections carried so far, and how many each backend has open, to a status snapshot.
    pub(crate) fn tcp_snapshot(&self, stats: &mut crate::status::Stats) {
        for entry in self.slab.iter() {
            if let Entry::Tcp(c) = entry
                && c.phase == Phase::Relay
                && let Some(target) = c.target
            {
                let b = stats.backend(target);
                b.open += 1;
                b.to_backend += c.up.moved;
                b.to_client += c.down.moved;
            }
        }
    }

    pub(crate) fn pipes_pooled(&self) -> usize {
        self.pipes.free.len()
    }

    pub(crate) fn pipes_busy(&self) -> usize {
        self.pipes.held
    }
}

/// Returns the outcome and whether work was left undone for lack of budget.
fn drive(
    c: &mut Conn,
    ep: &Epoll,
    table: &mut mapping::Cached,
    pipes: &mut PipePool,
    scratch: &mut [u8],
    btok: u64,
) -> (Outcome, bool) {
    loop {
        match c.phase {
            Phase::Sniff => return (sniff(c, ep, table, scratch, btok), false),
            Phase::Connecting => {
                if !c.backend_wr {
                    return (Outcome::Keep, false);
                }
                let backend = c.backend.as_ref().expect("connecting has a backend").raw();
                match sys::get_int(backend, libc::SOL_SOCKET, libc::SO_ERROR) {
                    Ok(0) => {
                        c.connected_in = c.connect_started.map(|t| t.elapsed());
                        c.phase = Phase::Flushing;
                    }
                    Ok(errno) => {
                        c.refusal = Some(Refusal::backend(errno));
                        return (Outcome::Abort, false);
                    }
                    Err(_) => {
                        c.refusal = Some(Refusal::BackendFailed);
                        return (Outcome::Abort, false);
                    }
                }
            }
            Phase::Flushing => {
                let backend = c.backend.as_ref().expect("flushing has a backend").raw();
                while c.sent < c.buf.len() {
                    if !c.backend_wr {
                        return (Outcome::Keep, false);
                    }
                    match sys::send(backend, &c.buf[c.sent..]) {
                        Ok(n) => c.sent += n,
                        Err(e) if sys::would_block(&e) => c.backend_wr = false,
                        Err(_) => {
                            c.refusal = Some(Refusal::BackendFailed);
                            return (Outcome::Abort, false);
                        }
                    }
                }
                c.up.moved += c.buf.len() as u64;
                c.buf = Vec::new();
                c.phase = Phase::Relay;
            }
            Phase::Relay => {
                let client = c.client.raw();
                let backend = c.backend.as_ref().expect("relaying has a backend").raw();
                let src = (&mut c.client_rd, c.client_hup);
                let up = pump(&mut c.up, client, backend, src, &mut c.backend_wr, pipes, scratch);
                let src = (&mut c.backend_rd, c.backend_hup);
                let down = pump(&mut c.down, backend, client, src, &mut c.client_wr, pipes, scratch);
                // A side that already sent its FIN is never read again, so if it then resets, only a write to it
                // would notice, and that may never come while the other side stays quiet (a long-poll, an idle
                // WebSocket): the connection would be held open indefinitely. Pass the reset on at once.
                let gone = (c.up.done && c.client_gone) || (c.down.done && c.backend_gone);
                // A failed socket is normally noticed by the read or write that hits its error. But while data
                // waits for a peer that is not taking it, the failed side is neither read (nowhere to put more) nor
                // written to (nothing to send): a connection whose backend reset it would stay open for as long as a
                // client that stopped reading keeps its end up, and the other way round. The failure alone must
                // not end it either: a peer slower than the sender is in this state all the time, and still takes
                // what was sent before the reset. So the surviving side is put on notice: from now on the kernel
                // fails it too once it has taken nothing for `STALLED_PEER_TIMEOUT`, and that ends the connection.
                let failed = c.client_failed || c.backend_failed;
                return match (up, down) {
                    (Ok(_), Ok(_)) if c.up.done && c.down.done => (Outcome::Close, false),
                    (Ok(_), Ok(_)) if gone => (Outcome::Abort, false),
                    (Ok(false), Ok(false)) if c.client_failed && c.backend_failed => (Outcome::Abort, false),
                    (Ok(a), Ok(b)) => {
                        if failed && !c.on_notice {
                            c.on_notice = true;
                            let survivor = if c.client_failed { backend } else { client };
                            sys::tcp_user_timeout(survivor, STALLED_PEER_TIMEOUT);
                        }
                        (Outcome::Keep, a || b)
                    }
                    _ => (Outcome::Abort, false),
                };
            }
        }
    }
}

fn sniff(c: &mut Conn, ep: &Epoll, table: &mut mapping::Cached, scratch: &mut [u8], btok: u64) -> Outcome {
    let (proto, host) = loop {
        match sniff::detect(c.proto, &c.buf) {
            Sniff::Found(proto, host) => break (proto, host),
            Sniff::Invalid => {
                c.refusal = Some(Refusal::Malformed);
                return Outcome::Abort;
            }
            Sniff::Incomplete if c.buf.len() >= sniff::MAX || c.reads >= MAX_SNIFF_READS => {
                c.refusal = Some(Refusal::TooLong);
                return Outcome::Abort;
            }
            Sniff::Incomplete if !c.client_rd => return Outcome::Keep,
            Sniff::Incomplete => {}
        }
        // Read into the worker's buffer so the connection keeps only the bytes that actually arrived.
        let room = (sniff::MAX - c.buf.len()).min(scratch.len());
        match sys::read(c.client.raw(), &mut scratch[..room]) {
            // The client closed first, so a plain close leaves no TIME_WAIT here.
            Ok(0) => return Outcome::Close,
            Ok(n) => {
                // Grow by doubling, but never past sniff::MAX, so the handshake limit bounds memory exactly.
                let want = (c.buf.len() + n).max((2 * c.buf.capacity()).min(sniff::MAX));
                c.buf.reserve_exact(want - c.buf.len());
                c.buf.extend_from_slice(&scratch[..n]);
                c.reads += 1;
            }
            Err(e) if sys::would_block(&e) => c.client_rd = false,
            Err(_) => return Outcome::Abort,
        }
    };
    let Some(target) = table.get().lookup(host.as_deref(), proto) else {
        c.refusal = Some(Refusal::UnknownName);
        return Outcome::Abort;
    };
    c.target = Some(target);
    c.connect_started = Some(Instant::now());
    let (backend, transparent) = match sys::connect_from(c.peer, target) {
        Ok(connected) => connected,
        Err(e) => {
            c.refusal = Some(Refusal::backend(e.raw_os_error().unwrap_or(0)));
            return Outcome::Abort;
        }
    };
    if !transparent {
        c.not_transparent = Some(target);
    }
    if ep.add(backend.raw(), sys::EV_RW, btok).is_err() {
        c.refusal = Some(Refusal::BackendFailed);
        return Outcome::Abort;
    }
    c.backend = Some(backend);
    c.phase = Phase::Connecting;
    Outcome::Keep
}

fn pipe_of(d: &mut Dir, pool: &mut PipePool) -> io::Result<(RawFd, RawFd)> {
    if d.pipe.is_none() {
        d.pipe = Some(pool.take()?);
    }
    let (r, w) = d.pipe.as_ref().expect("just set");
    Ok((r.raw(), w.raw()))
}

/// Moves as much as possible from `src` to `dst`, within `PUMP_ROUNDS`; returns whether work remains.
/// Readiness flags are edge-triggered state: cleared on EAGAIN, set again by the next epoll event. A copy read
/// that returns less than asked also clears the source flag (the socket is drained, and edge-triggered epoll
/// reports any newer data), saving the read that would only return EAGAIN; but not once the peer has hung up,
/// since a pending EOF raises no further event.
fn pump(
    d: &mut Dir,
    src: RawFd,
    dst: RawFd,
    (src_rd, src_hup): (&mut bool, bool),
    dst_wr: &mut bool,
    pool: &mut PipePool,
    scratch: &mut [u8],
) -> io::Result<bool> {
    for _ in 0..PUMP_ROUNDS {
        if d.done {
            return Ok(false);
        }
        let mut progress = false;
        // 1. Bytes already taken from the source go out first: parked bytes, then the pipe.
        if !d.parked.is_empty() && *dst_wr {
            match sys::send(dst, &d.parked) {
                Ok(n) => {
                    d.parked.drain(..n);
                    progress = n > 0;
                }
                Err(e) if sys::would_block(&e) => *dst_wr = false,
                Err(e) => return Err(e),
            }
            if d.parked.is_empty() {
                d.parked = Vec::new();
            }
        }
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
        let drained = d.parked.is_empty() && d.pending == 0;
        if drained {
            d.release(pool, true);
            if d.eof {
                sys::shutdown_write(dst);
                d.done = true;
                return Ok(false);
            }
        }
        // 2. Take more from the source.
        if !d.eof && *src_rd && drained && !d.bulk && *dst_wr {
            match sys::read(src, &mut scratch[..COPY_CHUNK]) {
                Ok(0) => {
                    d.eof = true;
                    progress = true;
                }
                Ok(n) => {
                    progress = true;
                    d.moved += n as u64;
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
                        // Destination full: keep the rest until it drains.
                        *dst_wr = false;
                        d.parked.extend_from_slice(&scratch[sent..n]);
                    }
                }
                Err(e) if sys::would_block(&e) => *src_rd = false,
                Err(e) => return Err(e),
            }
        } else if !d.eof && *src_rd && d.parked.is_empty() && d.pending < PIPE_CAP && (d.bulk || d.pending > 0) {
            let Ok((_, pipe_w)) = pipe_of(d, pool) else {
                // No pipe to be had (descriptor or pipe limits): keep copying through the worker's buffer instead of
                // failing a connection that is already relaying. A missing pipe means nothing is queued in one.
                d.bulk = false;
                continue;
            };
            match sys::splice(src, pipe_w, PIPE_CAP - d.pending) {
                Ok(0) => {
                    d.eof = true;
                    progress = true;
                }
                Ok(n) => {
                    d.pending += n;
                    d.moved += n as u64;
                    d.bulk = n >= COPY_CHUNK;
                    progress = true;
                }
                // With data still in the pipe, EAGAIN may mean "pipe slots full" rather than "socket empty":
                // keep the flag and retry once the pipe drains. With nothing in it, the pipe goes back: an idle
                // direction holds none.
                Err(e) if sys::would_block(&e) => {
                    *src_rd = d.pending > 0;
                    if d.pending == 0 {
                        d.release(pool, true);
                    }
                }
                Err(e) => return Err(e),
            }
        }
        if !progress {
            return Ok(false);
        }
    }
    Ok(!d.done)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Accepted connections get their TCP options (no Nagle delay, keepalive and its timing) from the listener,
    /// which the kernel copies them from: nothing is set per connection.
    #[test]
    fn accepted_connections_inherit_their_tcp_options() {
        let listener = sys::tcp_listener(&"[::1]:0".parse().unwrap(), 0).unwrap();
        let addr = SocketAddr::new("::1".parse().unwrap(), sys::local_port(listener.raw()).unwrap());
        let mut client = std::net::TcpStream::connect(addr).unwrap();
        std::io::Write::write_all(&mut client, b"x").unwrap(); // accepted once its first bytes are in
        let deadline = Instant::now() + Duration::from_secs(5);
        let accepted = loop {
            match sys::accept(listener.raw()).unwrap() {
                Some((fd, _)) => break fd,
                None => assert!(Instant::now() < deadline, "no connection to accept"),
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        let option = |level, name| sys::get_int(accepted.raw(), level, name).unwrap();
        assert_eq!(option(libc::IPPROTO_TCP, libc::TCP_NODELAY), 1);
        assert_eq!(option(libc::SOL_SOCKET, libc::SO_KEEPALIVE), 1);
        assert_eq!(option(libc::IPPROTO_TCP, libc::TCP_KEEPIDLE), 300);
        assert_eq!(option(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL), 30);
        assert_eq!(option(libc::IPPROTO_TCP, libc::TCP_KEEPCNT), 4);
    }
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;

    fn nonblocking_pair() -> (UnixStream, UnixStream) {
        let (a, b) = UnixStream::pair().unwrap();
        a.set_nonblocking(true).unwrap();
        b.set_nonblocking(true).unwrap();
        (a, b)
    }

    fn pipe_is_empty(pipe: &(Fd, Fd)) -> bool {
        let mut byte = [0u8; 1];
        sys::read(pipe.0.raw(), &mut byte).is_err()
    }

    /// Relays `data` through `pump` into a destination that accepts only small amounts at a time, with pipes the
    /// kernel shrank to one page. Every byte must arrive in order, and every pipe back in the pool must be empty.
    fn relay_through_tiny_pipes(data: &[u8], chunk_read: usize) -> Vec<u8> {
        relay(data, chunk_read, false)
    }

    /// `no_pipes`: the pool is empty and the worker's descriptor share leaves room for no pipe.
    fn relay(data: &[u8], chunk_read: usize, no_pipes: bool) -> Vec<u8> {
        let (src_in, src) = nonblocking_pair();
        let (dst, dst_out) = nonblocking_pair();
        let _ = sys::set_opt(dst.as_raw_fd(), libc::SOL_SOCKET, libc::SO_SNDBUF, 4096 as libc::c_int);
        let mut pool = PipePool { allowed: if no_pipes { 0 } else { usize::MAX }, ..PipePool::default() };
        for _ in 0..if no_pipes { 0 } else { 4 } {
            let pipe = sys::pipe().unwrap();
            unsafe { libc::fcntl(pipe.1.raw(), libc::F_SETPIPE_SZ, 4096) };
            pool.free.push(pipe);
        }
        let mut scratch = vec![0u8; 65536];
        let mut d = Dir::default();
        let (mut written, mut got) = (0, Vec::new());
        let mut buf = vec![0u8; chunk_read];
        let mut src_closed = false;
        for _ in 0..1_000_000 {
            if written < data.len() {
                if let Ok(n) = (&src_in).write(&data[written..]) {
                    written += n;
                }
            } else if !src_closed {
                src_in.shutdown(std::net::Shutdown::Write).unwrap();
                src_closed = true;
            }
            let (mut rd, mut wr) = (true, true);
            pump(&mut d, src.as_raw_fd(), dst.as_raw_fd(), (&mut rd, src_closed), &mut wr, &mut pool, &mut scratch)
                .unwrap();
            if let Ok(n) = (&dst_out).read(&mut buf) {
                got.extend_from_slice(&buf[..n]);
            }
            for pipe in &pool.free {
                assert!(pipe_is_empty(pipe), "a pipe in the pool still holds bytes");
            }
            if d.done && got.len() == data.len() {
                break;
            }
        }
        assert!(d.done, "relay did not finish");
        assert_eq!(pool.held, 0, "a finished direction still holds a pipe");
        got
    }

    use std::io::{Read, Write};

    #[test]
    fn partial_sends_lose_nothing_and_pool_stays_clean() {
        let data: Vec<u8> = (0..3_000_000u32).map(|i| (i * 7 + i / 251) as u8).collect();
        for chunk in [100, 3000, 65536] {
            assert!(relay_through_tiny_pipes(&data, chunk) == data, "bytes lost or reordered (reader chunk {chunk})");
        }
    }

    #[test]
    fn relay_without_pipes_falls_back_to_copying() {
        let data: Vec<u8> = (0..2_000_000u32).map(|i| (i * 13 + i / 97) as u8).collect();
        for chunk in [3000, 65536] {
            assert!(relay(&data, chunk, true) == data, "bytes lost or reordered without pipes (reader chunk {chunk})");
        }
    }

    #[test]
    fn pipe_pool_stays_within_its_allowance() {
        let mut pool = PipePool { allowed: 2, ..PipePool::default() };
        let (a, b) = (pool.take().unwrap(), pool.take().unwrap());
        assert!(pool.take().is_err(), "a third pipe would exceed the worker's descriptor share");
        assert_eq!(pool.fds(), 4);
        pool.give(a, true);
        let a = pool.take().expect("a free pipe is reused, at no new descriptor");
        assert_eq!(pool.fds(), 4);
        // The share shrinks (more connections): nothing new is created until enough is given back.
        pool.allowed = 1;
        pool.give(a, true);
        pool.give(b, true);
        let a = pool.take().unwrap();
        let b = pool.take().unwrap();
        assert!(pool.take().is_err());
        pool.give(a, false);
        pool.give(b, false);
        assert_eq!(pool.fds(), 0);
    }

    #[test]
    fn failed_transfer_never_returns_its_pipe() {
        let mut pool = PipePool::default();
        let mut d = Dir::default();
        let (_, w) = pipe_of(&mut d, &mut pool).unwrap();
        sys::write(w, b"left over from a failed connection").unwrap();
        d.pending = 0; // even if the count were wrong, a failure must not recycle the pipe
        d.release(&mut pool, false);
        assert!(pool.free.is_empty());
        assert_eq!(pool.held, 0);
    }

    /// A direction in bulk mode woken with nothing to read (its last splice did not drain the socket to EAGAIN, or
    /// the other direction's event pumped it) must not keep the pipe it took for that read: an idle connection
    /// would hold two descriptors against the worker's share until its next event.
    #[test]
    fn idle_direction_holds_no_pipe() {
        let (_src_in, src) = nonblocking_pair();
        let (dst, _dst_out) = nonblocking_pair();
        let mut pool = PipePool::default();
        let mut scratch = vec![0u8; 65536];
        let mut d = Dir { bulk: true, ..Dir::default() };
        let (mut rd, mut wr) = (true, true);
        pump(&mut d, src.as_raw_fd(), dst.as_raw_fd(), (&mut rd, false), &mut wr, &mut pool, &mut scratch).unwrap();
        assert!(!rd, "the source is empty");
        assert_eq!(pool.held, 0, "an idle direction keeps a pipe with nothing in it");
    }

    #[test]
    fn pump_yields_after_its_budget() {
        // /dev/zero never runs dry and /dev/null never fills: only the budget can end this pump.
        let open = |path: &[u8], flags| unsafe { libc::open(path.as_ptr() as *const libc::c_char, flags) };
        let zero = open(b"/dev/zero\0", libc::O_RDONLY | libc::O_NONBLOCK);
        let null = open(b"/dev/null\0", libc::O_WRONLY | libc::O_NONBLOCK);
        assert!(zero >= 0 && null >= 0);
        let mut pool = PipePool::default();
        let mut scratch = vec![0u8; 65536];
        let mut d = Dir { bulk: true, ..Dir::default() };
        let (mut rd, mut wr) = (true, true);
        let more = pump(&mut d, zero, null, (&mut rd, false), &mut wr, &mut pool, &mut scratch).unwrap();
        assert!(more, "pump should report remaining work after PUMP_ROUNDS");
        d.release(&mut pool, true);
        unsafe {
            libc::close(zero);
            libc::close(null);
        }
    }
}
