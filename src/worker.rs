//! One event loop per CPU. Each worker owns its listeners (SO_REUSEPORT), connections and flows;
//! nothing is shared between workers except the mapping table.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::os::fd::RawFd;
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

use crate::mapping::{self, Proto};
use crate::slab::Slab;
use crate::status::{self, Gauges, Snapshot, Stats};
use crate::sys::{self, Epoll, Fd};
use crate::tcp::{Conn, PipePool};
use crate::udp::Flow;

pub static SHUTDOWN: AtomicBool = AtomicBool::new(false);

/// Limits published by a settings reload; workers pick them up on their next loop pass (within a second).
static LIMITS: RwLock<Option<Limits>> = RwLock::new(None);
static LIMITS_GENERATION: AtomicU64 = AtomicU64::new(0);

pub fn install_limits(limits: Limits) {
    *LIMITS.write().unwrap() = Some(limits);
    LIMITS_GENERATION.fetch_add(1, Ordering::Release);
}

/// Time a QUIC client gets to deliver its whole ClientHello.
pub const UDP_PENDING_TIMEOUT: Duration = Duration::from_secs(5);
/// Time a new QUIC flow gets to prove its client receives the backend's packets (see udp.rs).
pub const UDP_UNCONFIRMED_TIMEOUT: Duration = Duration::from_secs(10);
/// A client Initial for a connection unknown to its flow is taken up once that flow has been this quiet: the
/// client's address was handed to a new connection (port reuse by the client's OS or a NAT). Until then such packets
/// are dropped, never relayed to the old flow's backend (the client resends its Initial). What "taken up" means
/// depends on the old flow (see `Worker::superseded` in udp.rs): one whose client proved its address is never
/// removed for an Initial, which anyone can send from a spoofed address.
pub const UDP_REUSE_QUIET: Duration = Duration::from_secs(2);
/// While draining, a flow this quiet is taken to be finished: QUIC's close is encrypted, so silence is all we see.
pub const UDP_DRAIN_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Limits an operator can set in the settings file (see config.rs), per worker.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// TCP connections per worker that may be handshaking at once (still sending their first bytes, or waiting for
    /// the backend). Each holds up to `sniff::MAX` of buffer; at the limit the oldest is reset (see tcp.rs).
    pub handshakes: usize,
    /// Time a TCP client gets to send its ClientHello / request headers and for the backend to accept.
    pub handshake_timeout: Duration,
    /// UDP flows are dropped after this much silence; the default is longer than any common QUIC idle timeout.
    pub udp_idle_timeout: Duration,
}

impl Limits {
    pub const DEFAULT_HANDSHAKES_PER_WORKER: usize = 4096;
    pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
    /// (Shortened in leak-check test builds so the torture tests can watch flows of finished QUIC connections go.)
    pub const DEFAULT_UDP_IDLE_TIMEOUT: Duration =
        Duration::from_secs(if cfg!(feature = "leak-check") { 15 } else { 300 });
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            handshakes: Limits::DEFAULT_HANDSHAKES_PER_WORKER,
            handshake_timeout: Limits::DEFAULT_HANDSHAKE_TIMEOUT,
            udp_idle_timeout: Limits::DEFAULT_UDP_IDLE_TIMEOUT,
        }
    }
}

pub struct Listener {
    pub fd: Fd,
    pub port: u16,
    /// What a TCP listener accepts; anything else on it is refused (UDP listeners carry QUIC, i.e. TLS).
    pub proto: Proto,
}

pub enum Entry {
    TcpListen(Listener),
    UdpListen(Listener),
    Tcp(Box<Conn>),
    Udp(Box<Flow>),
    /// The eventfd the control thread wakes this worker through. The control thread owns it, and keeps it open
    /// after the worker is gone: it writes to it by number, which must never come to name anything else.
    Wake(RawFd),
}

/// Timeouts of one duration per queue. Entries hold their start, not their deadline, and are pushed in start order;
/// the queue's current duration applies to all of them, so the queue stays in deadline order even when a settings
/// reload changes the duration (it then applies at once, also to entries already queued).
pub type Timers = VecDeque<(Instant, usize, u32)>;
/// Idle checks get re-armed with varying deadlines, so they need real ordering.
pub type IdleTimers = BinaryHeap<Reverse<(Instant, usize, u32)>>;

pub struct Worker {
    pub ep: Epoll,
    pub slab: Slab<Entry>,
    pub now: Instant,
    pub table: mapping::Cached,
    pub pipes: PipePool,
    pub flows: HashMap<(SocketAddr, SocketAddr), (usize, u32)>,
    /// New connections from addresses whose flow in `flows` still stands (see `Worker::challenge` in udp.rs).
    pub challengers: HashMap<(SocketAddr, SocketAddr), (usize, u32)>,
    pub buf: Vec<u8>,
    pub handshake_timers: Timers,
    pub pending_timers: Timers,
    pub unconfirmed_timers: Timers,
    pub idle_timers: IdleTimers,
    listeners: Vec<usize>,
    /// Open connections and flows; a draining worker exits when this reaches zero.
    pub active: usize,
    pub tcp_conns: usize,
    /// TCP connections still before relaying (sniffing, connecting, replaying): the ones holding a sniff buffer.
    pub handshaking: usize,
    /// File descriptors this worker may use; new connections and flows are refused beyond it, so the process
    /// never runs out halfway through one (a pipe or backend socket that cannot be opened).
    pub fd_budget: usize,
    pub limits: Limits,
    limits_generation: u64,
    /// Tokens whose handlers stopped at their work budget with work left; run again before blocking.
    pub resume: Vec<u64>,
    pub pending_flows: usize,
    pub unconfirmed_flows: usize,
    pub accept_retry: bool,
    pub draining: bool,
    pub last_warning: Option<Instant>,
    /// Counters since start, for `hostroute status`; this worker's alone, never shared.
    pub stats: Stats,
    status_tx: Sender<Snapshot>,
    status_seen: u64,
}

/// epoll token: generation in the high half, slot index and side (0 = client, 1 = backend) in the low half.
pub fn token(idx: usize, generation: u32, side: u64) -> u64 {
    (generation as u64) << 32 | (idx as u64) << 1 | side
}

impl Worker {
    pub fn new(
        tcp: Vec<(Fd, Proto)>,
        udp: Vec<Fd>,
        wake: RawFd,
        fd_budget: usize,
        limits: Limits,
        status_tx: Sender<Snapshot>,
    ) -> io::Result<Worker> {
        let mut w = Worker {
            ep: Epoll::new()?,
            slab: Slab::new(),
            now: Instant::now(),
            table: mapping::Cached::new(),
            pipes: PipePool::default(),
            flows: HashMap::new(),
            challengers: HashMap::new(),
            buf: vec![0; 65536],
            handshake_timers: Timers::new(),
            pending_timers: Timers::new(),
            unconfirmed_timers: Timers::new(),
            idle_timers: IdleTimers::new(),
            listeners: Vec::new(),
            active: 0,
            tcp_conns: 0,
            handshaking: 0,
            fd_budget,
            limits,
            limits_generation: LIMITS_GENERATION.load(Ordering::Acquire),
            resume: Vec::new(),
            pending_flows: 0,
            unconfirmed_flows: 0,
            accept_retry: false,
            draining: false,
            last_warning: None,
            stats: Stats::default(),
            status_tx,
            status_seen: status::REQUEST.load(Ordering::Acquire),
        };
        let listener =
            |fd: Fd, proto| -> io::Result<Listener> { Ok(Listener { port: sys::local_port(fd.raw())?, fd, proto }) };
        let mut entries = Vec::new();
        for (fd, proto) in tcp {
            entries.push(Entry::TcpListen(listener(fd, proto)?));
        }
        for fd in udp {
            entries.push(Entry::UdpListen(listener(fd, Proto::Tls)?));
        }
        for entry in entries {
            let raw = match &entry {
                Entry::TcpListen(l) | Entry::UdpListen(l) => l.fd.raw(),
                _ => unreachable!(),
            };
            let (idx, generation) = w.slab.insert(entry);
            w.ep.add(raw, sys::EV_R, token(idx, generation, 0))?;
            w.listeners.push(idx);
        }
        let (idx, generation) = w.slab.insert(Entry::Wake(wake));
        w.ep.add(wake, sys::EV_R, token(idx, generation, 0))?;
        Ok(w)
    }

    /// Runs until drained after a stop; returns the UDP listeners, which must stay open until every worker is done
    /// (see the end of the loop).
    pub fn run(mut self) -> Vec<Fd> {
        let mut events = vec![libc::epoll_event { events: 0, u64: 0 }; 1024];
        loop {
            let timeout = if !self.resume.is_empty() {
                0
            } else if self.accept_retry {
                50
            } else {
                1000
            };
            let n = self.ep.wait(&mut events, timeout);
            self.now = Instant::now();
            let request = status::REQUEST.load(Ordering::Acquire);
            if request != self.status_seen {
                self.status_seen = request;
                let _ = self.status_tx.send(self.snapshot(request));
            }
            let generation = LIMITS_GENERATION.load(Ordering::Acquire);
            if generation != self.limits_generation {
                self.limits_generation = generation;
                if let Some(limits) = *LIMITS.read().unwrap() {
                    if limits.udp_idle_timeout < self.limits.udp_idle_timeout {
                        self.shorten_idle(limits.udp_idle_timeout);
                    }
                    self.limits = limits;
                }
            }
            // Work left over from the previous pass first, then the new events; each handler is bounded.
            // A handler can be queued twice in one pass (its own leftover work plus a new event). Run each once, or a
            // busy connection would keep re-queueing extra copies and claim a growing share of the loop.
            let mut resume = std::mem::take(&mut self.resume);
            resume.sort_unstable();
            resume.dedup();
            for tok in resume {
                self.dispatch(tok, 0);
            }
            for ev in &events[..n] {
                let (mask, tok) = (ev.events, ev.u64);
                self.dispatch(tok, mask);
            }
            if std::mem::take(&mut self.accept_retry) {
                self.retry_accept();
            }
            self.expire();
            if self.draining && self.active == 0 {
                // Linux spreads a SO_REUSEPORT group's datagrams over its sockets by a hash modulo their number:
                // closing this worker's UDP sockets would move other workers' QUIC flows to workers that do not
                // know them, cutting those connections. The caller keeps them open until the process exits.
                let slab = &mut self.slab;
                return self
                    .listeners
                    .iter()
                    .filter_map(|&idx| match slab.remove(idx) {
                        Some(Entry::UdpListen(l)) => Some(l.fd),
                        _ => None,
                    })
                    .collect();
            }
        }
    }

    fn dispatch(&mut self, tok: u64, mask: u32) {
        let idx = (tok as u32 >> 1) as usize;
        let generation = (tok >> 32) as u32;
        let side = tok & 1;
        let kind = match self.slab.get_mut(idx, generation) {
            None => return,
            Some(Entry::Wake(fd)) => {
                sys::eventfd_clear(*fd);
                0
            }
            Some(Entry::TcpListen(_)) => 1,
            Some(Entry::UdpListen(_)) => 2,
            Some(Entry::Tcp(_)) => 3,
            Some(Entry::Udp(_)) => 4,
        };
        match kind {
            0 if SHUTDOWN.load(Ordering::Acquire) => self.drain(),
            0 => {}
            1 => self.accept(idx, generation),
            2 => self.udp_listener_event(idx, generation),
            3 => self.tcp_event(idx, generation, side, mask),
            _ => self.udp_flow_event(idx, generation),
        }
    }

    /// Stops accepting; connections and flows already open run until they end on their own.
    /// TCP listeners close; UDP listeners stay open because existing QUIC flows still arrive through them (new
    /// flows are refused while draining).
    fn drain(&mut self) {
        // Every wake-up while stopping lands here (a status request wakes all workers): once is enough.
        if self.draining {
            return;
        }
        let slab = &mut self.slab;
        self.listeners.retain(|&idx| {
            if matches!(slab.get(idx, 0), Some(Entry::TcpListen(_))) {
                slab.remove(idx);
                return false;
            }
            true
        });
        self.draining = true;
        for &(idx, generation) in self.flows.values().chain(self.challengers.values()) {
            self.idle_timers.push(Reverse((self.now + UDP_DRAIN_IDLE_TIMEOUT, idx, generation)));
        }
    }

    fn retry_accept(&mut self) {
        for i in 0..self.listeners.len() {
            let idx = self.listeners[i];
            // Listeners never move or get replaced, so their generation is always 0.
            self.accept(idx, 0);
        }
    }

    /// Timer queues keep entries for connections and flows that ended early until those entries come due. At a
    /// high enough rate of short-lived flows that is a lot of dead entries, so once a queue holds more than twice
    /// as many entries as live members can exist, the dead ones are dropped and the memory returned.
    pub fn compact(timers: &mut Timers, cap: usize, mut live: impl FnMut(usize, u32) -> bool) {
        if timers.len() > 2 * cap + 64 {
            timers.retain(|&(_, idx, generation)| live(idx, generation));
            timers.shrink_to(2 * timers.len() + 64);
        }
    }

    /// The same for idle checks: each live flow has one (two while draining).
    pub fn compact_idle(timers: &mut IdleTimers, cap: usize, mut live: impl FnMut(usize, u32) -> bool) {
        if timers.len() > 2 * cap + 64 {
            timers.retain(|&Reverse((_, idx, generation))| live(idx, generation));
            timers.shrink_to(2 * timers.len() + 64);
        }
    }

    fn expire(&mut self) {
        let now = self.now;
        while let Some((idx, generation)) = take_due(&mut self.handshake_timers, now, self.limits.handshake_timeout) {
            self.tcp_timeout(idx, generation);
        }
        while let Some((idx, generation)) = take_due(&mut self.pending_timers, now, UDP_PENDING_TIMEOUT) {
            self.udp_pending_timeout(idx, generation);
        }
        while let Some((idx, generation)) = take_due(&mut self.unconfirmed_timers, now, UDP_UNCONFIRMED_TIMEOUT) {
            self.udp_unconfirmed_timeout(idx, generation);
        }
        while let Some(&Reverse((at, idx, generation))) = self.idle_timers.peek() {
            if at > now {
                break;
            }
            self.idle_timers.pop();
            self.udp_idle_timeout(idx, generation);
        }
    }

    /// Counters since start plus what is open now, for status request `request`.
    fn snapshot(&self, request: u64) -> Snapshot {
        let mut stats = self.stats.clone();
        self.tcp_snapshot(&mut stats);
        self.udp_snapshot(&mut stats);
        let quic = (self.active - self.tcp_conns) as u64;
        let gauges = Gauges {
            handshaking: self.handshaking as u64,
            relaying: (self.tcp_conns - self.handshaking) as u64,
            quic_handshaking: self.pending_flows as u64,
            quic_unconfirmed: self.unconfirmed_flows as u64,
            quic_confirmed: quic - self.pending_flows as u64 - self.unconfirmed_flows as u64,
            fds: self.fds_in_use() as u64,
            fd_budget: self.fd_budget as u64,
            pipes_busy: self.pipes_busy() as u64,
            pipes_pooled: self.pipes_pooled() as u64,
        };
        Snapshot { request, stats, gauges }
    }

    /// File descriptors held now: listeners, epoll and (held for it by the control thread) eventfd, connections,
    /// flows, pipes.
    pub fn fds_in_use(&self) -> usize {
        let udp_flows = self.active - self.tcp_conns;
        self.listeners.len() + 2 + 2 * self.tcp_conns + udp_flows + self.pipes.fds()
    }

    /// Rate-limited warning for conditions that can repeat on every event (e.g. fd exhaustion).
    pub fn warn(&mut self, msg: std::fmt::Arguments) {
        if self.last_warning.is_none_or(|t| self.now.duration_since(t) >= Duration::from_secs(5)) {
            self.last_warning = Some(self.now);
            crate::log!("{msg}");
        }
    }
}

/// Idle checks with their deadlines brought forward to `last activity + idle` where that is earlier (a reload
/// shortened the idle timeout); `last` gives a live flow's last activity, `None` for a flow that is gone (dropped).
pub fn rearmed(timers: IdleTimers, idle: Duration, last: impl Fn(usize, u32) -> Option<Instant>) -> IdleTimers {
    timers
        .into_iter()
        .filter_map(|Reverse((at, idx, generation))| {
            last(idx, generation).map(|l| Reverse((at.min(l + idle), idx, generation)))
        })
        .collect()
}

/// The front entry of `timers` if it started at least `timeout` ago.
fn take_due(timers: &mut Timers, now: Instant, timeout: Duration) -> Option<(usize, u32)> {
    let &(start, idx, generation) = timers.front()?;
    if start + timeout > now {
        return None;
    }
    timers.pop_front();
    Some((idx, generation))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shorter_timeout_applies_to_every_queued_entry() {
        let t0 = Instant::now();
        let mut timers: Timers = (0..3).map(|i| (t0 + Duration::from_secs(i), i as usize, 0)).collect();
        let now = t0 + Duration::from_secs(5);
        // 60 s: nothing is due yet.
        assert_eq!(take_due(&mut timers, now, Duration::from_secs(60)), None);
        // Reloaded to 4 s: the first two are due (started 5 and 4 s ago), in order; the third (3 s) is not.
        let short = Duration::from_secs(4);
        assert_eq!(take_due(&mut timers, now, short), Some((0, 0)));
        assert_eq!(take_due(&mut timers, now, short), Some((1, 0)));
        assert_eq!(take_due(&mut timers, now, short), None);
    }

    #[test]
    fn a_shorter_idle_timeout_reaches_queued_checks() {
        let t0 = Instant::now();
        // Flow 0 last active at t0, flow 1 at t0 + 100 s, flow 2 gone; all queued for t0 + 300 s.
        let timers: IdleTimers = (0..3).map(|i| Reverse((t0 + Duration::from_secs(300), i, 0))).collect();
        let last = |i: usize, _| [Some(t0), Some(t0 + Duration::from_secs(100)), None][i];
        let mut rearmed = rearmed(timers, Duration::from_secs(60), last).into_sorted_vec();
        rearmed.reverse(); // earliest first
        let due: Vec<_> = rearmed.iter().map(|Reverse((at, i, _))| (*i, at.duration_since(t0).as_secs())).collect();
        assert_eq!(due, [(0, 60), (1, 160)]);
    }

    fn idle_worker(wake: RawFd) -> Worker {
        Worker::new(Vec::new(), Vec::new(), wake, 64, Limits::default(), std::sync::mpsc::channel().0).unwrap()
    }

    /// The control thread wakes every worker through its eventfd for as long as the process runs, also workers that
    /// have drained and exited. A descriptor closed with its worker would hand its number to the next pipe or socket
    /// another worker opens, and the wake-up's eight bytes would land in a tenant's stream.
    #[test]
    fn a_finished_worker_leaves_its_wake_descriptor_open() {
        let wake = sys::eventfd().unwrap();
        let raw = wake.raw();
        let mut w = idle_worker(raw);
        w.drain();
        sys::eventfd_signal(raw); // so the loop's first pass does not wait
        drop(w.run());
        sys::eventfd_signal(raw);
        let mut count = 0u64;
        let n = unsafe { libc::read(raw, &mut count as *mut u64 as *mut libc::c_void, 8) };
        assert_eq!((n, count), (8, 1), "the wake descriptor went away with its worker");
    }

    #[test]
    fn draining_again_queues_no_more_idle_checks() {
        let wake = sys::eventfd().unwrap();
        let mut w = idle_worker(wake.raw());
        w.flows.insert(("[::1]:1000".parse().unwrap(), "[::1]:443".parse().unwrap()), (7, 0));
        w.drain();
        w.drain(); // every later wake-up while stopping (a status request) lands here again
        assert_eq!(w.idle_timers.len(), 1);
    }

    #[test]
    fn dead_idle_checks_are_dropped() {
        let t0 = Instant::now();
        let mut timers: IdleTimers = (0..5000).map(|i| Reverse((t0, i, 0))).collect();
        // Only every tenth flow is still alive.
        Worker::compact_idle(&mut timers, 500, |idx, _| idx % 10 == 0);
        assert_eq!(timers.len(), 500);
        Worker::compact_idle(&mut timers, 500, |_, _| false);
        assert_eq!(timers.len(), 500, "within twice the live count: left alone");
    }
}
