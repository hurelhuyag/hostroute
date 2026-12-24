//! UDP (QUIC): buffer a new flow's datagrams until its Initial packets reveal the SNI, then open one socket per
//! flow towards the backend, sourced from the client's own ip:port. Client datagrams keep arriving on the shared
//! listener (SO_REUSEPORT hashes each client's address to the same worker) and are matched to their flow in a hash
//! table; replies leave through the listener with the address the client sent to as source. Datagrams are relayed
//! unmodified, batched with GRO/GSO.
//!
//! The client side deliberately has no per-flow socket: thousands of sockets bound to the same local ip:port make
//! every bind() scan all of them (measured 1.5 ms per new flow at 50k flows), under a kernel-wide lock.
//!
//! Source addresses are trivially spoofed and Initial keys are public, so anyone can make the proxy open a flow.
//! Flow state is therefore bounded twice: per worker caps that evict the oldest entry, and a return-routability
//! check. A new flow counts as unconfirmed, and lives only `UDP_UNCONFIRMED_TIMEOUT`, until the client sends a
//! packet addressed to the connection ID the backend chose in its first reply, which a spoofer never sees.
//!
//! For the same reason an Initial never takes anything away from a client that passed that check: a new connection
//! from the address of a confirmed flow is served beside it, as its challenger, and takes the address over only when
//! it is confirmed itself (see `Worker::superseded`).

use std::cmp::Reverse;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::RawFd;
use std::time::{Duration, Instant};

use crate::mapping::Proto;
use crate::quic::{self, Quic};
use crate::status::QuicDrop;
use crate::sys::{self, Fd};
use crate::worker::{Entry, UDP_DRAIN_IDLE_TIMEOUT, UDP_REUSE_QUIET, Worker, token};

/// Datagrams held per flow while waiting for the rest of the ClientHello (real clients need one to three).
pub const MAX_QUEUED: usize = 8;
/// Bytes held per pending flow (Initial datagrams are ~1200-1500 bytes, but a UDP datagram can be 64 KB).
pub const MAX_QUEUED_BYTES: usize = 16 * 1024;
/// Datagrams handled per listener or flow event before yielding to the event loop.
const DATAGRAM_BUDGET: usize = 256;
/// Flows per worker still waiting for their ClientHello. At the cap the oldest is evicted for a new one.
pub const MAX_PENDING: usize = 1024;
/// Established flows per worker not yet confirmed (one socket each). At the cap the oldest is evicted, so under a
/// spoofed flood a real client still gets through as long as its handshake beats the eviction window.
pub const MAX_UNCONFIRMED: usize = 2048;
/// Connection IDs of its backend remembered per flow (a handshake uses one or two).
const MAX_BACKEND_CIDS: usize = 3;
/// Connection IDs of other connections from its address remembered per flow (see `Flow::foreign`).
const MAX_FOREIGN_CIDS: usize = 2 * MAX_BACKEND_CIDS;
/// Shortest connection ID a client may choose for its first Initial (RFC 9000 section 7.2); servers drop shorter
/// ones, and so does the proxy. A flow tells its connection's packets by their IDs: a shorter one would match
/// packets of other connections, an empty one all of them.
const MIN_CLIENT_CID: usize = 8;
/// Bytes a backend may send a client per byte received from it, until the client proved its address.
const AMPLIFICATION: u64 = 3;
/// Consecutive receive errors (ICMP reports and the like) tolerated before yielding to the event loop.
const MAX_ERRORS: usize = 8;

/// Hash key of a flow: (client, local address it sent to), both unmapped.
type Key = (SocketAddr, SocketAddr);

pub struct Flow {
    key: Key,
    /// Where replies go out: the listener the flow arrived on, and the client and local addresses in that
    /// socket's own family (v4-mapped on a dual-stack listener).
    listener: RawFd,
    reply_to: (SocketAddr, IpAddr),
    last: Instant,
    /// The Destination Connection ID the client chose for its first Initial: what its long-header packets are
    /// addressed to until the backend names an ID of its own.
    dcid: Vec<u8>,
    /// The IDs the backend chose (the Source Connection IDs of its long-header packets), never empty ones: what
    /// the client addresses its packets to from then on, short-header ones always.
    backend_cids: Vec<Vec<u8>>,
    /// A new connection from an address whose confirmed flow still stands: listed in `Worker::challengers`, not
    /// `Worker::flows`, until it is confirmed too (see `Worker::superseded`).
    challenger: bool,
    /// Backend-chosen IDs of challengers that went without taking the address over (evicted or timed out before
    /// they were confirmed). Their clients may still send packets addressed to them: those are dropped, where
    /// everything else from the address is this flow's.
    foreign: Vec<Vec<u8>>,
    state: State,
    /// The backend, once established, and the bytes relayed each way (for `hostroute status`).
    target: Option<SocketAddr>,
    to_backend: u64,
    to_client: u64,
}

enum State {
    Pending { sniff: Box<quic::Initial>, queued: Vec<Vec<u8>>, queued_bytes: usize },
    Up { backend: Fd, check: Check },
}

/// Return-routability of the client. Only the client can pass it, with the ID the backend chose: nothing a backend
/// sends proves that the client receives it (a server sends application data right after its handshake flight). So
/// a backend that uses zero-length connection IDs, which leaves the client nothing to prove its address with (and
/// the proxy nothing to tell its packets by), never gets a confirmed flow: its QUIC is not relayed beyond the
/// first packets, and its clients fall back to TCP. Common servers all use connection IDs.
#[derive(PartialEq, Eq)]
enum Check {
    /// Waiting for the backend's first long-header packet that names the connection ID it chose.
    AwaitReply,
    /// Waiting for a client packet addressed to that ID.
    AwaitCid(Vec<u8>),
    Confirmed,
}

/// The connection ID a backend packet asks the client to use: the Source Connection ID of a long header
/// (Initial, Handshake, Retry). Version negotiation and short headers say nothing.
fn backend_cid(d: &[u8]) -> Option<&[u8]> {
    if d.first()? & 0x80 == 0 || d.get(1..5)? == [0, 0, 0, 0] {
        return None;
    }
    let dcid_len = *d.get(5)? as usize;
    let scid_len = *d.get(6 + dcid_len)? as usize;
    d.get(7 + dcid_len..7 + dcid_len + scid_len)
}

/// Destination Connection ID of a client Initial.
fn initial_dcid(d: &[u8]) -> Option<&[u8]> {
    d.get(6..6 + *d.get(5)? as usize)
}

/// Whether a client packet is addressed to `cid`.
fn addressed_to(d: &[u8], cid: &[u8]) -> bool {
    match d.first() {
        None => false,
        Some(b) if b & 0x80 != 0 => {
            d.get(5).is_some_and(|&n| n as usize == cid.len()) && d.get(6..6 + cid.len()) == Some(cid)
        }
        Some(_) => d.get(1..1 + cid.len()) == Some(cid),
    }
}

fn short_header(d: &[u8]) -> bool {
    d.first().is_some_and(|b| b & 0x80 == 0)
}

impl Flow {
    /// Whether a long-header packet's Destination Connection ID is one of this flow's connection.
    fn knows(&self, dcid: &[u8]) -> bool {
        self.dcid == dcid || self.backend_cids.iter().any(|c| c == dcid)
    }

    /// Whether a client packet is addressed to this flow's connection as far as its IDs tell: a long-header one to
    /// any of its IDs, a short-header one to an ID its backend chose (a client sends none before it has one).
    fn owns(&self, d: &[u8]) -> bool {
        if short_header(d) {
            self.backend_cids.iter().any(|c| addressed_to(d, c))
        } else {
            initial_dcid(d).is_some_and(|dcid| self.knows(dcid))
        }
    }

    /// Whether a client packet is addressed to a connection known not to be this flow's.
    fn disowns(&self, d: &[u8]) -> bool {
        short_header(d) && self.foreign.iter().any(|c| addressed_to(d, c))
    }

    fn unconfirmed(&self) -> bool {
        matches!(&self.state, State::Up { check, .. } if *check != Check::Confirmed)
    }
}

impl Worker {
    pub(crate) fn udp_listener_event(&mut self, idx: usize, generation: u32) {
        let (lfd, port) = match self.slab.get_mut(idx, generation) {
            Some(Entry::UdpListen(l)) => (l.fd.raw(), l.port),
            _ => return,
        };
        let mut buf = std::mem::take(&mut self.buf);
        let mut errors = 0;
        let mut handled = 0;
        while errors < MAX_ERRORS {
            if handled == DATAGRAM_BUDGET {
                self.resume.push(token(idx, generation, 0));
                break;
            }
            handled += 1;
            match sys::recv_dgram(lfd, &mut buf) {
                Ok(None) => break,
                Ok(Some(d)) => {
                    errors = 0;
                    let Some(dst) = d.dst else { continue };
                    let key = (sys::unmap(d.src), sys::unmap(SocketAddr::new(dst, port)));
                    let seg = d.seg.max(1);
                    let data = &buf[..d.len];
                    // A GRO batch holds datagrams of one client address, not necessarily of one connection: a reused
                    // address can put an old connection's last packets and a new one's first in the same batch. It
                    // goes whole (one send, the common case) only where that cannot matter; otherwise every datagram
                    // is routed on its own, so each reaches its own connection's backend.
                    if let Some((flow, flow_generation)) = self.takes_whole_batch(key, data, seg) {
                        self.relay_up(flow, flow_generation, data, seg);
                        continue;
                    }
                    for datagram in data.chunks(seg) {
                        self.route(key, datagram, lfd, (d.src, dst));
                    }
                }
                Err(_) => errors += 1,
            }
        }
        // Edge-triggered: datagrams still queued behind the errors raise no new event, so come back for them.
        if errors == MAX_ERRORS {
            self.resume.push(token(idx, generation, 0));
        }
        self.buf = buf;
    }

    /// The flow a batch can go to whole: the client's flow is confirmed (its connection is settled), no challenger
    /// stands or stood beside it, and the batch holds only short-header packets (only a long-header one can start another
    /// connection).
    fn takes_whole_batch(&self, key: Key, data: &[u8], seg: usize) -> Option<(usize, u32)> {
        let &(idx, generation) = self.flows.get(&key)?;
        let settled = matches!(self.slab.get(idx, generation), Some(Entry::Udp(f)) if f.foreign.is_empty() && matches!(f.state, State::Up { check: Check::Confirmed, .. }))
            && !self.challengers.contains_key(&key);
        (settled && data.chunks(seg).all(short_header)).then_some((idx, generation))
    }

    /// One client datagram, to the flow of its own connection or to none.
    fn route(&mut self, key: Key, d: &[u8], listener: RawFd, reply_to: (SocketAddr, IpAddr)) {
        // A challenger gets only what is addressed to its own connection; everything else is the standing flow's.
        if let Some(&(idx, generation)) = self.challengers.get(&key)
            && matches!(self.slab.get(idx, generation), Some(Entry::Udp(f)) if f.owns(d))
        {
            return self.flow_datagram(idx, generation, d);
        }
        if self.superseded(key, d, listener, reply_to) {
            return;
        }
        match self.flows.get(&key) {
            Some(&(idx, generation)) => {
                if !matches!(self.slab.get(idx, generation), Some(Entry::Udp(f)) if f.disowns(d)) {
                    self.flow_datagram(idx, generation, d);
                }
            }
            None => self.new_flow(d, key, listener, reply_to, false),
        }
    }

    /// Flows are keyed by the client's address, so a new connection from an address an old flow still holds (the
    /// old connection ended, but its flow lingers until idle) would be relayed to the old connection's backend: to
    /// another tenant. A client long-header packet addressed to a connection ID the flow does not know belongs to a
    /// new connection, or to an earlier one, and is never relayed to this flow's backend. This decides what happens
    /// to it instead; true means it has been dealt with here (taken up or dropped).
    ///
    /// Only an Initial that would start a flow of its own counts (it decrypts and parses; anything else is
    /// dropped), and what it gets depends on how much the old flow has proven:
    ///  - a flow still waiting for its ClientHello is replaced at once;
    ///  - an established flow whose client has not proven its address is replaced once it has been quiet for
    ///    `UDP_REUSE_QUIET` (the client resends its Initial until then);
    ///  - a confirmed flow, as quiet, is not replaced: the client behind it proved its address, and an Initial
    ///    proves nothing (its keys are public, its source address anyone's to write). The new connection becomes
    ///    the address's challenger instead: it gets a flow of its own beside the standing one, which keeps every
    ///    packet not addressed to the challenger's connection. A real new connection is confirmed within a round
    ///    trip, and then takes the address over (`confirm`); a spoofed one never is, and goes after
    ///    `UDP_UNCONFIRMED_TIMEOUT` having cost the standing connection nothing.
    fn superseded(&mut self, key: Key, d: &[u8], listener: RawFd, reply_to: (SocketAddr, IpAddr)) -> bool {
        let Some(&(idx, generation)) = self.flows.get(&key) else { return false };
        let Some(Entry::Udp(f)) = self.slab.get(idx, generation) else { return false };
        // Long headers only (short ones carry no length, and only follow a completed handshake), never version
        // negotiation (a server's packet).
        if short_header(d) || d.get(1..5).is_none_or(|v| v == [0, 0, 0, 0]) {
            return false;
        }
        let Some(dcid) = initial_dcid(d) else { return false };
        if f.knows(dcid) {
            return false;
        }
        let quiet = self.now.duration_since(f.last) >= UDP_REUSE_QUIET;
        let (pending, confirmed) = match &f.state {
            // Still sniffing: its own packets all carry its original ID (the client learns no other before the
            // backend answers), so an Initial with another starts afresh.
            State::Pending { .. } => (true, false),
            State::Up { check, .. } => (false, *check == Check::Confirmed),
        };
        if !quic::is_initial(d) || !(pending || quiet) {
            return true;
        }
        if confirmed {
            self.challenge(key, d, listener, reply_to);
            return true;
        }
        // Replaced: the Initial goes on to start the address's flow.
        !self.replace_flow(idx, d)
    }

    /// Whether the Initial `d` would start a flow: the proxy still takes new ones (not while draining), its
    /// connection ID is a client's, and it decrypts and parses. A forged or malformed one must change nothing.
    fn starts_flow(&self, d: &[u8]) -> bool {
        !self.draining
            && quic::is_initial(d)
            && d.len() <= MAX_QUEUED_BYTES
            && initial_dcid(d).is_some_and(|c| c.len() >= MIN_CLIENT_CID)
            && quic::Initial::default().feed(d) != Quic::Invalid
    }

    /// Removes flow `idx` for the new connection whose Initial `d` is, only if that Initial would start a flow.
    /// Returns whether it was removed.
    fn replace_flow(&mut self, idx: usize, d: &[u8]) -> bool {
        if !self.starts_flow(d) {
            return false;
        }
        self.remove_flow(idx);
        true
    }

    /// Starts the flow of a new connection beside the standing, confirmed flow of its address. One challenger per
    /// address: a standing one gives way to another as an unproven flow does (see `superseded`).
    fn challenge(&mut self, key: Key, d: &[u8], listener: RawFd, reply_to: (SocketAddr, IpAddr)) {
        if let Some(&(idx, generation)) = self.challengers.get(&key) {
            let gives_way = match self.slab.get(idx, generation) {
                Some(Entry::Udp(c)) => {
                    matches!(c.state, State::Pending { .. }) || self.now.duration_since(c.last) >= UDP_REUSE_QUIET
                }
                _ => true,
            };
            if !gives_way || !self.replace_flow(idx, d) {
                return;
            }
        }
        self.new_flow(d, key, listener, reply_to, true);
    }

    /// A client datagram for flow `idx`: relayed to its backend, or queued while its ClientHello is incomplete.
    fn flow_datagram(&mut self, idx: usize, generation: u32, d: &[u8]) {
        if self.relay_up(idx, generation, d, d.len()) {
            return;
        }
        let result = match self.slab.get_mut(idx, generation) {
            Some(Entry::Udp(f)) => match &mut f.state {
                State::Up { .. } => return,
                // A handshaking connection sends only long-header packets: a short-header one belongs to an
                // earlier connection from this address, and must not be queued for this flow's backend.
                State::Pending { .. } if short_header(d) => return,
                State::Pending { queued, queued_bytes, .. }
                    if queued.len() >= MAX_QUEUED || *queued_bytes + d.len() > MAX_QUEUED_BYTES =>
                {
                    Quic::Invalid
                }
                State::Pending { sniff, queued, queued_bytes } => {
                    f.last = self.now;
                    *queued_bytes += d.len();
                    queued.push(d.to_vec());
                    sniff.feed(d)
                }
            },
            _ => return,
        };
        self.udp_progress(idx, generation, result);
    }

    /// Client -> backend for an established flow, one datagram or a batch of `seg`-sized ones. False if the flow is
    /// not established; true also when the datagrams were dropped as another connection's.
    fn relay_up(&mut self, idx: usize, generation: u32, data: &[u8], seg: usize) -> bool {
        let Some(Entry::Udp(f)) = self.slab.get_mut(idx, generation) else { return false };
        let State::Up { backend, check } = &mut f.state else { return false };
        // Until its flow is confirmed, a client sends short-header packets only to a connection ID it learned from
        // this backend (the flow learned it too). Any other is a leftover of an earlier connection from the same
        // address, bound for that connection's backend: never this one.
        if *check != Check::Confirmed
            && data.chunks(seg).any(|d| short_header(d) && !f.backend_cids.iter().any(|c| addressed_to(d, c)))
        {
            return true;
        }
        f.last = self.now;
        f.to_backend += data.len() as u64;
        let confirmed = match check {
            Check::AwaitCid(cid) if addressed_to(&data[..seg.min(data.len())], cid) => {
                *check = Check::Confirmed;
                true
            }
            _ => false,
        };
        let _ = sys::send_segments(backend.raw(), data, seg, None);
        if confirmed {
            self.confirm(idx, generation);
        }
        true
    }

    /// A datagram from an address without a flow (or, as `challenger`, beside its confirmed one): starts one if it
    /// is a client Initial.
    fn new_flow(&mut self, d: &[u8], key: Key, listener: RawFd, reply_to: (SocketAddr, IpAddr), challenger: bool) {
        if self.draining || !quic::is_initial(d) || d.len() > MAX_QUEUED_BYTES {
            return;
        }
        self.stats.quic_new += 1;
        let Some(dcid) = initial_dcid(d).filter(|c| c.len() >= MIN_CLIENT_CID) else {
            self.stats.drop_flow(QuicDrop::Malformed);
            return;
        };
        if self.fds_in_use() + 1 > self.fd_budget {
            let budget = self.fd_budget;
            self.warn(format_args!("at the file descriptor limit ({budget} per worker): dropping new QUIC flows"));
            self.stats.drop_flow(QuicDrop::DescriptorLimit);
            return;
        }
        let mut sniff = Box::<quic::Initial>::default();
        let result = sniff.feed(d);
        if result == Quic::Invalid {
            self.stats.drop_flow(QuicDrop::Malformed);
            return;
        }
        while self.pending_flows >= MAX_PENDING {
            let Some((_, old, old_gen)) = self.pending_timers.pop_front() else { break };
            self.udp_pending_timeout(old, old_gen);
        }
        let state = State::Pending { sniff, queued: vec![d.to_vec()], queued_bytes: d.len() };
        let flow = Box::new(Flow {
            key,
            listener,
            reply_to,
            last: self.now,
            dcid: dcid.to_vec(),
            backend_cids: Vec::new(),
            challenger,
            foreign: Vec::new(),
            state,
            target: None,
            to_backend: 0,
            to_client: 0,
        });
        let (idx, generation) = self.slab.insert(Entry::Udp(flow));
        if challenger {
            self.challengers.insert(key, (idx, generation));
        } else {
            self.flows.insert(key, (idx, generation));
        }
        self.active += 1;
        self.pending_flows += 1;
        // Most flows resolve on their first datagram; only those still waiting for more need a timer.
        if result == Quic::Need {
            self.pending_timers.push_back((self.now, idx, generation));
            let slab = &self.slab;
            Worker::compact(
                &mut self.pending_timers,
                MAX_PENDING,
                |i, g| matches!(slab.get(i, g), Some(Entry::Udp(f)) if matches!(f.state, State::Pending { .. })),
            );
        }
        self.udp_progress(idx, generation, result);
    }

    fn udp_progress(&mut self, idx: usize, generation: u32, result: Quic) {
        match result {
            Quic::Need => {}
            Quic::Invalid => {
                self.stats.drop_flow(QuicDrop::Malformed);
                self.remove_flow(idx);
            }
            Quic::Found(host) => {
                if self.establish(idx, generation, host.as_deref()).is_none() {
                    self.remove_flow(idx);
                }
            }
        }
    }

    /// Opens the flow's backend socket; on failure counts why (the caller removes the flow).
    fn establish(&mut self, idx: usize, generation: u32, host: Option<&str>) -> Option<()> {
        let Some(target) = self.table.get().lookup(host, Proto::Tls) else {
            self.stats.drop_flow(QuicDrop::UnknownName);
            return None;
        };
        if self.fds_in_use() + 1 > self.fd_budget {
            self.stats.drop_flow(QuicDrop::DescriptorLimit);
            return None;
        }
        while self.unconfirmed_flows >= MAX_UNCONFIRMED {
            let Some((_, old, old_gen)) = self.unconfirmed_timers.pop_front() else { break };
            self.udp_unconfirmed_timeout(old, old_gen);
        }
        let Some(Entry::Udp(f)) = self.slab.get_mut(idx, generation) else { return None };
        let opened = sys::udp_flow_backend(f.key.0, target)
            .and_then(|(backend, transparent)| {
                self.ep.add(backend.raw(), sys::EV_R, token(idx, generation, 1))?;
                Ok((backend, transparent))
            })
            .ok();
        let Some((backend, transparent)) = opened else {
            self.stats.drop_flow(QuicDrop::BackendFailed);
            return None;
        };
        let client = f.key.0;
        if let State::Pending { queued, .. } = &f.state {
            for d in queued {
                let _ = sys::send(backend.raw(), d);
                f.to_backend += d.len() as u64;
            }
        }
        f.target = Some(target);
        self.stats.quic_relayed += 1;
        self.stats.backend(target).flows += 1;
        f.state = State::Up { backend, check: Check::AwaitReply };
        self.pending_flows -= 1;
        self.unconfirmed_flows += 1;
        self.unconfirmed_timers.push_back((self.now, idx, generation));
        let slab = &self.slab;
        Worker::compact(
            &mut self.unconfirmed_timers,
            MAX_UNCONFIRMED,
            |i, g| matches!(slab.get(i, g), Some(Entry::Udp(f)) if f.unconfirmed()),
        );
        if !transparent {
            self.warn(format_args!(
                "{client} reached backend {target} from the proxy's own address (different IP version): give the \
                 backend an address of the client's family so it sees client IPs"
            ));
        }
        Some(())
    }

    /// The client proved it receives the backend's packets: the flow now lives until it goes idle. A challenger
    /// has thereby proven that its address is its own now, and takes it over: the earlier connection's flow goes.
    fn confirm(&mut self, idx: usize, generation: u32) {
        if let Some(Entry::Udp(f)) = self.slab.get(idx, generation)
            && f.challenger
            && let Some(&(standing, _)) = self.flows.get(&f.key)
        {
            self.remove_flow(standing); // which makes the challenger the address's flow
        }
        self.unconfirmed_flows -= 1;
        self.stats.quic_confirmed += 1;
        self.idle_timers.push(Reverse((self.now + self.limits.udp_idle_timeout, idx, generation)));
        // A flow removed before its idle check (replaced by a new connection from its address) leaves the check
        // queued until due; drop such dead entries once they outnumber the live flows.
        let slab = &self.slab;
        Worker::compact_idle(&mut self.idle_timers, self.flows.len(), |i, g| {
            matches!(slab.get(i, g), Some(Entry::Udp(_)))
        });
    }

    /// Backend -> client.
    pub(crate) fn udp_flow_event(&mut self, idx: usize, generation: u32) {
        let Some(Entry::Udp(f)) = self.slab.get(idx, generation) else { return };
        // A challenger to the same backend as the standing flow has a socket with the same two addresses, and the
        // kernel hands the backend's packets for both flows to the newer one.
        let shares_backend = f.challenger
            && self.flows.get(&f.key).is_some_and(
                |&(i, g)| matches!(self.slab.get(i, g), Some(Entry::Udp(standing)) if standing.target == f.target),
            );
        let Some(Entry::Udp(f)) = self.slab.get_mut(idx, generation) else { return };
        let State::Up { backend, check } = &mut f.state else { return };
        let from = backend.raw();
        let mut errors = 0;
        let mut relayed = false;
        let mut withheld = 0;
        let mut handled = 0;
        while errors < MAX_ERRORS {
            if handled == DATAGRAM_BUDGET {
                self.resume.push(token(idx, generation, 1));
                break;
            }
            handled += 1;
            match sys::recv_dgram(from, &mut self.buf) {
                Ok(None) => break,
                Ok(Some(d)) if d.len == 0 => {}
                Ok(Some(d)) => {
                    errors = 0;
                    relayed = true;
                    let first = &self.buf[..d.seg.min(d.len)];
                    if let Some(cid) = backend_cid(first)
                        && !cid.is_empty()
                        && cid.len() <= 20
                        && f.backend_cids.len() < MAX_BACKEND_CIDS
                        && !f.backend_cids.iter().any(|c| c == cid)
                    {
                        f.backend_cids.push(cid.to_vec());
                    }
                    if *check == Check::AwaitReply
                        && let Some(cid) = backend_cid(first)
                        && !cid.is_empty()
                    {
                        *check = Check::AwaitCid(cid.to_vec());
                    }
                    // Anti-amplification (RFC 9000 section 8.1): until the client proved its address, the backend
                    // may send it at most three times what it received from it, or a spoofed source would make this
                    // proxy's address a reflector. Compliant QUIC servers stay within this by themselves (it is the
                    // same bytes they count); this only stops one that does not. Whole datagrams that fit go out.
                    // Not so where the standing flow's packets arrive here too: its client proved this address, and
                    // holding them back would let a spoofed Initial stall its connection.
                    let mut len = d.len;
                    if *check != Check::Confirmed && !shares_backend {
                        let allowed = (AMPLIFICATION * f.to_backend).saturating_sub(f.to_client) as usize;
                        if len > allowed {
                            len = allowed / d.seg * d.seg;
                            withheld += (d.len - len) as u64;
                        }
                    }
                    if len > 0 {
                        let _ = sys::send_segments(f.listener, &self.buf[..len], d.seg, Some(f.reply_to));
                        f.to_client += len as u64;
                    }
                }
                Err(_) => errors += 1,
            }
        }
        if errors == MAX_ERRORS {
            self.resume.push(token(idx, generation, 1));
        }
        if relayed {
            f.last = self.now;
        }
        self.stats.quic_withheld += withheld;
    }

    pub(crate) fn udp_pending_timeout(&mut self, idx: usize, generation: u32) {
        if let Some(Entry::Udp(f)) = self.slab.get_mut(idx, generation)
            && matches!(f.state, State::Pending { .. })
        {
            self.stats.drop_flow(QuicDrop::Incomplete);
            self.remove_flow(idx);
        }
    }

    pub(crate) fn udp_unconfirmed_timeout(&mut self, idx: usize, generation: u32) {
        if let Some(Entry::Udp(f)) = self.slab.get_mut(idx, generation)
            && f.unconfirmed()
        {
            self.stats.drop_flow(QuicDrop::Unconfirmed);
            self.remove_flow(idx);
        }
    }

    /// A reload shortened the idle timeout: every queued idle check is brought forward to the new deadline, so no
    /// flow outlives the new limit by up to the old one.
    pub(crate) fn shorten_idle(&mut self, idle: Duration) {
        let slab = &self.slab;
        let timers = std::mem::take(&mut self.idle_timers);
        self.idle_timers = crate::worker::rearmed(timers, idle, |i, g| match slab.get(i, g) {
            Some(Entry::Udp(f)) => Some(f.last),
            _ => None,
        });
    }

    pub(crate) fn udp_idle_timeout(&mut self, idx: usize, generation: u32) {
        if let Some(Entry::Udp(f)) = self.slab.get_mut(idx, generation) {
            let idle = if self.draining { UDP_DRAIN_IDLE_TIMEOUT } else { self.limits.udp_idle_timeout };
            let due = f.last + idle;
            if due <= self.now {
                self.remove_flow(idx);
            } else {
                self.idle_timers.push(Reverse((due, idx, generation)));
            }
        }
    }

    fn remove_flow(&mut self, idx: usize) {
        let Some(Entry::Udp(f)) = self.slab.remove(idx) else { return };
        if f.challenger {
            self.challengers.remove(&f.key);
            // What its client still sends must not fall to the standing flow, and so to another backend.
            if let Some(&(standing, generation)) = self.flows.get(&f.key)
                && let Some(Entry::Udp(standing)) = self.slab.get_mut(standing, generation)
            {
                standing.foreign.extend(f.backend_cids.iter().cloned());
                let excess = standing.foreign.len().saturating_sub(MAX_FOREIGN_CIDS);
                standing.foreign.drain(..excess);
            }
        } else {
            self.flows.remove(&f.key);
            // With the standing flow gone, a challenger for its address is the address's flow.
            if let Some((c, generation)) = self.challengers.remove(&f.key) {
                if let Some(Entry::Udp(c)) = self.slab.get_mut(c, generation) {
                    c.challenger = false;
                }
                self.flows.insert(f.key, (c, generation));
            }
        }
        self.active -= 1;
        if let Some(target) = f.target {
            let b = self.stats.backend(target);
            b.to_backend += f.to_backend;
            b.to_client += f.to_client;
        }
        match f.state {
            State::Pending { .. } => self.pending_flows -= 1,
            State::Up { check: Check::Confirmed, .. } => {}
            State::Up { .. } => self.unconfirmed_flows -= 1,
        }
    }
}

impl Worker {
    /// Adds what open QUIC flows carried so far, and how many each backend has open, to a status snapshot.
    pub(crate) fn udp_snapshot(&self, stats: &mut crate::status::Stats) {
        for entry in self.slab.iter() {
            if let Entry::Udp(f) = entry
                && let Some(target) = f.target
            {
                let b = stats.backend(target);
                b.open_flows += 1;
                b.to_backend += f.to_backend;
                b.to_client += f.to_client;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_id_check() {
        // Backend Initial: DCID = client's SCID (4 bytes), SCID = backend's choice (8 bytes).
        let mut reply = vec![0xc0, 0, 0, 0, 1, 4, 9, 9, 9, 9, 8];
        reply.extend([1, 2, 3, 4, 5, 6, 7, 8, 0x00, 0x40, 0x10]);
        let cid = backend_cid(&reply).unwrap();
        assert_eq!(cid, [1, 2, 3, 4, 5, 6, 7, 8]);
        // Client Handshake (long header) and 1-RTT (short header) packets addressed to it.
        assert!(addressed_to(&[0xe0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0], cid));
        assert!(addressed_to(&[0x40, 1, 2, 3, 4, 5, 6, 7, 8, 0xaa], cid));
        // A spoofer still using its own original DCID, or guessing wrong.
        assert!(!addressed_to(&[0xc0, 0, 0, 0, 1, 8, 9, 9, 9, 9, 9, 9, 9, 9, 0], cid));
        assert!(!addressed_to(&[0x40, 1, 2, 3, 4, 5, 6, 7, 9], cid));
        assert!(!addressed_to(&[0x40, 1, 2], cid));
        // Version negotiation and short headers from the backend name no ID.
        assert_eq!(backend_cid(&[0x80, 0, 0, 0, 0, 4, 9, 9, 9, 9, 8, 1, 2, 3, 4, 5, 6, 7, 8]), None);
        assert_eq!(backend_cid(&[0x40, 1, 2, 3]), None);
        assert_eq!(backend_cid(&[0xc0, 0, 0, 0, 1, 30]), None);
    }
}
