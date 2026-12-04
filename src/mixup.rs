//! Concurrency isolation, end to end through real workers: many TCP connections (TLS routed by SNI, HTTP by Host,
//! copy and splice paths, refused and reset connections mixed in) and QUIC flows at once. Each checks that it
//! reached its own tenant's backend and got back exactly its own bytes, never a byte of another connection's.
//!
//! Runs without privileges: clients use IPv6 loopback and backends IPv4 loopback, so the proxy connects from its
//! own address instead of the client's (IP_TRANSPARENT needs CAP_NET_ADMIN). Everything else is the production
//! path: listeners, epoll, sniffing, the pipe pool, timers, flow tables, draining.

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::mapping::{self, Proto, Table};
use crate::quic::V1;
use crate::quic::tests::initial_datagram;
use crate::sniff::tests::{client_hello_msg, records};
use crate::sys;
use crate::tcp::STALLED_PEER_TIMEOUT;
use crate::udp::MAX_UNCONFIRMED;
use crate::worker::{Limits, SHUTDOWN, UDP_REUSE_QUIET, Worker};

const TENANTS: usize = 6;
/// Every backend starts its reply with an 8-byte tag naming its tenant and protocol.
const TAG: usize = 8;
/// Bytes before the tag in a QUIC backend reply: a long header naming the backend's connection ID.
const QUIC_HEADER: usize = 15;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn tag(tenant: usize, proto: &str) -> Vec<u8> {
    let tag = format!("t{tenant:02}-{proto:<4}").into_bytes();
    assert_eq!(tag.len(), TAG);
    tag
}

/// Backends of `TENANTS` tenants, each with an HTTP and a TLS port and a QUIC socket on the TLS port number, plus
/// `hold.test`, whose backend never closes on its own. Installed as the mapping once per test process.
fn backends() {
    static READY: OnceLock<()> = OnceLock::new();
    READY.get_or_init(|| {
        sys::raise_nofile_limit();
        let mut mappings = String::new();
        for t in 0..TENANTS {
            let http = TcpListener::bind("127.0.0.1:0").unwrap();
            let (tls, quic) = tcp_and_udp_on_one_port();
            let (http_port, tls_port) = (http.local_addr().unwrap().port(), tls.local_addr().unwrap().port());
            serve_tcp(http, tag(t, "http"));
            serve_tcp(tls, tag(t, "tls"));
            serve_quic(quic, t);
            mappings += &format!("tenant{t}.test,*.tenant{t}.test 127.0.0.1 {http_port} {tls_port}\n");
        }
        let hold = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = hold.local_addr().unwrap().port();
        serve_hold(hold);
        mappings += &format!("hold.test 127.0.0.1 {port} {port}\n");
        let (_, amp) = tcp_and_udp_on_one_port();
        let port = amp.local_addr().unwrap().port();
        serve_quic_amplifying(amp);
        mappings += &format!("amp.test 127.0.0.1 {port} {port}\n");
        let (_, bare) = tcp_and_udp_on_one_port();
        let port = bare.local_addr().unwrap().port();
        serve_quic_without_ids(bare);
        mappings += &format!("bare.test 127.0.0.1 {port} {port}\n");
        for (name, serve) in [("flood.test", serve_flood as fn(TcpListener)), ("stall.test", serve_stall)] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            serve(listener);
            mappings += &format!("{name} 127.0.0.1 {port} {port}\n");
        }
        mapping::install(Table::parse(&mappings).unwrap());
    });
}

fn tcp_and_udp_on_one_port() -> (TcpListener, UdpSocket) {
    for _ in 0..100 {
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        if let Ok(udp) = UdpSocket::bind(tcp.local_addr().unwrap()) {
            return (tcp, udp);
        }
    }
    panic!("no port free for both TCP and UDP");
}

/// Sends its tag, then echoes everything until EOF, then closes its sending side.
fn serve_tcp(listener: TcpListener, tag: Vec<u8>) {
    thread::spawn(move || {
        for s in listener.incoming() {
            let (mut s, tag) = (s.unwrap(), tag.clone());
            thread::spawn(move || {
                if s.write_all(&tag).is_err() {
                    return;
                }
                let mut buf = vec![0u8; 65536];
                loop {
                    match s.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) if s.write_all(&buf[..n]).is_ok() => {}
                        _ => return, // reset: the test case decides whether that was expected
                    }
                }
                let _ = s.shutdown(Shutdown::Write);
            });
        }
    });
}

/// Replies to every datagram with a long header naming a connection ID it chose for that peer, its tag, and the
/// datagram itself.
fn serve_quic(socket: UdpSocket, tenant: usize) {
    thread::spawn(move || {
        let tag = tag(tenant, "quic");
        let mut cids: HashMap<SocketAddr, [u8; 8]> = HashMap::new();
        let mut buf = vec![0u8; 65536];
        loop {
            let (n, peer) = socket.recv_from(&mut buf).unwrap();
            let next = cids.len() as u32;
            let cid = *cids.entry(peer).or_insert_with(|| {
                let mut cid = [tenant as u8, 0xc1, 0xd0, 0, 0, 0, 0, 0];
                cid[4..].copy_from_slice(&next.to_be_bytes());
                cid
            });
            let mut reply = vec![0xc0, 0, 0, 0, 1, 0, 8];
            reply.extend(cid);
            reply.extend(&tag);
            reply.extend(&buf[..n]);
            let _ = socket.send_to(&reply, peer);
        }
    });
}

/// A QUIC server that ignores anti-amplification: answers every datagram with ten 1200-byte long-header datagrams,
/// each naming its connection ID where `serve_quic`'s replies do.
fn serve_quic_amplifying(socket: UdpSocket) {
    thread::spawn(move || {
        let mut buf = vec![0u8; 65536];
        loop {
            let (_, peer) = socket.recv_from(&mut buf).unwrap();
            for i in 0..10u8 {
                let mut reply = vec![0xc0, 0, 0, 0, 1, 0, 8, 0xa3, 0xa3, 0xa3, 0xa3, 0, 0, 0, 1];
                reply.push(i);
                reply.resize(1200, 0xaa);
                let _ = socket.send_to(&reply, peer);
            }
        }
    });
}

/// Datagrams `bare.test` received.
static BARE_RECEIVED: AtomicUsize = AtomicUsize::new(0);

/// A QUIC server without connection IDs of its own (a zero-length Source Connection ID) that sends application
/// data before it heard from the client a second time, as servers do (0.5-RTT): answers every datagram with one
/// long-header datagram and ten short-header ones, 1200 bytes each.
fn serve_quic_without_ids(socket: UdpSocket) {
    thread::spawn(move || {
        let mut buf = vec![0u8; 65536];
        loop {
            let (_, peer) = socket.recv_from(&mut buf).unwrap();
            BARE_RECEIVED.fetch_add(1, Ordering::SeqCst);
            for i in 0..11u8 {
                let mut reply = if i == 0 { vec![0xc0, 0, 0, 0, 1, 0, 0] } else { vec![0x40, i] };
                reply.resize(1200, 0xbb);
                let _ = socket.send_to(&reply, peer);
            }
        }
    });
}

/// Resets seen by `hold.test` connections after their client half-closed.
static HOLD_RESETS: AtomicUsize = AtomicUsize::new(0);

/// Reads until EOF, answers `!`, then stays quiet without closing, like a server holding a long-poll, and counts
/// the reset if one arrives.
fn serve_hold(listener: TcpListener) {
    thread::spawn(move || {
        for s in listener.incoming() {
            let mut s = s.unwrap();
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    match s.read(&mut buf) {
                        Ok(0) => break,
                        Ok(_) => {}
                        Err(_) => return,
                    }
                }
                if s.write_all(b"!").is_err() {
                    return;
                }
                for _ in 0..1000 {
                    if let Ok(Some(_)) = s.take_error() {
                        HOLD_RESETS.fetch_add(1, Ordering::SeqCst);
                        return;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
            });
        }
    });
}

/// Connections `flood.test` has given up on and reset.
static FLOOD_RESETS: AtomicUsize = AtomicUsize::new(0);

/// Sends without pause until its peer has taken nothing for a while, then resets the connection, like a server
/// whose send timeout ran out on a client that stopped reading.
fn serve_flood(listener: TcpListener) {
    thread::spawn(move || {
        for s in listener.incoming() {
            let mut s = s.unwrap();
            thread::spawn(move || {
                s.set_write_timeout(Some(Duration::from_millis(300))).unwrap();
                let chunk = vec![0x5au8; 64 * 1024];
                while s.write_all(&chunk).is_ok() {}
                sys::linger0(s.as_raw_fd());
                drop(s);
                FLOOD_RESETS.fetch_add(1, Ordering::SeqCst);
            });
        }
    });
}

/// Accepts and then neither reads nor writes, like a server stuck mid-request.
fn serve_stall(listener: TcpListener) {
    thread::spawn(move || {
        let mut held = Vec::new();
        for s in listener.incoming() {
            held.push(s.unwrap());
        }
    });
}

struct Proxy {
    http: SocketAddr,
    tls: SocketAddr,
    udp: SocketAddr,
    /// Each worker with its wake descriptor, owned here as the control thread owns it in production.
    workers: Vec<(JoinHandle<()>, sys::Fd)>,
}

/// `n` workers sharing an HTTP, a TLS and a UDP port on `[::1]` through SO_REUSEPORT, as in production.
fn start(n: usize, tcp: bool, udp: bool) -> Proxy {
    start_with(n, tcp, udp, Limits::default())
}

fn start_with(n: usize, tcp: bool, udp: bool, limits: Limits) -> Proxy {
    backends();
    let any: SocketAddr = "[::1]:0".parse().unwrap();
    let mut p = Proxy { http: any, tls: any, udp: any, workers: Vec::new() };
    for i in 0..n {
        let mut tcp_fds = Vec::new();
        if tcp {
            for (addr, proto) in [(&mut p.http, Proto::Http), (&mut p.tls, Proto::Tls)] {
                let fd = sys::tcp_listener(addr, i).expect("IPv6 loopback is needed for this test");
                addr.set_port(sys::local_port(fd.raw()).unwrap());
                tcp_fds.push((fd, proto));
            }
        }
        let mut udp_fds = Vec::new();
        if udp {
            let fd = sys::udp_listener(&p.udp).expect("IPv6 loopback is needed for this test");
            p.udp.set_port(sys::local_port(fd.raw()).unwrap());
            udp_fds.push(fd);
        }
        let wake = sys::eventfd().unwrap();
        let worker = Worker::new(tcp_fds, udp_fds, wake.raw(), 1 << 20, limits, std::sync::mpsc::channel().0).unwrap();
        p.workers.push((thread::spawn(move || drop(worker.run())), wake));
    }
    p
}

/// Drains the workers: each exits only once it holds no connection, so a connection the proxy failed to close
/// (or a miscounted one) keeps it running.
fn drain(p: Proxy) {
    SHUTDOWN.store(true, Ordering::Release);
    for (_, wake) in &p.workers {
        sys::eventfd_signal(wake.raw());
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while !p.workers.iter().all(|(w, _)| w.is_finished()) {
        assert!(Instant::now() < deadline, "a worker still holds connections after every client finished");
        thread::sleep(Duration::from_millis(20));
    }
}

/// Whether the workers hold nothing any more: asked to drain, each exits within `wait` only if no connection or
/// flow is left open in it.
fn drains(p: Proxy, wait: Duration) -> bool {
    SHUTDOWN.store(true, Ordering::Release);
    let deadline = Instant::now() + wait;
    while !p.workers.iter().all(|(w, _)| w.is_finished()) {
        if Instant::now() >= deadline {
            return false;
        }
        for (_, wake) in &p.workers {
            sys::eventfd_signal(wake.raw());
        }
        thread::sleep(Duration::from_millis(20));
    }
    true
}

fn first_difference(got: &[u8], want: &[u8]) -> String {
    let at = got.iter().zip(want).position(|(a, b)| a != b).unwrap_or(got.len().min(want.len()));
    let show = |b: &[u8]| String::from_utf8_lossy(&b[at.min(b.len())..(at + 16).min(b.len())]).into_owned();
    format!(
        "got {} bytes, want {}; first difference at {at}: {:?} vs {:?}",
        got.len(),
        want.len(),
        show(got),
        show(want)
    )
}

/// One TCP connection of a random kind; panics with a description if it sees anything not its own.
/// `proxy` is (HTTP port, TLS port).
fn tcp_case(proxy: (SocketAddr, SocketAddr), rng: &mut Rng, id: usize) {
    let tenant = rng.below(TENANTS);
    let tls = rng.below(2) == 0;
    let kind = rng.below(10);
    let name = match (kind, rng.below(3)) {
        (9, _) => "nobody.test".to_string(),
        (_, 0) => format!("tenant{tenant}.test"),
        (_, 1) => format!("c{id}.tenant{tenant}.test"),
        _ => format!("TENANT{tenant}.Test."),
    };
    let first = if tls {
        records(&client_hello_msg(Some(&name), rng.below(3000)), [16384, 700][rng.below(2)])
    } else {
        format!("GET /{id} HTTP/1.1\r\nHost: {name}\r\nUser-Agent: mixup\r\n\r\n").into_bytes()
    };
    // Small payloads stay on the copy path, a full COPY_CHUNK flips a direction to splice, large ones run on it.
    let size = match rng.below(4) {
        0 => rng.below(64),
        1 => rng.below(20_000),
        2 => 16 * 1024,
        _ => 100_000 + rng.below(400_000),
    };
    let payload = rng.bytes(size);
    let mut want = tag(tenant, if tls { "tls" } else { "http" });
    want.extend(&first);
    want.extend(&payload);
    let what = format!("connection {id} ({name}, {}, kind {kind})", if tls { "tls" } else { "http" });

    // Kind 6 knocks on the other protocol's port: TLS on the HTTP port, HTTP on the TLS port.
    let port = if tls == (kind == 6) { proxy.0 } else { proxy.1 };
    let s = TcpStream::connect(port).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    match kind {
        // Unknown name or wrong port: refused, and must not receive a single byte (of anyone's).
        6 | 9 => {
            let _ = (&s).write_all(&first);
            let mut got = Vec::new();
            let _ = (&s).read_to_end(&mut got);
            assert!(got.is_empty(), "{what}: refused connection received {}", first_difference(&got, &[]));
        }
        // Reset mid-transfer, usually with data in flight in both directions: its pipes must never be reused.
        8 => {
            let _ = (&s).write_all(&first);
            let _ = (&s).write_all(&payload[..payload.len().min(48 * 1024)]);
            let mut got = vec![0u8; 1 + rng.below(30_000)];
            let n = (&s).read(&mut got).unwrap_or(0);
            assert!(want.starts_with(&got[..n]), "{what}: {}", first_difference(&got[..n], &want));
            sys::linger0(s.as_raw_fd());
        }
        // Normal, with the first flight sometimes trickled in pieces so sniffing takes several reads.
        _ => {
            let got = thread::scope(|scope| {
                let writer = scope.spawn(|| -> std::io::Result<()> {
                    let mut w = &s;
                    if kind == 7 {
                        let (a, b) = first.split_at(first.len() / 3);
                        let (b, c) = b.split_at(b.len() / 2);
                        for piece in [a, b, c] {
                            w.write_all(piece)?;
                            thread::sleep(Duration::from_millis(3));
                        }
                    } else {
                        w.write_all(&first)?;
                    }
                    for chunk in payload.chunks(1 + rng_chunk(id)) {
                        w.write_all(chunk)?;
                    }
                    s.shutdown(Shutdown::Write)
                });
                let mut got = Vec::new();
                let read = (&s).read_to_end(&mut got);
                (writer.join().unwrap(), read, got)
            });
            let (written, read, got) = got;
            assert!(written.is_ok() && read.is_ok(), "{what}: write {written:?}, read {read:?}");
            assert!(got == want, "{what}: {}", first_difference(&got, &want));
        }
    }
}

/// Write sizes vary per connection, so segment boundaries differ between them.
fn rng_chunk(id: usize) -> usize {
    [100, 1500, 16 * 1024, 64 * 1024, 1 << 20][id % 5]
}

#[test]
fn concurrent_tcp_connections_never_mix() {
    let proxy = start(2, true, false);
    let addr = (proxy.http, proxy.tls);
    let threads: Vec<_> = (0..32)
        .map(|t| {
            thread::spawn(move || {
                let mut rng = Rng(0x5eed_0000 + t as u64);
                for i in 0..16 {
                    tcp_case(addr, &mut rng, t * 1000 + i);
                }
            })
        })
        .collect();
    let failures: Vec<String> = threads
        .into_iter()
        .filter_map(|t| t.join().err())
        .map(|e| e.downcast_ref::<String>().cloned().unwrap_or_else(|| "panic".into()))
        .collect();
    assert!(failures.is_empty(), "{} client threads failed: {failures:#?}", failures.len());
    drain(proxy);
}

/// Sends `d` until its echo comes back. Every reply on the way must come from `tag`'s backend and echo a datagram
/// this flow sent; returns the reply to `d`.
fn exchange(sock: &UdpSocket, d: &[u8], tag: &[u8], sent: &mut Vec<Vec<u8>>, what: &str) -> Vec<u8> {
    sent.push(d.to_vec());
    let mut buf = vec![0u8; 65536];
    for _ in 0..40 {
        sock.send(d).unwrap();
        loop {
            match sock.recv(&mut buf) {
                Ok(n) => {
                    let r = &buf[..n];
                    assert!(n >= QUIC_HEADER + TAG, "{what}: short reply of {n} bytes");
                    let (from, echoed) = r[QUIC_HEADER..].split_at(TAG);
                    assert_eq!(from, tag, "{what}: reply from another backend");
                    assert!(sent.iter().any(|s| s == echoed), "{what}: received a datagram it never sent");
                    if echoed == d {
                        return r.to_vec();
                    }
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => break,
                Err(e) => panic!("{what}: {e}"),
            }
        }
    }
    panic!("{what}: no reply");
}

/// One QUIC flow: a client Initial naming a tenant, then short-header packets addressed to the connection ID its
/// backend chose (which also confirms the flow). Returns the client socket: kept open, its port cannot be reused by
/// a later flow of this test while the proxy still holds the earlier flow (that case has its own test).
fn quic_case(proxy: SocketAddr, rng: &mut Rng, id: usize) -> UdpSocket {
    quic_case_from(UdpSocket::bind("[::1]:0").unwrap(), proxy, rng, id, None)
}

fn quic_case_from(sock: UdpSocket, proxy: SocketAddr, rng: &mut Rng, id: usize, tenant: Option<usize>) -> UdpSocket {
    sock.connect(proxy).unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(150))).unwrap();
    let unknown = tenant.is_none() && rng.below(8) == 0;
    let tenant = tenant.unwrap_or_else(|| rng.below(TENANTS));
    let name = if unknown { "nobody.test".to_string() } else { format!("q{id}.tenant{tenant}.test") };
    let what = format!("quic flow {id} ({name})");
    let initial = initial_datagram(V1, &rng.bytes(8), 0, 0, &client_hello_msg(Some(&name), rng.below(500)));
    if unknown {
        let mut buf = [0u8; 2048];
        for _ in 0..3 {
            sock.send(&initial).unwrap();
            if let Ok(n) = sock.recv(&mut buf) {
                panic!("{what}: unrouted flow received {n} bytes");
            }
        }
        return sock;
    }
    let tag = tag(tenant, "quic");
    let mut sent = Vec::new();
    let reply = exchange(&sock, &initial, &tag, &mut sent, &what);
    let cid = reply[7..QUIC_HEADER].to_vec();
    for seq in 0..10 {
        let mut d = vec![0x40];
        d.extend(&cid);
        d.extend((id as u32).to_be_bytes());
        d.push(seq);
        let n = 20 + rng.below(1300);
        d.extend(rng.bytes(n));
        exchange(&sock, &d, &tag, &mut sent, &what);
    }
    sock
}

#[test]
fn concurrent_quic_flows_never_mix() {
    let proxy = start(2, false, true);
    let addr = proxy.udp;
    let threads: Vec<_> = (0..24)
        .map(|t| {
            thread::spawn(move || {
                let mut rng = Rng(0x0901_c000 + t as u64);
                (0..8).map(|i| quic_case(addr, &mut rng, t * 1000 + i)).collect::<Vec<_>>()
            })
        })
        .collect();
    let mut sockets = Vec::new();
    let mut failures = Vec::new();
    for t in threads {
        match t.join() {
            Ok(s) => sockets.extend(s),
            Err(e) => failures.push(e.downcast_ref::<String>().cloned().unwrap_or_else(|| "panic".into())),
        }
    }
    assert!(failures.is_empty(), "{} client threads failed: {failures:#?}", failures.len());
    drop(sockets);
}

/// A new QUIC connection from an address an earlier, finished connection used (the client's OS or a NAT reused
/// the port), even right after it, is routed by its own SNI: not one of its packets reaches the earlier
/// connection's backend, which may be another tenant's (`exchange` refuses any reply from another backend).
#[test]
fn reused_client_port_reaches_the_new_connections_backend() {
    let proxy = start(1, false, true);
    let mut rng = Rng(0x9e05e);
    let first = quic_case_from(UdpSocket::bind("[::1]:0").unwrap(), proxy.udp, &mut rng, 1, Some(0));
    let addr = first.local_addr().unwrap();
    drop(first);
    let start = Instant::now();
    quic_case_from(UdpSocket::bind(addr).unwrap(), proxy.udp, &mut rng, 2, Some(1));
    // Served once the old flow had been quiet long enough, by resending its Initial meanwhile.
    assert!(start.elapsed() < UDP_REUSE_QUIET + Duration::from_secs(3), "{:?}", start.elapsed());
}

/// The kernel hands the proxy datagrams of one client address in batches (UDP GRO), and one batch can hold the last
/// packets of a finished connection and the first of a new one from the same reused address. Each datagram must
/// reach its own connection's backend, in either order: the new connection's Initial never the old backend, and the
/// old connection's leftovers never the new one.
#[test]
fn reused_client_port_within_one_batch_never_crosses_tenants() {
    let proxy = start(1, false, true);
    // 0: the old connection's packet, then the new Initial. 1: the reverse. 2: the new ClientHello spans two
    // Initials; the first shares a batch with an old packet, which must not be queued for the new backend. 3: as 2,
    // with the old packet a long-header (Handshake) one.
    for case in 0..4u64 {
        let mut rng = Rng(0x6e0_0b47 + case);
        let old = quic_case_from(UdpSocket::bind("[::1]:0").unwrap(), proxy.udp, &mut rng, 10 + case as usize, Some(0));
        // The connection ID the old flow's backend chose: every reply of the test backend names it.
        let mut hello = vec![0x40];
        hello.extend(b"one more packet of the old connection");
        let old_cid = exchange(&old, &hello, &tag(0, "quic"), &mut Vec::new(), "old flow")[7..QUIC_HEADER].to_vec();
        thread::sleep(UDP_REUSE_QUIET + Duration::from_millis(200));
        let dcid = rng.bytes(8);
        let name = format!("c{case}.tenant1.test");
        let (initial, rest) = if case >= 2 {
            let ch = client_hello_msg(Some(&name), 1500);
            (initial_datagram(V1, &dcid, 0, 0, &ch[..900]), Some(initial_datagram(V1, &dcid, 1, 900, &ch[900..])))
        } else {
            (initial_datagram(V1, &dcid, 0, 0, &client_hello_msg(Some(&name), 100)), None)
        };
        assert_eq!(initial.len(), 1200);
        let mut stale = if case == 3 { vec![0xe0, 0, 0, 0, 1, 8] } else { vec![0x40] };
        stale.extend(&old_cid);
        if case == 3 {
            stale.extend([0, 0x44, 0x00]); // no source connection ID; length
        }
        stale.extend(b"stale packet of the old connection");
        stale.resize(1200, 0x5a);
        // One batch, sent with GSO (equal-size segments, so the receiving listener gets them as one GRO batch).
        let batch: Vec<u8> = if case == 0 { [&stale[..], &initial].concat() } else { [&initial[..], &stale].concat() };
        sys::send_segments(old.as_raw_fd(), &batch, 1200, None).unwrap();
        let mut buf = vec![0u8; 65536];
        while let Ok(n) = old.recv(&mut buf) {
            let (from, echoed) = buf[QUIC_HEADER..n].split_at(TAG);
            if echoed == initial {
                assert_eq!(from, tag(1, "quic"), "case {case}: the new connection's Initial reached tenant 0");
            }
            assert!(
                echoed != stale.as_slice() || from == tag(0, "quic"),
                "case {case}: an old packet reached tenant 1"
            );
        }
        // The new connection is served by its own backend, and only its own datagrams come back (`exchange`
        // fails on any other): resending its Initial if the batch's was dropped, then the rest of its ClientHello.
        let what = format!("case {case}: new flow");
        let mut sent = vec![initial.clone()];
        match rest {
            None => drop(exchange(&old, &initial, &tag(1, "quic"), &mut sent, &what)),
            Some(second) => drop(exchange(&old, &second, &tag(1, "quic"), &mut sent, &what)),
        }
    }
}

/// A flow to `tenant` whose client proved its address, gone quiet long enough for a new connection from its address
/// to be taken seriously: its socket, a packet of its connection with `seq` as content, and what it sent so far.
fn quiet_confirmed_flow(
    proxy: SocketAddr,
    rng: &mut Rng,
    tenant: usize,
) -> (UdpSocket, impl Fn(u8) -> Vec<u8> + use<>, Vec<Vec<u8>>) {
    let sock = UdpSocket::bind("[::1]:0").unwrap();
    sock.connect(proxy).unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(150))).unwrap();
    let (tag, what) = (tag(tenant, "quic"), "quiet flow");
    let hello = client_hello_msg(Some(&format!("q.tenant{tenant}.test")), 100);
    let mut sent = Vec::new();
    let reply = exchange(&sock, &initial_datagram(V1, &rng.bytes(8), 0, 0, &hello), &tag, &mut sent, what);
    let cid = reply[7..QUIC_HEADER].to_vec();
    let short = move |seq: u8| [vec![0x40], cid.clone(), vec![seq; 40]].concat();
    exchange(&sock, &short(1), &tag, &mut sent, what); // confirms the flow
    thread::sleep(UDP_REUSE_QUIET + Duration::from_millis(300));
    (sock, short, sent)
}

/// Everything waiting on `sock`, as (backend tag, echoed datagram).
fn replies(sock: &UdpSocket) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut buf = vec![0u8; 65536];
    let mut all = Vec::new();
    while let Ok(n) = sock.recv(&mut buf) {
        let (from, echoed) = buf[QUIC_HEADER..n].split_at(TAG);
        all.push((from.to_vec(), echoed.to_vec()));
    }
    all
}

/// An Initial that would replace a quiet flow (a new connection from the same address) is taken up only if it is
/// valid: a forged one, which anyone can send from a spoofed address, must not cut a working connection.
#[test]
fn forged_initial_never_cuts_a_quiet_flow() {
    let proxy = start(1, false, true);
    let mut rng = Rng(0xf0_7ed);
    let (sock, short, mut sent) = quiet_confirmed_flow(proxy.udp, &mut rng, 2);
    // An Initial for another connection ID whose protection does not verify.
    let mut forged = initial_datagram(V1, &rng.bytes(8), 0, 0, &client_hello_msg(Some("q.tenant3.test"), 100));
    let last = forged.len() - 1;
    forged[last] ^= 1;
    sock.send(&forged).unwrap();
    thread::sleep(Duration::from_millis(100));
    exchange(&sock, &short(2), &tag(2, "quic"), &mut sent, "the quiet flow after a forged Initial");
}

/// Initial keys are public, so an off-path attacker can send a correctly protected Initial from a client's address
/// (guessing its port), naming any tenant. That must not take the client's connection away: the client proved its
/// address, the newcomer has not. The newcomer is served beside it and takes the address over only once it proves
/// itself too (`reused_client_port_reaches_the_new_connections_backend`), which a spoofer cannot.
#[test]
fn spoofed_initial_never_cuts_a_quiet_flow() {
    let proxy = start(1, false, true);
    let mut rng = Rng(0x5b00_0fed);
    let (sock, short, mut sent) = quiet_confirmed_flow(proxy.udp, &mut rng, 2);
    let spoofed = initial_datagram(V1, &rng.bytes(8), 0, 0, &client_hello_msg(Some("q.tenant3.test"), 100));
    sock.send(&spoofed).unwrap();
    // The named backend's answer reaches the client's address (within the 3x limit), nothing of the client's does.
    for (from, echoed) in replies(&sock) {
        assert_eq!((from, &echoed), (tag(3, "quic"), &spoofed), "only the spoofed Initial went to its backend");
    }
    exchange(&sock, &short(2), &tag(2, "quic"), &mut sent, "the quiet flow after a spoofed Initial");
    // And the spoofed connection gets none of the client's packets while it lasts.
    for seq in 3..8 {
        exchange(&sock, &short(seq), &tag(2, "quic"), &mut sent, "the quiet flow beside a spoofed one");
    }
}

/// The other half of that: a new connection from a confirmed flow's address that does prove itself (port reuse by
/// the client's OS or a NAT) takes the address over, and the earlier connection's flow is gone.
#[test]
fn proven_new_connection_takes_the_address_over() {
    let proxy = start(1, false, true);
    let mut rng = Rng(0x7a4e_0fe6);
    let (sock, old_short, _) = quiet_confirmed_flow(proxy.udp, &mut rng, 2);
    let (tag, what, mut sent) = (tag(3, "quic"), "new connection", Vec::new());
    let initial = initial_datagram(V1, &rng.bytes(8), 0, 0, &client_hello_msg(Some("q.tenant3.test"), 100));
    let reply = exchange(&sock, &initial, &tag, &mut sent, what);
    let short = |seq: u8| [vec![0x40], reply[7..QUIC_HEADER].to_vec(), vec![seq; 60]].concat();
    exchange(&sock, &short(1), &tag, &mut sent, what); // proves the address
    // From here on the address is the new connection's: nothing sent from it reaches the earlier backend.
    exchange(&sock, &old_short(9), &tag, &mut sent, "a late packet of the earlier connection");
    exchange(&sock, &short(2), &tag, &mut sent, what);
}

/// A new connection that loses its flow before it proved its address (evicted as the oldest unconfirmed one under
/// a flood of new flows) leaves its packets without a flow. They are dropped: they must not fall to the earlier
/// connection's flow, whose backend may be another tenant's.
#[test]
fn packets_of_an_evicted_new_connection_never_reach_the_earlier_backend() {
    let proxy = start(1, false, true);
    let mut rng = Rng(0x0e71_c7ed);
    let (sock, short, mut sent) = quiet_confirmed_flow(proxy.udp, &mut rng, 2);
    let initial = initial_datagram(V1, &rng.bytes(8), 0, 0, &client_hello_msg(Some("q.tenant3.test"), 100));
    let reply = exchange(&sock, &initial, &tag(3, "quic"), &mut Vec::new(), "new connection");
    for i in 0..MAX_UNCONFIRMED {
        let flood = UdpSocket::bind("[::1]:0").unwrap();
        flood.connect(proxy.udp).unwrap();
        flood.set_read_timeout(Some(Duration::from_millis(150))).unwrap();
        let d = initial_datagram(V1, &rng.bytes(8), 0, 0, &client_hello_msg(Some(&format!("f{i}.tenant5.test")), 100));
        exchange(&flood, &d, &tag(5, "quic"), &mut Vec::new(), "flood");
    }
    replies(&sock);
    let stray = [vec![0x40], reply[7..QUIC_HEADER].to_vec(), vec![7; 40]].concat();
    for _ in 0..3 {
        sock.send(&stray).unwrap();
    }
    assert!(replies(&sock).is_empty(), "a packet of the evicted connection was relayed");
    exchange(&sock, &short(2), &tag(2, "quic"), &mut sent, "the earlier connection");
}

/// A client's first connection ID is at least 8 bytes (RFC 9000 section 7.2; servers drop shorter ones). The proxy
/// must refuse them too: a flow knows its connection's packets by their IDs, and an empty ID would match every
/// packet, so a spoofed Initial with one could draw a client's packets to another tenant's backend.
#[test]
fn short_connection_ids_start_no_flow() {
    let proxy = start(1, false, true);
    let mut rng = Rng(0x0e39_7c1d);
    let (sock, short, mut sent) = quiet_confirmed_flow(proxy.udp, &mut rng, 2);
    for len in [0, 1, 7] {
        let spoofed = initial_datagram(V1, &rng.bytes(len), 0, 0, &client_hello_msg(Some("q.tenant3.test"), 100));
        sock.send(&spoofed).unwrap();
        assert!(replies(&sock).is_empty(), "an Initial with a {len}-byte connection ID was relayed");
        exchange(&sock, &short(2 + len as u8), &tag(2, "quic"), &mut sent, "the client's own connection");
    }
    // From an address without a flow, too.
    let fresh = UdpSocket::bind("[::1]:0").unwrap();
    fresh.connect(proxy.udp).unwrap();
    fresh.set_read_timeout(Some(Duration::from_millis(150))).unwrap();
    fresh.send(&initial_datagram(V1, &rng.bytes(4), 0, 0, &client_hello_msg(Some("q.tenant3.test"), 100))).unwrap();
    assert!(replies(&fresh).is_empty(), "an Initial with a 4-byte connection ID started a flow");
}

/// A backend's reset must end its connection even when the client takes no data: with a response waiting for the
/// client, nothing reads the backend any more, and a connection whose backend is long gone would stay open for as
/// long as the client keeps its end up (a cheap way to use up a worker's descriptors).
#[test]
fn backend_reset_reaches_a_client_that_stopped_reading() {
    let proxy = start(1, true, false);
    let before = FLOOD_RESETS.load(Ordering::SeqCst);
    let mut s = TcpStream::connect(proxy.http).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: flood.test\r\n\r\n").unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while FLOOD_RESETS.load(Ordering::SeqCst) == before {
        assert!(Instant::now() < deadline, "the backend never gave up on the client");
        thread::sleep(Duration::from_millis(10));
    }
    assert!(drains(proxy, 4 * STALLED_PEER_TIMEOUT), "the connection outlived its backend's reset");
    drop(s); // open, and never read, until here
}

/// But a reset does not make worthless what was sent before it, and a client that is not reading this moment has
/// not stopped reading: the connection stays until the client has taken what the proxy holds for it, or has taken
/// nothing for `STALLED_PEER_TIMEOUT`.
#[test]
fn backend_reset_leaves_a_slow_client_time_to_read() {
    let proxy = start(1, true, false);
    let before = FLOOD_RESETS.load(Ordering::SeqCst);
    let mut s = TcpStream::connect(proxy.http).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: flood.test\r\n\r\n").unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while FLOOD_RESETS.load(Ordering::SeqCst) == before {
        assert!(Instant::now() < deadline, "the backend never gave up on the client");
        thread::sleep(Duration::from_millis(10));
    }
    thread::sleep(Duration::from_millis(300));
    // Asked to drain, the worker exits at once unless it still holds the connection.
    SHUTDOWN.store(true, Ordering::Release);
    sys::eventfd_signal(proxy.workers[0].1.raw());
    thread::sleep(Duration::from_millis(200));
    assert!(!proxy.workers[0].0.is_finished(), "the connection was cut while its client could still read");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let (mut buf, mut got) = (vec![0u8; 64 * 1024], 0);
    while let Ok(n) = s.read(&mut buf) {
        if n == 0 {
            break;
        }
        got += n;
    }
    assert!(got > 0);
    assert!(drains(proxy, Duration::from_secs(3)), "the connection outlived its backend's reset");
}

/// The same the other way round: a client that resets while its upload waits for a backend that is not reading.
#[test]
fn client_reset_reaches_a_backend_that_stopped_reading() {
    let proxy = start(1, true, false);
    let mut s = TcpStream::connect(proxy.http).unwrap();
    s.set_write_timeout(Some(Duration::from_millis(300))).unwrap();
    s.write_all(b"POST / HTTP/1.1\r\nHost: stall.test\r\n\r\n").unwrap();
    let chunk = vec![0xa5u8; 64 * 1024];
    while s.write_all(&chunk).is_ok() {}
    sys::linger0(s.as_raw_fd());
    drop(s);
    assert!(drains(proxy, 4 * STALLED_PEER_TIMEOUT), "the connection outlived its client's reset");
}

/// Until a client proves its address, a backend that sends more than three times what it received (as a server
/// ignoring anti-amplification would, answering a spoofed Initial) gets only that much through: the proxy's address
/// cannot be used as a reflector. Once the client is confirmed, nothing is held back.
#[test]
fn unconfirmed_flows_get_at_most_three_times_what_they_sent() {
    let proxy = start(1, false, true);
    let mut rng = Rng(0xa3a3);
    let sock = UdpSocket::bind("[::1]:0").unwrap();
    sock.connect(proxy.udp).unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
    let initial = initial_datagram(V1, &rng.bytes(8), 0, 0, &client_hello_msg(Some("amp.test"), 100));
    sock.send(&initial).unwrap();
    let mut buf = vec![0u8; 65536];
    let (mut got, mut cid) = (0, Vec::new());
    while let Ok(n) = sock.recv(&mut buf) {
        got += n;
        cid = buf[7..QUIC_HEADER].to_vec();
    }
    assert!(got > 0 && got <= 3 * initial.len(), "an unconfirmed client got {got} bytes for {}", initial.len());
    // A packet to the backend's connection ID proves the address: the backend's next ten datagrams all arrive.
    let mut confirm = vec![0x40];
    confirm.extend(&cid);
    confirm.resize(100, 1);
    sock.send(&confirm).unwrap();
    let mut after = 0;
    while sock.recv(&mut buf).is_ok() {
        after += 1;
    }
    assert_eq!(after, 10, "a confirmed client must get everything its backend sends");
}

/// Only the client can prove its address. A backend that uses no connection IDs gives it nothing to prove it with,
/// and what the backend sends proves nothing (a server sends application data right after its handshake flight,
/// before the client answered): its flows stay unconfirmed, within the 3x limit and the unconfirmed-flow cap, also
/// when the Initial was spoofed. Such a backend's QUIC is not relayed beyond that; its clients fall back to TCP.
#[test]
fn a_backend_cannot_confirm_its_own_flows() {
    let proxy = start(1, false, true);
    let mut rng = Rng(0xba4e);
    let sock = UdpSocket::bind("[::1]:0").unwrap();
    sock.connect(proxy.udp).unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
    let before = BARE_RECEIVED.load(Ordering::SeqCst);
    let initial = initial_datagram(V1, &rng.bytes(8), 0, 0, &client_hello_msg(Some("bare.test"), 100));
    sock.send(&initial).unwrap();
    let mut buf = vec![0u8; 65536];
    let mut got = 0;
    while let Ok(n) = sock.recv(&mut buf) {
        got += n;
    }
    // The client's next packets are addressed to the backend's (empty) ID: to no connection the proxy can tell.
    let mut handshake = vec![0xe0, 0, 0, 0, 1, 0, 0, 0x44, 0xa0];
    handshake.resize(1200, 0x11);
    sock.send(&handshake).unwrap();
    while let Ok(n) = sock.recv(&mut buf) {
        got += n;
    }
    assert_eq!(BARE_RECEIVED.load(Ordering::SeqCst) - before, 1, "only the Initial is relayed");
    assert!(got > 0 && got <= 3 * initial.len(), "an unconfirmed client got {got} bytes for {}", initial.len());
}

/// A client that half-closes and then resets must not leave its connection (and the backend's) open for as long as
/// the backend stays quiet.
#[test]
fn reset_after_half_close_reaches_the_backend() {
    let proxy = start(1, true, false);
    let before = HOLD_RESETS.load(Ordering::SeqCst);
    let mut s = TcpStream::connect(proxy.http).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: hold.test\r\n\r\n").unwrap();
    s.shutdown(Shutdown::Write).unwrap();
    let mut byte = [0u8; 1];
    s.read_exact(&mut byte).unwrap(); // the backend has seen our FIN
    sys::linger0(s.as_raw_fd());
    drop(s);
    let deadline = Instant::now() + Duration::from_secs(5);
    while HOLD_RESETS.load(Ordering::SeqCst) == before {
        assert!(Instant::now() < deadline, "the client's reset never reached the backend");
        thread::sleep(Duration::from_millis(10));
    }
}

/// A slowloris crowd filling every handshake slot of a worker does not lock real clients out: the oldest stalled
/// connection is reset to make room, and the newcomer is served.
#[test]
fn stalled_handshakes_make_room_for_new_clients() {
    let limits = Limits { handshakes: 200, ..Limits::default() };
    let proxy = start_with(1, true, false, limits);
    let stalled: Vec<TcpStream> = (0..limits.handshakes)
        .map(|_| {
            let mut s = TcpStream::connect(proxy.http).unwrap();
            s.write_all(b"GET / HTTP/1.1\r\nHost: tenant0.test\r\n").unwrap(); // never finished
            s
        })
        .collect();
    // Every stalled connection has been accepted before the real client arrives.
    thread::sleep(Duration::from_millis(500));
    let mut s = TcpStream::connect(proxy.http).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: tenant0.test\r\n\r\n").unwrap();
    let mut tag = [0u8; TAG];
    s.read_exact(&mut tag).expect("a real client is served while every handshake slot was taken");
    assert_eq!(tag[..], self::tag(0, "http")[..]);
    let alive = |mut s: &TcpStream| {
        s.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        matches!(s.read(&mut [0u8; 1]), Err(e) if e.kind() == ErrorKind::WouldBlock)
    };
    assert!(!alive(&stalled[0]), "the oldest stalled connection was not reset");
    assert!(alive(stalled.last().unwrap()), "a newer stalled connection was reset instead of the oldest");
}
