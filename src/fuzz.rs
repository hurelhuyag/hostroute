//! Mutation fuzzing of everything that parses untrusted input. Runs as part of `cargo test`; for a deep run use
//! `FUZZ_SCALE=200 cargo test --release fuzz` (iterations are multiplied by FUZZ_SCALE).
//!
//! Every test checks two things: no input panics (debug builds also trap integer overflow) and whatever name a
//! parser returns is one the router can safely use.

use std::time::{Duration, Instant};

use crate::mapping::{self, Proto, valid_name};
use crate::quic::tests::{initial_datagram, protect, varint};
use crate::quic::{self, Quic, V1, V2};
use crate::sniff::tests::{client_hello_msg, records};
use crate::sniff::{self, Sniff};

/// xorshift64*: deterministic, so a failure reproduces from its seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        if n == 0 { 0 } else { (self.next() % n as u64) as usize }
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn iterations(base: usize) -> usize {
    base * std::env::var("FUZZ_SCALE").ok().and_then(|s| s.parse().ok()).unwrap_or(1)
}

const BYTES: [u8; 14] = [0, 1, 0x3f, 0x40, 0x7f, 0x80, 0xc0, 0xff, 0x16, 0x03, b'\n', b'\r', b':', b'.'];
const WORDS: [u16; 8] = [0, 1, 2, 0x3fff, 0x4000, 0x7fff, 0x8000, 0xffff];

/// Applies 1-4 random structural mutations: bit flips, boundary values in length fields, truncation,
/// insertion, deletion, duplication.
fn mutate(rng: &mut Rng, data: &mut Vec<u8>) {
    for _ in 0..1 + rng.below(4) {
        if data.is_empty() {
            data.extend({
                let n = 1 + rng.below(16);
                rng.bytes(n)
            });
            continue;
        }
        let pos = rng.below(data.len());
        match rng.below(8) {
            0 => data[pos] ^= 1 << rng.below(8),
            1 => data[pos] = BYTES[rng.below(BYTES.len())],
            2 if pos + 2 <= data.len() => {
                data[pos..pos + 2].copy_from_slice(&WORDS[rng.below(WORDS.len())].to_be_bytes())
            }
            3 => data.truncate(pos),
            4 => {
                let chunk = {
                    let n = 1 + rng.below(64);
                    rng.bytes(n)
                };
                data.splice(pos..pos, chunk);
            }
            5 => {
                let end = (pos + 1 + rng.below(64)).min(data.len());
                data.drain(pos..end);
            }
            6 => {
                let end = (pos + 1 + rng.below(256)).min(data.len());
                let copy = data[pos..end].to_vec();
                let at = rng.below(data.len());
                data.splice(at..at, copy);
            }
            _ if pos + 3 <= data.len() => {
                let v = [[0, 0, 0], [0xff, 0xff, 0xff], [0, 0x40, 0], [0x01, 0, 0]][rng.below(4)];
                data[pos..pos + 3].copy_from_slice(&v);
            }
            _ => data[pos] = rng.next() as u8,
        }
    }
}

fn assert_routable(name: &str) {
    assert_eq!(name, name.to_ascii_lowercase(), "name not lowercased: {name:?}");
    assert!(
        valid_name(name) || name.parse::<std::net::Ipv6Addr>().is_ok(),
        "parser returned an unusable name: {name:?}"
    );
}

/// Feeds `buf` the way the TCP path does: a growing prefix, re-detected after every read.
fn detect_incrementally(rng: &mut Rng, proto: Proto, buf: &[u8]) {
    let mut end = 0;
    while end < buf.len() {
        end = (end + 1 + rng.below(2048)).min(buf.len());
        match sniff::detect(proto, &buf[..end]) {
            Sniff::Found(_, Some(name)) => return assert_routable(&name),
            Sniff::Found(_, None) | Sniff::Invalid => return,
            Sniff::Incomplete => {}
        }
    }
}

#[test]
fn fuzz_tls_client_hello() {
    let mut rng = Rng(0x7115_c0de);
    let names = ["example.com", "a.b.c.example.com", "x", &"l".repeat(63)];
    for i in 0..iterations(20_000) {
        let msg = client_hello_msg(Some(names[i % names.len()]), rng.below(3000));
        let mut buf = records(&msg, [16384, 1000, 50, 7, 1][rng.below(5)]);
        mutate(&mut rng, &mut buf);
        if let Sniff::Found(proto, Some(name)) = sniff::detect(Proto::Tls, &buf) {
            assert_eq!(proto, Proto::Tls);
            assert_routable(&name);
        }
        detect_incrementally(&mut rng, Proto::Tls, &buf);
        // The same mutations applied to a bare handshake message, as QUIC delivers it.
        let mut bare = msg;
        mutate(&mut rng, &mut bare);
        if let Some(Some(name)) = sniff::client_hello(&bare) {
            assert_routable(&name);
        }
    }
}

#[test]
fn fuzz_http_request() {
    let mut rng = Rng(0x4777_9000);
    let bases: [&[u8]; 5] = [
        b"GET / HTTP/1.1\r\nHost: www.example.com\r\nAccept: */*\r\n\r\n",
        b"POST /x HTTP/1.1\r\nContent-Length: 5\r\nhost:example.com:8080\r\n\r\nhello",
        b"GET / HTTP/1.1\r\nHost: [2001:db8::1]:80\r\n\r\n",
        b"\r\n\r\nGET http://other/ HTTP/1.0\nHost:\texample.com\n\n",
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
    ];
    for i in 0..iterations(30_000) {
        let mut buf = bases[i % bases.len()].to_vec();
        mutate(&mut rng, &mut buf);
        if let Sniff::Found(_, Some(name)) = sniff::detect(Proto::Http, &buf) {
            assert_routable(&name);
        }
        detect_incrementally(&mut rng, Proto::Http, &buf);
    }
}

#[test]
fn fuzz_random_bytes() {
    let mut rng = Rng(0xdead_beef);
    for _ in 0..iterations(5_000) {
        let mut buf = {
            let n = rng.below(sniff::MAX + 100);
            rng.bytes(n)
        };
        if !buf.is_empty() && rng.below(2) == 0 {
            buf[0] = 0x16; // force the TLS path
        }
        for proto in [Proto::Tls, Proto::Http] {
            if let Sniff::Found(_, Some(name)) = sniff::detect(proto, &buf) {
                assert_routable(&name);
            }
        }
        let mut quic = quic::Initial::default();
        let _ = quic.feed(&buf);
    }
}

#[test]
fn fuzz_quic_ciphertext_and_header() {
    let mut rng = Rng(0x0001_c0de);
    let hello = client_hello_msg(Some("quic.example.com"), 400);
    for i in 0..iterations(4_000) {
        let version = if i % 2 == 0 { V1 } else { V2 };
        let dcid = {
            let n = 1 + rng.below(20);
            rng.bytes(n)
        };
        let mut d = initial_datagram(version, &dcid, rng.below(4) as u8, 0, &hello);
        mutate(&mut rng, &mut d);
        if quic::is_initial(&d)
            && let Quic::Found(Some(name)) = quic::Initial::default().feed(&d)
        {
            assert_routable(&name);
        }
    }
}

/// Valid encryption around hostile plaintext: exercises frame parsing and CRYPTO reassembly, which only
/// see data after authentication succeeds (any client can produce such packets: Initial keys are public).
#[test]
fn fuzz_quic_frames() {
    let mut rng = Rng(0x00f2_a3e5);
    let hello = client_hello_msg(Some("frames.example.com"), 1500);
    for _ in 0..iterations(3_000) {
        let mut sniff = quic::Initial::default();
        let dcid = rng.bytes(8);
        for pn in 0..1 + rng.below(4) {
            let mut frames = Vec::new();
            for _ in 0..1 + rng.below(12) {
                match rng.below(6) {
                    0 => {
                        let off = rng.below(hello.len());
                        let len = rng.below(hello.len() - off + 1).min(900);
                        frames.push(0x06);
                        frames.extend(varint(off));
                        frames.extend(varint(len));
                        frames.extend(&hello[off..off + len]);
                    }
                    1 => {
                        // ACK with a range count far larger than the data that follows.
                        frames.extend([0x02, 0x05, 0x00]);
                        frames.extend(varint(rng.below(16000)));
                        frames.push(0x00);
                    }
                    2 => frames.extend([0x1c, 0x01, 0x00, 0x7f, 0xff]), // CONNECTION_CLOSE, reason overruns
                    3 => frames.extend([0xc0 | rng.below(64) as u8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
                    4 => frames.extend({
                        let n = rng.below(40);
                        rng.bytes(n)
                    }),
                    _ => frames.extend([0x06, 0xbf, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x44, 0x00]),
                }
            }
            mutate(&mut rng, &mut frames);
            frames.truncate(1100);
            match sniff.feed(&protect(V1, &dcid, pn as u8, frames)) {
                Quic::Found(Some(name)) => {
                    assert_routable(&name);
                    break;
                }
                Quic::Found(None) | Quic::Invalid => break,
                Quic::Need => {}
            }
        }
    }
}

#[test]
fn fuzz_mapping_lines() {
    let mut rng = Rng(0x03a9_91e5);
    let bases = ["example.com, www.example.com 10.0.0.1", "*.a.example.com 2001:db8::1 8080 8443", "* 10.1.2.3 # c"];
    for i in 0..iterations(20_000) {
        let mut line = bases[i % bases.len()].as_bytes().to_vec();
        mutate(&mut rng, &mut line);
        let line = String::from_utf8_lossy(&line);
        if let Ok(Some(entry)) = mapping::parse_line(&line) {
            for name in &entry.names {
                assert!(name == "*" || valid_name(name.strip_prefix("*.").unwrap_or(name)), "{name:?}");
            }
            // Whatever is accepted must survive the CLI's write-back unchanged.
            assert_eq!(mapping::parse_line(&entry.to_string()).unwrap().unwrap(), entry);
        }
        let _ = mapping::Table::parse(&line);
    }
}

#[test]
fn fuzz_config_lines() {
    let mut rng = Rng(0xc0_f19);
    let bases = [
        "mappings = /etc/hostroute/mappings",
        "tls = [::]:443  # c",
        "http=0.0.0.0:80",
        "max-handshakes = 32768",
        "handshake-timeout = 10",
        "udp-idle-timeout = 300",
    ];
    for i in 0..iterations(20_000) {
        let mut text = bases[i % bases.len()].as_bytes().to_vec();
        text.push(b'\n');
        text.extend(bases[rng.below(bases.len())].as_bytes());
        mutate(&mut rng, &mut text);
        if let Ok(c) = crate::config::Config::parse(&String::from_utf8_lossy(&text), std::path::Path::new("/etc")) {
            let l = c.limits(1 + rng.below(256));
            assert!(l.handshakes >= 1 && !l.handshake_timeout.is_zero() && !l.udp_idle_timeout.is_zero());
            assert!(!c.http.is_empty() || !c.tls.is_empty() || !c.udp.is_empty(), "no listener at all");
        }
    }
}

fn timed(f: impl FnOnce()) -> Duration {
    let start = Instant::now();
    f();
    start.elapsed()
}

/// Inputs built to maximise parser work stay linear: one detect call over a full sniff buffer is cheap.
/// (The TCP path additionally caps how many times a connection may be re-parsed; see tcp::MAX_SNIFF_READS.)
#[test]
fn worst_case_inputs_are_cheap() {
    let budget = Duration::from_millis(if cfg!(debug_assertions) { 200 } else { 20 });

    // ~5400 one-byte TLS records, the most records that fit in the sniff buffer.
    let msg = client_hello_msg(Some("example.com"), 20_000);
    let tiny_records = records(&msg, 1);
    let t = timed(|| assert_eq!(sniff::detect(Proto::Tls, &tiny_records[..sniff::MAX]), Sniff::Incomplete));
    assert!(t < budget, "1-byte TLS records: {t:?}");

    // A full buffer of header lines without a Host header.
    let mut headers = b"GET / HTTP/1.1\r\n".to_vec();
    while headers.len() < sniff::MAX {
        headers.extend(b"X: y\r\n");
    }
    let t = timed(|| assert_eq!(sniff::detect(Proto::Http, &headers[..sniff::MAX]), Sniff::Incomplete));
    assert!(t < budget, "header lines: {t:?}");

    // A pending QUIC flow's full allowance of datagrams, each packed with 1-byte CRYPTO frames in reverse order.
    let hello = client_hello_msg(Some("example.com"), 8000);
    let mut sniff = quic::Initial::default();
    let mut offset = hello.len();
    let t = timed(|| {
        for pn in 0..crate::udp::MAX_QUEUED {
            let mut frames = Vec::new();
            while frames.len() < 1050 && offset > 1 {
                offset -= 1;
                frames.push(0x06);
                frames.extend(varint(offset));
                frames.extend([1, hello[offset]]);
            }
            let _ = sniff.feed(&protect(V1, b"\x01\x02\x03\x04", pn as u8, frames));
        }
    });
    assert!(t < budget * 5, "tiny CRYPTO frames: {t:?}");
}
