//! `hostroute status`: counters since start and current state, gathered only when asked.
//!
//! Each worker counts in its own plain memory (no atomics, nothing shared on the hot path). Per-backend bytes are
//! kept on the connection or flow and added to the backend's totals when it ends. A status request bumps
//! `REQUEST` and wakes every worker; each answers on its next loop pass with a `Snapshot` that also counts its open
//! connections and flows. The control thread merges the snapshots and renders the report. Nothing is written
//! anywhere and nothing is kept between requests.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

/// Bumped by the control thread for each status request; workers answer when it differs from what they last saw.
pub static REQUEST: AtomicU64 = AtomicU64::new(0);

/// Why a TCP connection was refused before relaying (reset, never answered).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    UnknownName,
    Malformed,
    TooLong,
    SlowClient,
    HandshakeLimit,
    DescriptorLimit,
    BackendRefused,
    BackendUnreachable,
    BackendTimedOut,
    BackendFailed,
}

impl Refusal {
    pub const COUNT: usize = 10;
    const LABELS: [&str; Refusal::COUNT] = [
        "no mapping for the name",
        "malformed first bytes (or another protocol than the port's)",
        "first bytes too long or too fragmented",
        "client too slow to send its first bytes",
        "handshake limit (oldest reset)",
        "file descriptor limit",
        "backend refused the connection",
        "backend unreachable",
        "backend did not answer in time",
        "backend connection failed otherwise",
    ];

    /// The refusal for a failed backend connect, by its error.
    pub fn backend(errno: i32) -> Refusal {
        match errno {
            libc::ECONNREFUSED => Refusal::BackendRefused,
            libc::EHOSTUNREACH | libc::ENETUNREACH => Refusal::BackendUnreachable,
            libc::ETIMEDOUT => Refusal::BackendTimedOut,
            _ => Refusal::BackendFailed,
        }
    }

    fn is_backend(self) -> bool {
        self as usize >= Refusal::BackendRefused as usize
    }
}

/// Why a QUIC flow was dropped before or without confirmation (datagrams dropped, never answered).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuicDrop {
    Malformed,
    UnknownName,
    Incomplete,
    Unconfirmed,
    DescriptorLimit,
    BackendFailed,
}

impl QuicDrop {
    pub const COUNT: usize = 6;
    const LABELS: [&str; QuicDrop::COUNT] = [
        "malformed Initial packets",
        "no mapping for the name",
        "ClientHello never completed",
        "client never proved its address (likely spoofed)",
        "file descriptor limit",
        "backend socket failed",
    ];
}

/// One backend address (`ip:port`): what went to it since start, and what is open now (snapshots only).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Backend {
    /// TCP connections that reached relaying.
    pub conns: u64,
    pub open: u64,
    pub flows: u64,
    pub open_flows: u64,
    /// Client to backend, and backend to client.
    pub to_backend: u64,
    pub to_client: u64,
    /// Successful backend connects, and how long they took.
    pub connects: u64,
    pub connect_us_total: u64,
    pub connect_us_max: u64,
    /// Connect failures by kind: refused, unreachable, timed out, other.
    pub failed: [u64; 4],
}

impl Backend {
    pub fn connected(&mut self, took: Duration) {
        let us = took.as_micros().min(u64::MAX as u128) as u64;
        self.connects += 1;
        self.connect_us_total += us;
        self.connect_us_max = self.connect_us_max.max(us);
    }

    fn add(&mut self, o: &Backend) {
        self.conns += o.conns;
        self.open += o.open;
        self.flows += o.flows;
        self.open_flows += o.open_flows;
        self.to_backend += o.to_backend;
        self.to_client += o.to_client;
        self.connects += o.connects;
        self.connect_us_total += o.connect_us_total;
        self.connect_us_max = self.connect_us_max.max(o.connect_us_max);
        for (a, b) in self.failed.iter_mut().zip(o.failed) {
            *a += b;
        }
    }
}

/// A worker's counters since start. `accepted`/`relayed` are indexed HTTP 0, TLS 1.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub accepted: [u64; 2],
    pub relayed: [u64; 2],
    /// Connections that ended before relaying (refused, or the client left).
    pub unrelayed: [u64; 2],
    pub refused: [u64; Refusal::COUNT],
    /// Clients that closed or reset before sending a routable first flight.
    pub client_left: u64,
    pub relay_closed: u64,
    pub relay_reset: u64,
    pub quic_new: u64,
    pub quic_relayed: u64,
    pub quic_confirmed: u64,
    pub quic_dropped: [u64; QuicDrop::COUNT],
    /// Backend bytes not passed on to clients that had not proved their address (the 3x anti-amplification limit).
    pub quic_withheld: u64,
    pub backends: HashMap<SocketAddr, Backend>,
}

impl Stats {
    pub fn refuse(&mut self, why: Refusal, backend: Option<SocketAddr>) {
        self.refused[why as usize] += 1;
        if why.is_backend()
            && let Some(addr) = backend
        {
            self.backend(addr).failed[why as usize - Refusal::BackendRefused as usize] += 1;
        }
    }

    pub fn drop_flow(&mut self, why: QuicDrop) {
        self.quic_dropped[why as usize] += 1;
    }

    pub fn backend(&mut self, addr: SocketAddr) -> &mut Backend {
        self.backends.entry(addr).or_default()
    }

    fn add(&mut self, o: &Stats) {
        let sum = |a: &mut [u64], b: &[u64]| a.iter_mut().zip(b).for_each(|(a, b)| *a += b);
        sum(&mut self.accepted, &o.accepted);
        sum(&mut self.relayed, &o.relayed);
        sum(&mut self.unrelayed, &o.unrelayed);
        sum(&mut self.refused, &o.refused);
        sum(&mut self.quic_dropped, &o.quic_dropped);
        self.client_left += o.client_left;
        self.relay_closed += o.relay_closed;
        self.relay_reset += o.relay_reset;
        self.quic_new += o.quic_new;
        self.quic_relayed += o.quic_relayed;
        self.quic_confirmed += o.quic_confirmed;
        self.quic_withheld += o.quic_withheld;
        for (addr, b) in &o.backends {
            self.backends.entry(*addr).or_default().add(b);
        }
    }
}

/// A worker's state right now.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Gauges {
    pub handshaking: u64,
    pub relaying: u64,
    pub quic_handshaking: u64,
    pub quic_unconfirmed: u64,
    pub quic_confirmed: u64,
    pub fds: u64,
    pub fd_budget: u64,
    pub pipes_busy: u64,
    pub pipes_pooled: u64,
}

impl Gauges {
    fn add(&mut self, o: &Gauges) {
        self.handshaking += o.handshaking;
        self.relaying += o.relaying;
        self.quic_handshaking += o.quic_handshaking;
        self.quic_unconfirmed += o.quic_unconfirmed;
        self.quic_confirmed += o.quic_confirmed;
        self.fds += o.fds;
        self.fd_budget += o.fd_budget;
        self.pipes_busy += o.pipes_busy;
        self.pipes_pooled += o.pipes_pooled;
    }
}

/// One worker's answer to status request `request`.
pub struct Snapshot {
    pub request: u64,
    pub stats: Stats,
    pub gauges: Gauges,
}

/// What the control thread adds to the workers' snapshots.
pub struct Info {
    pub version: &'static str,
    pub uptime: Duration,
    pub workers: usize,
    /// Workers that did not answer in time (busy, or already finished while draining).
    pub missing: usize,
    pub draining: bool,
    pub mappings_path: String,
    pub mappings_age: Duration,
    pub reload_failures: u64,
    pub limits: String,
    /// Backend address -> names routed to it, from the mapping in effect.
    pub names: BTreeMap<SocketAddr, Vec<String>>,
}

pub fn merge(snapshots: &[Snapshot]) -> (Stats, Gauges) {
    let (mut stats, mut gauges) = (Stats::default(), Gauges::default());
    for s in snapshots {
        stats.add(&s.stats);
        gauges.add(&s.gauges);
    }
    (stats, gauges)
}

/// The report `hostroute status` prints.
/// Lays out a report from `render` for the screen it is shown on. A tab marks the rows that end in a list of names
/// (and where it starts): like a process list in `top`, such a row stays one line, cut at `width` columns, however
/// many names it has. Without a width (output not to a terminal) every name stays.
pub fn fit(report: &str, width: Option<usize>) -> String {
    let mut out = String::with_capacity(report.len());
    for line in report.split_inclusive('\n') {
        let Some((before, names)) = line.split_once('\t') else {
            out.push_str(line);
            continue;
        };
        let (names, newline) = names.strip_suffix('\n').map_or((names, ""), |n| (n, "\n"));
        let row = format!("{before}  {names}");
        match width {
            Some(w) => out.extend(row.chars().take(w)),
            None => out.push_str(&row),
        }
        out.push_str(newline);
    }
    out
}

pub fn render(info: &Info, stats: &Stats, g: &Gauges) -> String {
    let mut out = String::new();
    let o = &mut out;
    let _ = writeln!(o, "hostroute {}, up {}, {} workers", info.version, duration(info.uptime), info.workers);
    if info.draining {
        let _ = writeln!(o, "DRAINING: not accepting; waiting for open connections to finish");
    }
    if info.missing > 0 {
        let _ =
            writeln!(o, "note: {} of {} workers did not answer; their numbers are missing", info.missing, info.workers);
    }
    let names: usize = info.names.values().map(Vec::len).sum();
    let failures = match info.reload_failures {
        0 => "no failed reloads".to_string(),
        n => format!("{n} failed reload{} since start", if n == 1 { "" } else { "s" }),
    };
    let _ = writeln!(
        o,
        "mappings: {}, {names} names, loaded {} ago ({failures})",
        info.mappings_path,
        duration(info.mappings_age)
    );
    let _ = writeln!(o, "limits: {}", info.limits);

    let _ = writeln!(o, "\nNow");
    let _ = writeln!(o, "  TCP connections   {} relaying, {} handshaking", g.relaying, g.handshaking);
    let _ = writeln!(
        o,
        "  QUIC flows        {} ({} confirmed, {} unconfirmed, {} handshaking)",
        g.quic_confirmed + g.quic_unconfirmed + g.quic_handshaking,
        g.quic_confirmed,
        g.quic_unconfirmed,
        g.quic_handshaking
    );
    let pct = if g.fd_budget > 0 { 100.0 * g.fds as f64 / g.fd_budget as f64 } else { 0.0 };
    let _ = writeln!(
        o,
        "  descriptors       {} of {} in use ({pct:.1}%), pipes {} busy, {} pooled",
        g.fds, g.fd_budget, g.pipes_busy, g.pipes_pooled
    );

    let quic_refused: u64 = stats.quic_dropped.iter().sum();
    // Same layout as the rows below: two spaces, a 24-wide label, then 10-wide columns.
    let _ = writeln!(o, "\n{:<26} {:>10} {:>10} {:>10}", "Since start", "HTTP", "TLS", "QUIC");
    let row = |o: &mut String, label: &str, h: u64, t: u64, q: u64| {
        let _ = writeln!(o, "  {label:<24} {:>10} {:>10} {:>10}", count(h), count(t), count(q));
    };
    row(o, "connections", stats.accepted[0], stats.accepted[1], stats.quic_new);
    row(o, "relayed", stats.relayed[0], stats.relayed[1], stats.quic_relayed);
    row(o, "not relayed", stats.unrelayed[0], stats.unrelayed[1], quic_refused);
    let _ = writeln!(
        o,
        "  relayed TCP connections ended: {} closed, {} reset; {} clients left before naming a host",
        count(stats.relay_closed),
        count(stats.relay_reset),
        count(stats.client_left)
    );
    let _ = writeln!(
        o,
        "  QUIC flows confirmed: {}; backend bytes withheld from unconfirmed clients (3x limit): {}",
        count(stats.quic_confirmed),
        bytes(stats.quic_withheld)
    );

    let reasons = |o: &mut String, title: &str, labels: &[&str], counts: &[u64]| {
        let _ = writeln!(o, "\n{title}");
        if counts.iter().all(|&c| c == 0) {
            let _ = writeln!(o, "  none");
        }
        for (label, &c) in labels.iter().zip(counts) {
            if c > 0 {
                let _ = writeln!(o, "  {label:<62} {:>10}", count(c));
            }
        }
    };
    reasons(o, "Refused TCP connections, since start", &Refusal::LABELS, &stats.refused);
    reasons(o, "Dropped QUIC flows, since start", &QuicDrop::LABELS, &stats.quic_dropped);

    let _ = writeln!(o, "\nBackends (totals since start; OPEN is now)");
    let mut addrs: Vec<SocketAddr> = info.names.keys().copied().collect();
    addrs.extend(stats.backends.keys().filter(|a| !info.names.contains_key(a)));
    addrs.sort();
    if addrs.is_empty() {
        let _ = writeln!(o, "  none");
        return out;
    }
    let _ = writeln!(
        o,
        "  {:<28} {:>6} {:>8} {:>8} {:>10} {:>10} {:>15} {:>7}\tNAMES",
        "BACKEND", "OPEN", "CONNS", "FLOWS", "TO BACKEND", "TO CLIENT", "CONNECT AVG/MAX", "FAILED"
    );
    let empty = Backend::default();
    for addr in addrs {
        let b = stats.backends.get(&addr).unwrap_or(&empty);
        let connect = match b.connect_us_total.checked_div(b.connects) {
            Some(avg) => format!("{}/{}", ms(avg), ms(b.connect_us_max)),
            None => "-".to_string(),
        };
        // All of them: `fit` shortens the list to the terminal of whoever asked.
        let names = info.names.get(&addr).map_or_else(|| "(no longer mapped)".to_string(), |n| n.join(", "));
        let _ = writeln!(
            o,
            "  {:<28} {:>6} {:>8} {:>8} {:>10} {:>10} {:>15} {:>7}\t{names}",
            addr.to_string(),
            count(b.open + b.open_flows),
            count(b.conns),
            count(b.flows),
            bytes(b.to_backend),
            bytes(b.to_client),
            connect,
            count(b.failed.iter().sum())
        );
    }
    let failing: Vec<(SocketAddr, &Backend)> = {
        let mut f: Vec<_> = stats.backends.iter().filter(|(_, b)| b.failed.iter().any(|&n| n > 0)).collect();
        f.sort_by_key(|(a, _)| **a);
        f.into_iter().map(|(a, b)| (*a, b)).collect()
    };
    if !failing.is_empty() {
        let _ = writeln!(o, "\nBackend connect failures, since start");
        for (addr, b) in failing {
            let kinds = ["refused", "unreachable", "timed out", "other"];
            let parts: Vec<String> =
                kinds.iter().zip(b.failed).filter(|(_, n)| *n > 0).map(|(k, n)| format!("{} {k}", count(n))).collect();
            let _ = writeln!(o, "  {:<28} {}", addr.to_string(), parts.join(", "));
        }
    }
    out
}

/// 1234 -> "1234", 12345 -> "12.3k", 1234567 -> "1.23M".
pub fn count(n: u64) -> String {
    match n {
        0..10_000 => n.to_string(),
        10_000..1_000_000 => format!("{:.1}k", n as f64 / 1e3),
        1_000_000..1_000_000_000 => format!("{:.2}M", n as f64 / 1e6),
        _ => format!("{:.2}G", n as f64 / 1e9),
    }
}

pub fn bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut unit = 0;
    while v >= 1024.0 && unit < UNITS.len() - 1 {
        v /= 1024.0;
        unit += 1;
    }
    if unit == 0 { format!("{n} B") } else { format!("{v:.1} {}", UNITS[unit]) }
}

/// Microseconds as milliseconds: "0.42ms", "12ms".
fn ms(us: u64) -> String {
    if us < 10_000 { format!("{:.2}ms", us as f64 / 1000.0) } else { format!("{}ms", us / 1000) }
}

pub fn duration(d: Duration) -> String {
    let s = d.as_secs();
    match s {
        0..60 => format!("{s}s"),
        60..3600 => format!("{}m {}s", s / 60, s % 60),
        3600..86_400 => format!("{}h {}m", s / 3600, s % 3600 / 60),
        _ => format!("{}d {}h", s / 86_400, s % 86_400 / 3600),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn formats() {
        assert_eq!((count(999), count(12_345), count(1_234_567)), ("999".into(), "12.3k".into(), "1.23M".into()));
        assert_eq!((bytes(512), bytes(1536), bytes(5 << 30)), ("512 B".into(), "1.5 KB".into(), "5.0 GB".into()));
        assert_eq!((ms(420), ms(12_500)), ("0.42ms".into(), "12ms".into()));
        let d = |s| duration(Duration::from_secs(s));
        assert_eq!(
            (d(42), d(125), d(7_380), d(277_200)),
            ("42s".into(), "2m 5s".into(), "2h 3m".into(), "3d 5h".into())
        );
    }

    #[test]
    fn merges_workers_and_attributes_backend_failures() {
        let mut a = Stats { accepted: [3, 10], relayed: [2, 8], ..Default::default() };
        a.refuse(Refusal::UnknownName, None);
        a.refuse(Refusal::BackendRefused, Some(addr("10.0.0.2:443")));
        let b = a.backend(addr("10.0.0.1:443"));
        b.conns = 8;
        b.to_backend = 1000;
        b.connected(Duration::from_micros(300));
        b.connected(Duration::from_micros(900));
        let mut c = a.clone();
        c.backend(addr("10.0.0.1:443")).open = 2;
        let snapshots = [
            Snapshot {
                request: 1,
                stats: a,
                gauges: Gauges { relaying: 5, fds: 10, fd_budget: 100, ..Default::default() },
            },
            Snapshot {
                request: 1,
                stats: c,
                gauges: Gauges { relaying: 1, fds: 30, fd_budget: 100, ..Default::default() },
            },
        ];
        let (stats, gauges) = merge(&snapshots);
        assert_eq!((stats.accepted, stats.relayed), ([6, 20], [4, 16]));
        assert_eq!(stats.refused[Refusal::UnknownName as usize], 2);
        assert_eq!(stats.backends[&addr("10.0.0.2:443")].failed, [2, 0, 0, 0]);
        let b = &stats.backends[&addr("10.0.0.1:443")];
        assert_eq!((b.conns, b.open, b.to_backend, b.connect_us_max), (16, 2, 2000, 900));
        assert_eq!((gauges.relaying, gauges.fds, gauges.fd_budget), (6, 40, 200));

        let info = Info {
            version: "1.2.3",
            uptime: Duration::from_secs(3700),
            workers: 2,
            missing: 0,
            draining: false,
            mappings_path: "/etc/hostroute/mappings".into(),
            mappings_age: Duration::from_secs(60),
            reload_failures: 1,
            limits: "8192 handshaking connections".into(),
            names: BTreeMap::from([
                (addr("10.0.0.1:443"), vec!["a.test".into(), "b.test".into(), "c.test".into(), "d.test".into()]),
                (addr("10.0.0.3:443"), vec!["idle.test".into()]),
            ]),
        };
        let report = render(&info, &stats, &gauges);
        for expected in [
            "hostroute 1.2.3, up 1h 1m, 2 workers",
            "5 names, loaded 1m 0s ago (1 failed reload since start)",
            "6 relaying, 0 handshaking",
            "40 of 200 in use (20.0%)",
            "no mapping for the name",
            "10.0.0.1:443",
            "\ta.test, b.test, c.test, d.test\n",
            "idle.test",
            "(no longer mapped)",
            "10.0.0.2:443                 2 refused",
        ] {
            assert!(report.contains(expected), "missing {expected:?} in:\n{report}");
        }
        // Every column ends where its heading does.
        let lines: Vec<&str> = report.lines().collect();
        let header = lines.iter().position(|l| l.starts_with("Since start")).unwrap();
        for row in &lines[header + 1..header + 4] {
            assert_eq!(row.len(), lines[header].len(), "misaligned:\n{}\n{row}", lines[header]);
        }
        // Mapped backends without traffic are listed too, with no connect time.
        let idle = report.lines().find(|l| l.contains("idle.test")).unwrap();
        assert!(idle.contains(" - "), "{idle}");
        // Shown in a terminal, the names column starts where its heading does, and a row is cut at its width.
        let shown = fit(&report, Some(120));
        let heading = shown.lines().find(|l| l.contains("NAMES")).unwrap();
        let row = shown.lines().find(|l| l.contains("a.test")).unwrap();
        assert_eq!(heading.find("NAMES"), row.find("a.test"), "\n{heading}\n{row}");
        assert!(row.len() == 120 && row.ends_with("a.test, b.test, c"), "{row}");
        assert!(!shown.contains('\t'));
        // Lines without names are never cut.
        assert!(shown.contains("limits: 8192 handshaking connections"));
    }

    #[test]
    fn rows_with_names_are_cut_at_the_terminal_width() {
        let row = "  10.0.0.1:443   5\tlonger-name.test, b.test, c.test\n";
        let full = "  10.0.0.1:443   5  longer-name.test, b.test, c.test\n";
        // Not a terminal, or room enough: the whole row.
        assert_eq!(fit(row, None), full);
        assert_eq!(fit(row, Some(full.len() - 1)), full);
        // A narrower terminal: one line, cut at its edge, as top does.
        assert_eq!(fit(row, Some(30)), "  10.0.0.1:443   5  longer-nam\n");
        assert_eq!(fit(row, Some(10)), "  10.0.0.1\n");
        // Other lines are left whole.
        let other = "limits: a long line that the terminal will wrap\n";
        assert_eq!(fit(other, Some(10)), other);
    }
}
