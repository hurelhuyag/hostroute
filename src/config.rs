//! The proxy's settings file (`hostroute run -c FILE`, default /etc/hostroute/hostroute.conf).
//!
//! One `key = value` per line, `#` starts a comment. Every key is optional. The listener keys (`http`, `tls`,
//! `udp`) may repeat, one address each; giving any of them replaces all three defaults. Other keys may appear once,
//! and unknown keys are refused, so a typo fails loudly instead of silently leaving a default in place.
//!
//! Limits apply on reload; listeners and the mappings path only on restart (the proxy keeps its sockets and its
//! sandbox, and never binds new ports while running).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::sniff;
use crate::worker::Limits;

pub const DEFAULT_PATH: &str = "/etc/hostroute/hostroute.conf";
pub const DEFAULT_MAPPINGS: &str = "/etc/hostroute/mappings";
/// Where `hostroute status` asks the running proxy (systemd's RuntimeDirectory for the unit).
pub const DEFAULT_STATUS_SOCKET: &str = "/run/hostroute/status.sock";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub mappings: PathBuf,
    pub status_socket: PathBuf,
    pub http: Vec<SocketAddr>,
    pub tls: Vec<SocketAddr>,
    pub udp: Vec<SocketAddr>,
    /// For the whole process; `None`: `Limits::DEFAULT_HANDSHAKES_PER_WORKER` per worker.
    pub max_handshakes: Option<usize>,
    pub handshake_timeout: Duration,
    pub udp_idle_timeout: Duration,
}

impl Config {
    /// `dir` is the config file's directory: a relative `mappings` path is taken from there.
    pub fn parse(text: &str, dir: &Path) -> Result<Config, String> {
        let mut c = Config {
            mappings: PathBuf::from(DEFAULT_MAPPINGS),
            status_socket: PathBuf::from(DEFAULT_STATUS_SOCKET),
            http: Vec::new(),
            tls: Vec::new(),
            udp: Vec::new(),
            max_handshakes: None,
            handshake_timeout: Limits::DEFAULT_HANDSHAKE_TIMEOUT,
            udp_idle_timeout: Limits::DEFAULT_UDP_IDLE_TIMEOUT,
        };
        let mut seen: Vec<&str> = Vec::new();
        for (n, line) in text.lines().enumerate() {
            let at = |e: String| format!("line {}: {e}", n + 1);
            let content = line.split('#').next().unwrap_or("").trim();
            if content.is_empty() {
                continue;
            }
            let Some((key, value)) = content.split_once('=') else {
                return Err(at(format!("expected `key = value`, got `{content}`")));
            };
            let (key, value) = (key.trim(), value.trim());
            if value.is_empty() {
                return Err(at(format!("`{key}` has no value")));
            }
            let listener = matches!(key, "http" | "tls" | "udp");
            if !listener && seen.contains(&key) {
                return Err(at(format!("`{key}` is set twice")));
            }
            let addr = || value.parse::<SocketAddr>().map_err(|_| at(format!("invalid address `{value}` for `{key}`")));
            let number = |min: u64, max: u64| match value.parse::<u64>() {
                Ok(v) if (min..=max).contains(&v) => Ok(v),
                _ => Err(at(format!("`{key}` must be a whole number from {min} to {max}, not `{value}`"))),
            };
            match key {
                "mappings" => c.mappings = dir.join(value),
                "status-socket" => c.status_socket = dir.join(value),
                "http" => c.http.push(addr()?),
                "tls" => c.tls.push(addr()?),
                "udp" => c.udp.push(addr()?),
                "max-handshakes" => c.max_handshakes = Some(number(1, 10_000_000)? as usize),
                "handshake-timeout" => c.handshake_timeout = Duration::from_secs(number(1, 3600)?),
                "udp-idle-timeout" => c.udp_idle_timeout = Duration::from_secs(number(10, 86_400)?),
                _ => return Err(at(format!("unknown setting `{key}`"))),
            }
            seen.push(key);
        }
        if c.http.is_empty() && c.tls.is_empty() && c.udp.is_empty() {
            let any: SocketAddr = "[::]:0".parse().unwrap();
            c.http = vec![SocketAddr::new(any.ip(), 80)];
            c.tls = vec![SocketAddr::new(any.ip(), 443)];
            c.udp = vec![SocketAddr::new(any.ip(), 443)];
        }
        // SO_REUSEPORT would let an HTTP and a TLS listener share a port, each getting a random share of connections.
        for h in &c.http {
            let overlaps = |t: &&SocketAddr| {
                t.port() == h.port() && (t.ip() == h.ip() || t.ip().is_unspecified() || h.ip().is_unspecified())
            };
            if let Some(t) = c.tls.iter().find(overlaps) {
                return Err(format!("http {h} and tls {t} overlap: a TCP port accepts one protocol"));
            }
        }
        Ok(c)
    }

    /// What only a restart can change.
    pub fn needs_restart(&self, other: &Config) -> bool {
        (&self.mappings, &self.status_socket, &self.http, &self.tls, &self.udp)
            != (&other.mappings, &other.status_socket, &other.http, &other.tls, &other.udp)
    }

    /// The limits each of `workers` workers enforces.
    pub fn limits(&self, workers: usize) -> Limits {
        Limits {
            handshakes: self.max_handshakes.map_or(Limits::DEFAULT_HANDSHAKES_PER_WORKER, |n| n.div_ceil(workers)),
            handshake_timeout: self.handshake_timeout,
            udp_idle_timeout: self.udp_idle_timeout,
        }
    }
}

/// For the log: the limits in effect and the worst-case handshake buffer memory they allow.
pub fn describe(limits: &Limits, workers: usize) -> String {
    let total = limits.handshakes * workers;
    format!(
        "{total} handshaking connections ({} per worker, at most {} MB of buffers), handshake timeout {}s, udp idle \
         timeout {}s",
        limits.handshakes,
        (total * sniff::MAX) >> 20,
        limits.handshake_timeout.as_secs(),
        limits.udp_idle_timeout.as_secs()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Config, String> {
        Config::parse(text, Path::new("/etc/hostroute"))
    }

    fn addrs(list: &[&str]) -> Vec<SocketAddr> {
        list.iter().map(|a| a.parse().unwrap()).collect()
    }

    #[test]
    fn empty_file_gives_defaults() {
        let c = parse("# nothing set\n\n").unwrap();
        assert_eq!(c.mappings, Path::new(DEFAULT_MAPPINGS));
        assert_eq!((c.http, c.tls, c.udp), (addrs(&["[::]:80"]), addrs(&["[::]:443"]), addrs(&["[::]:443"])));
        let l = parse("").unwrap().limits(8);
        assert_eq!(l.handshakes, Limits::DEFAULT_HANDSHAKES_PER_WORKER);
        assert_eq!(
            (l.handshake_timeout, l.udp_idle_timeout),
            (Duration::from_secs(10), Limits::DEFAULT_UDP_IDLE_TIMEOUT)
        );
    }

    #[test]
    fn every_setting() {
        let c = parse(
            "mappings = tenants   # relative to the config's directory\n\
             tls=0.0.0.0:443\n\
             tls = [::]:8443\n\
             max-handshakes = 1000\n\
             handshake-timeout = 5\n\
             udp-idle-timeout = 120\n",
        )
        .unwrap();
        assert_eq!(c.mappings, Path::new("/etc/hostroute/tenants"));
        assert_eq!(c.tls, addrs(&["0.0.0.0:443", "[::]:8443"]));
        assert!(c.http.is_empty() && c.udp.is_empty(), "giving one listener replaces all defaults");
        let l = c.limits(8);
        assert_eq!(l.handshakes, 125);
        assert_eq!((l.handshake_timeout, l.udp_idle_timeout), (Duration::from_secs(5), Duration::from_secs(120)));
        assert_eq!(parse("mappings = /srv/m\n").unwrap().mappings, Path::new("/srv/m"));
        assert_eq!(parse("status-socket = /tmp/s.sock").unwrap().status_socket, Path::new("/tmp/s.sock"));
        assert_eq!(parse("").unwrap().status_socket, Path::new(DEFAULT_STATUS_SOCKET));
    }

    #[test]
    fn mistakes_are_refused() {
        let refused = [
            ("max_handshakes = 10", "unknown setting"),
            ("max-handshakes = 10\nmax-handshakes = 20", "set twice"),
            ("max-handshakes = 0", "from 1"),
            ("handshake-timeout = ten", "whole number"),
            ("udp-idle-timeout = 5", "from 10"),
            ("http = 80", "invalid address"),
            ("http", "key = value"),
            ("http =", "no value"),
            ("http = [::]:8080\ntls = 0.0.0.0:8080", "overlap"),
        ];
        for (text, why) in refused {
            let e = parse(text).unwrap_err();
            assert!(e.contains(why), "{text:?}: {e}");
        }
        assert!(parse("\n\nfoo = 1").unwrap_err().starts_with("line 3:"));
    }

    #[test]
    fn restart_only_settings() {
        let a = parse("max-handshakes = 10").unwrap();
        assert!(!a.needs_restart(&parse("max-handshakes = 99\nhandshake-timeout = 3").unwrap()));
        assert!(a.needs_restart(&parse("tls = [::]:443").unwrap()));
        assert!(a.needs_restart(&parse("mappings = /srv/m").unwrap()));
        assert!(a.needs_restart(&parse("status-socket = /tmp/s.sock").unwrap()));
    }

    #[test]
    fn shipped_example_parses_to_the_defaults() {
        let shipped = parse(include_str!("../packaging/hostroute.conf")).unwrap();
        assert_eq!(shipped, parse("").unwrap());
        // Every setting it documents is one the parser knows, with its default as the example value.
        let uncommented: String = include_str!("../packaging/hostroute.conf")
            .lines()
            .filter_map(|l| l.strip_prefix('#').filter(|l| l.contains(" = ")))
            .map(|l| l.to_string() + "\n")
            .collect();
        let documented = parse(&uncommented).unwrap();
        assert_eq!(documented.limits(8).handshakes, Limits::DEFAULT_HANDSHAKES_PER_WORKER);
        assert_eq!(
            Config { max_handshakes: None, ..documented },
            parse("").unwrap(),
            "the example's values are the defaults"
        );
    }
}
