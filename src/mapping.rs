//! The domain -> backend mapping file and the table workers route with.
//!
//! One backend per line: `DOMAIN[,DOMAIN...] IP [HTTP_PORT TLS_PORT]`, `#` starts a comment.
//! DOMAIN is a name, `*.suffix` (any depth below suffix) or `*` (fallback, also used when the client sent no name).
//! Plain HTTP goes to HTTP_PORT (default 80), TLS over TCP and QUIC go to TLS_PORT (default 443).
//! Each domain may appear only once in the whole file.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proto {
    Http,
    Tls,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    pub ip: IpAddr,
    pub http: u16,
    pub tls: u16,
}

impl Target {
    fn addr(&self, proto: Proto) -> SocketAddr {
        SocketAddr::new(self.ip, if proto == Proto::Http { self.http } else { self.tls })
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if (self.http, self.tls) == (80, 443) {
            write!(f, "{}", self.ip)
        } else {
            write!(f, "{} {} {}", self.ip, self.http, self.tls)
        }
    }
}

/// A parsed mapping line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub names: Vec<String>,
    pub target: Target,
}

impl fmt::Display for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.names.join(","), self.target)
    }
}

pub fn parse_name(s: &str) -> Result<String, String> {
    let name = s.strip_suffix('.').unwrap_or(s).to_ascii_lowercase();
    let host = name.strip_prefix("*.").unwrap_or(&name);
    if name == "*" || valid_name(host) { Ok(name) } else { Err(format!("invalid domain `{s}`")) }
}

/// Comma-separated domain list; spaces after commas are tolerated.
pub fn parse_names(s: &str) -> Result<Vec<String>, String> {
    let names: Vec<String> = s
        .split(',')
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .map(|n| {
            if n.contains(char::is_whitespace) {
                Err(format!("separate domains with commas: `{n}`"))
            } else {
                parse_name(n)
            }
        })
        .collect::<Result<_, _>>()?;
    if names.is_empty() { Err("missing domain".into()) } else { Ok(names) }
}

pub fn parse_ip(s: &str) -> Option<IpAddr> {
    let bare = s.strip_prefix('[').and_then(|r| r.strip_suffix(']')).unwrap_or(s);
    bare.parse::<IpAddr>().ok().map(|ip| ip.to_canonical())
}

/// `fields` is what follows the domains: `IP` or `IP HTTP_PORT TLS_PORT`.
pub fn parse_target(fields: &[&str]) -> Result<Target, String> {
    let ip = |s: &str| parse_ip(s).ok_or_else(|| format!("invalid IP address `{s}`"));
    let port = |s: &str| match s.parse::<u16>() {
        Ok(p) if p != 0 => Ok(p),
        _ => Err(format!("invalid port `{s}`")),
    };
    match fields {
        [addr] => Ok(Target { ip: ip(addr)?, http: 80, tls: 443 }),
        [addr, http, tls] => Ok(Target { ip: ip(addr)?, http: port(http)?, tls: port(tls)? }),
        _ => Err("expected `DOMAIN[,DOMAIN...] IP [HTTP_PORT TLS_PORT]`".into()),
    }
}

/// Splits `words` at the first one that is an IP address: domains before it, target from it on.
pub fn split_at_ip<'a>(words: &[&'a str]) -> (Vec<&'a str>, Vec<&'a str>) {
    let at = words.iter().position(|w| parse_ip(w).is_some()).unwrap_or(words.len());
    (words[..at].to_vec(), words[at..].to_vec())
}

/// Parses one line of the file; `Ok(None)` for blank and comment-only lines.
pub fn parse_line(line: &str) -> Result<Option<Entry>, String> {
    let content = line.split('#').next().unwrap_or("");
    let words: Vec<&str> = content.split_whitespace().collect();
    if words.is_empty() {
        return Ok(None);
    }
    let (names, target) = split_at_ip(&words);
    if target.is_empty() {
        return Err("missing target IP address".into());
    }
    Ok(Some(Entry { names: parse_names(&names.join(" "))?, target: parse_target(&target)? }))
}

pub fn valid_name(s: &str) -> bool {
    s.len() <= 253
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

#[derive(Debug, Default)]
pub struct Table {
    exact: HashMap<String, Target>,
    wild: HashMap<String, Target>,
    fallback: Option<Target>,
    len: usize,
}

impl Table {
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn parse(text: &str) -> Result<Table, String> {
        let mut table = Table::default();
        for (n, line) in text.lines().enumerate() {
            let Some(Entry { names, target }) = parse_line(line).map_err(|e| format!("line {}: {e}", n + 1))? else {
                continue;
            };
            for name in names {
                let duplicate = if name == "*" {
                    table.fallback.replace(target).is_some()
                } else if let Some(suffix) = name.strip_prefix("*.") {
                    table.wild.insert(suffix.to_string(), target).is_some()
                } else {
                    table.exact.insert(name.clone(), target).is_some()
                };
                if duplicate {
                    return Err(format!("line {}: `{name}` is already mapped", n + 1));
                }
                table.len += 1;
            }
        }
        Ok(table)
    }

    /// `host` must already be lowercase. Most specific match wins: exact name, then the longest `*.suffix`,
    /// then `*`.
    pub fn lookup(&self, host: Option<&str>, proto: Proto) -> Option<SocketAddr> {
        let target = host.and_then(|h| self.named(h)).or(self.fallback.as_ref())?;
        Some(target.addr(proto))
    }

    /// Like `lookup`, but only by name: the `*` fallback does not count.
    pub fn lookup_named(&self, host: &str, proto: Proto) -> Option<SocketAddr> {
        self.named(host).map(|t| t.addr(proto))
    }

    fn named(&self, h: &str) -> Option<&Target> {
        self.exact.get(h).or_else(|| {
            let mut rest = h;
            while let Some((_, tail)) = rest.split_once('.') {
                if let Some(t) = self.wild.get(tail) {
                    return Some(t);
                }
                rest = tail;
            }
            None
        })
    }

    /// Where the `*` fallback sends names no other mapping takes.
    pub fn fallback(&self, proto: Proto) -> Option<SocketAddr> {
        self.fallback.map(|t| t.addr(proto))
    }

    /// Every mapped name and where it goes: exact names as they are, wildcards as `*.suffix`, without `*`.
    pub fn names(&self, proto: Proto) -> Vec<(String, SocketAddr)> {
        let exact = self.exact.iter().map(|(n, t)| (n.clone(), t.addr(proto)));
        let wild = self.wild.iter().map(|(s, t)| (format!("*.{s}"), t.addr(proto)));
        let mut names: Vec<_> = exact.chain(wild).collect();
        names.sort();
        names
    }
}

static CURRENT: RwLock<Option<Arc<Table>>> = RwLock::new(None);
static GENERATION: AtomicU64 = AtomicU64::new(0);

/// Publishes a new table; workers pick it up on their next lookup. Open connections are unaffected.
pub fn install(table: Table) {
    *CURRENT.write().unwrap() = Some(Arc::new(table));
    GENERATION.fetch_add(1, Ordering::Release);
}

fn current() -> Arc<Table> {
    CURRENT.read().unwrap().clone().expect("mapping installed before workers start")
}

/// Per-worker handle: one atomic load per lookup, the lock is only touched after a reload.
pub struct Cached {
    generation: u64,
    table: Arc<Table>,
}

impl Cached {
    pub fn new() -> Cached {
        Cached { generation: GENERATION.load(Ordering::Acquire), table: current() }
    }

    pub fn get(&mut self) -> &Table {
        let generation = GENERATION.load(Ordering::Acquire);
        if generation != self.generation {
            self.generation = generation;
            self.table = current();
        }
        &self.table
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Proto::{Http, Tls};

    fn addr(s: &str) -> Option<SocketAddr> {
        Some(s.parse().unwrap())
    }

    #[test]
    fn lookup_precedence() {
        let t = Table::parse(
            "# comment\n\
             example.com,www.example.com, WWW2.example.com. 10.0.0.1\n\
             api.example.com    10.0.0.2  8080 8443\n\
             *.example.com      10.0.0.3          # trailing comment\n\
             *.deep.example.com 10.0.0.4\n\
             *                  10.0.0.9\n",
        )
        .unwrap();
        assert_eq!(t.len(), 7);
        assert_eq!(t.lookup(Some("example.com"), Tls), addr("10.0.0.1:443"));
        assert_eq!(t.lookup(Some("www.example.com"), Tls), addr("10.0.0.1:443"));
        assert_eq!(t.lookup(Some("www2.example.com"), Http), addr("10.0.0.1:80"));
        assert_eq!(t.lookup(Some("example.com"), Http), addr("10.0.0.1:80"));
        assert_eq!(t.lookup(Some("api.example.com"), Http), addr("10.0.0.2:8080"));
        assert_eq!(t.lookup(Some("api.example.com"), Tls), addr("10.0.0.2:8443"));
        assert_eq!(t.lookup(Some("a.example.com"), Tls), addr("10.0.0.3:443"));
        assert_eq!(t.lookup(Some("x.y.example.com"), Tls), addr("10.0.0.3:443"));
        assert_eq!(t.lookup(Some("x.deep.example.com"), Tls), addr("10.0.0.4:443"));
        assert_eq!(t.lookup(Some("other.org"), Tls), addr("10.0.0.9:443"));
        assert_eq!(t.lookup(None, Http), addr("10.0.0.9:80"));
    }

    #[test]
    fn no_fallback() {
        let t = Table::parse("example.com 2001:db8::1\n").unwrap();
        assert_eq!(t.lookup(Some("example.com"), Tls), addr("[2001:db8::1]:443"));
        assert_eq!(t.lookup(Some("example.org"), Tls), None);
        assert_eq!(t.lookup(None, Tls), None);
    }

    #[test]
    fn rejects_bad_lines() {
        assert!(Table::parse("example.com 10.0.0.1\nEXAMPLE.com 10.0.0.2\n").unwrap_err().contains("line 2"));
        assert!(Table::parse("example.com\n").is_err());
        assert!(Table::parse("example.com 10.0.0.1 8080\n").is_err());
        assert!(Table::parse("example.com 10.0.0.1 8080 8443 1\n").is_err());
        assert!(Table::parse("example.com 10.0.0.1:443\n").is_err());
        assert!(Table::parse("example.com not-an-ip\n").is_err());
        assert!(Table::parse("bad..name 10.0.0.1\n").is_err());
        assert!(Table::parse("example.com 10.0.0.1 0 443\n").is_err());
        assert!(Table::parse("a.example.com b.example.com 10.0.0.1\n").unwrap_err().contains("commas"));
        assert!(Table::parse("a.example.com,a.example.com 10.0.0.1\n").unwrap_err().contains("already mapped"));
        assert!(Table::parse("a.example.com 10.0.0.1\nb.example.com,a.example.com 10.0.0.2\n").is_err());
        assert!(Table::parse(", 10.0.0.1\n").is_err());
    }

    #[test]
    fn entry_round_trips() {
        let e = parse_line("A.example.com, b.example.com 10.0.0.1 8080 8443 # note").unwrap().unwrap();
        assert_eq!(e.to_string(), "a.example.com,b.example.com 10.0.0.1 8080 8443");
        assert_eq!(parse_line(&e.to_string()).unwrap().unwrap(), e);
    }
}
