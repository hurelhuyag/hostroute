//! Finds the destination name in the first bytes of a TCP stream: TLS SNI or the HTTP/1.x Host header.

use crate::mapping::{Proto, valid_name};

/// Upper bound on bytes buffered before routing: a ceiling, not an allocation (a connection holds only what
/// arrived). Real first flights are far smaller: a post-quantum ClientHello is ~2 KB, and HTTP routes at the Host
/// line, usually the first header.
pub const MAX: usize = 16 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum Sniff {
    Incomplete,
    Invalid,
    /// Name `None`: well-formed but carries no name (route to the `*` fallback).
    Found(Proto, Option<String>),
}

/// `proto` is what the listener accepts. Its first bytes must be that protocol; anything else (TLS on the HTTP
/// port, HTTP on the TLS port) is refused like any malformed input, never guessed at.
pub fn detect(proto: Proto, buf: &[u8]) -> Sniff {
    match (proto, buf.first()) {
        (_, None) => Sniff::Incomplete,
        (Proto::Tls, Some(0x16)) => tls(buf),
        (Proto::Tls, Some(_)) => Sniff::Invalid,
        (Proto::Http, Some(_)) => http(buf),
    }
}

fn tls(buf: &[u8]) -> Sniff {
    // The ClientHello may span several records; join their payloads only when it actually does.
    let mut joined = Vec::new();
    let mut rest = buf;
    loop {
        if rest.len() < 5 {
            return Sniff::Incomplete;
        }
        let len = u16::from_be_bytes([rest[3], rest[4]]) as usize;
        if rest[0] != 0x16 || rest[1] != 3 || len == 0 || len > 16384 {
            return Sniff::Invalid;
        }
        let Some(fragment) = rest.get(5..5 + len) else { return Sniff::Incomplete };
        rest = &rest[5 + len..];
        if joined.is_empty() && complete(fragment) {
            return found(client_hello(fragment));
        }
        joined.extend_from_slice(fragment);
        if complete(&joined) {
            return found(client_hello(&joined));
        }
    }
}

fn complete(handshake: &[u8]) -> bool {
    handshake.len() >= 4 && handshake.len() >= 4 + u24(&handshake[1..4])
}

fn u24(b: &[u8]) -> usize {
    (b[0] as usize) << 16 | (b[1] as usize) << 8 | b[2] as usize
}

fn found(sni: Option<Option<String>>) -> Sniff {
    sni.map_or(Sniff::Invalid, |name| Sniff::Found(Proto::Tls, name))
}

/// Extracts the server_name from a complete handshake message (4-byte header included).
/// Outer `None`: malformed, including a name that is not a valid hostname (refused, so it can never fall through
/// to the `*` fallback); inner `None`: no name sent.
pub fn client_hello(msg: &[u8]) -> Option<Option<String>> {
    if msg.len() < 4 || msg[0] != 1 {
        return None;
    }
    let mut r = Reader(msg.get(4..4 + u24(&msg[1..4]))?);
    r.take(2 + 32)?; // legacy_version, random
    let n = r.u8()? as usize;
    r.take(n)?; // session id
    let n = r.u16()? as usize;
    r.take(n)?; // cipher suites
    let n = r.u8()? as usize;
    r.take(n)?; // compression methods
    if r.is_empty() {
        return Some(None);
    }
    let n = r.u16()? as usize;
    let mut ext = Reader(r.take(n)?);
    while !ext.is_empty() {
        let ty = ext.u16()?;
        let n = ext.u16()? as usize;
        let data = ext.take(n)?;
        if ty != 0 {
            continue;
        }
        let mut sni = Reader(data);
        let n = sni.u16()? as usize;
        let mut list = Reader(sni.take(n)?);
        while !list.is_empty() {
            let name_type = list.u8()?;
            let n = list.u16()? as usize;
            let name = list.take(n)?;
            if name_type == 0 {
                return hostname(name).map(Some);
            }
        }
        return Some(None);
    }
    Some(None)
}

fn hostname(raw: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(raw).ok()?;
    let s = s.strip_suffix('.').unwrap_or(s);
    valid_name(s).then(|| s.to_ascii_lowercase())
}

/// Routes plain HTTP/1.x by the request's host, decided at the first Host line: headers after it are not read, so
/// a large header block (big cookies) neither delays the backend connect nor costs scanning. Up to that line the
/// parse is strict (RFC 9112), refusing what a backend could read differently than the proxy: whitespace before a
/// header's colon, folded header lines, an invalid host, or a request line naming another host than Host.
/// (A duplicate Host further down goes unseen, as does any later request on the connection: hostroute routes
/// connections, and only the backend can enforce which hosts it serves on them.) Without a Host line the whole
/// header block is read, since only its end shows there is none.
fn http(buf: &[u8]) -> Sniff {
    let start = buf.iter().position(|&b| b != b'\r' && b != b'\n').unwrap_or(buf.len());
    let mut rest = &buf[start..];
    match rest.first() {
        None => return Sniff::Incomplete,
        Some(b) if !b.is_ascii_uppercase() => return Sniff::Invalid,
        _ => {}
    }
    let mut target_host = None;
    let mut request_line = true;
    loop {
        let Some(nl) = rest.iter().position(|&b| b == b'\n') else { return Sniff::Incomplete };
        let line = rest[..nl].strip_suffix(b"\r").unwrap_or(&rest[..nl]);
        rest = &rest[nl + 1..];
        if request_line {
            let mut parts = line.split(|&b| b == b' ');
            let (Some(method), Some(target), Some(version), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                return Sniff::Invalid;
            };
            if !method.iter().all(u8::is_ascii_uppercase) || !version.starts_with(b"HTTP/") {
                return Sniff::Invalid;
            }
            match request_target_host(method, target) {
                Ok(h) => target_host = h,
                Err(()) => return Sniff::Invalid,
            }
            request_line = false;
            continue;
        }
        if line.is_empty() {
            break;
        }
        if line[0] == b' ' || line[0] == b'\t' {
            return Sniff::Invalid; // obsolete line folding
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else { return Sniff::Invalid };
        let name = &line[..colon];
        if name.is_empty() || name.iter().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()) {
            return Sniff::Invalid;
        }
        if name.eq_ignore_ascii_case(b"host") {
            // The next line's first byte must be in: a space or tab there would continue this Host value (obsolete
            // folding), and a backend that unfolds would then see another host than the one routed by.
            match rest.first() {
                None => return Sniff::Incomplete,
                Some(b' ' | b'\t') => return Sniff::Invalid,
                _ => {}
            }
            let Some(host) = host_header(line[colon + 1..].trim_ascii()) else { return Sniff::Invalid };
            return match target_host {
                Some(t) if t != host => Sniff::Invalid,
                _ => Sniff::Found(Proto::Http, Some(host)),
            };
        }
    }
    Sniff::Found(Proto::Http, target_host)
}

/// The host a request line names itself: `CONNECT host:port`, or the authority of an absolute-form target
/// (`GET http://host/path`). `Ok(None)` for origin-form (`/path`) and `*`.
fn request_target_host(method: &[u8], target: &[u8]) -> Result<Option<String>, ()> {
    if method == b"CONNECT" {
        return host_header(target).map(Some).ok_or(());
    }
    if target.first() == Some(&b'/') || target == b"*" {
        return Ok(None);
    }
    let sep = target.windows(3).position(|w| w == b"://").ok_or(())?;
    if sep == 0 || !target[..sep].iter().all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(b)) {
        return Err(());
    }
    let after = &target[sep + 3..];
    let authority = &after[..after.iter().position(|b| b"/?#".contains(b)).unwrap_or(after.len())];
    if authority.contains(&b'@') {
        return Err(()); // userinfo: a classic way to make two parsers disagree on the host
    }
    host_header(authority).map(Some).ok_or(())
}

/// Parses `host[:port]` or `[v6]:port`; the port, if present, must be digits. Returns the lowercase host.
fn host_header(value: &[u8]) -> Option<String> {
    let (host, port) = if value.first() == Some(&b'[') {
        let end = value.iter().position(|&b| b == b']')?;
        let rest = &value[end + 1..];
        let port = if rest.is_empty() { &[][..] } else { rest.strip_prefix(b":")? };
        let v6 = std::str::from_utf8(&value[1..end]).ok()?.to_ascii_lowercase();
        v6.parse::<std::net::Ipv6Addr>().ok()?;
        (v6, port)
    } else {
        let (host, port) = match value.iter().position(|&b| b == b':') {
            Some(i) => (&value[..i], &value[i + 1..]),
            None => (value, &[][..]),
        };
        (hostname(host)?, port)
    };
    (port.len() <= 5 && port.iter().all(u8::is_ascii_digit)).then_some(host)
}

pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn remaining(&self) -> usize {
        self.0.len()
    }

    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Some(head)
    }

    pub fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    pub fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }

    pub fn u32(&mut self) -> Option<u32> {
        self.take(4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// QUIC variable-length integer (RFC 9000 section 16).
    pub fn varint(&mut self) -> Option<u64> {
        let first = self.u8()?;
        let mut v = (first & 0x3f) as u64;
        for _ in 1..1usize << (first >> 6) {
            v = v << 8 | self.u8()? as u64;
        }
        Some(v)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A minimal TLS 1.3 ClientHello handshake message (header included) carrying `sni`.
    pub fn client_hello_msg(sni: Option<&str>, padding: usize) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend([7u8; 32]);
        body.push(0);
        body.extend([0, 2, 0x13, 0x01, 1, 0]);
        let mut ext = Vec::new();
        ext.extend([0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]); // supported_versions
        if let Some(name) = sni {
            let n = name.len() as u16;
            ext.extend([0, 0]);
            ext.extend((n + 5).to_be_bytes());
            ext.extend((n + 3).to_be_bytes());
            ext.push(0);
            ext.extend(n.to_be_bytes());
            ext.extend(name.as_bytes());
        }
        ext.extend([0x00, 0x15]); // padding extension, stands in for a large key share
        ext.extend((padding as u16).to_be_bytes());
        ext.extend(vec![0; padding]);
        body.extend((ext.len() as u16).to_be_bytes());
        body.extend(ext);
        let mut msg = vec![1];
        msg.extend(&(body.len() as u32).to_be_bytes()[1..]);
        msg.extend(body);
        msg
    }

    pub fn records(msg: &[u8], size: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for chunk in msg.chunks(size) {
            out.extend([0x16, 3, 1]);
            out.extend((chunk.len() as u16).to_be_bytes());
            out.extend(chunk);
        }
        out
    }

    #[test]
    fn tls_single_record() {
        let buf = records(&client_hello_msg(Some("Www.Example.COM."), 1800), 16384);
        assert_eq!(detect(Proto::Tls, &buf), Sniff::Found(Proto::Tls, Some("www.example.com".into())));
        for cut in [1, 4, 5, 100, buf.len() - 1] {
            assert_eq!(detect(Proto::Tls, &buf[..cut]), Sniff::Incomplete, "cut at {cut}");
        }
    }

    #[test]
    fn tls_split_records() {
        let buf = records(&client_hello_msg(Some("a.example.com"), 3000), 1000);
        assert_eq!(detect(Proto::Tls, &buf), Sniff::Found(Proto::Tls, Some("a.example.com".into())));
        assert_eq!(detect(Proto::Tls, &buf[..1500]), Sniff::Incomplete);
    }

    #[test]
    fn tls_without_sni() {
        let buf = records(&client_hello_msg(None, 0), 16384);
        assert_eq!(detect(Proto::Tls, &buf), Sniff::Found(Proto::Tls, None));
    }

    #[test]
    fn tls_garbage() {
        assert_eq!(detect(Proto::Tls, &[0x16, 3, 1, 0, 5, 2, 0, 0, 1, 0]), Sniff::Invalid);
        assert_eq!(detect(Proto::Tls, &[0x16, 9, 9, 0, 5]), Sniff::Invalid);
    }

    #[test]
    fn http_host() {
        assert_eq!(
            detect(Proto::Http, b"GET / HTTP/1.1\r\nUser-Agent: x\r\nHOST:  Example.com:8080 \r\n\r\n"),
            Sniff::Found(Proto::Http, Some("example.com".into()))
        );
        assert_eq!(
            detect(Proto::Http, b"\r\nPOST /a HTTP/1.1\nHost: b.example.com\n\n"),
            Sniff::Found(Proto::Http, Some("b.example.com".into()))
        );
        assert_eq!(
            detect(Proto::Http, b"GET / HTTP/1.1\r\nHost: [2001:db8::1]:80\r\n\r\n"),
            Sniff::Found(Proto::Http, Some("2001:db8::1".into()))
        );
        assert_eq!(detect(Proto::Http, b"GET / HTTP/1.0\r\n\r\n"), Sniff::Found(Proto::Http, None));
        assert_eq!(detect(Proto::Http, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), Sniff::Found(Proto::Http, None));
        assert_eq!(
            detect(Proto::Http, b"GET / HTTP/1.1\r\nX-Host: evil.test\r\nHost: a.test\r\n\r\nHost: b.test"),
            found_http("a.test")
        );
    }

    fn found_http(host: &str) -> Sniff {
        Sniff::Found(Proto::Http, Some(host.into()))
    }

    #[test]
    fn http_request_line_host() {
        assert_eq!(detect(Proto::Http, b"GET http://A.test/x HTTP/1.1\r\nHost: a.test\r\n\r\n"), found_http("a.test"));
        assert_eq!(detect(Proto::Http, b"GET http://a.test:8080/x?y HTTP/1.0\r\n\r\n"), found_http("a.test"));
        assert_eq!(
            detect(Proto::Http, b"CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n\r\n"),
            found_http("a.test")
        );
        assert_eq!(detect(Proto::Http, b"OPTIONS * HTTP/1.1\r\nHost: a.test\r\n\r\n"), found_http("a.test"));
    }

    #[test]
    fn http_ambiguity_is_refused() {
        let refused: [&[u8]; 12] = [
            b"GET / HTTP/1.1\r\nHost : a.test\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.test\r\n b.test\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: evil@a.test\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.test:80x\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: [::1]junk\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost:\r\n\r\n",
            b"GET http://b.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n",
            b"GET http://user@a.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n",
            b"GET a.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n",
            b"GET  / HTTP/1.1\r\nHost: a.test\r\n\r\n",
            b"GET / HTTP/1.1\r\nno-colon-here\r\n\r\n",
            b"Get / HTTP/1.1\r\nHost: a.test\r\n\r\n",
        ];
        for req in refused {
            assert_eq!(detect(Proto::Http, req), Sniff::Invalid, "{}", String::from_utf8_lossy(req));
        }
    }

    #[test]
    fn http_routes_at_the_host_line() {
        // The rest of the header block may still be in flight: routing does not wait for it.
        assert_eq!(detect(Proto::Http, b"GET / HTTP/1.1\r\nHost: a.test\r\nCookie: aaaa"), found_http("a.test"));
        let mut big = b"GET / HTTP/1.1\r\nHost: a.test\r\n".to_vec();
        big.extend(b"Cookie: ".iter().chain([b'x'; 8000].iter()));
        assert_eq!(detect(Proto::Http, &big), found_http("a.test"));
        // Lines after Host are not read, so a later duplicate goes unseen (see `http`).
        assert_eq!(
            detect(Proto::Http, b"GET / HTTP/1.1\r\nHost: a.test\r\nHost: b.test\r\n\r\n"),
            found_http("a.test")
        );
        // The Host line routes once the next line has begun and is not a continuation of it.
        assert_eq!(detect(Proto::Http, b"GET / HTTP/1.1\r\nHost: a.test\r\n"), Sniff::Incomplete);
        assert_eq!(detect(Proto::Http, b"GET / HTTP/1.1\r\nHost: a.test\r\n\t.b.test\r\n"), Sniff::Invalid);
        // Lines before it still are, strictly.
        assert_eq!(detect(Proto::Http, b"GET / HTTP/1.1\r\nX : y\r\nHost: a.test\r\n"), Sniff::Invalid);
        // Without Host, only the end of the header block settles it.
        assert_eq!(detect(Proto::Http, b"GET / HTTP/1.0\r\nAccept: */*\r\n"), Sniff::Incomplete);
        assert_eq!(detect(Proto::Http, b"GET / HTTP/1.0\r\nAccept: */*\r\n\r\n"), Sniff::Found(Proto::Http, None));
    }

    #[test]
    fn each_port_accepts_only_its_protocol() {
        let hello = records(&client_hello_msg(Some("a.example.com"), 0), 16384);
        assert_eq!(detect(Proto::Http, &hello), Sniff::Invalid, "TLS on the HTTP port");
        assert_eq!(detect(Proto::Tls, b"GET / HTTP/1.1\r\nHost: a.example.com\r\n\r\n"), Sniff::Invalid);
        assert_eq!(detect(Proto::Tls, b"G"), Sniff::Invalid, "refused at the first byte");
        assert_eq!(detect(Proto::Tls, b"\r\n"), Sniff::Invalid);
    }

    #[test]
    fn invalid_sni_is_refused_not_treated_as_absent() {
        for bad in ["bad..name", "a b.example.com", "x\u{0}.example.com", "\u{e9}.example.com", ""] {
            let buf = records(&client_hello_msg(Some(bad), 0), 16384);
            assert_eq!(detect(Proto::Tls, &buf), Sniff::Invalid, "{bad:?}");
        }
    }

    #[test]
    fn http_incomplete_and_invalid() {
        assert_eq!(detect(Proto::Http, b"GET / HTTP/1.1\r\nHost: exa"), Sniff::Incomplete);
        assert_eq!(detect(Proto::Http, b"GET / HT"), Sniff::Incomplete);
        assert_eq!(detect(Proto::Http, b"SSH-2.0-OpenSSH\r\n"), Sniff::Invalid);
        assert_eq!(detect(Proto::Http, b"hello\r\n"), Sniff::Invalid);
    }
}
