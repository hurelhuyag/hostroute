//! `hostroute check`: finds backend TLS certificates that let browsers send one backend's requests to another.
//!
//! The proxy routes each connection once, by its TLS handshake. Over HTTP/2 and HTTP/3, browsers reuse a
//! connection for another name when that name resolves to the same IP (every mapped name does: they share the
//! proxy's address) and the certificate the server presented also covers it. So a certificate that one backend
//! presents and that covers a name mapped to another backend sends that name's requests, cookies included, to the
//! wrong backend. The check connects to every backend the way a browser does (the mapped name as SNI), reads the
//! certificate it presents, and reports two unsupported configurations:
//!  - the same certificate presented by different backends;
//!  - a certificate covering names that are mapped to other backends.
//!
//! Certificates are fetched with the `openssl` command, by this CLI only: the proxy never runs it.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::mapping::{Proto, Table, valid_name};

/// Per backend connection, handshake included.
const TIMEOUT: Duration = Duration::from_secs(5);
const PARALLEL: usize = 8;
/// A wildcard mapping `*.suffix` is checked as `hostroute-check.suffix`: a name under it no other mapping takes.
const PROBE_LABEL: &str = "hostroute-check";
/// Bytes kept of a command's output (a certificate and the handshake summary are a few KB).
const MAX_OUTPUT: usize = 1 << 20;
/// Names listed per item in a message before the rest are counted.
const LIST: usize = 10;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cert {
    pub fingerprint: String,
    /// DNS names of the subjectAltName extension, lowercase (browsers ignore the subject's common name).
    pub names: Vec<String>,
}

/// One mapped name (exact, or `*.suffix`), the backend it goes to, and what that backend presented for it:
/// `Ok(None)` when it refuses TLS connections (an HTTP-only backend: browsers cannot reuse anything there either).
pub struct Probe {
    pub name: String,
    pub backend: SocketAddr,
    pub cert: Result<Option<Cert>, String>,
}

/// Exit statuses of `hostroute check`.
pub const CLEAN: i32 = 0;
pub const UNSUPPORTED: i32 = 1;
/// Some names could not be checked (and none is unsupported), or the check could not run at all.
pub const INCOMPLETE: i32 = 2;

/// Checks every mapping in `path`; logs one line per problem. Returns the summary and the exit status.
pub fn run(path: &Path) -> (String, i32) {
    match check(path) {
        Ok(result) => result,
        Err(e) => (e, INCOMPLETE),
    }
}

fn check(path: &Path) -> Result<(String, i32), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let table = Table::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    Command::new("openssl")
        .arg("version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| format!("cannot run `openssl` ({e}); it is needed to read the backends' certificates"))?;
    // The `*` fallback too: whatever certificate it presents, a browser may reuse that connection for any name it
    // covers.
    let mut targets = table.names(Proto::Tls);
    targets.extend(table.fallback(Proto::Tls).map(|addr| ("*".to_string(), addr)));
    let probes = probe_all(&targets);
    for p in &probes {
        match &p.cert {
            Err(e) => crate::log!("cannot check {} at {}: {e}", p.name, p.backend),
            Ok(None) => {
                crate::log!("{} at {} has no TLS server (connection refused): nothing to check", p.name, p.backend)
            }
            Ok(Some(_)) => {}
        }
    }
    let findings = analyze(&table, &probes);
    for f in &findings {
        crate::log!("{f}");
    }
    let backends: BTreeSet<SocketAddr> = probes.iter().map(|p| p.backend).collect();
    let failed = probes.iter().filter(|p| p.cert.is_err()).count();
    let plain = probes.iter().filter(|p| matches!(p.cert, Ok(None))).count();
    let mut summary = format!("checked {} names on {} backends", probes.len(), backends.len());
    let mut notes = Vec::new();
    if plain > 0 {
        notes.push(format!("{plain} without TLS"));
    }
    if failed > 0 {
        notes.push(format!("{failed} could not be checked"));
    }
    if !notes.is_empty() {
        summary += &format!(" ({})", notes.join(", "));
    }
    Ok(match (findings.len(), failed) {
        (0, 0) => (summary + ": no certificate covers names of more than one backend", CLEAN),
        (0, _) => (summary + ": no unsupported config among the rest, but the check is incomplete", INCOMPLETE),
        (n, _) => (format!("{summary}: {n} unsupported config{}", if n == 1 { "" } else { "s" }), UNSUPPORTED),
    })
}

fn probe_all(targets: &[(String, SocketAddr)]) -> Vec<Probe> {
    let next = AtomicUsize::new(0);
    let done = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..PARALLEL.min(targets.len()) {
            scope.spawn(|| {
                while let Some((name, backend)) = targets.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let sni = match name.strip_prefix('*') {
                        Some("") => format!("{PROBE_LABEL}.invalid"), // the fallback: a name no mapping takes
                        Some(suffix) => format!("{PROBE_LABEL}{suffix}"),
                        None => name.clone(),
                    };
                    let probe = Probe { name: name.clone(), backend: *backend, cert: fetch(*backend, &sni) };
                    done.lock().unwrap().push(probe);
                }
            });
        }
    });
    let mut probes = done.into_inner().unwrap();
    probes.sort_by(|a, b| (&a.name, a.backend).cmp(&(&b.name, b.backend)));
    probes
}

fn fetch(backend: SocketAddr, sni: &str) -> Result<Option<Cert>, String> {
    match std::net::TcpStream::connect_timeout(&backend, TIMEOUT) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => return Ok(None),
        Err(e) => return Err(format!("cannot connect: {e}")),
    }
    let shown = openssl(&["s_client", "-connect", &backend.to_string(), "-servername", sni], None)?;
    let pem = pem_block(&shown).ok_or("no certificate presented (no TLS server there, or the handshake failed)")?;
    let text = openssl(&["x509", "-noout", "-fingerprint", "-sha256", "-ext", "subjectAltName"], Some(pem.as_bytes()))?;
    parse_x509(&text).map(Some).ok_or_else(|| "unreadable certificate".to_string())
}

/// Runs `openssl ARGS` with `input` on stdin (closed at once otherwise, so `s_client` ends after the handshake),
/// killed after `TIMEOUT`; returns its stdout, the first `MAX_OUTPUT` bytes of it.
fn openssl(args: &[&str], input: Option<&[u8]>) -> Result<String, String> {
    command("openssl", args, input)
}

fn command(program: &str, args: &[&str], input: Option<&[u8]>) -> Result<String, String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("{program}: {e}"))?;
    if let (Some(mut stdin), Some(input)) = (child.stdin.take(), input) {
        let _ = stdin.write_all(input);
    }
    let mut stdout = child.stdout.take().expect("piped");
    let reader = std::thread::spawn(move || {
        let mut out = Vec::new();
        let _ = (&mut stdout).take(MAX_OUTPUT as u64).read_to_end(&mut out);
        // The rest is read too, so the command is not left blocked on a full pipe, and dropped.
        let _ = std::io::copy(&mut stdout, &mut std::io::sink());
        out
    });
    let deadline = Instant::now() + TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("no answer within {} s", TIMEOUT.as_secs()));
            }
        }
    }
    Ok(String::from_utf8_lossy(&reader.join().unwrap_or_default()).into_owned())
}

/// The certificate `openssl s_client` printed: the first block that starts a line of its own. (The subject and
/// issuer it prints before are the backend's own text, and may quote anything.)
fn pem_block(text: &str) -> Option<&str> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----\n";
    const END: &str = "-----END CERTIFICATE-----";
    let start = if text.starts_with(BEGIN) { 0 } else { text.find(&format!("\n{BEGIN}"))? + 1 };
    let end = start + text[start..].find(END)? + END.len();
    Some(&text[start..end])
}

/// Reads `openssl x509 -noout -fingerprint -sha256 -ext subjectAltName` output. The certificate is the backend's
/// own, so nothing in it is taken on trust: the fingerprint is the line openssl prints for it and nothing but hex,
/// and only hostnames count as names (browsers match nothing else, and nothing else can end up in a log line).
fn parse_x509(text: &str) -> Option<Cert> {
    let fingerprint = text.lines().find_map(|l| {
        let (algorithm, hex) = l.split_once(" Fingerprint=")?;
        let hex = hex.trim_end();
        let valid = algorithm.eq_ignore_ascii_case("sha256")
            && !hex.is_empty()
            && hex.bytes().all(|b| b.is_ascii_hexdigit() || b == b':');
        valid.then(|| hex.to_string())
    })?;
    let mut names = Vec::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        if line.contains("Subject Alternative Name")
            && let Some(list) = lines.next()
        {
            for entry in list.split(',') {
                if let Some(dns) = entry.trim().strip_prefix("DNS:") {
                    let name = dns.trim().trim_end_matches('.').to_ascii_lowercase();
                    if valid_name(name.strip_prefix("*.").unwrap_or(&name)) {
                        names.push(name);
                    }
                }
            }
        }
    }
    names.sort();
    names.dedup();
    Some(Cert { fingerprint, names })
}

/// Whether a certificate name (`host` or `*.suffix`, one label deep as browsers match it) covers `host`.
fn covers(cert_name: &str, host: &str) -> bool {
    match cert_name.strip_prefix("*.") {
        Some(suffix) => host.split_once('.').is_some_and(|(label, rest)| !label.is_empty() && rest == suffix),
        None => cert_name == host,
    }
}

/// The unsupported configurations among `probes`, one message each.
pub fn analyze(table: &Table, probes: &[Probe]) -> Vec<String> {
    // Each certificate, and the backends presenting it with the names they presented it for.
    let mut certs: BTreeMap<&str, (&Cert, BTreeMap<SocketAddr, BTreeSet<&str>>)> = BTreeMap::new();
    for p in probes {
        if let Ok(Some(cert)) = &p.cert {
            let entry = certs.entry(cert.fingerprint.as_str()).or_insert((cert, BTreeMap::new()));
            entry.1.entry(p.backend).or_default().insert(p.name.as_str());
        }
    }
    let mapped = table.names(Proto::Tls);
    let mut findings = Vec::new();
    for (fingerprint, (cert, presenters)) in &certs {
        if cert.names.is_empty() {
            continue; // valid for no name at all: no browser reuses a connection over it
        }
        let fp = short(fingerprint);
        if presenters.len() > 1 {
            let on: Vec<String> = presenters.iter().map(|(b, names)| format!("{} → {b}", list(names))).collect();
            findings.push(format!(
                "unsupported config: same TLS certificate ({fp}, for {}) on different backends: {}. Browsers may \
                 reuse one connection for all of these names and send their requests, cookies included, to the wrong \
                 backend; serve a shared certificate from one backend only, and map all its names there",
                list(&cert.names),
                on.join("; ")
            ));
        }
        for (backend, presented_for) in presenters {
            // Names this certificate covers that go to backends not presenting it (those are reported above).
            let mut covered: BTreeMap<SocketAddr, BTreeSet<String>> = BTreeMap::new();
            let mut add = |name: String, to: SocketAddr| {
                if !presenters.contains_key(&to) {
                    covered.entry(to).or_default().insert(name);
                }
            };
            for cert_name in &cert.names {
                match cert_name.strip_prefix("*.") {
                    None => {
                        if let Some(to) = table.lookup_named(cert_name, Proto::Tls) {
                            add(cert_name.clone(), to);
                        }
                    }
                    Some(suffix) => {
                        for (name, to) in &mapped {
                            if !name.starts_with('*') && covers(cert_name, name) {
                                add(name.clone(), *to);
                            }
                        }
                        // Names under the suffix that no exact mapping takes go wherever a wildcard mapping sends them.
                        if let Some(to) = table.lookup_named(&format!("{PROBE_LABEL}.{suffix}"), Proto::Tls) {
                            add(cert_name.clone(), to);
                        }
                    }
                }
            }
            if !covered.is_empty() {
                let elsewhere: Vec<String> =
                    covered.iter().map(|(to, names)| format!("{} → {to}", list(names))).collect();
                findings.push(format!(
                    "unsupported config: the certificate {backend} presents for {} ({fp}) also covers {}. Browsers may \
                     send those names' requests, cookies included, to {backend}; give it a certificate covering only \
                     names mapped to it",
                    list(presented_for),
                    elsewhere.join("; ")
                ));
            }
        }
    }
    findings
}

fn short(fingerprint: &str) -> String {
    format!("sha256 {}…", fingerprint.split(':').take(8).collect::<Vec<_>>().join(":"))
}

fn list<S: AsRef<str>>(names: impl IntoIterator<Item = S>) -> String {
    let names: Vec<S> = names.into_iter().collect();
    let shown: Vec<&str> = names.iter().take(LIST).map(AsRef::as_ref).collect();
    match names.len().saturating_sub(LIST) {
        0 => shown.join(", "),
        more => format!("{} and {more} more", shown.join(", ")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cert(fp: &str, names: &[&str]) -> Cert {
        Cert {
            fingerprint: format!("{fp}:00:00:00:00:00:00:00:00"),
            names: names.iter().map(|n| n.to_string()).collect(),
        }
    }

    fn probe(name: &str, backend: &str, cert: &Cert) -> Probe {
        Probe { name: name.into(), backend: backend.parse().unwrap(), cert: Ok(Some(cert.clone())) }
    }

    #[test]
    fn same_certificate_on_two_backends() {
        let table = Table::parse("t1.host.mn 10.0.50.2\nt2.host.mn,t3.host.mn 10.0.50.3\n").unwrap();
        let shared = cert("AA", &["*.host.mn"]);
        let probes = [
            probe("t1.host.mn", "10.0.50.2:443", &shared),
            probe("t2.host.mn", "10.0.50.3:443", &shared),
            probe("t3.host.mn", "10.0.50.3:443", &shared),
        ];
        assert_eq!(
            analyze(&table, &probes),
            ["unsupported config: same TLS certificate (sha256 AA:00:00:00:00:00:00:00…, for *.host.mn) on different \
              backends: t1.host.mn → 10.0.50.2:443; t2.host.mn, t3.host.mn → 10.0.50.3:443. Browsers may reuse one \
              connection for all of these names and send their requests, cookies included, to the wrong backend; \
              serve a shared certificate from one backend only, and map all its names there"]
        );
    }

    #[test]
    fn certificate_covering_another_backends_names() {
        let table = Table::parse(
            "a.com 10.0.50.2\nb.com 10.0.50.3\nx.shop.mn 10.0.50.4 8080 8443\n*.apps.mn 10.0.50.5\nfree.com 10.0.50.6\n",
        )
        .unwrap();
        // a.com's backend also holds names of b.com, *.shop.mn and *.apps.mn; and a name nobody maps.
        let wide = cert("BB", &["a.com", "b.com", "*.shop.mn", "*.apps.mn", "unmapped.org"]);
        let own = cert("CC", &["b.com"]);
        let probes = [probe("a.com", "10.0.50.2:443", &wide), probe("b.com", "10.0.50.3:443", &own)];
        assert_eq!(
            analyze(&table, &probes),
            ["unsupported config: the certificate 10.0.50.2:443 presents for a.com (sha256 BB:00:00:00:00:00:00:00…) \
              also covers b.com → 10.0.50.3:443; x.shop.mn → 10.0.50.4:8443; *.apps.mn → 10.0.50.5:443. Browsers may \
              send those names' requests, cookies included, to 10.0.50.2:443; give it a certificate covering only \
              names mapped to it"]
        );
    }

    #[test]
    fn fallback_certificate_covering_tenants_is_reported() {
        let table = Table::parse("t1.host.mn 10.0.50.2\n* 10.0.50.9\n").unwrap();
        let probes = [
            probe("t1.host.mn", "10.0.50.2:443", &cert("AA", &["t1.host.mn"])),
            probe("*", "10.0.50.9:443", &cert("FF", &["*.host.mn"])),
        ];
        assert_eq!(
            analyze(&table, &probes),
            [
                "unsupported config: the certificate 10.0.50.9:443 presents for * (sha256 FF:00:00:00:00:00:00:00…) also \
              covers t1.host.mn → 10.0.50.2:443. Browsers may send those names' requests, cookies included, to \
              10.0.50.9:443; give it a certificate covering only names mapped to it"
            ]
        );
    }

    #[test]
    fn supported_configurations_pass() {
        let table =
            Table::parse("t1.host.mn,t2.host.mn,*.host.mn 10.0.50.2\nother.com 10.0.50.3\n* 10.0.50.9\n").unwrap();
        // A shared wildcard served by one backend that all its names map to; certificates valid for no name;
        // a name only the `*` fallback would take.
        let shared = cert("AA", &["*.host.mn", "host.mn", "elsewhere.org"]);
        let nameless = cert("DD", &[]);
        let probes = [
            probe("t1.host.mn", "10.0.50.2:443", &shared),
            probe("t2.host.mn", "10.0.50.2:443", &shared),
            probe("*.host.mn", "10.0.50.2:443", &shared),
            probe("other.com", "10.0.50.3:443", &cert("EE", &["other.com"])),
            probe("x.test", "10.0.60.1:443", &nameless),
            probe("y.test", "10.0.60.2:443", &nameless),
        ];
        assert_eq!(analyze(&table, &probes), Vec::<String>::new());
    }

    #[test]
    fn wildcards_match_one_label() {
        assert!(covers("*.host.mn", "a.host.mn"));
        assert!(!covers("*.host.mn", "host.mn"));
        assert!(!covers("*.host.mn", "a.b.host.mn"));
        assert!(covers("a.host.mn", "a.host.mn") && !covers("a.host.mn", "b.host.mn"));
    }

    /// Certificates are the tenants' own: what they say must not reach the log or the comparison unchecked.
    #[test]
    fn hostile_certificate_text_is_not_trusted() {
        // Only hostnames count as names (a browser matches nothing else); the rest never reaches a log line.
        let text = "sha256 Fingerprint=1F:2D\nX509v3 Subject Alternative Name: \n    DNS:ok.test, DNS:*.wild.test, \
                    DNS:two words.test, DNS:esc\u{1b}[31m.test, DNS:*.*.test, DNS:, DNS:x.test hostroute: forged\n";
        assert_eq!(parse_x509(text).unwrap().names, ["*.wild.test", "ok.test"]);
        // The fingerprint is the line openssl prints for it, hex only; text inside a name is not it.
        assert_eq!(parse_x509("sha256 Fingerprint=1F:2D\u{1b}[31m\n"), None);
        let text = "X509v3 Subject Alternative Name: \n    DNS:a.test, URI:sha256 Fingerprint=AA:BB\nSHA256 Fingerprint=1F:2D\n";
        assert_eq!(parse_x509(text).unwrap().fingerprint, "1F:2D");
        // The certificate is the block openssl prints on lines of its own, not one quoted inside a subject.
        let shown = " 0 s:CN=-----BEGIN CERTIFICATE-----AAAA-----END CERTIFICATE-----\n---\nServer certificate\n\
                     -----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\nsubject=";
        assert_eq!(pem_block(shown), Some("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"));
    }

    /// A backend can keep `openssl s_client` printing for the whole timeout; what is kept of it is bounded.
    #[test]
    fn command_output_is_capped() {
        let out = command("head", &["-c", "3000000", "/dev/zero"], None).unwrap();
        assert_eq!(out.len(), MAX_OUTPUT);
    }

    #[test]
    fn reads_openssl_output() {
        let text = "sha256 Fingerprint=1F:2D:C7:92:55:F7:40:BE:D8:30\nX509v3 Subject Alternative Name: \n    \
                    DNS:*.Example.test, DNS:example.test., IP Address:10.0.0.1\n";
        let names = vec!["*.example.test".to_string(), "example.test".to_string()];
        assert_eq!(parse_x509(text), Some(Cert { fingerprint: "1F:2D:C7:92:55:F7:40:BE:D8:30".into(), names }));
        let none = "No extensions in certificate\nsha256 Fingerprint=57:86\n";
        assert_eq!(parse_x509(none).unwrap().names, Vec::<String>::new());
        assert_eq!(parse_x509("garbage"), None);
        let shown = "CONNECTED\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\nmore";
        assert_eq!(pem_block(shown), Some("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"));
    }
}
