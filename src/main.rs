macro_rules! log {
    ($($arg:tt)*) => { eprintln!("hostroute: {}", format_args!($($arg)*)) };
}
pub(crate) use log;

mod cli;
#[cfg(feature = "leak-check")]
mod leak_check;
#[cfg(feature = "leak-check")]
#[global_allocator]
static ALLOCATOR: leak_check::Counting = leak_check::Counting;
#[cfg(test)]
mod fuzz;
mod mapping;
#[cfg(test)]
mod mixup;
mod quic;
mod slab;
mod sniff;
mod sys;
mod tcp;
mod udp;
mod worker;

use std::net::SocketAddr;
use std::os::fd::RawFd;
use std::path::{Path, PathBuf};
use std::process::exit;
use std::sync::atomic::Ordering;
use std::thread::{self, JoinHandle};

use mapping::Proto;
use worker::{SHUTDOWN, Worker};

const DEFAULT_MAPPINGS: &str = "/etc/hostroute/mappings";

const USAGE: &str = "\
usage:
  hostroute run    [-f FILE] [--http ADDR:PORT]... [--tls ADDR:PORT]... [--udp ADDR:PORT]...
  hostroute add    [-f FILE] DOMAIN[,DOMAIN...] IP [HTTP_PORT TLS_PORT]
  hostroute remove [-f FILE] DOMAIN[,DOMAIN...] [IP [HTTP_PORT TLS_PORT]]
  hostroute ls     [-f FILE]

FILE (default /etc/hostroute/mappings) holds one backend per line:
  example.com,www.example.com   10.0.50.2
  api.example.com               10.0.50.3 8080 8443
Ports are the backend's plain HTTP and TLS ports, 80 and 443 when omitted; QUIC uses the TLS port.
A domain may be `*.example.com` (any subdomain) or `*` (everything else, and clients that send no name).

`run` listens for plain HTTP on tcp [::]:80, TLS on tcp [::]:443 and QUIC on udp [::]:443 unless
--http/--tls/--udp are given; a TCP port accepts only its own protocol. It reloads FILE whenever it changes (or on
SIGHUP); open connections are never touched by a reload. SIGTERM stops accepting
and exits once open connections finish. `add` and `remove` edit FILE atomically; the running proxy picks the
change up by itself.";

fn usage_error(msg: &str) -> ! {
    eprintln!("hostroute: {msg}\n\n{USAGE}");
    exit(2)
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut file = PathBuf::from(DEFAULT_MAPPINGS);
    if let Some(i) = args.iter().position(|a| a == "-f") {
        if i + 1 >= args.len() {
            usage_error("-f needs a file");
        }
        file = PathBuf::from(args.remove(i + 1));
        args.remove(i);
    }
    let Some((command, rest)) = args.split_first() else { usage_error("missing command") };
    let result = match command.as_str() {
        "run" => run(&file, rest),
        "add" if rest.len() >= 2 => cli::add(&file, rest),
        "remove" if !rest.is_empty() => cli::remove(&file, rest),
        "ls" if rest.is_empty() => cli::list(&file),
        "-h" | "--help" | "help" => {
            println!("{USAGE}");
            return;
        }
        "add" | "remove" | "ls" => usage_error(&format!("wrong arguments for `{command}`")),
        _ => usage_error(&format!("unknown command `{command}`")),
    };
    match result {
        Ok(out) => print!("{}", if out.ends_with('\n') || out.is_empty() { out } else { out + "\n" }),
        Err(e) => {
            eprintln!("hostroute: {e}");
            exit(1)
        }
    }
}

fn run(file: &Path, args: &[String]) -> Result<String, String> {
    let (mut http, mut tls, mut udp) = (Vec::new(), Vec::new(), Vec::new());
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let list = match flag.as_str() {
            "--http" => &mut http,
            "--tls" => &mut tls,
            "--udp" => &mut udp,
            "--tcp" => usage_error("--tcp was replaced by --http and --tls: each TCP port accepts one protocol"),
            _ => usage_error(&format!("unknown option `{flag}`")),
        };
        let Some(value) = it.next() else { usage_error(&format!("{flag} needs ADDR:PORT")) };
        list.push(value.parse::<SocketAddr>().map_err(|_| format!("invalid address `{value}`"))?);
    }
    if http.is_empty() && tls.is_empty() && udp.is_empty() {
        let any: SocketAddr = "[::]:0".parse().unwrap();
        http = vec![SocketAddr::new(any.ip(), 80)];
        tls = vec![SocketAddr::new(any.ip(), 443)];
        udp = vec![SocketAddr::new(any.ip(), 443)];
    }
    // SO_REUSEPORT would let an HTTP and a TLS listener share a port, each getting a random share of connections.
    for h in &http {
        if let Some(t) = tls
            .iter()
            .find(|t| t.port() == h.port() && (t.ip() == h.ip() || t.ip().is_unspecified() || h.ip().is_unspecified()))
        {
            return Err(format!("--http {h} and --tls {t} overlap: a TCP port accepts one protocol"));
        }
    }
    let tcp: Vec<(SocketAddr, Proto)> =
        http.iter().map(|a| (*a, Proto::Http)).chain(tls.iter().map(|a| (*a, Proto::Tls))).collect();

    let nofile = sys::raise_nofile_limit();
    let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let table = mapping::Table::parse(&text).map_err(|e| format!("{}: {e}", file.display()))?;
    log!("loaded {} mappings from {}", table.len(), file.display());
    mapping::install(table);
    sys::check_transparent()
        .map_err(|e| format!("cannot use IP_TRANSPARENT ({e}); run as root or with CAP_NET_ADMIN"))?;

    // Blocked before spawning so workers inherit the mask and only the control loop sees these signals.
    let signals = sys::signal_fd(&[libc::SIGHUP, libc::SIGINT, libc::SIGTERM, libc::SIGQUIT, libc::SIGUSR1])
        .map_err(|e| format!("signalfd: {e}"))?;

    let cpus = sys::allowed_cpus();
    // Each worker gets an equal share of the descriptor limit, minus a reserve for the main thread. Beyond its
    // share a worker refuses new connections instead of failing inside one.
    let reserve = (nofile / 4).min(1024);
    let fd_budget = (nofile - reserve) / cpus.len();
    let mut workers = Vec::new();
    let mut wakes = Vec::new();
    for (i, &cpu) in cpus.iter().enumerate() {
        let listen = |addr: &SocketAddr, udp: bool| {
            let socket = if udp { sys::udp_listener(addr) } else { sys::tcp_listener(addr, cpu) };
            socket.map_err(|e| format!("cannot listen on {} {addr}: {e}", if udp { "udp" } else { "tcp" }))
        };
        let tcp_fds = tcp.iter().map(|(a, p)| listen(a, false).map(|fd| (fd, *p))).collect::<Result<Vec<_>, _>>()?;
        let udp_fds = udp.iter().map(|a| listen(a, true)).collect::<Result<Vec<_>, _>>()?;
        let wake = sys::eventfd().map_err(|e| format!("eventfd: {e}"))?;
        wakes.push(wake.raw());
        let worker = Worker::new(tcp_fds, udp_fds, wake, fd_budget).map_err(|e| format!("worker setup: {e}"))?;
        let handle = thread::Builder::new()
            .name(format!("worker-{i}"))
            .spawn(move || {
                sys::pin_to_cpu(cpu);
                worker.run()
            })
            .map_err(|e| format!("spawn: {e}"))?;
        workers.push(handle);
    }
    let addrs: Vec<String> = http
        .iter()
        .map(|a| format!("http {a}"))
        .chain(tls.iter().map(|a| format!("tls {a}")))
        .chain(udp.iter().map(|a| format!("udp {a}")))
        .collect();
    log!("listening on {} with {} workers, {fd_budget} file descriptors each", addrs.join(", "), workers.len());

    control(file, text, signals.raw(), &wakes, workers);
    Ok(String::new())
}

/// Main thread after startup: reloads the mapping on change or SIGHUP, drains on SIGTERM/SIGINT/SIGQUIT.
fn control(file: &Path, mut loaded: String, signals: RawFd, wakes: &[RawFd], workers: Vec<JoinHandle<()>>) {
    let dir = file.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let name = file.file_name().unwrap_or_default();
    let watch =
        sys::inotify_watch(dir).inspect_err(|e| log!("cannot watch {}: {e}; reload with SIGHUP", dir.display())).ok();
    let watch_fd = watch.as_ref().map_or(-1, |w| w.raw());
    let mut dirty = false;
    let mut stopping = false;
    loop {
        // Changes usually arrive as a burst of events; reload once things have been quiet for 100 ms.
        let timeout = if dirty {
            100
        } else if stopping {
            200
        } else {
            -1
        };
        let [signal_ready, watch_ready] = sys::poll_readable([signals, watch_fd], timeout);
        if signal_ready {
            while let Some(signal) = sys::read_signal(signals) {
                if signal == libc::SIGUSR1 {
                    #[cfg(feature = "leak-check")]
                    log!("heap live blocks: {} bytes: {}", leak_check::live_blocks(), leak_check::live_bytes());
                } else if signal == libc::SIGHUP {
                    reload(file, &mut loaded, true);
                } else if stopping {
                    log!("second stop signal, exiting with connections still open");
                    exit(0);
                } else {
                    stopping = true;
                    SHUTDOWN.store(true, Ordering::Release);
                    for &w in wakes {
                        sys::eventfd_signal(w);
                    }
                    log!("stopped accepting; waiting for open connections to finish");
                }
            }
        }
        if watch_ready {
            dirty |= sys::inotify_touched(watch_fd, name);
        } else if dirty && !signal_ready {
            dirty = false;
            reload(file, &mut loaded, false);
        }
        if stopping && workers.iter().all(|w| w.is_finished()) {
            log!("all connections closed, exiting");
            return;
        }
    }
}

fn reload(file: &Path, loaded: &mut String, forced: bool) {
    let text = match std::fs::read_to_string(file) {
        Ok(text) => text,
        Err(e) => return log!("reload failed, keeping current mappings: {}: {e}", file.display()),
    };
    if text == *loaded && !forced {
        return;
    }
    match mapping::Table::parse(&text) {
        Ok(table) => {
            log!("reloaded {} mappings", table.len());
            mapping::install(table);
            *loaded = text;
        }
        Err(e) => log!("reload failed, keeping current mappings: {}: {e}", file.display()),
    }
}
