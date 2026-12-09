macro_rules! log {
    ($($arg:tt)*) => { eprintln!("hostroute: {}", format_args!($($arg)*)) };
}
pub(crate) use log;

mod certcheck;
mod cli;
mod config;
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
mod status;
mod sys;
mod tcp;
mod udp;
mod worker;

use std::collections::BTreeMap;
use std::io::{self, ErrorKind, Read, Write};
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::exit;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, Receiver};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use config::Config;
use mapping::Proto;
use status::Snapshot;
use worker::{Limits, SHUTDOWN, Worker};

const USAGE: &str = "\
usage:
  hostroute run    [-c CONFIG]
  hostroute add    [-c CONFIG | -f FILE] DOMAIN[,DOMAIN...] IP [HTTP_PORT TLS_PORT]
  hostroute remove [-c CONFIG | -f FILE] DOMAIN[,DOMAIN...] [IP [HTTP_PORT TLS_PORT]]
  hostroute ls     [-c CONFIG | -f FILE]
  hostroute check  [-c CONFIG | -f FILE]
  hostroute status [-c CONFIG]

CONFIG defaults to $HOSTROUTE_CONFIG, else /etc/hostroute/hostroute.conf (the systemd units read HOSTROUTE_CONFIG
from /etc/default/hostroute). FILE is the mapping file the running proxy reads (asked over its status socket), else
the `mappings` setting of CONFIG, else /etc/hostroute/mappings. It holds one backend per line:
  example.com,www.example.com   10.0.50.2
  api.example.com               10.0.50.3 8080 8443
Ports are the backend's plain HTTP and TLS ports, 80 and 443 when omitted; QUIC uses the TLS port.
A domain may be `*.example.com` (any subdomain) or `*` (everything else, and clients that send no name).
`add` and `remove` edit FILE atomically; the running proxy picks the change up by itself.
`check` connects to every backend's TLS port as a browser would and reports certificates that cover names mapped
to other backends (browsers would send those names' requests there). Exit status: 0 none found, 1 some found,
2 the check is incomplete (some names could not be checked, or it could not run).
`status` asks the running proxy for its state now and its counters since start: connections by protocol, why
connections were refused, and per backend its open connections, traffic, connect times and failures. Root only.

`run` takes its settings from CONFIG (default /etc/hostroute/hostroute.conf; all settings are optional, and
without the file it runs on defaults): the mappings path, the listeners (plain HTTP on tcp [::]:80, TLS on
tcp [::]:443, QUIC on udp [::]:443 by default; a TCP port accepts only its own protocol) and the limits. It
reloads the mappings and the limits whenever their file changes (or on SIGHUP); open connections are never
touched by a reload. SIGTERM stops accepting and exits once open connections finish.";

fn usage_error(msg: &str) -> ! {
    eprintln!("hostroute: {msg}\n\n{USAGE}");
    exit(2)
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut take = |flag: &str| {
        let i = args.iter().position(|a| a == flag)?;
        if i + 1 >= args.len() {
            usage_error(&format!("{flag} needs a file"));
        }
        let value = args.remove(i + 1);
        args.remove(i);
        Some(PathBuf::from(value))
    };
    let (mappings, config) = (take("-f"), take("-c"));
    // One config path for every command and both systemd units (they read it from /etc/default/hostroute).
    let config = config.or_else(|| match mappings {
        None => std::env::var_os("HOSTROUTE_CONFIG").filter(|v| !v.is_empty()).map(PathBuf::from),
        Some(_) => None,
    });
    let Some((command, rest)) = args.split_first() else { usage_error("missing command") };
    if matches!(command.as_str(), "run" | "status") && mappings.is_some() {
        usage_error(
            "`run` reads the mappings path from its config file (`mappings = FILE`); -f is for add, remove, ls",
        );
    }
    if mappings.is_some() && config.is_some() {
        usage_error("give -c CONFIG or -f FILE, not both");
    }
    // The mapping file the proxy uses, unless named: edits and checks must never go to another one.
    let file = |editing: bool| match &mappings {
        Some(file) => Ok(file.clone()),
        None => live_mapping_file(config.as_deref(), editing),
    };
    let result = match command.as_str() {
        "run" if rest.is_empty() => run(config),
        "status" if rest.is_empty() => status_command(config.as_deref()).map(|report| {
            // The terminal's width, or COLUMNS where output goes elsewhere (`watch` sets it); else every name.
            let columns = std::env::var("COLUMNS").ok().and_then(|c| c.parse().ok()).filter(|&c| c > 0);
            status::fit(&report, sys::terminal_width(1).or(columns))
        }),
        "add" if rest.len() >= 2 => file(true).and_then(|f| cli::add(&f, rest)),
        "remove" if !rest.is_empty() => file(true).and_then(|f| cli::remove(&f, rest)),
        "ls" if rest.is_empty() => file(false).and_then(|f| cli::list(&f)),
        "check" if rest.is_empty() => {
            let (summary, status) = match file(false) {
                Ok(f) => certcheck::run(&f),
                Err(e) => (e, certcheck::INCOMPLETE),
            };
            if status == certcheck::CLEAN {
                println!("{summary}");
            } else {
                eprintln!("hostroute: {summary}");
            }
            exit(status)
        }
        "-h" | "--help" | "help" => {
            println!("{USAGE}");
            return;
        }
        "run" => usage_error("`run` takes only -c CONFIG; listeners and limits are set in the config file"),
        "add" | "remove" | "ls" | "check" | "status" => usage_error(&format!("wrong arguments for `{command}`")),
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

/// The mapping file named by the settings file (`-c`, or the default one when it exists), else the default.
fn mappings_path(config_path: Option<&Path>) -> Result<PathBuf, String> {
    let path = config_path.map_or_else(|| PathBuf::from(config::DEFAULT_PATH), Path::to_path_buf);
    match read_config(&path) {
        Ok(Some((_, config))) => Ok(config.mappings),
        Ok(None) if config_path.is_some() => Err(format!("{}: no such file", path.display())),
        Ok(None) => Ok(PathBuf::from(config::DEFAULT_MAPPINGS)),
        Err(e) => Err(format!("{e} (fix it, or name the mapping file with -f FILE)")),
    }
}

/// The mapping file to work on: the one the running proxy reads, if it can be asked (over its status socket: root
/// only); otherwise the one the config names. A config naming another file than the running proxy reads (changed,
/// not yet restarted) makes edits refuse, rather than change a file that routes nothing; reads go to the live one.
fn live_mapping_file(config_path: Option<&Path>, editing: bool) -> Result<PathBuf, String> {
    let configured = mappings_path(config_path)?;
    let Some(live) = status_command(config_path).ok().as_deref().and_then(live_mappings_path) else {
        return Ok(configured);
    };
    if live == configured {
        Ok(configured)
    } else if editing {
        Err(format!(
            "the running proxy reads {}, but the config now names {} (which takes effect on restart): restart \
             hostroute first, or name the file with -f",
            live.display(),
            configured.display()
        ))
    } else {
        log!(
            "{}: the file the running proxy reads (the config names {}, on restart)",
            live.display(),
            configured.display()
        );
        Ok(live)
    }
}

/// The mapping file a status report names (`mappings: PATH, N names, loaded ...`).
fn live_mappings_path(report: &str) -> Option<PathBuf> {
    let line = report.lines().find_map(|l| l.strip_prefix("mappings: "))?;
    // The path itself may hold ", ": it ends before the ", N names" that follows it.
    let end = line.match_indices(", ").map(|(i, _)| i).find(|&i| {
        let after = &line[i + 2..];
        let digits = after.bytes().take_while(u8::is_ascii_digit).count();
        digits > 0 && after[digits..].starts_with(" names")
    })?;
    Some(PathBuf::from(&line[..end]))
}

/// `hostroute status`: asks the running proxy, over its status socket, for its report.
fn status_command(config_path: Option<&Path>) -> Result<String, String> {
    let path = config_path.map_or_else(|| PathBuf::from(config::DEFAULT_PATH), Path::to_path_buf);
    let socket = match read_config(&path)? {
        Some((_, c)) => c.status_socket,
        None if config_path.is_some() => return Err(format!("{}: no such file", path.display())),
        None => PathBuf::from(config::DEFAULT_STATUS_SOCKET),
    };
    let mut stream = UnixStream::connect(&socket).map_err(|e| match e.kind() {
        ErrorKind::NotFound | ErrorKind::ConnectionRefused => {
            format!("hostroute is not running (no status socket at {})", socket.display())
        }
        ErrorKind::PermissionDenied => format!("{}: permission denied (run as root)", socket.display()),
        _ => format!("{}: {e}", socket.display()),
    })?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let mut report = String::new();
    stream.read_to_string(&mut report).map_err(|e| format!("reading the status: {e}"))?;
    match report.strip_prefix("error: ") {
        Some(e) => Err(e.trim_end().to_string()),
        None => Ok(report),
    }
}

/// The socket `hostroute status` connects to: owner-only, replacing a stale one left by an earlier run, never a
/// live one (another instance's). Returns it with its identity (device, inode), so that only this socket is ever
/// removed on exit.
fn open_status_socket(path: &Path) -> io::Result<(UnixListener, (u64, u64))> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty() && !d.exists()) {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    }
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => match UnixStream::connect(path) {
            Ok(_) => return Err(io::Error::new(ErrorKind::AddrInUse, "another hostroute is listening on it")),
            Err(e) if e.kind() == ErrorKind::ConnectionRefused => std::fs::remove_file(path)?, // stale
            Err(e) => return Err(e),
        },
        Ok(_) => return Err(io::Error::new(ErrorKind::AlreadyExists, "exists and is not a socket")),
        Err(_) => {}
    }
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    let m = std::fs::symlink_metadata(path)?;
    Ok((listener, (m.dev(), m.ino())))
}

/// Reads and parses the settings file. `Ok(None)`: the file does not exist.
fn read_config(path: &Path) -> Result<Option<(String, Config)>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let dir = path.parent().unwrap_or(Path::new(""));
    let config = Config::parse(&text, dir).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(Some((text, config)))
}

/// `config_path`: given with -c, which must then exist; otherwise the default, which may be absent (defaults).
fn run(config_path: Option<PathBuf>) -> Result<String, String> {
    let explicit = config_path.is_some();
    let config_path = config_path.unwrap_or_else(|| PathBuf::from(config::DEFAULT_PATH));
    let (config_text, config) = match read_config(&config_path)? {
        Some(loaded) => {
            log!("settings from {}", config_path.display());
            loaded
        }
        None if explicit => return Err(format!("{}: no such file", config_path.display())),
        None => {
            log!("no {}: running on default settings", config_path.display());
            (String::new(), Config::parse("", Path::new("")).expect("defaults parse"))
        }
    };
    let tcp: Vec<(SocketAddr, Proto)> =
        config.http.iter().map(|a| (*a, Proto::Http)).chain(config.tls.iter().map(|a| (*a, Proto::Tls))).collect();

    let nofile = sys::raise_nofile_limit();
    let file = &config.mappings;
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
    let limits = config.limits(cpus.len());
    let (status_tx, status_rx) = mpsc::channel();
    let mut workers = Vec::new();
    let mut wakes = Vec::new();
    for (i, &cpu) in cpus.iter().enumerate() {
        let listen = |addr: &SocketAddr, udp: bool| {
            let socket = if udp { sys::udp_listener(addr) } else { sys::tcp_listener(addr, cpu) };
            socket.map_err(|e| format!("cannot listen on {} {addr}: {e}", if udp { "udp" } else { "tcp" }))
        };
        let tcp_fds = tcp.iter().map(|(a, p)| listen(a, false).map(|fd| (fd, *p))).collect::<Result<Vec<_>, _>>()?;
        let udp_fds = config.udp.iter().map(|a| listen(a, true)).collect::<Result<Vec<_>, _>>()?;
        // Owned here, not by the worker: see `Control::wakes`.
        let wake = sys::eventfd().map_err(|e| format!("eventfd: {e}"))?;
        let worker = Worker::new(tcp_fds, udp_fds, wake.raw(), fd_budget, limits, status_tx.clone())
            .map_err(|e| format!("worker setup: {e}"))?;
        let handle = thread::Builder::new()
            .name(format!("worker-{i}"))
            .spawn(move || {
                sys::pin_to_cpu(cpu);
                worker.run()
            })
            .map_err(|e| format!("spawn: {e}"))?;
        workers.push(handle);
        wakes.push(wake);
    }
    let addrs: Vec<String> = config
        .http
        .iter()
        .map(|a| format!("http {a}"))
        .chain(config.tls.iter().map(|a| format!("tls {a}")))
        .chain(config.udp.iter().map(|a| format!("udp {a}")))
        .collect();
    log!("listening on {} with {} workers, {fd_budget} file descriptors each", addrs.join(", "), workers.len());
    log!("limits: {}", config::describe(&limits, workers.len()));
    let (status, status_id) = match open_status_socket(&config.status_socket) {
        Ok((listener, id)) => (Some(listener), Some(id)),
        Err(e) => {
            log!("status socket {}: {e}; `hostroute status` will not work", config.status_socket.display());
            (None, None)
        }
    };

    let now = Instant::now();
    let mut state = Control {
        config_path,
        config_text,
        config,
        mappings_text: text,
        workers: workers.len(),
        wakes: &wakes,
        limits,
        started: now,
        mappings_loaded: now,
        reload_failures: 0,
        status,
        status_id,
        status_rx,
    };
    state.run(signals.raw(), workers);
    Ok(String::new())
}

/// Changes usually arrive as a burst of events: a reload waits until things have been quiet for this long.
const RELOAD_QUIET: Duration = Duration::from_millis(100);
/// How long a newly created file is given to be closed by its writer before it is read as it is.
const WRITE_GRACE: Duration = Duration::from_secs(2);

/// Decides when changes to the watched files are reloaded. A reload reads a whole file, so it waits for the
/// file to be whole: written and closed, or renamed into place. A file that was only created is still being
/// written, empty or cut off mid-line, and would parse as fewer mappings (or none: every tenant refused); the
/// event to wait for is its writer's close, whatever came before (as in `rm f; generator > f`). The wait is
/// bounded, since a close need not follow: a file can also appear complete, as a link.
struct Changes {
    /// A file changed: reload from then on.
    quiet_at: Option<Instant>,
    /// Per file: it was created and not closed yet. Not read before then, and read anyway after.
    open_until: Vec<Option<Instant>>,
}

impl Changes {
    fn new(files: usize) -> Self {
        Changes { quiet_at: None, open_until: vec![None; files] }
    }

    /// Takes in what the latest events say about each of `files`.
    fn note(&mut self, touched: &[Option<sys::Touch>], files: &[PathBuf], now: Instant) {
        // Nothing closes a link, and it shows what it links to.
        let is_link = |f: &PathBuf| std::fs::symlink_metadata(f).is_ok_and(|m| !m.is_file() || m.nlink() > 1);
        for (i, touch) in touched.iter().enumerate() {
            match touch {
                Some(sys::Touch::Created) if !is_link(&files[i]) => self.open_until[i] = Some(now + WRITE_GRACE),
                Some(_) => {
                    self.open_until[i] = None;
                    self.quiet_at = Some(now + RELOAD_QUIET);
                }
                None => {}
            }
        }
    }

    /// When the reload is due, if one is.
    fn due(&self) -> Option<Instant> {
        self.open_until.iter().copied().max().flatten().max(self.quiet_at)
    }

    /// Whether to reload now.
    fn take(&mut self, now: Instant) -> bool {
        let due = self.due().is_some_and(|at| now >= at);
        if due {
            *self = Changes::new(self.open_until.len());
        }
        due
    }
}

/// Main thread after startup: reloads the mappings and the settings on change or SIGHUP, drains on
/// SIGTERM/SIGINT/SIGQUIT.
struct Control<'a> {
    config_path: PathBuf,
    /// The settings file as last applied ("" when running on defaults without one).
    config_text: String,
    /// The settings the proxy started with (listeners and the mappings path keep these until a restart).
    config: Config,
    mappings_text: String,
    workers: usize,
    /// The workers' eventfds, open until the process exits: workers are woken by writing to these also after some
    /// have drained and gone, and a descriptor closed with its worker would hand its number to the next pipe or
    /// socket another worker opens.
    wakes: &'a [sys::Fd],
    /// The limits in effect (the latest settings reload).
    limits: Limits,
    started: Instant,
    mappings_loaded: Instant,
    /// Reloads of either file that failed and left the previous version in effect.
    reload_failures: u64,
    status: Option<UnixListener>,
    /// The status socket's (device, inode): what is removed on exit, if the path still names it.
    status_id: Option<(u64, u64)>,
    status_rx: Receiver<Snapshot>,
}

impl Control<'_> {
    fn run(&mut self, signals: RawFd, workers: Vec<JoinHandle<Vec<sys::Fd>>>) {
        let files = [self.config.mappings.clone(), self.config_path.clone()];
        let dir = |f: &PathBuf| f.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new(".")).to_owned();
        let mut dirs = vec![dir(&files[0]), dir(&files[1])];
        dirs.dedup();
        let dir_refs: Vec<&Path> = dirs.iter().map(PathBuf::as_path).collect();
        let watch = sys::inotify_watch(&dir_refs)
            .inspect_err(|e| log!("cannot watch {}: {e}; reload with SIGHUP", dirs[0].display()))
            .ok();
        let watch_fd = watch.as_ref().map_or(-1, |w| w.raw());
        let names: Vec<&std::ffi::OsStr> = files.iter().map(|f| f.file_name().unwrap_or_default()).collect();
        let mut changes = Changes::new(files.len());
        let mut stopping = false;
        loop {
            let now = Instant::now();
            let until_reload = changes.due().map(|at| at.saturating_duration_since(now).as_millis() as i32 + 1);
            let timeout = match until_reload {
                Some(ms) if stopping => ms.min(200),
                Some(ms) => ms,
                None if stopping => 200,
                None => -1,
            };
            let status_fd = self.status.as_ref().map_or(-1, |l| l.as_raw_fd());
            let [signal_ready, watch_ready, status_ready] = sys::poll_readable([signals, watch_fd, status_fd], timeout);
            if status_ready {
                self.answer_status(&workers, stopping);
            }
            if signal_ready {
                while let Some(signal) = sys::read_signal(signals) {
                    if signal == libc::SIGUSR1 {
                        #[cfg(feature = "leak-check")]
                        log!("heap live blocks: {} bytes: {}", leak_check::live_blocks(), leak_check::live_bytes());
                    } else if signal == libc::SIGHUP {
                        self.reload(true);
                    } else if stopping {
                        log!("second stop signal, exiting with connections still open");
                        self.remove_status_socket();
                        exit(0);
                    } else {
                        stopping = true;
                        SHUTDOWN.store(true, Ordering::Release);
                        for w in self.wakes {
                            sys::eventfd_signal(w.raw());
                        }
                        log!("stopped accepting; waiting for open connections to finish");
                    }
                }
            }
            if watch_ready {
                changes.note(&sys::inotify_touched(watch_fd, &names), &files, Instant::now());
            }
            // Only once it is due, whatever else woke the loop meanwhile.
            if changes.take(Instant::now()) {
                self.reload(false);
            }
            // A finished worker's result holds its UDP sockets (see `Worker::run`): they all close together, here.
            if stopping && workers.iter().all(|w| w.is_finished()) {
                log!("all connections closed, exiting");
                self.remove_status_socket();
                return;
            }
        }
    }

    /// Answers one waiting `hostroute status` request; the loop's next pass takes the next, after signals and file
    /// changes, so a queue of requests or a slow reader never holds up reloads or a stop for more than one answer.
    /// Only root and the proxy's own user get the report.
    fn answer_status(&mut self, workers: &[JoinHandle<Vec<sys::Fd>>], draining: bool) {
        {
            let Some(Ok((mut stream, _))) = self.status.as_ref().map(UnixListener::accept) else { return };
            let _ = stream.set_nonblocking(false);
            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
            let me = unsafe { libc::geteuid() };
            let allowed = sys::peer_uid(stream.as_raw_fd()).is_ok_and(|uid| uid == 0 || uid == me);
            let reply = if allowed {
                self.status_report(workers, draining)
            } else {
                "error: permission denied (run as root)\n".to_string()
            };
            let _ = stream.write_all(reply.as_bytes());
        }
    }

    /// Asks every worker for a snapshot (they answer on their next loop pass) and renders the merged report.
    fn status_report(&mut self, workers: &[JoinHandle<Vec<sys::Fd>>], draining: bool) -> String {
        let request = status::REQUEST.fetch_add(1, Ordering::AcqRel) + 1;
        for w in self.wakes {
            sys::eventfd_signal(w.raw());
        }
        let expected = workers.iter().filter(|w| !w.is_finished()).count();
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut snapshots = Vec::new();
        while snapshots.len() < expected {
            match self.status_rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(s) if s.request == request => snapshots.push(s),
                Ok(_) => {} // a late answer to an earlier request
                Err(_) => break,
            }
        }
        let mut names: BTreeMap<SocketAddr, Vec<String>> = BTreeMap::new();
        let mut table = mapping::Cached::new();
        for proto in [Proto::Http, Proto::Tls] {
            for (name, addr) in table.get().names(proto) {
                names.entry(addr).or_default().push(name);
            }
        }
        for list in names.values_mut() {
            list.sort();
            list.dedup();
        }
        let info = status::Info {
            version: env!("CARGO_PKG_VERSION"),
            uptime: self.started.elapsed(),
            workers: self.workers,
            missing: self.workers - snapshots.len(),
            draining,
            mappings_path: self.config.mappings.display().to_string(),
            mappings_age: self.mappings_loaded.elapsed(),
            reload_failures: self.reload_failures,
            limits: config::describe(&self.limits, self.workers),
            names,
        };
        let (stats, gauges) = status::merge(&snapshots);
        status::render(&info, &stats, &gauges)
    }

    /// Removes the status socket, unless its path now names another one (another instance's, bound since).
    fn remove_status_socket(&self) {
        let path = &self.config.status_socket;
        if let (Some(id), Ok(m)) = (self.status_id, std::fs::symlink_metadata(path))
            && (m.dev(), m.ino()) == id
        {
            let _ = std::fs::remove_file(path);
        }
    }

    /// Re-reads both files; each applies only if it changed (or `forced`, on SIGHUP) and parses.
    fn reload(&mut self, forced: bool) {
        self.reload_mappings(forced);
        self.reload_config(forced);
    }

    fn reload_mappings(&mut self, forced: bool) {
        let file = &self.config.mappings;
        let text = match std::fs::read_to_string(file) {
            Ok(text) => text,
            Err(e) => {
                self.reload_failures += 1;
                return log!("reload failed, keeping current mappings: {}: {e}", file.display());
            }
        };
        if text == self.mappings_text && !forced {
            return;
        }
        match mapping::Table::parse(&text) {
            Ok(table) => {
                log!("reloaded {} mappings", table.len());
                mapping::install(table);
                self.mappings_text = text;
                self.mappings_loaded = Instant::now();
            }
            Err(e) => {
                self.reload_failures += 1;
                log!("reload failed, keeping current mappings: {}: {e}", file.display());
            }
        }
    }

    fn reload_config(&mut self, forced: bool) {
        let path = &self.config_path;
        let (text, config) = match read_config(path) {
            Ok(Some(loaded)) => loaded,
            // Never had one: nothing to report. Had one: a missing file keeps the current settings, like mappings.
            Ok(None) if self.config_text.is_empty() => return,
            Ok(None) => {
                self.reload_failures += 1;
                return log!("settings reload failed, keeping current settings: {}: no such file", path.display());
            }
            Err(e) => {
                self.reload_failures += 1;
                return log!("settings reload failed, keeping current settings: {e}");
            }
        };
        if text == self.config_text && !forced {
            return;
        }
        if config.needs_restart(&self.config) {
            log!("changes to the mappings path or the listeners take effect on restart");
        }
        let limits = config.limits(self.workers);
        worker::install_limits(limits);
        self.limits = limits;
        log!("reloaded settings: {}", config::describe(&limits, self.workers));
        self.config_text = text;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_live_mapping_path_from_a_status_report() {
        let report = "hostroute 1.2.3, up 5m\nmappings: /etc/host route, v2/mappings, 12 names, loaded 3m ago (no failed reloads)\n";
        assert_eq!(live_mappings_path(report), Some(PathBuf::from("/etc/host route, v2/mappings")));
        assert_eq!(live_mappings_path("no such line\n"), None);
    }

    /// See `Changes`.
    #[test]
    fn a_file_still_being_written_is_not_reloaded() {
        let dir = std::env::temp_dir().join(format!("hostroute-test-{}-watch", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("mappings");
        let files = [file.clone()];
        let names = [file.file_name().unwrap()];
        let watch = sys::inotify_watch(&[dir.as_path()]).unwrap();
        let mut changes = Changes::new(1);
        let now = Instant::now();
        // Whether the events so far lead to a reload within `wait`.
        let mut reloads = |wait: Duration| {
            changes.note(&sys::inotify_touched(watch.raw(), &names), &files, now);
            changes.take(now + wait)
        };

        let mut f = std::fs::File::create(&file).unwrap();
        f.write_all(b"a.test 10.0.0.1\nb.test 10.0").unwrap();
        assert!(!reloads(RELOAD_QUIET), "created and half written: its writer has not closed it");
        f.write_all(b".0.2\n").unwrap();
        drop(f);
        assert!(reloads(RELOAD_QUIET), "written and closed");

        // Replaced by rename, as the CLI and careful tools do: complete the moment it appears.
        std::fs::write(dir.join("new"), "c.test 10.0.0.3\n").unwrap();
        assert!(!reloads(Duration::from_secs(3600)), "another file's events");
        std::fs::rename(dir.join("new"), &file).unwrap();
        assert!(reloads(RELOAD_QUIET), "renamed into place");

        // Removal is reported (the reload then logs it and keeps the current mappings).
        std::fs::remove_file(&file).unwrap();
        assert!(reloads(RELOAD_QUIET), "removed");

        // Removed and written anew (`rm f; generator > f`): the removal is no reason to read the half-written file.
        std::fs::write(&file, "a.test 10.0.0.1\n").unwrap();
        assert!(reloads(RELOAD_QUIET));
        std::fs::remove_file(&file).unwrap();
        let mut f = std::fs::File::create(&file).unwrap();
        f.write_all(b"a.test 10.0").unwrap();
        assert!(!reloads(RELOAD_QUIET), "removed and being written anew");
        drop(f);
        assert!(reloads(RELOAD_QUIET), "and closed");
        std::fs::remove_file(&file).unwrap();
        assert!(reloads(RELOAD_QUIET));

        // A link appears complete; no close follows its creation.
        std::fs::write(dir.join("other"), "d.test 10.0.0.4\n").unwrap();
        assert!(!reloads(Duration::from_secs(3600)));
        std::fs::hard_link(dir.join("other"), &file).unwrap();
        assert!(reloads(RELOAD_QUIET), "hard link");
        std::fs::remove_file(&file).unwrap();
        assert!(reloads(RELOAD_QUIET));
        std::os::unix::fs::symlink(dir.join("other"), &file).unwrap();
        assert!(reloads(RELOAD_QUIET), "symlink");
        std::fs::remove_file(&file).unwrap();
        assert!(reloads(RELOAD_QUIET));

        // A created file that nobody closes (its writer is slow, or it is a link whose other name is gone already)
        // is not waited for forever.
        std::fs::hard_link(dir.join("other"), &file).unwrap();
        std::fs::remove_file(dir.join("other")).unwrap();
        assert!(!reloads(RELOAD_QUIET), "created, and no telling whether it is still being written");
        assert!(reloads(WRITE_GRACE), "read as it is after a while");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_live_status_socket_is_never_taken_over() {
        let dir = std::env::temp_dir().join(format!("hostroute-test-{}-socket", std::process::id()));
        let path = dir.join("status.sock");
        let (live, _) = open_status_socket(&path).unwrap();
        let e = open_status_socket(&path).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::AddrInUse, "{e}");
        drop(live); // the file stays behind, as after a crash: stale, so it is replaced
        let (_, id) = open_status_socket(&path).unwrap();
        let m = std::fs::symlink_metadata(&path).unwrap();
        assert_eq!((m.dev(), m.ino()), id);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
