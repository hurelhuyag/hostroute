//! `add`, `remove` and `ls`: edit the mapping file in place, keeping comments and untouched lines as they are.
//! Writes go to a temp file that is renamed over the original, so the running proxy only ever reads complete files
//! (the rename is also what triggers its reload).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::mapping::{self, Entry, Table, Target};

/// One line of the file: its original text, and the mapping it holds if it holds one.
struct Line {
    text: String,
    entry: Option<Entry>,
    changed: bool,
}

impl Line {
    fn render(&self) -> String {
        match (&self.entry, self.changed) {
            (Some(e), true) => match self.text.find('#') {
                Some(i) => format!("{e}  {}", &self.text[i..]),
                None => e.to_string(),
            },
            _ => self.text.clone(),
        }
    }
}

/// `args` is `DOMAIN[,DOMAIN...] [IP [HTTP_PORT TLS_PORT]]`; domains may also be separate arguments.
fn split_args(args: &[String]) -> Result<(Vec<String>, Option<Target>), String> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let (names, target) = mapping::split_at_ip(&words);
    let names = mapping::parse_names(&names.join(","))?;
    let target = if target.is_empty() { None } else { Some(mapping::parse_target(&target)?) };
    Ok((names, target))
}

/// Maps the domains to the target. Domains mapped elsewhere move; new domains join the line that already
/// points at the same target, or a new line.
pub fn add(path: &Path, args: &[String]) -> Result<String, String> {
    let (names, target) = split_args(args)?;
    let target = target.ok_or("missing target IP address")?;
    edit(path, |lines| {
        let mut report = Vec::new();
        let mut moving = Vec::new();
        for name in &names {
            match find(lines, name) {
                Some((_, current)) if current == target => report.push(format!("unchanged: {name} {target}")),
                Some((i, current)) => {
                    take(lines, i, name);
                    report.push(format!("updated: {name} {current} -> {target}"));
                    moving.push(name.clone());
                }
                None => {
                    report.push(format!("added: {name} {target}"));
                    moving.push(name.clone());
                }
            }
        }
        if !moving.is_empty() {
            match lines.iter_mut().find(|l| l.entry.as_ref().is_some_and(|e| e.target == target)) {
                Some(line) => {
                    line.entry.as_mut().unwrap().names.extend(moving);
                    line.changed = true;
                }
                None => {
                    let entry = Entry { names: moving, target };
                    lines.push(Line { text: String::new(), entry: Some(entry), changed: true });
                }
            }
        }
        Ok(report.join("\n"))
    })
}

/// Unmaps the domains. With a target given, every domain must currently map to it, or nothing is removed.
pub fn remove(path: &Path, args: &[String]) -> Result<String, String> {
    let (names, expected) = split_args(args)?;
    edit(path, |lines| {
        let mut report = Vec::new();
        for name in &names {
            match find(lines, name) {
                None => return Err(format!("no mapping for {name}; nothing removed")),
                Some((_, current)) if expected.is_some_and(|e| e != current) => {
                    return Err(format!("{name} maps to {current}, not {}; nothing removed", expected.unwrap()));
                }
                Some((i, current)) => {
                    take(lines, i, name);
                    report.push(format!("removed: {name} {current}"));
                }
            }
        }
        Ok(report.join("\n"))
    })
}

pub fn list(path: &Path) -> Result<String, String> {
    let text = read(path)?;
    Table::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    let entries: Vec<Entry> = text.lines().filter_map(|l| mapping::parse_line(l).ok().flatten()).collect();
    let ip_width = entries.iter().map(|e| e.target.ip.to_string().len()).max().unwrap_or(0).max(2);
    let mut out = format!("{:ip_width$}  {:>5}  {:>5}  DOMAINS\n", "IP", "HTTP", "TLS");
    for e in entries {
        let ip = e.target.ip.to_string();
        out += &format!("{ip:ip_width$}  {:>5}  {:>5}  {}\n", e.target.http, e.target.tls, e.names.join(", "));
    }
    Ok(out)
}

fn find(lines: &[Line], name: &str) -> Option<(usize, Target)> {
    lines.iter().enumerate().find_map(|(i, l)| match &l.entry {
        Some(e) if e.names.iter().any(|n| n == name) => Some((i, e.target)),
        _ => None,
    })
}

/// Removes `name` from line `i`, dropping the line once no domain is left on it.
fn take(lines: &mut Vec<Line>, i: usize, name: &str) {
    let entry = lines[i].entry.as_mut().expect("found lines hold an entry");
    entry.names.retain(|n| n != name);
    if entry.names.is_empty() {
        lines.remove(i);
    } else {
        lines[i].changed = true;
    }
}

fn read(path: &Path) -> Result<String, String> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

fn edit(path: &Path, change: impl FnOnce(&mut Vec<Line>) -> Result<String, String>) -> Result<String, String> {
    let _lock = lock(path, LOCK_WAIT)?;
    let text = read(path)?;
    Table::parse(&text).map_err(|e| format!("{}: {e}; fix the file by hand first", path.display()))?;
    let mut lines: Vec<Line> = text
        .lines()
        .map(|l| Line { text: l.to_string(), entry: mapping::parse_line(l).ok().flatten(), changed: false })
        .collect();
    let report = change(&mut lines)?;
    let mut new: String = lines.iter().map(|l| l.render() + "\n").collect();
    if new.is_empty() {
        new.push('\n');
    }
    if new != text {
        Table::parse(&new)?;
        write_atomic(path, &new).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(report)
}

/// How long an edit waits for another one to finish before giving up.
const LOCK_WAIT: Duration = Duration::from_secs(10);

/// Serializes concurrent edits with a lock file beside the mapping file (`.mappings.lock`), created mode 0600 so
/// that only its owner (root, for the system file) can open it. Any file others can open would do as a lock for
/// them too: a local user could flock the world-readable directory or mapping file and block every edit. Never
/// follows a symlink, and gives up after `wait` instead of hanging.
fn lock(path: &Path, wait: Duration) -> Result<File, String> {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let lock_path = path.with_file_name(format!(".{name}.lock"));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock_path)
        .map_err(|e| format!("{}: {e}", lock_path.display()))?;
    let deadline = Instant::now() + wait;
    loop {
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(file);
        }
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::EWOULDBLOCK) {
            return Err(format!("{}: {e}", lock_path.display()));
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "{}: another edit has held the lock for {}s; try again (`fuser {0}` shows who holds it)",
                lock_path.display(),
                wait.as_secs()
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(suffix);
    path.with_file_name(name)
}

/// Writes through a freshly created temp file: unique name, created exclusively, never following a symlink, so
/// nothing planted in the directory can redirect the write. Renamed over the original once complete.
fn write_atomic(path: &Path, text: &str) -> io::Result<()> {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let tmp = sibling(path, &format!(".{}.{nanos}.tmp", std::process::id()));
    let mut file =
        OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&tmp)?;
    let result = (|| {
        keep_access(&file, path)?;
        let mode = fs::metadata(path).map_or(0o644, |m| m.permissions().mode() & 0o7777);
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result?;
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// Gives the new file the original's owner, group and access ACL, so a daemon that reads it through its group or an
/// ACL keeps reading it after an edit (copying only the permission bits would not).
fn keep_access(file: &File, original: &Path) -> io::Result<()> {
    let Ok(m) = fs::metadata(original) else { return Ok(()) };
    if unsafe { libc::fchown(file.as_raw_fd(), m.uid(), m.gid()) } != 0 {
        let e = io::Error::last_os_error();
        return Err(io::Error::new(e.kind(), format!("cannot keep the file's owner and group ({e}); edit it as root")));
    }
    let name = c"system.posix_acl_access";
    let mut path = original.as_os_str().as_bytes().to_vec();
    path.push(0);
    let mut acl = vec![0u8; 64 * 1024];
    let n = unsafe { libc::getxattr(path.as_ptr().cast(), name.as_ptr(), acl.as_mut_ptr().cast(), acl.len()) };
    if n < 0 {
        let e = io::Error::last_os_error();
        // No ACL, or a filesystem without them: nothing to keep.
        return match e.raw_os_error() {
            Some(libc::ENODATA | libc::EOPNOTSUPP) => Ok(()),
            _ => Err(e),
        };
    }
    if unsafe { libc::fsetxattr(file.as_raw_fd(), name.as_ptr(), acl.as_ptr().cast(), n as usize, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edits_keep_owner_and_group() {
        let path = temp_file("owner", "example.com 10.0.0.1\n");
        // As root, give the file another owner and group, as a deployment with a dedicated group would.
        let (uid, gid) =
            if unsafe { libc::geteuid() } == 0 { (4242, 4343) } else { unsafe { (libc::geteuid(), libc::getegid()) } };
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::chown(c.as_ptr(), uid, gid) }, 0);
        add(&path, &args("b.example.com 10.0.0.2")).unwrap();
        let m = fs::metadata(&path).unwrap();
        assert!(fs::read_to_string(&path).unwrap().contains("b.example.com"));
        assert_eq!((m.uid(), m.gid()), (uid, gid), "owner and group kept across the edit");
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    fn temp_file(test: &str, content: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("hostroute-test-{}-{test}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("mappings");
        fs::write(&path, content).unwrap();
        path
    }

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn edits_never_follow_planted_symlinks() {
        let path = temp_file("symlinks", "example.com 10.0.0.1\n");
        let dir = path.parent().unwrap().to_path_buf();
        let victim = dir.join("victim");
        fs::write(&victim, "precious\n").unwrap();
        // The name the old implementation always used, and a few plausible guesses.
        for name in ["mappings.tmp", ".mappings.tmp", "mappings.lock"] {
            std::os::unix::fs::symlink(&victim, dir.join(name)).unwrap();
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        add(&path, &args("b.example.com 10.0.0.2")).unwrap();
        assert_eq!(fs::read_to_string(&victim).unwrap(), "precious\n");
        assert!(fs::read_to_string(&path).unwrap().contains("b.example.com"));
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o7777, 0o640, "mode kept");
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter(|n| n.ends_with(".tmp") && n != "mappings.tmp" && n != ".mappings.tmp")
            .collect();
        assert!(leftovers.is_empty(), "temp files left behind: {leftovers:?}");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn lock_is_private_and_never_hangs() {
        let path = temp_file("lock", "example.com 10.0.0.1\n");
        let held = lock(&path, LOCK_WAIT).unwrap();
        let lock_file = path.with_file_name(".mappings.lock");
        assert_eq!(fs::metadata(&lock_file).unwrap().permissions().mode() & 0o777, 0o600);
        let start = std::time::Instant::now();
        let err = lock(&path, Duration::from_millis(200)).unwrap_err();
        assert!(err.contains("held the lock") && start.elapsed() < Duration::from_secs(2), "{err}");
        drop(held);
        add(&path, &args("b.example.com 10.0.0.2")).unwrap();
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn add_update_remove() {
        let path = temp_file("edits", "# managed\nold.example.com 10.0.0.1  # keep me\n");
        let content = || fs::read_to_string(&path).unwrap();

        assert_eq!(
            add(&path, &args("example.com,WWW.example.com. 10.0.59.2")).unwrap(),
            "added: example.com 10.0.59.2\nadded: www.example.com 10.0.59.2"
        );
        assert_eq!(add(&path, &args("www2.example.com 10.0.59.2")).unwrap(), "added: www2.example.com 10.0.59.2");
        assert_eq!(
            content(),
            "# managed\nold.example.com 10.0.0.1  # keep me\nexample.com,www.example.com,www2.example.com 10.0.59.2\n"
        );
        assert!(add(&path, &args("www.example.com 10.0.59.2")).unwrap().starts_with("unchanged"));

        assert_eq!(
            add(&path, &args("www.example.com old.example.com 10.0.0.1")).unwrap(),
            "updated: www.example.com 10.0.59.2 -> 10.0.0.1\nunchanged: old.example.com 10.0.0.1"
        );
        assert_eq!(
            content(),
            "# managed\nold.example.com,www.example.com 10.0.0.1  # keep me\nexample.com,www2.example.com 10.0.59.2\n"
        );

        assert!(remove(&path, &args("example.com 10.0.0.1")).unwrap_err().contains("nothing removed"));
        assert!(remove(&path, &args("example.com,nope.example.com")).unwrap_err().contains("no mapping"));
        assert_eq!(
            remove(&path, &args("example.com, www2.example.com 10.0.59.2")).unwrap(),
            "removed: example.com 10.0.59.2\nremoved: www2.example.com 10.0.59.2"
        );
        assert_eq!(content(), "# managed\nold.example.com,www.example.com 10.0.0.1  # keep me\n");

        assert!(add(&path, &args("bad..name 10.0.0.1")).is_err());
        assert!(add(&path, &args("x.example.com 10.0.0.1 80")).is_err());
        assert!(add(&path, &args("x.example.com")).is_err());
        let listing = list(&path).unwrap();
        assert!(listing.contains("10.0.0.1     80    443  old.example.com, www.example.com"), "{listing}");
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
}
