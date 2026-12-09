//! Thin wrappers over the Linux syscalls the proxy uses.

use std::ffi::OsStr;
use std::io;
use std::mem::{size_of, size_of_val, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::RawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr::null_mut;

use libc::{c_int, c_void, socklen_t};

pub const EV_R: u32 = (libc::EPOLLIN | libc::EPOLLET) as u32;
pub const EV_RW: u32 = (libc::EPOLLIN | libc::EPOLLOUT | libc::EPOLLRDHUP | libc::EPOLLET) as u32;

pub fn cvt(r: c_int) -> io::Result<c_int> {
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) }
}

fn cvt_len(r: isize) -> io::Result<usize> {
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r as usize) }
}

pub fn would_block(e: &io::Error) -> bool {
    e.raw_os_error() == Some(libc::EAGAIN)
}

/// Owned file descriptor, closed on drop.
pub struct Fd(RawFd);

impl Fd {
    pub fn raw(&self) -> RawFd {
        self.0
    }
}

impl Drop for Fd {
    fn drop(&mut self) {
        unsafe { libc::close(self.0) };
    }
}

pub fn set_opt<T>(fd: RawFd, level: c_int, name: c_int, value: T) -> io::Result<()> {
    let ptr = &value as *const T as *const c_void;
    cvt(unsafe { libc::setsockopt(fd, level, name, ptr, size_of::<T>() as socklen_t) }).map(drop)
}

pub fn get_int(fd: RawFd, level: c_int, name: c_int) -> io::Result<c_int> {
    let mut value: c_int = 0;
    let mut len = size_of::<c_int>() as socklen_t;
    cvt(unsafe { libc::getsockopt(fd, level, name, &mut value as *mut c_int as *mut c_void, &mut len) })?;
    Ok(value)
}

/// Maps `::ffff:a.b.c.d` (what a dual-stack socket reports for IPv4 peers) back to plain IPv4.
pub fn unmap(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(a) => match a.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), a.port()),
            None => addr,
        },
        v4 => v4,
    }
}

fn sockaddr(addr: &SocketAddr) -> (libc::sockaddr_storage, socklen_t) {
    let mut ss: libc::sockaddr_storage = unsafe { zeroed() };
    let len = match addr {
        SocketAddr::V4(a) => {
            let sin = unsafe { &mut *(&mut ss as *mut _ as *mut libc::sockaddr_in) };
            sin.sin_family = libc::AF_INET as _;
            sin.sin_port = a.port().to_be();
            sin.sin_addr.s_addr = u32::from_ne_bytes(a.ip().octets());
            size_of::<libc::sockaddr_in>()
        }
        SocketAddr::V6(a) => {
            let sin6 = unsafe { &mut *(&mut ss as *mut _ as *mut libc::sockaddr_in6) };
            sin6.sin6_family = libc::AF_INET6 as _;
            sin6.sin6_port = a.port().to_be();
            sin6.sin6_addr.s6_addr = a.ip().octets();
            sin6.sin6_flowinfo = a.flowinfo();
            sin6.sin6_scope_id = a.scope_id();
            size_of::<libc::sockaddr_in6>()
        }
    };
    (ss, len as socklen_t)
}

fn from_sockaddr(ss: &libc::sockaddr_storage) -> Option<SocketAddr> {
    match ss.ss_family as c_int {
        libc::AF_INET => {
            let sin = unsafe { &*(ss as *const _ as *const libc::sockaddr_in) };
            let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
            Some(SocketAddr::V4(SocketAddrV4::new(ip, u16::from_be(sin.sin_port))))
        }
        libc::AF_INET6 => {
            let sin6 = unsafe { &*(ss as *const _ as *const libc::sockaddr_in6) };
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be(sin6.sin6_port);
            Some(SocketAddr::V6(SocketAddrV6::new(ip, port, sin6.sin6_flowinfo, sin6.sin6_scope_id)))
        }
        _ => None,
    }
}

pub fn socket(addr: &SocketAddr, ty: c_int) -> io::Result<Fd> {
    let family = if addr.is_ipv4() { libc::AF_INET } else { libc::AF_INET6 };
    let fd = cvt(unsafe { libc::socket(family, ty | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0) })?;
    Ok(Fd(fd))
}

pub fn bind(fd: RawFd, addr: &SocketAddr) -> io::Result<()> {
    let (ss, len) = sockaddr(addr);
    cvt(unsafe { libc::bind(fd, &ss as *const _ as *const libc::sockaddr, len) }).map(drop)
}

/// Non-blocking connect; `EINPROGRESS` counts as success.
pub fn connect(fd: RawFd, addr: &SocketAddr) -> io::Result<()> {
    let (ss, len) = sockaddr(addr);
    match cvt(unsafe { libc::connect(fd, &ss as *const _ as *const libc::sockaddr, len) }) {
        Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => Ok(()),
        r => r.map(drop),
    }
}

fn set_transparent(fd: RawFd, v4: bool) -> io::Result<()> {
    if v4 {
        set_opt(fd, libc::SOL_IP, libc::IP_TRANSPARENT, 1 as c_int)
    } else {
        set_opt(fd, libc::SOL_IPV6, libc::IPV6_TRANSPARENT, 1 as c_int)
    }
}

/// Fails when the process lacks CAP_NET_ADMIN, which transparent mode cannot work without.
pub fn check_transparent() -> io::Result<()> {
    let probe = SocketAddr::from(([0, 0, 0, 0], 0));
    let fd = socket(&probe, libc::SOCK_STREAM)?;
    set_transparent(fd.raw(), true)
}

fn dual_stack(fd: RawFd, addr: &SocketAddr) -> io::Result<()> {
    match addr {
        SocketAddr::V6(a) if a.ip().is_unspecified() => set_opt(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 0 as c_int),
        _ => Ok(()),
    }
}

pub fn tcp_listener(addr: &SocketAddr, cpu: usize) -> io::Result<Fd> {
    let fd = socket(addr, libc::SOCK_STREAM)?;
    let raw = fd.raw();
    set_opt(raw, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1 as c_int)?;
    set_opt(raw, libc::SOL_SOCKET, libc::SO_REUSEPORT, 1 as c_int)?;
    dual_stack(raw, addr)?;
    // Kernel 6.2+: reuseport prefers the listener whose incoming CPU matches the CPU that took the SYN.
    let _ = set_opt(raw, libc::SOL_SOCKET, libc::SO_INCOMING_CPU, cpu as c_int);
    bind(raw, addr)?;
    // Only wake us once the client has sent its first bytes (ClientHello / request line).
    let _ = set_opt(raw, libc::IPPROTO_TCP, libc::TCP_DEFER_ACCEPT, 10 as c_int);
    let _ = set_opt(raw, libc::IPPROTO_TCP, libc::TCP_FASTOPEN, 4096 as c_int);
    // For the connections accepted here: the kernel copies these options to each, which saves setting them
    // (five system calls) on every one.
    tune_tcp(raw);
    cvt(unsafe { libc::listen(raw, 65535) })?;
    Ok(fd)
}

pub fn udp_listener(addr: &SocketAddr) -> io::Result<Fd> {
    let fd = socket(addr, libc::SOCK_DGRAM)?;
    let raw = fd.raw();
    set_opt(raw, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1 as c_int)?;
    set_opt(raw, libc::SOL_SOCKET, libc::SO_REUSEPORT, 1 as c_int)?;
    dual_stack(raw, addr)?;
    bind(raw, addr)?;
    if addr.is_ipv4() {
        set_opt(raw, libc::IPPROTO_IP, libc::IP_PKTINFO, 1 as c_int)?;
    } else {
        set_opt(raw, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1 as c_int)?;
    }
    udp_tune(raw, 4 << 20);
    Ok(fd)
}

fn udp_tune(fd: RawFd, rcvbuf: c_int) {
    let _ = set_opt(fd, libc::SOL_UDP, libc::UDP_GRO, 1 as c_int);
    let _ = set_opt(fd, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, rcvbuf);
}

/// Per-flow backend socket, sourced from the client's own ip:port when address families allow it.
/// The flag says whether it is (false: the backend will see the proxy's address).
pub fn udp_flow_backend(client: SocketAddr, target: SocketAddr) -> io::Result<(Fd, bool)> {
    let fd = socket(&target, libc::SOCK_DGRAM)?;
    let transparent = client.is_ipv4() == target.is_ipv4();
    if transparent {
        set_opt(fd.raw(), libc::SOL_SOCKET, libc::SO_REUSEADDR, 1 as c_int)?;
        set_transparent(fd.raw(), target.is_ipv4())?;
        bind(fd.raw(), &client)?;
    }
    connect(fd.raw(), &target)?;
    udp_tune(fd.raw(), 1 << 20);
    Ok((fd, transparent))
}

/// Gives the peer of `fd` this long to take what is sent to it: if it acknowledges nothing of it for `timeout`
/// (it is gone, or it keeps its receive window shut), the kernel fails the connection (TCP_USER_TIMEOUT).
pub fn tcp_user_timeout(fd: RawFd, timeout: std::time::Duration) {
    let _ = set_opt(fd, libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT, timeout.as_millis() as libc::c_uint);
}

/// No Nagle delay, and keepalive: a peer that vanished is noticed after 300 s of silence and four probes 30 s apart.
/// Set on backend sockets and on listeners (accepted sockets inherit it).
pub fn tune_tcp(fd: RawFd) {
    let _ = set_opt(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY, 1 as c_int);
    let _ = set_opt(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1 as c_int);
    let _ = set_opt(fd, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, 300 as c_int);
    let _ = set_opt(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, 30 as c_int);
    let _ = set_opt(fd, libc::IPPROTO_TCP, libc::TCP_KEEPCNT, 4 as c_int);
}

/// Opens a TCP connection to `target` whose source address is the client's IP (IP_TRANSPARENT),
/// with the kernel picking the source port at connect time. The flag says whether the source is the client's IP
/// (false when the address families differ: the backend will see the proxy's address).
pub fn connect_from(client: SocketAddr, target: SocketAddr) -> io::Result<(Fd, bool)> {
    let fd = socket(&target, libc::SOCK_STREAM)?;
    let raw = fd.raw();
    let transparent = client.is_ipv4() == target.is_ipv4();
    if transparent {
        set_transparent(raw, target.is_ipv4())?;
        set_opt(raw, libc::SOL_IP, libc::IP_BIND_ADDRESS_NO_PORT, 1 as c_int)?;
        bind(raw, &SocketAddr::new(client.ip(), 0))?;
    }
    tune_tcp(raw);
    connect(raw, &target)?;
    Ok((fd, transparent))
}

pub fn local_port(fd: RawFd) -> io::Result<u16> {
    let mut ss: libc::sockaddr_storage = unsafe { zeroed() };
    let mut len = size_of::<libc::sockaddr_storage>() as socklen_t;
    cvt(unsafe { libc::getsockname(fd, &mut ss as *mut _ as *mut libc::sockaddr, &mut len) })?;
    from_sockaddr(&ss).map(|a| a.port()).ok_or_else(|| io::Error::from_raw_os_error(libc::EAFNOSUPPORT))
}

/// The width of the terminal `fd` is, in columns; None if it is not one.
pub fn terminal_width(fd: RawFd) -> Option<usize> {
    let mut size: libc::winsize = unsafe { zeroed() };
    let ok = unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut size) } == 0;
    (ok && size.ws_col > 0).then_some(size.ws_col as usize)
}

/// The user id of the process at the other end of a Unix socket (SO_PEERCRED).
pub fn peer_uid(fd: RawFd) -> io::Result<u32> {
    let mut cred: libc::ucred = unsafe { zeroed() };
    let mut len = size_of::<libc::ucred>() as socklen_t;
    let ptr = &mut cred as *mut libc::ucred as *mut c_void;
    cvt(unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_PEERCRED, ptr, &mut len) })?;
    Ok(cred.uid)
}

pub fn accept(fd: RawFd) -> io::Result<Option<(Fd, SocketAddr)>> {
    let mut ss: libc::sockaddr_storage = unsafe { zeroed() };
    let mut len = size_of::<libc::sockaddr_storage>() as socklen_t;
    let flags = libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
    let r = unsafe { libc::accept4(fd, &mut ss as *mut _ as *mut libc::sockaddr, &mut len, flags) };
    if r < 0 {
        let e = io::Error::last_os_error();
        return if would_block(&e) { Ok(None) } else { Err(e) };
    }
    let conn = Fd(r);
    match from_sockaddr(&ss) {
        Some(peer) => Ok(Some((conn, peer))),
        None => Err(io::Error::from_raw_os_error(libc::EPROTO)),
    }
}

/// Makes the next close() send RST instead of FIN.
pub fn linger0(fd: RawFd) {
    let _ = set_opt(fd, libc::SOL_SOCKET, libc::SO_LINGER, libc::linger { l_onoff: 1, l_linger: 0 });
}

pub fn shutdown_write(fd: RawFd) {
    unsafe { libc::shutdown(fd, libc::SHUT_WR) };
}

pub fn read(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    cvt_len(unsafe { libc::read(fd, buf.as_mut_ptr() as *mut c_void, buf.len()) })
}

#[cfg(test)]
pub fn write(fd: RawFd, buf: &[u8]) -> io::Result<usize> {
    cvt_len(unsafe { libc::write(fd, buf.as_ptr() as *const c_void, buf.len()) })
}

pub fn send(fd: RawFd, buf: &[u8]) -> io::Result<usize> {
    cvt_len(unsafe { libc::send(fd, buf.as_ptr() as *const c_void, buf.len(), libc::MSG_NOSIGNAL) })
}

pub fn splice(from: RawFd, to: RawFd, len: usize) -> io::Result<usize> {
    let flags = libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK;
    cvt_len(unsafe { libc::splice(from, null_mut(), to, null_mut(), len, flags) })
}

/// Returns (read end, write end).
pub fn pipe() -> io::Result<(Fd, Fd)> {
    let mut fds = [0 as c_int; 2];
    cvt(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) })?;
    Ok((Fd(fds[0]), Fd(fds[1])))
}

pub struct Dgram {
    pub len: usize,
    /// GRO segment size: the buffer holds `len / seg` (rounded up) datagrams of this size.
    pub seg: usize,
    pub src: SocketAddr,
    pub dst: Option<IpAddr>,
}

pub fn recv_dgram(fd: RawFd, buf: &mut [u8]) -> io::Result<Option<Dgram>> {
    let mut name: libc::sockaddr_storage = unsafe { zeroed() };
    let mut ctrl = [0u64; 16];
    let mut iov = libc::iovec { iov_base: buf.as_mut_ptr() as *mut c_void, iov_len: buf.len() };
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_name = &mut name as *mut _ as *mut c_void;
    msg.msg_namelen = size_of::<libc::sockaddr_storage>() as socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl.as_mut_ptr() as *mut c_void;
    msg.msg_controllen = size_of_val(&ctrl) as _;
    let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
    if n < 0 {
        let e = io::Error::last_os_error();
        return if would_block(&e) { Ok(None) } else { Err(e) };
    }
    let src = from_sockaddr(&name).ok_or_else(|| io::Error::from_raw_os_error(libc::EPROTO))?;
    if msg.msg_flags & libc::MSG_TRUNC != 0 {
        return Err(io::Error::from_raw_os_error(libc::EMSGSIZE));
    }
    let mut seg = 0;
    let mut dst = None;
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(&msg);
        while !c.is_null() {
            let data = libc::CMSG_DATA(c);
            match ((*c).cmsg_level, (*c).cmsg_type) {
                (libc::SOL_UDP, libc::UDP_GRO) => seg = (data as *const c_int).read_unaligned() as usize,
                (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
                    let info = (data as *const libc::in6_pktinfo).read_unaligned();
                    dst = Some(IpAddr::V6(Ipv6Addr::from(info.ipi6_addr.s6_addr)));
                }
                (libc::IPPROTO_IP, libc::IP_PKTINFO) => {
                    let info = (data as *const libc::in_pktinfo).read_unaligned();
                    dst = Some(IpAddr::V4(Ipv4Addr::from(info.ipi_addr.s_addr.to_ne_bytes())));
                }
                _ => {}
            }
            c = libc::CMSG_NXTHDR(&msg, c);
        }
    }
    let len = n as usize;
    Ok(Some(Dgram { len, seg: if seg == 0 { len } else { seg }, src, dst }))
}

/// Sends `data` as datagrams of `seg` bytes each, in one syscall via UDP GSO when it holds more than one.
/// `to` is (destination, source address) for an unconnected socket: the source is set per datagram with
/// IP_PKTINFO / IPV6_PKTINFO so replies leave from the address the client sent to. Both are given in the socket's
/// own family (v4-mapped on a dual-stack socket).
pub fn send_segments(fd: RawFd, data: &[u8], seg: usize, to: Option<(SocketAddr, IpAddr)>) -> io::Result<()> {
    match sendmsg(fd, data, seg, to) {
        Err(e) if matches!(e.raw_os_error(), Some(libc::EIO | libc::EINVAL | libc::EOPNOTSUPP)) && seg < data.len() => {
            // GSO unavailable on this path: one datagram per call.
            data.chunks(seg).try_for_each(|chunk| sendmsg(fd, chunk, chunk.len(), to))
        }
        r => r,
    }
}

fn sendmsg(fd: RawFd, data: &[u8], seg: usize, to: Option<(SocketAddr, IpAddr)>) -> io::Result<()> {
    let mut ctrl = [0u64; 8];
    let mut iov = libc::iovec { iov_base: data.as_ptr() as *mut c_void, iov_len: data.len() };
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl.as_mut_ptr() as *mut c_void;
    let (mut name, name_len) = match &to {
        Some((dst, _)) => sockaddr(dst),
        None => (unsafe { zeroed() }, 0),
    };
    if to.is_some() {
        msg.msg_name = &mut name as *mut _ as *mut c_void;
        msg.msg_namelen = name_len;
    }
    let mut len = 0usize;
    unsafe {
        // CMSG_NXTHDR needs msg_controllen to already cover the next header, so grow it before each one.
        let mut add = |level: c_int, ty: c_int, payload: &[u8]| {
            let space = libc::CMSG_SPACE(payload.len() as u32) as usize;
            msg.msg_controllen = (len + space) as _;
            let c = (ctrl.as_mut_ptr() as *mut u8).add(len) as *mut libc::cmsghdr;
            (*c).cmsg_level = level;
            (*c).cmsg_type = ty;
            (*c).cmsg_len = libc::CMSG_LEN(payload.len() as u32) as _;
            std::ptr::copy_nonoverlapping(payload.as_ptr(), libc::CMSG_DATA(c), payload.len());
            len += space;
        };
        if seg < data.len() {
            add(libc::SOL_UDP, libc::UDP_SEGMENT, &(seg as u16).to_ne_bytes());
        }
        match to {
            Some((_, IpAddr::V4(src))) => {
                let mut info: libc::in_pktinfo = zeroed();
                info.ipi_spec_dst.s_addr = u32::from_ne_bytes(src.octets());
                let bytes = std::slice::from_raw_parts(&info as *const _ as *const u8, size_of::<libc::in_pktinfo>());
                add(libc::IPPROTO_IP, libc::IP_PKTINFO, bytes);
            }
            Some((_, IpAddr::V6(src))) => {
                let mut info: libc::in6_pktinfo = zeroed();
                info.ipi6_addr.s6_addr = src.octets();
                let bytes = std::slice::from_raw_parts(&info as *const _ as *const u8, size_of::<libc::in6_pktinfo>());
                add(libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, bytes);
            }
            None => {}
        }
    }
    if len == 0 {
        msg.msg_control = null_mut();
        msg.msg_controllen = 0;
    }
    cvt_len(unsafe { libc::sendmsg(fd, &msg, libc::MSG_NOSIGNAL) }).map(drop)
}

pub struct Epoll(Fd);

impl Epoll {
    pub fn new() -> io::Result<Epoll> {
        Ok(Epoll(Fd(cvt(unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) })?)))
    }

    pub fn add(&self, fd: RawFd, events: u32, token: u64) -> io::Result<()> {
        let mut ev = libc::epoll_event { events, u64: token };
        cvt(unsafe { libc::epoll_ctl(self.0.0, libc::EPOLL_CTL_ADD, fd, &mut ev) }).map(drop)
    }

    pub fn wait(&self, events: &mut [libc::epoll_event], timeout_ms: c_int) -> usize {
        let n = unsafe { libc::epoll_wait(self.0.0, events.as_mut_ptr(), events.len() as c_int, timeout_ms) };
        n.max(0) as usize
    }
}

pub fn eventfd() -> io::Result<Fd> {
    Ok(Fd(cvt(unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) })?))
}

pub fn eventfd_signal(fd: RawFd) {
    let one = 1u64;
    unsafe { libc::write(fd, &one as *const u64 as *const c_void, 8) };
}

pub fn eventfd_clear(fd: RawFd) {
    let mut v = 0u64;
    unsafe { libc::read(fd, &mut v as *mut u64 as *mut c_void, 8) };
}

/// Blocks `signals` in this thread (and threads spawned after) and returns a signalfd for them.
pub fn signal_fd(signals: &[c_int]) -> io::Result<Fd> {
    unsafe {
        let mut set: libc::sigset_t = zeroed();
        libc::sigemptyset(&mut set);
        for s in signals {
            libc::sigaddset(&mut set, *s);
        }
        if libc::pthread_sigmask(libc::SIG_BLOCK, &set, null_mut()) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Fd(cvt(libc::signalfd(-1, &set, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC))?))
    }
}

pub fn read_signal(fd: RawFd) -> Option<c_int> {
    let mut info: libc::signalfd_siginfo = unsafe { zeroed() };
    let size = size_of::<libc::signalfd_siginfo>();
    let n = unsafe { libc::read(fd, &mut info as *mut _ as *mut c_void, size) };
    (n as usize == size).then_some(info.ssi_signo as c_int)
}

/// Watches the directories `dirs` (the files' own directories: files are replaced by rename, which a watch on the
/// file itself would not follow).
pub fn inotify_watch(dirs: &[&Path]) -> io::Result<Fd> {
    let fd = Fd(cvt(unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) })?);
    // Deletion and renaming away are watched too, only so they get logged: the current settings stay in effect
    // until the file is back (a missing file is an admin's mistake, not a request to drop every route).
    let mask = COMPLETE | libc::IN_CREATE;
    for dir in dirs {
        let mut path = dir.as_os_str().as_bytes().to_vec();
        path.push(0);
        cvt(unsafe { libc::inotify_add_watch(fd.raw(), path.as_ptr() as *const libc::c_char, mask) })?;
    }
    Ok(fd)
}

/// Events after which a file's content is whole, or gone.
const COMPLETE: u32 = libc::IN_CLOSE_WRITE | libc::IN_MOVED_TO | libc::IN_DELETE | libc::IN_MOVED_FROM;

/// What an inotify event says of a watched file.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Touch {
    /// Written and closed, renamed into place, renamed away or deleted: its content is whole, or gone.
    Settled,
    /// Created: by a writer that has yet to close it (that close is reported as `Settled`), or as a link.
    Created,
}

/// Drains pending inotify events; for each of `names`, what the last event about it says.
pub fn inotify_touched(fd: RawFd, names: &[&OsStr]) -> Vec<Option<Touch>> {
    const HEADER: usize = size_of::<libc::inotify_event>();
    let mut buf = [0u8; 4096];
    let mut last = vec![None; names.len()];
    while let Ok(n) = read(fd, &mut buf) {
        if n == 0 {
            break;
        }
        let mut off = 0;
        while off + HEADER <= n {
            let ev = unsafe { (buf.as_ptr().add(off) as *const libc::inotify_event).read_unaligned() };
            let raw = &buf[off + HEADER..(off + HEADER + ev.len as usize).min(n)];
            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            if let Some(i) = names.iter().position(|name| &raw[..end] == name.as_bytes()) {
                last[i] = Some(if ev.mask & COMPLETE != 0 { Touch::Settled } else { Touch::Created });
            }
            off += HEADER + ev.len as usize;
        }
    }
    last
}

/// Waits for readability on `fds` (negative entries are ignored); returns which are readable.
pub fn poll_readable<const N: usize>(fds: [RawFd; N], timeout_ms: c_int) -> [bool; N] {
    let mut p = fds.map(|fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 });
    unsafe { libc::poll(p.as_mut_ptr(), N as libc::nfds_t, timeout_ms) };
    p.map(|p| p.revents != 0)
}

/// Raises the soft file descriptor limit to the hard one; returns the limit in effect.
pub fn raise_nofile_limit() -> usize {
    unsafe {
        let mut lim: libc::rlimit = zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) != 0 {
            return 1024;
        }
        if lim.rlim_cur < lim.rlim_max {
            let raised = libc::rlimit { rlim_cur: lim.rlim_max, rlim_max: lim.rlim_max };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &raised) == 0 {
                lim = raised;
            }
        }
        lim.rlim_cur.min(usize::MAX as libc::rlim_t) as usize
    }
}

pub fn allowed_cpus() -> Vec<usize> {
    unsafe {
        let mut set: libc::cpu_set_t = zeroed();
        if libc::sched_getaffinity(0, size_of::<libc::cpu_set_t>(), &mut set) != 0 {
            return vec![0];
        }
        let cpus: Vec<usize> = (0..libc::CPU_SETSIZE as usize).filter(|&c| libc::CPU_ISSET(c, &set)).collect();
        if cpus.is_empty() { vec![0] } else { cpus }
    }
}

pub fn pin_to_cpu(cpu: usize) {
    unsafe {
        let mut set: libc::cpu_set_t = zeroed();
        libc::CPU_SET(cpu, &mut set);
        libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &set);
    }
}
