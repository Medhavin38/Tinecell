use crate::procs::{Fd, MapPlan, Plan, Proc, no, owned, stage, written_pages};
use crate::spawn::Process;
use crate::tracee::cvt;
use libc::*;
use std::collections::{HashMap, hash_map::Entry};
use std::ffi::{CStr, CString};
use std::fs::{self, File};
use std::io::{self, Error, ErrorKind, Read, Seek, SeekFrom};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};

const STATUS_FLAGS: c_int = O_APPEND | O_NONBLOCK | O_DIRECT | O_NOATIME;

struct Desc {
    link: String,
    host: pid_t,
    n: RawFd,
    kept: usize,
}

type Ends = (Option<OwnedFd>, Option<OwnedFd>);

pub struct Files {
    root: OwnedFd,
    pub keep: Vec<OwnedFd>,
    descs: Vec<Desc>,
    paths: HashMap<(String, bool), usize>,
    objects: HashMap<(u64, u64), OwnedFd>,
    pipes: HashMap<String, Ends>,
    fifos: HashMap<String, OwnedFd>,
    unix_peers: HashMap<u32, u32>,
    unix_new: HashMap<u32, OwnedFd>,
}

fn fifo_or_pipe_contents(from: &str, to: &OwnedFd) -> io::Result<()> {
    let src = File::options().read(true).custom_flags(O_NONBLOCK).open(from)?;
    let waiting = |fd: RawFd| -> io::Result<c_int> {
        let mut n = 0;
        cvt(unsafe { ioctl(fd, FIONREAD, &mut n) })?;
        Ok(n)
    };
    unsafe {
        cvt(fcntl(to.as_raw_fd(), F_SETPIPE_SZ, cvt(fcntl(src.as_raw_fd(), F_GETPIPE_SZ))? as c_int))?;
        let n = waiting(src.as_raw_fd())?;
        if n > 0 {
            cvt(tee(src.as_raw_fd(), to.as_raw_fd(), i32::MAX as usize, SPLICE_F_NONBLOCK) as i64)?;
            if waiting(to.as_raw_fd())? != n {
                return no("a pipe's contents could not be copied");
            }
        }
    }
    Ok(())
}

fn reopen(fd: &OwnedFd, flags: c_int) -> io::Result<OwnedFd> {
    let path = CString::new(format!("/proc/self/fd/{}", fd.as_raw_fd()))?;
    owned(unsafe { open(path.as_ptr(), flags | O_CLOEXEC) })
}

fn sockopt<T>(s: &OwnedFd, level: c_int, name: c_int) -> io::Result<T> {
    unsafe {
        let mut v: T = std::mem::zeroed();
        let mut len = size_of::<T>() as socklen_t;
        cvt(getsockopt(s.as_raw_fd(), level, name, (&raw mut v).cast(), &mut len))?;
        Ok(v)
    }
}

fn address(s: &OwnedFd, f: unsafe extern "C" fn(c_int, *mut sockaddr, *mut socklen_t) -> c_int) -> io::Result<(sockaddr_storage, socklen_t)> {
    unsafe {
        let mut a: sockaddr_storage = std::mem::zeroed();
        let mut len = size_of_val(&a) as socklen_t;
        cvt(f(s.as_raw_fd(), (&raw mut a).cast(), &mut len))?;
        Ok((a, len))
    }
}

fn unix_peers() -> io::Result<HashMap<u32, u32>> {
    let mut out = HashMap::new();
    unsafe {
        let s = owned(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_SOCK_DIAG))?;
        let mut req = vec![];
        req.extend(40u32.to_ne_bytes());
        req.extend(20u16.to_ne_bytes());
        req.extend(((NLM_F_REQUEST | NLM_F_DUMP) as u16).to_ne_bytes());
        req.extend([0; 8]);
        req.extend([AF_UNIX as u8, 0, 0, 0]);
        for n in [u32::MAX, 0, 4, u32::MAX, u32::MAX] {
            req.extend(n.to_ne_bytes());
        }
        req[0] = req.len() as u8;
        cvt(send(s.as_raw_fd(), req.as_ptr().cast(), req.len(), 0) as i64)?;
        let mut buf = vec![0u8; 1 << 16];
        loop {
            let n = cvt(recv(s.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) as i64)? as usize;
            let u32_at = |i: usize| u32::from_ne_bytes(buf[i..i + 4].try_into().unwrap());
            let u16_at = |i: usize| u16::from_ne_bytes(buf[i..i + 2].try_into().unwrap()) as usize;
            let mut at = 0;
            while at + 16 <= n {
                let (len, kind) = (u32_at(at) as usize, u16_at(at + 4));
                match kind {
                    3 => return Ok(out),
                    2 => return no("listing unix sockets failed"),
                    _ => {}
                }
                let ino = u32_at(at + 20);
                let mut attr = at + 32;
                while attr + 8 <= at + len {
                    if u16_at(attr + 2) == 2 {
                        out.insert(ino, u32_at(attr + 4));
                    }
                    attr += u16_at(attr).max(4).next_multiple_of(4);
                }
                at += len.max(16).next_multiple_of(4);
            }
        }
    }
}

impl Files {
    pub fn new(from: &Process, to: &Process) -> io::Result<Self> {
        let enter = |p: &Process| cvt(unsafe { setns(p.pidfd.as_raw_fd(), CLONE_NEWNET) });
        enter(from)?;
        let unix_peers = unix_peers()?;
        enter(to)?;
        Ok(Self {
            root: File::options().read(true).custom_flags(O_PATH | O_DIRECTORY).open(format!("/proc/{}/root", to.pid))?.into(),
            keep: vec![],
            descs: vec![],
            paths: HashMap::new(),
            objects: HashMap::new(),
            pipes: HashMap::new(),
            fifos: HashMap::new(),
            unix_peers,
            unix_new: HashMap::new(),
        })
    }

    fn open(&self, path: &str, flags: c_int) -> io::Result<OwnedFd> {
        let mut how: open_how = unsafe { std::mem::zeroed() };
        how.flags = (flags | O_CLOEXEC | if flags & O_PATH == 0 { O_NOCTTY } else { 0 }) as u32 as u64;
        how.resolve = RESOLVE_IN_ROOT;
        let c = CString::new(path)?;
        stage(path, owned(unsafe { syscall(SYS_openat2, self.root.as_raw_fd(), c.as_ptr(), &how, size_of::<open_how>()) }))
    }

    fn keep(&mut self, fd: OwnedFd) -> usize {
        self.keep.push(fd);
        self.keep.len() - 1
    }

    fn object(&mut self, source: &str) -> io::Result<&OwnedFd> {
        let mut src = File::open(source)?;
        let meta = src.metadata()?;
        if !meta.is_file() {
            return no("it uses a deleted file that is not a regular file");
        }
        let id = (meta.dev(), meta.ino());
        if let Entry::Vacant(slot) = self.objects.entry(id) {
            let mut copy = File::from(owned(unsafe { memfd_create(c"copy".as_ptr(), MFD_CLOEXEC) })?);
            copy.set_len(meta.len())?;
            let mut at = 0;
            loop {
                let start = unsafe { lseek(src.as_raw_fd(), at, SEEK_DATA) };
                if start < 0 {
                    break;
                }
                let end = cvt(unsafe { lseek(src.as_raw_fd(), start, SEEK_HOLE) })?;
                src.seek(SeekFrom::Start(start as u64))?;
                copy.seek(SeekFrom::Start(start as u64))?;
                io::copy(&mut (&mut src).take((end - start) as u64), &mut copy)?;
                at = end;
            }
            slot.insert(copy.into());
        }
        Ok(&self.objects[&id])
    }

    pub fn collect(&mut self, p: &mut Proc) -> io::Result<Plan> {
        let mut maps = vec![];
        let pagemap = File::open(format!("/proc/{}/pagemap", p.host))?;
        for v in &p.maps {
            let mut plan = MapPlan { file: None, pages: vec![] };
            if !v.is_kernel_page() {
                if v.ino != 0 {
                    plan.file = Some(self.mapped_file(p.host, v)?);
                }
                if !v.shared && !v.has("wf") && !v.has("dp") {
                    written_pages(&pagemap, v.start, v.end, &mut plan.pages)?;
                }
            }
            maps.push(plan);
        }

        let mut fds = vec![];
        for entry in fs::read_dir(format!("/proc/{}/fd", p.host))? {
            let entry = entry?;
            let n: RawFd = entry.file_name().to_string_lossy().parse().map_err(Error::other)?;
            let link = fs::read_link(entry.path())?.to_string_lossy().into_owned();
            let (kept, cloexec, epoll) = stage(&format!("file descriptor {n}, {link}"), self.fd(p.host, n, &link))?;
            fds.push(Fd { n, desc: kept, cloexec, epoll });
        }
        for f in &fds {
            if let Some(e) = f.epoll.iter().find(|e| !fds.iter().any(|o| o.n as u64 == e[0])) {
                return no(format!("epoll watches file descriptor {}, which it has closed", e[0]));
            }
        }
        p.fds = fds;
        let cwd = fs::read_link(format!("/proc/{}/cwd", p.host))?;
        let cwd = self.open(&cwd.to_string_lossy(), O_PATH | O_DIRECTORY)?;
        p.cwd = self.keep(cwd);
        let mem = File::open(format!("/proc/{}/mem", p.host))?;
        Ok(Plan { maps, mem: self.keep(mem.into()) })
    }

    fn mapped_file(&mut self, host: pid_t, v: &crate::procs::Vma) -> io::Result<usize> {
        for (prefix, what) in [("/SYSV", "System V shared memory"), ("/[aio]", "asynchronous I/O"), ("anon_inode:", "a special kernel mapping")] {
            if v.name.starts_with(prefix) {
                return no(format!("it uses {what}"));
            }
        }
        let write = v.shared && v.has("mw");
        if v.name.starts_with('/') && !v.name.ends_with(" (deleted)") {
            if let Some(&i) = self.paths.get(&(v.name.clone(), write)) {
                return Ok(i);
            }
            let f = self.open(&v.name, if write { O_RDWR } else { O_RDONLY })?;
            let i = self.keep(f);
            self.paths.insert((v.name.clone(), write), i);
            return Ok(i);
        }
        let source = format!("/proc/{host}/map_files/{:x}-{:x}", v.start, v.end);
        let f = reopen(stage(&v.name, self.object(&source))?, O_RDWR)?;
        Ok(self.keep(f))
    }

    fn fd(&mut self, host: pid_t, n: RawFd, link: &str) -> io::Result<(usize, bool, Vec<[u64; 3]>)> {
        let info = fs::read_to_string(format!("/proc/{host}/fdinfo/{n}"))?;
        let field = |k: &str| info.lines().find_map(|l| l.strip_prefix(k)).map(str::trim);
        let flags = field("flags:").and_then(|f| c_int::from_str_radix(f, 8).ok()).unwrap_or(0);
        let cloexec = flags & O_CLOEXEC != 0;
        const KCMP_FILE: c_int = 0;
        for d in self.descs.iter().filter(|d| d.link == link) {
            if unsafe { syscall(SYS_kcmp, d.host, host, KCMP_FILE, d.n as c_ulong, n as c_ulong) } == 0 {
                return Ok((d.kept, cloexec, vec![]));
            }
        }
        if info.lines().any(|l| l.starts_with("lock:")) {
            return no("it holds a file lock");
        }
        if flags & O_ASYNC != 0 {
            return no("it uses signal-driven I/O");
        }
        let source = format!("/proc/{host}/fd/{n}");
        let access = flags & (O_ACCMODE | O_PATH | O_DIRECTORY | O_NOFOLLOW);
        let mut epoll = vec![];
        let word = |k: &str, radix| field(k).and_then(|v| u64::from_str_radix(v, radix).ok()).unwrap_or(0);
        let new = if let Some(kind) = link.strip_prefix("anon_inode:") {
            match kind {
                "[eventfd]" => {
                    let semaphore = if word("eventfd-semaphore:", 10) == 1 { EFD_SEMAPHORE } else { 0 };
                    let e = owned(unsafe { eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK | semaphore) })?;
                    let count = word("eventfd-count:", 16);
                    if count != 0 {
                        cvt(unsafe { write(e.as_raw_fd(), (&raw const count).cast(), 8) } as i64)?;
                    }
                    e
                }
                "[eventpoll]" => {
                    for l in info.lines().filter(|l| l.starts_with("tfd:")) {
                        let w: Vec<_> = l.split_whitespace().collect();
                        let hex = |i: usize| w.get(i).and_then(|v| u64::from_str_radix(v, 16).ok());
                        let tfd = w.get(1).and_then(|v| v.parse().ok());
                        match (tfd, hex(3), hex(5)) {
                            (Some(t), Some(e), Some(d)) => epoll.push([t, e, d]),
                            _ => return no("unreadable epoll state"),
                        }
                    }
                    owned(unsafe { epoll_create1(EPOLL_CLOEXEC) })?
                }
                "[timerfd]" => {
                    let t = owned(unsafe { timerfd_create(word("clockid:", 10) as c_int, TFD_CLOEXEC | TFD_NONBLOCK) })?;
                    let pair = |k: &str| -> timespec {
                        let v = field(k).unwrap_or("").trim_matches(['(', ')']);
                        let (s, n) = v.split_once(", ").unwrap_or(("0", "0"));
                        timespec { tv_sec: s.parse().unwrap_or(0), tv_nsec: n.parse().unwrap_or(0) }
                    };
                    let mut it = itimerspec { it_interval: pair("it_interval:"), it_value: pair("it_value:") };
                    if word("ticks:", 10) > 0 {
                        it.it_value = timespec { tv_sec: 0, tv_nsec: 1 };
                    }
                    cvt(unsafe { timerfd_settime(t.as_raw_fd(), 0, &it, std::ptr::null_mut()) })?;
                    t
                }
                "[signalfd]" => {
                    let mask = word("sigmask:", 16);
                    owned(unsafe { syscall(SYS_signalfd4, -1, &mask, 8, SFD_CLOEXEC) })?
                }
                "[pidfd]" => return no("process handles can't be copied yet"),
                _ => return no("this kind of file can't be copied"),
            }
        } else if link.starts_with("pipe:") {
            self.pipe(link, &source, access)?
        } else if link.starts_with("socket:") {
            self.socket(host, n, link)?
        } else if link.ends_with(" (deleted)") && link.starts_with('/') {
            reopen(self.object(&source)?, access & O_ACCMODE)?
        } else if link.starts_with("/proc/") || link.starts_with("/sys/") {
            return no("files in /proc can't be copied");
        } else if link.starts_with('/') {
            let is_fifo = access & O_PATH == 0 && fs::metadata(&source)?.file_type().is_fifo();
            if is_fifo && !self.fifos.contains_key(link) {
                let anchor = self.open(link, O_RDWR | O_NONBLOCK)?;
                fifo_or_pipe_contents(&source, &anchor)?;
                self.fifos.insert(link.into(), anchor);
            }
            self.open(link, access | if is_fifo { O_NONBLOCK } else { 0 })?
        } else {
            return no("this kind of file can't be copied");
        };
        if flags & O_PATH == 0 {
            cvt(unsafe { fcntl(new.as_raw_fd(), F_SETFL, flags & STATUS_FLAGS) })?;
            let pos = word("pos:", 10);
            if pos != 0 {
                cvt(unsafe { lseek(new.as_raw_fd(), pos as off_t, SEEK_SET) })?;
            }
        }
        let kept = self.keep(new);
        self.descs.push(Desc { link: link.into(), host, n, kept });
        Ok((kept, cloexec, epoll))
    }

    fn pipe(&mut self, link: &str, source: &str, access: c_int) -> io::Result<OwnedFd> {
        if !self.pipes.contains_key(link) {
            let mut p = [0; 2];
            cvt(unsafe { pipe2(p.as_mut_ptr(), O_CLOEXEC) })?;
            let (r, w) = unsafe { (OwnedFd::from_raw_fd(p[0]), OwnedFd::from_raw_fd(p[1])) };
            fifo_or_pipe_contents(source, &w)?;
            self.pipes.insert(link.into(), (Some(r), Some(w)));
        }
        let (r, w) = self.pipes.get_mut(link).unwrap();
        match access & O_ACCMODE {
            O_RDONLY => take_or_reopen(r, link, O_RDONLY),
            O_WRONLY => take_or_reopen(w, link, O_WRONLY),
            _ => no("a pipe opened for both reading and writing can't be copied"),
        }
    }

    fn socket(&mut self, host: pid_t, n: RawFd, link: &str) -> io::Result<OwnedFd> {
        let old = unsafe {
            let p = owned(syscall(SYS_pidfd_open, host, 0))?;
            owned(syscall(SYS_pidfd_getfd, p.as_raw_fd(), n, 0))?
        };
        let int = |level, name| sockopt::<c_int>(&old, level, name);
        let (domain, kind, protocol) = (int(SOL_SOCKET, SO_DOMAIN)?, int(SOL_SOCKET, SO_TYPE)?, int(SOL_SOCKET, SO_PROTOCOL)?);
        let listening = int(SOL_SOCKET, SO_ACCEPTCONN)? == 1;
        let peer = address(&old, getpeername).ok();
        let ino: u32 = link.trim_matches(|c: char| !c.is_ascii_digit()).parse().map_err(Error::other)?;

        if domain == AF_UNIX && !listening && (peer.is_some() || self.unix_peers.get(&ino).is_some_and(|&p| p != 0)) {
            return self.unix_pair(&old, ino, kind);
        }
        if domain != AF_UNIX && domain != AF_INET && domain != AF_INET6 {
            return no("this kind of socket can't be copied");
        }
        if domain != AF_UNIX && kind == SOCK_STREAM {
            const TCP_CLOSE: u8 = 7;
            const TCP_LISTEN: u8 = 10;
            let state = sockopt::<tcp_info>(&old, IPPROTO_TCP, TCP_INFO)?.tcpi_state;
            if state != TCP_CLOSE && state != TCP_LISTEN {
                return no("open network connections can't be copied");
            }
        }
        let new = owned(unsafe { socket(domain, kind | SOCK_CLOEXEC, protocol) })?;
        let mut options = vec![(SOL_SOCKET, SO_REUSEADDR), (SOL_SOCKET, SO_REUSEPORT), (SOL_SOCKET, SO_KEEPALIVE), (SOL_SOCKET, SO_BROADCAST), (SOL_SOCKET, SO_PASSCRED)];
        if domain == AF_INET6 {
            options.push((IPPROTO_IPV6, IPV6_V6ONLY));
        }
        if domain != AF_UNIX && kind == SOCK_STREAM {
            options.push((IPPROTO_TCP, TCP_NODELAY));
        }
        let set = |level, name, v: c_int| cvt(unsafe { setsockopt(new.as_raw_fd(), level, name, (&raw const v).cast(), 4) });
        for &(level, name) in &options {
            let Ok(v) = int(level, name) else { continue };
            if v != 0 || name == IPV6_V6ONLY {
                set(level, name, v)?;
            }
        }
        let (addr, len) = address(&old, getsockname)?;
        let bind_it = || cvt(unsafe { bind(new.as_raw_fd(), (&raw const addr).cast(), len) });
        if domain == AF_UNIX {
            let path = unsafe { &(*(&raw const addr).cast::<sockaddr_un>()).sun_path };
            if len as usize > size_of::<sa_family_t>() && path[0] == 0 {
                stage("binding a unix socket", bind_it())?;
            } else if len as usize > size_of::<sa_family_t>() {
                let path = unsafe { CStr::from_ptr(path.as_ptr()) };
                self.bind_unix(path, &bind_it)?;
            }
        } else {
            let port = unsafe { (*(&raw const addr).cast::<sockaddr_in>()).sin_port };
            if port != 0 {
                stage("binding a port", bind_it())?;
            }
            if let (Some((a, l)), true) = (peer, kind == SOCK_DGRAM) {
                cvt(unsafe { connect(new.as_raw_fd(), (&raw const a).cast(), l) })?;
            }
        }
        if listening {
            cvt(unsafe { listen(new.as_raw_fd(), 4096) })?;
        }
        Ok(new)
    }

    fn bind_unix(&self, path: &CStr, bind_it: &dyn Fn() -> io::Result<i64>) -> io::Result<()> {
        if path.to_bytes().first() != Some(&b'/') {
            return no("a unix socket bound to a relative path can't be copied");
        }
        let outside = File::options().read(true).custom_flags(O_PATH | O_DIRECTORY).open("/")?;
        let enter = |fd: RawFd| unsafe { cvt(fchdir(fd)).and_then(|_| cvt(chroot(c".".as_ptr()))) };
        enter(self.root.as_raw_fd())?;
        let result = (|| unsafe {
            let mut st: stat = std::mem::zeroed();
            let old = cvt(lstat(path.as_ptr(), &mut st));
            if old.is_err() {
                return bind_it().map(drop);
            }
            if st.st_mode & S_IFMT != S_IFSOCK {
                return no("something else is where its unix socket was");
            }
            cvt(unlink(path.as_ptr()))?;
            bind_it()?;
            cvt(lchown(path.as_ptr(), st.st_uid, st.st_gid))?;
            cvt(chmod(path.as_ptr(), st.st_mode & 0o7777)).map(drop)
        })();
        enter(outside.as_raw_fd())?;
        stage("binding a unix socket", result)
    }

    fn unix_pair(&mut self, old: &OwnedFd, ino: u32, kind: c_int) -> io::Result<OwnedFd> {
        let peer = self.unix_peers.get(&ino).copied().unwrap_or(0);
        if peer == 0 {
            return no("a unix connection that is still being accepted can't be copied");
        }
        if !self.unix_new.contains_key(&ino) {
            let mut p = [0; 2];
            cvt(unsafe { socketpair(AF_UNIX, kind | SOCK_CLOEXEC, 0, p.as_mut_ptr()) })?;
            let (a, b) = unsafe { (OwnedFd::from_raw_fd(p[0]), OwnedFd::from_raw_fd(p[1])) };
            self.unix_new.insert(ino, a);
            self.unix_new.insert(peer, b);
        }
        unsafe {
            let mut n: c_int = 0;
            cvt(ioctl(old.as_raw_fd(), FIONREAD, &mut n))?;
            if n > 0 {
                if kind != SOCK_STREAM {
                    return no("a unix socket with unread messages can't be copied");
                }
                let mut buf = vec![0u8; n as usize];
                let mut iov = iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
                let mut msg: msghdr = std::mem::zeroed();
                (msg.msg_iov, msg.msg_iovlen) = (&mut iov, 1);
                let got = cvt(recvmsg(old.as_raw_fd(), &mut msg, MSG_PEEK | MSG_DONTWAIT) as i64)?;
                if msg.msg_flags & MSG_CTRUNC != 0 || got != n as i64 {
                    return no("a unix socket with unread files can't be copied");
                }
                let to = &self.unix_new[&peer];
                if cvt(send(to.as_raw_fd(), buf.as_ptr().cast(), buf.len(), MSG_DONTWAIT) as i64)? != got {
                    return no("a unix socket's contents could not be copied");
                }
            }
        }
        self.unix_new[&ino].try_clone()
    }

    pub fn finish(&mut self) -> io::Result<()> {
        self.pipes.clear();
        self.fifos.clear();
        self.unix_new.clear();
        self.objects.clear();
        Ok(())
    }
}

fn take_or_reopen(end: &mut Option<OwnedFd>, link: &str, flags: c_int) -> io::Result<OwnedFd> {
    let fd = end.take().ok_or_else(|| Error::new(ErrorKind::Unsupported, format!("{link} is opened twice")))?;
    *end = Some(reopen(&fd, flags)?);
    Ok(fd)
}
