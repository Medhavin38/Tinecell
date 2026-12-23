use crate::files::Files;
use crate::spawn::{self, Forest, Node, Process, Soil};
use crate::tracee::{PAGE, Script, ThreadState, Tracee, cvt};
use libc::*;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Error, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

pub struct Target<'a> {
    pub cgroup: &'a Path,
    pub holder: &'a Process,
    pub userns: &'a OwnedFd,
    pub filter: &'a [sock_filter],
}

pub struct Vma {
    pub start: u64,
    pub end: u64,
    prot: u64,
    pub shared: bool,
    offset: u64,
    pub ino: u64,
    pub name: String,
    flags: Vec<String>,
}

impl Vma {
    pub fn has(&self, flag: &str) -> bool {
        self.flags.iter().any(|f| f == flag)
    }

    pub fn is_kernel_page(&self) -> bool {
        self.name == "[vdso]" || self.name.starts_with("[vvar")
    }
}

struct Thread {
    t: Tracee,
    tid: pid_t,
    saved: Option<ThreadState>,
    pending: u64,
    altstack: Vec<u8>,
    tid_address: u64,
    robust: (u64, u64),
    rseq: [u64; 3],
    name: Vec<u8>,
}

pub struct Fd {
    pub n: RawFd,
    pub desc: usize,
    pub cloexec: bool,
    pub epoll: Vec<[u64; 3]>,
}

pub struct Proc {
    pub host: pid_t,
    pid: pid_t,
    ppid: pid_t,
    pgid: pid_t,
    sid: pid_t,
    name: String,
    exited: Option<c_int>,
    status: HashMap<String, String>,
    stat: Vec<u64>,
    exe: String,
    threads: Vec<Thread>,
    mem: Option<File>,
    pub maps: Vec<Vma>,
    actions: Vec<(u64, Vec<u8>)>,
    itimers: Vec<Vec<u8>>,
    brk: u64,
    controls: [u64; 4],
    pub cwd: usize,
    pub fds: Vec<Fd>,
}

pub fn no<T>(why: impl Into<String>) -> io::Result<T> {
    Err(Error::other(why.into()))
}

pub fn owned(fd: impl Into<i64>) -> io::Result<OwnedFd> {
    cvt(fd).map(|fd| unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

pub fn stage<T>(what: &str, r: io::Result<T>) -> io::Result<T> {
    r.map_err(|e| Error::new(e.kind(), format!("{what}: {e}")))
}

pub fn status_of(pid: pid_t) -> io::Result<HashMap<String, String>> {
    let text = fs::read(format!("/proc/{pid}/status"))?;
    let text = String::from_utf8_lossy(&text);
    Ok(text.lines().filter_map(|l| l.split_once(':')).map(|(k, v)| (k.into(), v.trim().into())).collect())
}

fn signals(status: &HashMap<String, String>, key: &str) -> u64 {
    status.get(key).and_then(|v| u64::from_str_radix(v, 16).ok()).unwrap_or(0)
}

pub fn last<T: std::str::FromStr + Default>(s: Option<&String>) -> T {
    s.and_then(|s| s.split_whitespace().last()).and_then(|s| s.parse().ok()).unwrap_or_default()
}

fn read_maps(pid: pid_t) -> io::Result<Vec<Vma>> {
    let text = fs::read(format!("/proc/{pid}/smaps"))?;
    let mut out: Vec<Vma> = vec![];
    for line in String::from_utf8_lossy(&text).lines() {
        if let Some(flags) = line.strip_prefix("VmFlags:") {
            out.last_mut().unwrap().flags = flags.split_whitespace().map(Into::into).collect();
        } else if !line.split_whitespace().next().is_some_and(|w| w.ends_with(':')) {
            let mut f = line.splitn(6, ' ');
            let mut next = || f.next().unwrap_or("");
            let (range, perms, offset) = (next(), next().as_bytes(), next());
            let (_, ino) = (next(), next());
            let hex = |s| u64::from_str_radix(s, 16).map_err(Error::other);
            let (start, end) = range.split_once('-').ok_or_else(|| Error::other("unreadable memory map"))?;
            let bit = |i: usize, c, v: c_int| if perms[i] == c { v as u64 } else { 0 };
            out.push(Vma {
                start: hex(start)?,
                end: hex(end)?,
                prot: bit(0, b'r', PROT_READ) | bit(1, b'w', PROT_WRITE) | bit(2, b'x', PROT_EXEC),
                shared: perms[3] == b's',
                offset: hex(offset)?,
                ino: ino.parse().unwrap_or(0),
                name: f.next().unwrap_or("").trim_start().into(),
                flags: vec![],
            });
        }
    }
    out.retain(|v| v.name != "[vsyscall]");
    Ok(out)
}

fn vdso(maps: &[Vma]) -> io::Result<(u64, u64)> {
    maps.iter().find(|v| v.name == "[vdso]").map(|v| (v.start, v.end)).ok_or_else(|| Error::other("it has no vdso"))
}

fn hole(taken: &[&[Vma]], size: u64) -> u64 {
    let mut used: Vec<_> = taken.iter().flat_map(|m| m.iter().map(|v| (v.start, v.end))).collect();
    used.sort();
    let gap = 1 << 21;
    let mut at = 1 << 32;
    for (start, end) in used {
        if start >= at + size + gap {
            break;
        }
        at = at.max(end + gap);
    }
    at
}

pub fn written_pages(pagemap: &File, start: u64, end: u64, out: &mut Vec<(u64, u64)>) -> io::Result<()> {
    const PAGEMAP_SCAN: u64 = 0xC060_6610;
    const FILE: u64 = 1 << 2;
    const PRESENT: u64 = 1 << 3;
    const SWAPPED: u64 = 1 << 4;
    const ZERO: u64 = 1 << 5;
    let mut found = vec![[0u64; 3]; 512];
    let mut at = start;
    while at < end {
        let mut arg = [96, 0, at, end, 0, found.as_mut_ptr() as u64, found.len() as u64, 0, FILE | ZERO, FILE | ZERO, PRESENT | SWAPPED, PRESENT | SWAPPED];
        let n = cvt(unsafe { ioctl(pagemap.as_raw_fd(), PAGEMAP_SCAN as _, arg.as_mut_ptr()) });
        let n = n.map_err(|e| Error::new(e.kind(), format!("reading its page map (needs Linux 6.7 or newer): {e}")))?;
        for r in &found[..n as usize] {
            match out.last_mut() {
                Some(l) if l.1 == r[0] => l.1 = r[1],
                _ => out.push((r[0], r[1])),
            }
        }
        at = arg[4];
    }
    Ok(())
}

fn shared(a: pid_t, b: pid_t, what: c_int) -> bool {
    unsafe { syscall(SYS_kcmp, a, b, what, 0, 0) == 0 }
}

const KCMP_VM: c_int = 1;
const KCMP_FILES: c_int = 2;
const KCMP_FS: c_int = 3;

fn members(cgroup: &Path) -> io::Result<Vec<pid_t>> {
    Ok(fs::read_to_string(cgroup.join("cgroup.procs"))?.lines().filter_map(|l| l.parse().ok()).collect())
}

pub fn is_starting_a_child(cgroup: &Path) -> io::Result<bool> {
    let all = members(cgroup)?;
    Ok(all.iter().enumerate().any(|(i, &a)| all[..i].iter().any(|&b| shared(a, b, KCMP_VM))))
}

pub struct Running {
    procs: Vec<Proc>,
}

impl Drop for Running {
    fn drop(&mut self) {
        for th in self.procs.iter().flat_map(|p| &p.threads) {
            if let Some(s) = &th.saved {
                let _ = th.t.settle().and_then(|_| th.t.load(s));
            }
            th.t.detach();
        }
    }
}

impl Running {
    pub fn seize(cgroup: &Path, holder: &Process) -> io::Result<Self> {
        let mut all = Self { procs: vec![] };
        for host in members(cgroup)?.into_iter().filter(|&p| p != holder.pid) {
            let p = Proc::seize(host, &mut all.procs)?;
            if p.exited.is_some() {
                return no(format!("{} has threads whose main thread exited", p.name));
            }
        }
        let known: HashSet<_> = all.procs.iter().map(|p| p.host).collect();
        for (i, a) in all.procs.iter().enumerate() {
            if let Some(b) = all.procs[..i].iter().find(|b| [KCMP_VM, KCMP_FILES, KCMP_FS].iter().any(|&w| shared(a.host, b.host, w))) {
                return no(format!("{} and {} share memory or open files directly", a.who(), b.who()));
            }
            if a.threads.iter().any(|t| [KCMP_FILES, KCMP_FS].iter().any(|&w| !shared(a.host, t.t.tid, w))) {
                return no(format!("{} has a thread with its own open files", a.who()));
            }
        }
        let mut dead = vec![];
        for p in &all.procs {
            for th in &p.threads {
                let kids = fs::read_to_string(format!("/proc/{}/task/{}/children", p.host, th.t.tid)).unwrap_or_default();
                dead.extend(kids.split_whitespace().filter_map(|k| k.parse().ok()).filter(|k| !known.contains(k)));
            }
        }
        for host in dead {
            Proc::seize(host, &mut all.procs)?;
        }
        Ok(all)
    }

    pub fn capture(&mut self) -> io::Result<()> {
        for p in &mut self.procs {
            let who = p.who();
            stage(&who, p.capture())?;
        }
        Ok(())
    }

    pub fn copy_to(&mut self, from: &Process, to: &Target) -> io::Result<()> {
        let cgroup: OwnedFd = File::options().read(true).custom_flags(O_DIRECTORY).open(to.cgroup)?.into();
        let last_pid: OwnedFd = File::options().write(true).open("/proc/sys/kernel/ns_last_pid")?.into();
        let mut files = Files::new(from, to.holder)?;
        cvt(unsafe { setns(to.holder.pidfd.as_raw_fd(), CLONE_NEWPID) })?;

        let mut plans = vec![];
        for i in 0..self.procs.len() {
            let who = self.procs[i].who();
            let p = &mut self.procs[i];
            if p.exited.is_none() {
                plans.push((i, stage(&who, files.collect(p))?));
            }
        }
        files.finish()?;

        let highest = self.procs.iter().flat_map(|p| p.fds.iter().map(|f| f.n)).chain(files.keep.iter().map(|f| f.as_raw_fd())).max().unwrap_or(0);
        let (gate, open_gate) = pipe()?;
        let (all_ready, ready) = pipe()?;
        let base = highest.max(gate.as_raw_fd()).max(ready.as_raw_fd()).max(all_ready.as_raw_fd()).max(open_gate.as_raw_fd()) + 1;
        let extra = [&gate, &ready];
        for (i, f) in files.keep.iter().chain(extra).enumerate() {
            cvt(unsafe { dup2(f.as_raw_fd(), base + i as RawFd) })?;
        }
        let kept = files.keep.len();
        let soil = Soil {
            join: to.holder,
            cgroup: &cgroup,
            userns: to.userns,
            filter: to.filter,
            gate: base + kept as RawFd,
            ready: base + kept as RawFd + 1,
            inherit: (base, kept + 2),
        };
        let forest = Forest::plant(self.sessions()?, &soil)?;
        let mut byte = [0];
        for _ in &self.procs {
            stage("waiting for the copy to start", wait_readable(&all_ready))?;
            File::from(all_ready.try_clone()?).read_exact(&mut byte)?;
        }
        forest.check()?;

        let mut hosts = HashMap::new();
        for line in fs::read_to_string(to.cgroup.join("cgroup.procs"))?.lines() {
            let host: pid_t = line.parse().map_err(Error::other)?;
            hosts.insert(last::<pid_t>(status_of(host)?.get("NSpid")), host);
        }
        let mut copies = vec![];
        for (i, plan) in plans {
            let p = &self.procs[i];
            let host = *hosts.get(&p.pid).ok_or_else(|| Error::other("a copied process disappeared"))?;
            let options = PTRACE_O_EXITKILL | PTRACE_O_TRACEEXEC | PTRACE_O_TRACECLONE;
            copies.push((i, plan, stage("attaching to the copy", Tracee::seize(host, options))?));
        }
        File::from(open_gate).write_all(&vec![1; copies.len()])?;
        for (i, _, t) in &copies {
            stage(&format!("starting {} in the copy", self.procs[*i].exe), t.wait_exec())?;
        }
        forest.check()?;
        forest.release();

        copies.sort_by_key(|(i, ..)| self.procs[*i].pgid != self.procs[*i].pid);
        let mut done = vec![];
        for (i, plan, t) in copies {
            let p = &self.procs[i];
            let threads = stage(&p.who(), p.rebuild(t, plan, base, &last_pid, &cgroup))?;
            done.push((i, threads));
        }
        for (i, threads) in &done {
            let p = &self.procs[*i];
            stage(&p.who(), p.verify(threads))?;
        }
        for (_, threads) in &done {
            threads.iter().for_each(Tracee::detach);
        }
        Ok(())
    }

    fn sessions(&self) -> io::Result<Vec<(pid_t, Vec<Node>)>> {
        let pids: HashSet<_> = self.procs.iter().map(|p| p.pid).collect();
        let unused = pids.iter().chain(self.procs.iter().flat_map(|p| [&p.sid, &p.pgid])).max().unwrap_or(&1) + 1;
        let mut out = BTreeMap::<pid_t, Vec<Node>>::new();
        for p in self.procs.iter().filter(|p| !pids.contains(&p.ppid)) {
            if pids.contains(&p.sid) && p.sid != p.pid {
                return no(format!("{} outlived its parent inside another program's session", p.who()));
            }
            let sid = if p.sid == p.pid { unused } else { p.sid };
            out.entry(sid).or_default().push(self.node(p)?);
        }
        Ok(out.into_iter().collect())
    }

    fn node(&self, p: &Proc) -> io::Result<Node> {
        let mut kids = vec![];
        for k in self.procs.iter().filter(|k| k.ppid == p.pid) {
            if k.sid != p.sid && k.sid != k.pid {
                return no(format!("{} is in a different session from its parent", k.who()));
            }
            kids.push(self.node(k)?);
        }
        Ok(Node { pid: p.pid, leads_session: p.sid == p.pid, exited: p.exited, exe: CString::new(p.exe.as_str())?, kids })
    }
}

fn wait_readable(fd: &OwnedFd) -> io::Result<()> {
    let mut p = pollfd { fd: fd.as_raw_fd(), events: POLLIN, revents: 0 };
    match cvt(unsafe { poll(&mut p, 1, 5000) })? {
        0 => no("timed out"),
        _ => Ok(()),
    }
}

fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut p = [0; 2];
    cvt(unsafe { pipe2(p.as_mut_ptr(), O_CLOEXEC) })?;
    Ok(unsafe { (OwnedFd::from_raw_fd(p[0]), OwnedFd::from_raw_fd(p[1])) })
}

impl Proc {
    fn who(&self) -> String {
        format!("{} (pid {})", self.name, self.pid)
    }

    fn seize(host: pid_t, all: &mut Vec<Proc>) -> io::Result<&mut Proc> {
        let status = status_of(host)?;
        let text = fs::read(format!("/proc/{host}/stat"))?;
        let text = String::from_utf8_lossy(&text);
        let stat: Vec<&str> = text.rsplit_once(") ").map_or(vec![], |s| s.1.split_whitespace().collect());
        let number = |i: usize| stat.get(i - 3).and_then(|s| s.parse::<i64>().ok()).unwrap_or(0) as u64;
        let parent = status_of(number(4) as pid_t).ok();
        let exited = (stat.first() == Some(&"Z")).then(|| number(52) as c_int);
        all.push(Proc {
            host,
            pid: last(status.get("NSpid")),
            ppid: parent.map_or(0, |s| last(s.get("NSpid"))),
            pgid: last(status.get("NSpgid")),
            sid: last(status.get("NSsid")),
            name: status.get("Name").cloned().unwrap_or_default(),
            exited,
            stat: (0..=52).map(|i| if i < 4 { 0 } else { number(i) }).collect(),
            exe: String::new(),
            threads: vec![],
            mem: None,
            maps: vec![],
            actions: vec![],
            itimers: vec![],
            brk: 0,
            controls: [0; 4],
            cwd: 0,
            fds: vec![],
            status,
        });
        let p = all.last_mut().unwrap();
        if let Some(code) = exited {
            if matches!(code & 0x7f, SIGQUIT | SIGILL | SIGTRAP | SIGABRT | SIGBUS | SIGFPE | SIGSEGV | SIGXCPU | SIGXFSZ | SIGSYS) {
                return no(format!("{} crashed and its parent has not collected it", p.who()));
            }
            return Ok(p);
        }
        for t in fs::read_dir(format!("/proc/{host}/task"))?.flatten() {
            let tid: pid_t = t.file_name().to_string_lossy().parse().map_err(Error::other)?;
            let status = status_of(tid)?;
            let t = stage(&p.who(), Tracee::seize(tid, 0))?;
            t.interrupt()?;
            p.threads.push(Thread {
                t,
                tid: last(status.get("NSpid")),
                saved: None,
                pending: 0,
                altstack: vec![],
                tid_address: 0,
                robust: (0, 0),
                rseq: [0; 3],
                name: fs::read(format!("/proc/{host}/task/{tid}/comm"))?,
            });
        }
        p.threads.sort_by_key(|t| t.t.tid != host);
        Ok(p)
    }

    fn capture(&mut self) -> io::Result<()> {
        if self.exited.is_some() {
            return Ok(());
        }
        let proc = |f: &str| format!("/proc/{}/{f}", self.host);
        for th in &mut self.threads {
            th.t.wait_interrupted()?;
        }
        if self.status.get("TracerPid").is_some_and(|t| t != "0") {
            return no("it is being debugged");
        }
        if self.status.get("Seccomp_filters").is_some_and(|n| n != "1") {
            return no("it has its own seccomp filter");
        }
        if fs::read_link(proc("root"))? != Path::new("/") {
            return no("it runs in a chroot");
        }
        if !fs::read(proc("timers"))?.is_empty() {
            return no("it uses POSIX timers");
        }
        self.exe = fs::read_link(proc("exe"))?.to_string_lossy().into();
        if self.exe.ends_with(" (deleted)") {
            return no("its executable has been deleted");
        }
        self.maps = read_maps(self.host)?;
        let mem = File::options().read(true).write(true).open(proc("mem"))?;
        let code = vdso(&self.maps)?;

        let mut script = Script::new(hole(&[&self.maps], 1 << 20));
        let actions: Vec<_> = (1..=64).filter(|&s| s != SIGKILL as u64 && s != SIGSTOP as u64).map(|s| (s, script.data(&[0; 32]))).collect();
        for &(sig, at) in &actions {
            script.call("reading signal handlers", SYS_rt_sigaction, [sig, 0, at, 8]);
        }
        let itimers = [0, 1, 2].map(|_| script.data(&[0; 32]));
        for (which, &at) in itimers.iter().enumerate() {
            script.call("reading timers", SYS_getitimer, [which as u64, at]);
        }
        let controls = [0; 3].map(|_| script.data(&[0; 8]));
        script.call("reading settings", SYS_prctl, [PR_GET_PDEATHSIG as u64, controls[0]]);
        script.call("reading settings", SYS_prctl, [PR_GET_CHILD_SUBREAPER as u64, controls[1]]);
        script.call("reading settings", SYS_prctl, [PR_GET_KEEPCAPS as u64]);
        script.call("reading settings", SYS_prctl, [PR_GET_DUMPABLE as u64]);
        script.call("reading the heap size", SYS_brk, [0]);
        let mut results = vec![];

        for (i, th) in self.threads.iter_mut().enumerate() {
            unsafe {
                let mut conf = [0u64; 3];
                cvt(ptrace(0x420f as _, th.t.tid, 24usize as *mut c_void, conf.as_mut_ptr()))?;
                th.rseq = [conf[0], conf[1] & 0xffff_ffff, conf[1] >> 32];
                cvt(syscall(SYS_get_robust_list, th.t.tid, &mut th.robust.0, &mut th.robust.1))?;
            }
            th.t.find_syscall(&mem, code)?;
            th.saved = Some(th.t.save()?);
            th.t.set_mask(!(1 << (SIGTRAP - 1)))?;
            if i == 0 {
                script.map(&th.t, 1 << 20)?;
            } else {
                script = Script::new(script.base);
            }
            let (alt, addr) = (script.data(&[0; 24]), script.data(&[0; 8]));
            script.call("reading the signal stack", SYS_sigaltstack, [0, alt]);
            script.call("reading the thread address", SYS_prctl, [PR_GET_TID_ADDRESS as u64, addr]);
            let ret = script.run(&th.t, &mem)?;
            th.altstack = script.read(alt, 24).to_vec();
            th.tid_address = u64::from_ne_bytes(script.read(addr, 8).try_into().unwrap());
            if i == 0 {
                self.actions = actions.iter().map(|&(s, at)| (s, script.read(at, 32).to_vec())).collect();
                self.itimers = itimers.iter().map(|&at| script.read(at, 32).to_vec()).collect();
                let word = |at| u32::from_ne_bytes(script.read(at, 4).try_into().unwrap()) as u64;
                results = ret;
                self.controls = [word(controls[0]), word(controls[1]), results[results.len() - 5], results[results.len() - 4]];
            }
        }
        self.brk = results[results.len() - 3];
        script.unmap(&self.threads[0].t, 1 << 20)?;
        self.mem = Some(mem);
        self.status = status_of(self.host)?;
        for th in &mut self.threads {
            th.pending = signals(&status_of(th.t.tid)?, "SigPnd");
        }
        Ok(())
    }

    fn rebuild(&self, mut t: Tracee, plan: Plan, base: RawFd, last_pid: &OwnedFd, cgroup: &OwnedFd) -> io::Result<Vec<Tracee>> {
        let host = t.tid;
        let mem = File::options().read(true).write(true).open(format!("/proc/{host}/mem"))?;
        let fresh = read_maps(host)?;
        t.find_syscall(&mem, vdso(&fresh)?)?;
        t.set_mask(!(1 << (SIGTRAP - 1)))?;
        self.copy_limits(host)?;

        const ROOM: u64 = 1 << 30;
        let mut s = Script::new(hole(&[&self.maps, &fresh], ROOM));
        let kept = |i: usize| (base + i as RawFd) as u64;
        let parked = s.base + ROOM / 2;
        for v in fresh.iter().filter(|v| !v.is_kernel_page()) {
            s.call("clearing memory", SYS_munmap, [v.start, v.end - v.start]);
        }
        let ours: Vec<_> = fresh.iter().filter(|v| v.is_kernel_page()).collect();
        let theirs: Vec<_> = self.maps.iter().filter(|v| v.is_kernel_page()).collect();
        if ours.iter().map(|v| (&v.name, v.end - v.start)).ne(theirs.iter().map(|v| (&v.name, v.end - v.start))) {
            return no("its vdso does not match");
        }
        let first = theirs[0].start;
        for (o, v) in ours.iter().zip(&theirs) {
            let size = v.end - v.start;
            s.call("moving the vdso", SYS_mremap, [o.start, size, size, (MREMAP_MAYMOVE | MREMAP_FIXED) as u64, parked + v.start - first]);
        }
        for v in &theirs {
            let size = v.end - v.start;
            s.call("placing the vdso", SYS_mremap, [parked + v.start - first, size, size, (MREMAP_MAYMOVE | MREMAP_FIXED) as u64, v.start]);
        }
        for (v, m) in self.maps.iter().zip(&plan.maps) {
            if v.is_kernel_page() {
                continue;
            }
            let has = |f| v.has(f);
            let size = v.end - v.start;
            let write = if m.pages.is_empty() { 0 } else { PROT_WRITE as u64 };
            let mut flags = (MAP_FIXED_NOREPLACE | if v.shared { MAP_SHARED } else { MAP_PRIVATE }) as u64;
            flags |= if m.file.is_none() { MAP_ANONYMOUS as u64 } else { 0 };
            flags |= if has("gd") { MAP_GROWSDOWN as u64 } else { 0 };
            flags |= if has("nr") || v.prot == 0 { MAP_NORESERVE as u64 } else { 0 };
            let (fd, offset) = m.file.map_or((u64::MAX, 0), |f| (kept(f), v.offset));
            s.call("mapping memory", SYS_mmap, [v.start, size, v.prot | write, flags, fd, offset]);
            for &(a, b) in &m.pages {
                let mut a = a;
                while a < b {
                    let n = (b - a).min(1 << 30);
                    s.call("copying memory", SYS_pread64, [kept(plan.mem), a, n, a]);
                    s.returning(n);
                    a += n;
                }
            }
            if write & !v.prot != 0 {
                s.call("protecting memory", SYS_mprotect, [v.start, size, v.prot]);
            }
            for (flag, advice) in [("dc", MADV_DONTFORK), ("wf", MADV_WIPEONFORK), ("hg", MADV_HUGEPAGE), ("nh", MADV_NOHUGEPAGE)] {
                if has(flag) {
                    s.call("setting memory advice", SYS_madvise, [v.start, size, advice as u64]);
                }
            }
        }
        for f in &self.fds {
            s.call("opening files", SYS_dup3, [kept(f.desc), f.n as u64, if f.cloexec { O_CLOEXEC as u64 } else { 0 }]);
        }
        s.call("changing directory", SYS_fchdir, [kept(self.cwd)]);
        s.call("closing files", SYS_close_range, [base as u64, u32::MAX as u64, 0]);
        for f in &self.fds {
            for &[fd, events, data] in &f.epoll {
                #[cfg(target_arch = "x86_64")]
                let event = [(events as u32).to_ne_bytes().as_slice(), &data.to_ne_bytes()].concat();
                #[cfg(target_arch = "aarch64")]
                let event = [events.to_ne_bytes(), data.to_ne_bytes()].concat();
                let event = s.data(&event);
                s.call("rebuilding epoll", SYS_epoll_ctl, [f.n as u64, EPOLL_CTL_ADD as u64, fd, event]);
            }
        }

        let auxv = fs::read(format!("/proc/{}/auxv", self.host))?;
        let auxv_at = s.data(&auxv);
        let f = |i: usize| self.stat[i];
        let mut layout: Vec<u8> = [f(26), f(27), f(45), f(46), f(47), self.brk, f(28), f(48), f(49), f(50), f(51), auxv_at]
            .iter().flat_map(|n| n.to_ne_bytes()).collect();
        layout.extend((auxv.len() as u32).to_ne_bytes());
        layout.extend(u32::MAX.to_ne_bytes());
        let layout_at = s.data(&layout);
        s.call("setting the memory layout", SYS_prctl, [PR_SET_MM as u64, PR_SET_MM_MAP as u64, layout_at, layout.len() as u64, 0]);
        for (sig, action) in &self.actions {
            let at = s.data(action);
            s.call("setting signal handlers", SYS_rt_sigaction, [*sig, at, 0, 8]);
        }
        let octal = |k: &str| self.status.get(k).and_then(|v| u64::from_str_radix(v, 8).ok()).unwrap_or(0o022);
        s.call("setting the umask", SYS_umask, [octal("Umask")]);
        s.call("setting the death signal", SYS_prctl, [PR_SET_PDEATHSIG as u64, self.controls[0]]);
        s.call("setting the subreaper", SYS_prctl, [PR_SET_CHILD_SUBREAPER as u64, self.controls[1]]);
        if self.pgid != self.sid {
            s.call("joining its process group", SYS_setpgid, [0, self.pgid as u64]);
        }
        let ids = |k: &str| self.status.get(k).map(|v| v.split_whitespace().filter_map(|n| n.parse::<u32>().ok()).collect::<Vec<_>>()).unwrap_or_default();
        let mine = |id: u32| id.wrapping_sub(spawn::HOST_ID);
        let groups: Vec<_> = ids("Groups").into_iter().map(mine).collect();
        let (uid, gid) = (ids("Uid"), ids("Gid"));
        if uid.len() != 4 || gid.len() != 4 {
            return no("unreadable credentials");
        }
        let list = s.data(&groups.iter().flat_map(|g| g.to_ne_bytes()).collect::<Vec<_>>());
        s.call("setting groups", SYS_setgroups, [groups.len() as u64, list]);
        s.call("setting the group id", SYS_setresgid, [0, 1, 2].map(|i| mine(gid[i]) as u64));
        s.call("setting the user id", SYS_setresuid, [0, 1, 2].map(|i| mine(uid[i]) as u64));
        s.call("setting keepcaps", SYS_prctl, [PR_SET_KEEPCAPS as u64, self.controls[2]]);
        if self.controls[3] < 2 {
            s.call("setting dumpable", SYS_prctl, [PR_SET_DUMPABLE as u64, self.controls[3]]);
        }

        let size = s.size().max(1 << 16);
        if size > ROOM / 2 {
            return no("its memory is too fragmented");
        }
        s.map(&t, size)?;
        s.run(&t, &mem)?;
        t.find_syscall(&mem, vdso(&self.maps)?)?;

        let mut threads = vec![t];
        for th in &self.threads[1..] {
            let main = &threads[0];
            spawn::set_last_pid(last_pid, cgroup, th.tid - 1)?;
            let flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM;
            main.start_syscall(SYS_clone, [flags as u64, s.base + PAGE, 0, 0, 0, 0])?;
            main.expect(SIGTRAP | (PTRACE_EVENT_CLONE << 8))?;
            let mut host = 0u64;
            cvt(unsafe { ptrace(PTRACE_GETEVENTMSG as _, main.tid, std::ptr::null_mut::<c_void>(), &mut host) })?;
            cvt(unsafe { ptrace(PTRACE_SYSCALL as _, main.tid, std::ptr::null_mut::<c_void>(), 0usize) })?;
            let tid = main.finish_syscall()?;
            let new = Tracee::attached(host as pid_t, main);
            new.wait_interrupted()?;
            if tid != th.tid as u64 {
                return no(format!("a thread got id {tid} instead of {}", th.tid));
            }
            threads.push(new);
        }
        for (t, th) in threads.iter().zip(&self.threads) {
            let mut s = Script::new(s.base);
            let alt = s.data(&th.altstack);
            s.call("setting the signal stack", SYS_sigaltstack, [alt, 0]);
            s.call("setting the thread address", SYS_set_tid_address, [th.tid_address]);
            if th.robust.0 != 0 {
                s.call("setting robust futexes", SYS_set_robust_list, [th.robust.0, th.robust.1]);
            }
            if th.rseq[0] != 0 {
                s.call("setting restartable sequences", SYS_rseq, [th.rseq[0], th.rseq[1], 0, th.rseq[2]]);
            }
            let name = s.data(&[th.name.trim_ascii_end(), &[0]].concat());
            s.call("setting the name", SYS_prctl, [PR_SET_NAME as u64, name]);
            t.set_mask(!(1 << (SIGTRAP - 1)))?;
            s.run(t, &mem)?;
            unsafe {
                let mut cpus: cpu_set_t = std::mem::zeroed();
                if sched_getaffinity(th.t.tid, size_of_val(&cpus), &mut cpus) == 0 {
                    sched_setaffinity(t.tid, size_of_val(&cpus), &cpus);
                }
                setpriority(PRIO_PROCESS, t.tid as id_t, getpriority(PRIO_PROCESS, th.t.tid as id_t));
            }
        }
        let mut s = Script::new(s.base);
        for (which, it) in self.itimers.iter().enumerate() {
            if it.iter().any(|&b| b != 0) {
                let mut it = it.clone();
                if it[16..].iter().all(|&b| b == 0) {
                    it[24] = 1;
                }
                let at = s.data(&it);
                s.call("setting timers", SYS_setitimer, [which as u64, at, 0]);
            }
        }
        s.run(&threads[0], &mem)?;
        s.unmap(&threads[0], size)?;
        for (t, th) in threads.iter().zip(&self.threads) {
            t.settle()?;
            t.load(&th.saved.clone().unwrap().restarted())?;
            let whole = if t.tid == host { signals(&self.status, "ShdPnd") } else { 0 };
            for sig in 1..=64 {
                if th.pending >> (sig - 1) & 1 == 1 {
                    cvt(unsafe { syscall(SYS_tgkill, host, t.tid, sig) })?;
                }
                if whole >> (sig - 1) & 1 == 1 {
                    cvt(unsafe { kill(host, sig) })?;
                }
            }
        }
        Ok(threads)
    }

    fn copy_limits(&self, host: pid_t) -> io::Result<()> {
        for which in 0..16 {
            unsafe {
                let mut lim: rlimit64 = std::mem::zeroed();
                cvt(prlimit64(self.host, which, std::ptr::null(), &mut lim))?;
                cvt(prlimit64(host, which, &lim, std::ptr::null_mut()))?;
            }
        }
        Ok(())
    }

    fn verify(&self, threads: &[Tracee]) -> io::Result<()> {
        let host = threads[0].tid;
        let (old, new) = (status_of(self.host)?, status_of(host)?);
        for k in ["Name", "NSpid", "NSpgid", "NSsid", "Umask", "Uid", "Gid", "Groups", "Threads", "SigIgn", "SigCgt", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs", "Seccomp", "Seccomp_filters"] {
            let ours = |s: &HashMap<String, String>| last::<String>(s.get(k));
            if ours(&old) != ours(&new) {
                return no(format!("the copy differs in {k} ({} instead of {})", ours(&new), ours(&old)));
            }
        }
        let blocked = new.get("SigBlk").and_then(|m| u64::from_str_radix(m, 16).ok());
        if blocked != self.threads[0].saved.as_ref().map(|s| s.mask) {
            return no("the copy blocks different signals");
        }
        let open = |pid| -> io::Result<HashSet<_>> { Ok(fs::read_dir(format!("/proc/{pid}/fd"))?.flatten().map(|f| f.file_name()).collect()) };
        if open(self.host)? != open(host)? {
            return no("the copy has different files open");
        }
        let shape = |maps: Vec<Vma>| {
            let mut out: Vec<(u64, u64, u64)> = vec![];
            for v in maps {
                match out.last_mut() {
                    Some(l) if l.1 == v.start && l.2 == v.prot => l.1 = v.end,
                    _ => out.push((v.start, v.end, v.prot)),
                }
            }
            out
        };
        if shape(read_maps(self.host)?) != shape(read_maps(host)?) {
            return no("the copy has a different memory layout");
        }
        Ok(())
    }
}

pub struct MapPlan {
    pub file: Option<usize>,
    pub pages: Vec<(u64, u64)>,
}

pub struct Plan {
    pub maps: Vec<MapPlan>,
    pub mem: usize,
}
