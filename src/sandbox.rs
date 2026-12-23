use crate::procs;
use crate::spawn::{self, HOST_ID, Process};
use libc::*;
use std::collections::{BTreeMap, HashMap};
use std::ffi::{CStr, CString};
use std::fs::{self, File};
use std::io::{self, Error, ErrorKind};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{FileExt, OpenOptionsExt, PermissionsExt, chown, symlink};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};
use tokio::io::{Interest, unix::AsyncFd};
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard, OwnedRwLockReadGuard, RwLock, oneshot};
use tokio::task::spawn_blocking;

const CGROOT: &str = "/sys/fs/cgroup";
const RUN: &str = "/run/tinecell";
const MAX_LAYERS: usize = 200;

#[derive(Clone)]
pub struct Limits {
    pub memory: u64,
    pub cpus: f64,
    pub pids: u64,
    pub total_memory: u64,
}

pub struct Image {
    pub layers: Vec<PathBuf>,
    pub pulled: bool,
    pub env: BTreeMap<String, String>,
    pub workdir: String,
}

pub struct Orchestrator {
    dir: PathBuf,
    dir_c: CString,
    cgroup: PathBuf,
    limits: Limits,
    userns: OwnedFd,
    filter: Vec<sock_filter>,
    images: Mutex<HashMap<PathBuf, Arc<Layer>>>,
    netns: Mutex<Vec<OwnedFd>>,
    next: AtomicU64,
    trash: mpsc::Sender<Trash>,
    closed: AtomicBool,
    _lock: File,
}

struct Layer {
    name: String,
    trash: Option<(PathBuf, mpsc::Sender<Trash>)>,
}

impl Drop for Layer {
    fn drop(&mut self) {
        if let Some((path, tx)) = self.trash.take() {
            let _ = tx.send(Trash::Path(path));
        }
    }
}

enum Trash {
    Path(PathBuf),
    Holder { _dropped: Holder },
}

struct Holder {
    process: Process,
    dying: Arc<AtomicBool>,
    _netns: PooledNetns,
}

impl Holder {
    fn new(process: Process, netns: PooledNetns) -> Self {
        Self { process, dying: Arc::default(), _netns: netns }
    }

    fn is_usable(&self) -> bool {
        !self.dying.load(Relaxed) && self.process.is_running()
    }
}

struct State {
    holder: Option<Holder>,
    origin: Vec<Arc<Layer>>,
    lowers: Vec<Arc<Layer>>,
    upper: Arc<Layer>,
}

impl Drop for State {
    fn drop(&mut self) {
        if let Some(h) = self.holder.take() {
            let trash = h._netns.1.trash.clone();
            let _ = trash.send(Trash::Holder { _dropped: h });
        }
    }
}

struct Cgroup(PathBuf, mpsc::Sender<Trash>);

impl Drop for Cgroup {
    fn drop(&mut self) {
        let _ = self.1.send(Trash::Path(std::mem::take(&mut self.0)));
    }
}

pub struct Sandbox {
    orch: Arc<Orchestrator>,
    cgroup: Cgroup,
    image: Arc<Image>,
    live: bool,
    state: Arc<AsyncMutex<State>>,
    running: Arc<RwLock<()>>,
}

pub struct Step {
    pub cmd: String,
    pub stdin: Option<Vec<u8>>,
    pub cwd: Option<String>,
    pub env: BTreeMap<String, String>,
    pub timeout: Option<Duration>,
    pub max_output: usize,
}

pub struct Outcome {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub truncated: bool,
    pub timed_out: bool,
    pub oom_killed: bool,
    pub duration: Duration,
}

fn context<T>(what: impl std::fmt::Display, r: io::Result<T>) -> io::Result<T> {
    r.map_err(|e| Error::new(e.kind(), format!("{what}: {e}")))
}

fn cvt(ret: impl Into<i64>) -> io::Result<i64> {
    match ret.into() {
        -1 => Err(Error::last_os_error()),
        n => Ok(n),
    }
}

fn cstr(s: impl Into<Vec<u8>>) -> io::Result<CString> {
    CString::new(s).map_err(|_| Error::new(ErrorKind::InvalidInput, "embedded NUL byte"))
}

fn write(path: PathBuf, value: impl std::fmt::Display) -> io::Result<()> {
    context(path.display(), fs::write(&path, value.to_string()))
}

impl Orchestrator {
    pub fn new(limits: Limits) -> io::Result<Arc<Self>> {
        if unsafe { geteuid() } != 0 {
            return Err(Error::new(ErrorKind::PermissionDenied, "tinecell needs root to create namespaces and cgroups"));
        }
        let kernel = fs::read_to_string("/proc/sys/kernel/osrelease")?;
        let mut parts = kernel.split(['.', '-']).map(|n| n.trim().parse::<u32>().unwrap_or(0));
        if (parts.next().unwrap_or(0), parts.next().unwrap_or(0)) < (6, 3) {
            return Err(Error::new(ErrorKind::Unsupported, format!("tinecell needs Linux 6.3 or newer, and this is {}", kernel.trim())));
        }
        fs::create_dir_all(RUN)?;
        sweep_dead_orchestrators()?;

        unsafe {
            let mut lim: rlimit = std::mem::zeroed();
            getrlimit(RLIMIT_NOFILE, &mut lim);
            lim.rlim_cur = lim.rlim_max;
            setrlimit(RLIMIT_NOFILE, &lim);
        }

        static CREATED: AtomicU64 = AtomicU64::new(0);
        let name = format!("tinecell-{}-{}", std::process::id(), CREATED.fetch_add(1, Relaxed));
        let lock = File::options().write(true).create_new(true).open(format!("{RUN}/{name}.lock"))?;
        lock.try_lock()?;

        let cgroup = Path::new(CGROOT).join(&name);
        let controllers = "+cpu +memory +pids";
        let enable = || fs::write(format!("{CGROOT}/cgroup.subtree_control"), controllers);
        if enable().is_err_and(|e| e.raw_os_error() == Some(EBUSY)) {
            context("moving this container's processes out of its root cgroup", empty_root_cgroup())?;
        }
        context("enabling cgroup v2 controllers (this needs a real root user, or a container started with --privileged)", enable())?;
        fs::create_dir(&cgroup)?;
        write(cgroup.join("cgroup.subtree_control"), controllers)?;
        write(cgroup.join("memory.max"), limits.total_memory)?;

        let dir = Path::new(RUN).join(&name);
        for d in [&dir, &dir.join("tmp")] {
            fs::create_dir(d)?;
        }
        let dir_c = cstr(dir.to_str().unwrap())?;
        let opts = cstr(format!("mode=0700,nr_inodes=0,size={}", limits.total_memory))?;
        cvt(unsafe { mount(c"tinecell".as_ptr(), dir_c.as_ptr(), c"tmpfs".as_ptr(), 0, opts.as_ptr().cast()) })?;
        fs::create_dir(dir.join("m"))?;
        make_dev(&dir.join("dev"))?;
        make_etc(&dir.join("etc"))?;

        let (trash, rx) = mpsc::channel::<Trash>();
        std::thread::Builder::new().name("tinecell-gc".into()).spawn(move || {
            for item in rx {
                let Trash::Path(path) = item else { continue };
                let _ = if path.starts_with(CGROOT) { fs::remove_dir(&path) } else { fs::remove_dir_all(&path) };
            }
        })?;

        Ok(Arc::new(Self {
            dir,
            dir_c,
            cgroup,
            limits,
            userns: shared_userns()?,
            filter: spawn::seccomp_filter(),
            images: Mutex::default(),
            netns: Mutex::default(),
            next: AtomicU64::new(0),
            trash,
            closed: AtomicBool::new(false),
            _lock: lock,
        }))
    }

    pub fn create(self: &Arc<Self>, image: Arc<Image>, live: bool) -> io::Result<Sandbox> {
        if live && fs::read_to_string("/proc/sys/fs/suid_dumpable")?.trim() == "1" {
            return Err(Error::other("live sandboxes are unsafe with sysctl fs.suid_dumpable=1; set it to 0"));
        }
        self.sandbox(self.layers(&image)?, image, live)
    }

    fn sandbox(self: &Arc<Self>, lowers: Vec<Arc<Layer>>, image: Arc<Image>, live: bool) -> io::Result<Sandbox> {
        let state = State { holder: None, origin: lowers.clone(), lowers, upper: self.new_layer()? };
        let path = self.cgroup.join(self.next.fetch_add(1, Relaxed).to_string());
        fs::create_dir(&path)?;
        let cgroup = Cgroup(path, self.trash.clone());
        let l = &self.limits;
        write(cgroup.0.join("memory.max"), l.memory)?;
        write(cgroup.0.join("memory.oom.group"), !live as u8)?;
        write(cgroup.0.join("pids.max"), l.pids)?;
        write(cgroup.0.join("cpu.max"), format!("{} 100000", (l.cpus * 1e5) as u64))?;
        match fs::write(cgroup.0.join("memory.swap.max"), "0") {
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        Ok(Sandbox { orch: self.clone(), cgroup, image, live, state: Arc::new(AsyncMutex::new(state)), running: Arc::default() })
    }

    fn new_layer(&self) -> io::Result<Arc<Layer>> {
        if self.closed.load(Relaxed) {
            return Err(Error::other("orchestrator is closed"));
        }
        let id = self.next.fetch_add(1, Relaxed).to_string();
        let path = self.dir.join(&id);
        fs::create_dir(&path)?;
        let layer = Layer { name: format!("{id}/u"), trash: Some((path.clone(), self.trash.clone())) };
        fs::create_dir(path.join("u"))?;
        chown(path.join("u"), Some(HOST_ID), Some(HOST_ID))?;
        fs::create_dir(path.join("w"))?;
        Ok(Arc::new(layer))
    }

    fn layers(&self, image: &Image) -> io::Result<Vec<Arc<Layer>>> {
        let mut known = self.images.lock().unwrap();
        let mut stack = vec![Arc::new(Layer { name: "etc".into(), trash: None })];
        for path in &image.layers {
            let path = context(path.display(), path.canonicalize())?;
            if !path.is_dir() {
                return Err(Error::new(ErrorKind::NotADirectory, format!("{} is not a directory", path.display())));
            }
            if let Some(l) = known.get(&path) {
                stack.push(l.clone());
                continue;
            }
            let layer = if image.pulled {
                let store = path.parent().unwrap().to_path_buf();
                let store = match known.get(&store) {
                    Some(l) => l.clone(),
                    None => {
                        let l = self.mount_shifted(&store)?;
                        known.insert(store, l.clone());
                        l
                    }
                };
                let name = format!("i{}", known.len());
                symlink(Path::new(&store.name).join(path.file_name().unwrap()), self.dir.join(&name))?;
                Arc::new(Layer { name, trash: None })
            } else {
                self.mount_shifted(&path)?
            };
            known.insert(path, layer.clone());
            stack.push(layer);
        }
        Ok(stack)
    }

    fn mount_shifted(&self, path: &Path) -> io::Result<Arc<Layer>> {
        let name = format!("b{}", self.next.fetch_add(1, Relaxed));
        let target = self.dir.join(&name);
        fs::create_dir(&target)?;
        let (src, dst) = (cstr(path.to_str().unwrap_or(""))?, cstr(target.to_str().unwrap())?);
        let attr = mount_attr {
            attr_set: MOUNT_ATTR_IDMAP | MOUNT_ATTR_RDONLY,
            attr_clr: 0,
            propagation: 0,
            userns_fd: self.userns.as_raw_fd() as u64,
        };
        let empty = c"".as_ptr();
        unsafe {
            let fd = cvt(syscall(SYS_open_tree, AT_FDCWD, src.as_ptr(), OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC))?;
            let fd = OwnedFd::from_raw_fd(fd as i32);
            context(format!("idmapping {} (it must be on ext4, xfs, btrfs or tmpfs; in a container, start it with -v tinecell:/var/lib/tinecell)", path.display()),
                cvt(syscall(SYS_mount_setattr, fd.as_raw_fd(), empty, AT_EMPTY_PATH, &attr, size_of::<mount_attr>())))?;
            cvt(syscall(SYS_move_mount, fd.as_raw_fd(), empty, AT_FDCWD, dst.as_ptr(), MOVE_MOUNT_F_EMPTY_PATH))?;
        }
        Ok(Arc::new(Layer { name, trash: None }))
    }

    pub fn close(&self) {
        if !self.closed.swap(true, Relaxed) {
            destroy(&self.cgroup, &self.dir);
        }
    }
}

impl Drop for Orchestrator {
    fn drop(&mut self) {
        self.close();
    }
}

fn destroy(cgroup: &Path, dir: &Path) {
    let _ = fs::write(cgroup.join("cgroup.kill"), "1");
    for _ in 0..200 {
        for sub in fs::read_dir(cgroup).into_iter().flatten().flatten() {
            let _ = fs::remove_dir(sub.path());
        }
        if fs::remove_dir(cgroup).is_ok() || !cgroup.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    if let Ok(d) = cstr(dir.to_str().unwrap()) {
        unsafe { umount2(d.as_ptr(), MNT_DETACH) };
    }
    let _ = fs::remove_dir_all(dir);
    let _ = fs::remove_file(dir.with_extension("lock"));
}

fn sweep_dead_orchestrators() -> io::Result<()> {
    for entry in fs::read_dir(RUN)?.flatten() {
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "lock") && File::open(&path).is_ok_and(|f| f.try_lock().is_ok()) {
            let dir = path.with_extension("");
            destroy(&Path::new(CGROOT).join(dir.file_name().unwrap()), &dir);
        }
    }
    Ok(())
}

fn make_etc(top: &Path) -> io::Result<()> {
    for d in ["", "etc", "proc", "dev", "tmp"] {
        fs::create_dir(top.join(d))?;
        fs::set_permissions(top.join(d), fs::Permissions::from_mode(if d == "tmp" { 0o1777 } else { 0o755 }))?;
        chown(top.join(d), Some(HOST_ID), Some(HOST_ID))?;
    }
    let hosts = top.join("etc/hosts");
    fs::write(&hosts, "127.0.0.1\tlocalhost sandbox\n::1\tlocalhost ip6-localhost ip6-loopback\n")?;
    fs::set_permissions(&hosts, fs::Permissions::from_mode(0o644))?;
    chown(&hosts, Some(HOST_ID), Some(HOST_ID))
}

fn make_dev(dev: &Path) -> io::Result<()> {
    fs::create_dir(dev)?;
    for (name, minor) in [("null", 3), ("zero", 5), ("full", 7), ("random", 8), ("urandom", 9)] {
        let p = dev.join(name);
        cvt(unsafe { mknod(cstr(p.to_str().unwrap())?.as_ptr(), S_IFCHR | 0o666, makedev(1, minor)) })?;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o666))?;
    }
    for (name, to) in [("fd", "/proc/self/fd"), ("stdin", "fd/0"), ("stdout", "fd/1"), ("stderr", "fd/2"), ("shm", "/tmp")] {
        symlink(to, dev.join(name))?;
    }
    Ok(())
}

fn shared_userns() -> io::Result<OwnedFd> {
    let mut cmd = Command::new("cat");
    cmd.stdin(Stdio::piped()).stdout(Stdio::null());
    unsafe { cmd.pre_exec(|| cvt(unshare(CLONE_NEWUSER)).map(drop)) };
    let mut holder = context("creating a user namespace", cmd.spawn())?;
    let proc = PathBuf::from(format!("/proc/{}", holder.id()));
    let map = format!("0 {HOST_ID} 65536");
    let ns = write(proc.join("uid_map"), &map)
        .and_then(|_| write(proc.join("gid_map"), &map))
        .and_then(|_| File::open(proc.join("ns/user")));
    drop(holder.stdin.take());
    holder.wait()?;
    Ok(ns?.into())
}

fn memfd(name: &CStr) -> io::Result<OwnedFd> {
    Ok(unsafe { OwnedFd::from_raw_fd(cvt(memfd_create(name.as_ptr(), MFD_CLOEXEC))? as i32) })
}

fn read_capped(fd: OwnedFd, cap: usize) -> io::Result<(Vec<u8>, bool)> {
    let f = File::from(fd);
    let len = f.metadata()?.len() as usize;
    let mut buf = vec![0; len.min(cap)];
    f.read_exact_at(&mut buf, 0)?;
    Ok((buf, len > cap))
}

struct PooledNetns(Option<OwnedFd>, Arc<Orchestrator>);

impl PooledNetns {
    fn take(orch: &Arc<Orchestrator>) -> io::Result<Self> {
        let idle = orch.netns.lock().unwrap().pop();
        Ok(Self(Some(idle.map_or_else(spawn::new_netns, Ok)?), orch.clone()))
    }
}

impl Drop for PooledNetns {
    fn drop(&mut self) {
        self.1.netns.lock().unwrap().extend(self.0.take());
    }
}

struct Running {
    process: Process,
    _netns: Option<PooledNetns>,
    _state: Option<OwnedMutexGuard<State>>,
    turn: OwnedRwLockReadGuard<()>,
}

type Spawned = io::Result<(Running, OwnedFd, OwnedFd, u64)>;

struct Joining {
    done: Option<oneshot::Receiver<Spawned>>,
    init: Option<(OwnedFd, Arc<AtomicBool>)>,
}

impl Joining {
    fn unblock(&self) {
        if let Some((init, dying)) = &self.init {
            dying.store(true, Relaxed);
            spawn::kill_pidfd(init);
        }
    }
}

impl Drop for Joining {
    fn drop(&mut self) {
        if let Some(mut done) = self.done.take() {
            let left = Joining { done: None, init: self.init.take() };
            tokio::spawn(async move {
                if tokio::time::timeout(Duration::from_secs(1), &mut done).await.is_err() {
                    left.unblock();
                }
            });
        }
    }
}

struct Frozen(PathBuf);

impl Frozen {
    fn new(cgroup: &Path) -> io::Result<Self> {
        let frozen = Self(cgroup.join("cgroup.freeze"));
        fs::write(&frozen.0, "1")?;
        for _ in 0..2000 {
            if fs::read_to_string(cgroup.join("cgroup.events"))?.contains("frozen 1") {
                return Ok(frozen);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        Err(Error::new(ErrorKind::TimedOut, "processes in the sandbox would not freeze"))
    }
}

impl Drop for Frozen {
    fn drop(&mut self) {
        let _ = fs::write(&self.0, "0");
    }
}

impl State {
    fn overlay(&self) -> io::Result<CString> {
        let lowers: Vec<_> = self.lowers.iter().map(|l| l.name.as_str()).collect();
        let upper = self.upper.name.strip_suffix("/u").unwrap();
        cstr(format!("index=off,metacopy=off,redirect_dir=on,upperdir={upper}/u,workdir={upper}/w,lowerdir={}", lowers.join(":")))
    }

    fn settle(&mut self, cgroup: &Path) {
        if let Some(h) = &self.holder {
            let alone = fs::read_to_string(cgroup.join("pids.current")).is_ok_and(|n| n.trim() == "1");
            if alone || !h.is_usable() {
                self.holder = None;
            }
        }
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        if self.live {
            let _ = fs::write(self.cgroup.0.join("cgroup.kill"), "1");
        }
    }
}

impl Sandbox {
    pub async fn step(&self, s: Step) -> io::Result<Outcome> {
        let turn = self.running.clone().read_owned().await;
        let mut state = self.state.clone().lock_owned().await;
        let start = Instant::now();
        let (orch, image) = (self.orch.clone(), self.image.clone());
        let cgroup_path = self.cgroup.0.clone();
        let (max_output, timeout, live) = (s.max_output, s.timeout, self.live);
        let remaining = move || timeout.map_or(Duration::MAX, |t| t.saturating_sub(start.elapsed()));

        let init = state.holder.as_ref().map(|h| h.process.pidfd.try_clone().map(|fd| (fd, h.dying.clone()))).transpose()?;
        let work = move || -> Spawned {
            if orch.closed.load(Relaxed) {
                return Err(Error::other("orchestrator is closed"));
            }
            let (stdout, stderr) = (memfd(c"stdout")?, memfd(c"stderr")?);
            let stdin = match s.stdin {
                Some(data) => {
                    let f = File::from(memfd(c"stdin")?);
                    f.write_all_at(&data, 0)?;
                    Some(f.into())
                }
                None => None,
            };
            let overlay = state.overlay()?;
            let mut env = BTreeMap::from([
                ("PATH".into(), "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into()),
                ("HOME".into(), "/root".into()),
            ]);
            env.extend(image.env.clone());
            env.extend(s.env);
            let env = env.into_iter().map(|(k, v)| cstr(format!("{k}={v}"))).collect::<io::Result<Vec<_>>>()?;
            let cgroup: OwnedFd = File::options().read(true).custom_flags(O_DIRECTORY).open(&cgroup_path)?.into();
            let ooms = oom_kills(&cgroup_path);
            let (cwd, cmd) = (cstr(s.cwd.unwrap_or_else(|| image.workdir.clone()))?, cstr(s.cmd)?);
            if state.holder.as_ref().is_some_and(|h| !h.is_usable()) {
                state.holder = None;
            }
            let mut netns = None;
            if state.holder.is_none() {
                netns = Some(PooledNetns::take(&orch)?);
            }
            let mut command = spawn::Command {
                state_dir: &orch.dir_c,
                overlay: &overlay,
                cwd: c"/",
                cmd: None,
                join: None,
                env: &env,
                stdin: None,
                stdout: None,
                stderr: None,
                cgroup: &cgroup,
                userns: &orch.userns,
                netns: netns.as_ref().or(state.holder.as_ref().map(|h| &h._netns)).unwrap().0.as_ref().unwrap(),
                filter: &orch.filter,
            };
            let holder = match live && state.holder.is_none() {
                true => Some(spawn::spawn(&command)?),
                false => None,
            };
            command.join = holder.as_ref().or(state.holder.as_ref().map(|h| &h.process));
            (command.cwd, command.cmd) = (&cwd, Some(cmd.as_c_str()));
            (command.stdin, command.stdout, command.stderr) = (stdin.as_ref(), Some(&stdout), Some(&stderr));
            let process = spawn::spawn(&command)?;
            if let Some(process) = holder {
                state.holder = Some(Holder::new(process, netns.take().unwrap()));
            }
            Ok((Running { process, _netns: netns, _state: (!live).then_some(state), turn }, stdout, stderr, ooms))
        };

        let mut timed_out = false;
        let spawned = if live {
            let (tx, rx) = oneshot::channel();
            std::thread::Builder::new().name("tinecell-join".into()).spawn(move || drop(tx.send(work())))?;
            let mut joining = Joining { done: Some(rx), init };
            let result = match tokio::time::timeout(remaining(), joining.done.as_mut().unwrap()).await {
                Ok(r) => r,
                Err(_) => {
                    timed_out = true;
                    joining.unblock();
                    joining.done.as_mut().unwrap().await
                }
            };
            joining.done = None;
            result.map_err(Error::other)?
        } else {
            spawn_blocking(work).await?
        };
        let (mut run, stdout, stderr, ooms) = spawned?;

        {
            let exited = unsafe { AsyncFd::register_with_interest(run.process.pidfd.as_fd(), Interest::READABLE) }?;
            if tokio::time::timeout(remaining(), exited.readable()).await.is_err() {
                timed_out = true;
                run.process.kill();
            }
            let _ = exited.readable().await?;
        }
        let exit_code = run.process.reap()?;
        if live {
            let cgroup = self.cgroup.0.clone();
            let mut state = self.state.clone().lock_owned().await;
            spawn_blocking(move || {
                state.settle(&cgroup);
                drop(run.turn);
            })
            .await?;
        } else {
            drop(run);
        }
        let (stdout, cut1) = read_capped(stdout, max_output)?;
        let (stderr, cut2) = read_capped(stderr, max_output)?;
        Ok(Outcome {
            exit_code,
            stdout,
            stderr,
            truncated: cut1 || cut2,
            timed_out,
            oom_killed: oom_kills(&self.cgroup.0) > ooms,
            duration: start.elapsed(),
        })
    }

    fn start_holder(&self) -> io::Result<Holder> {
        let cgroup: OwnedFd = File::options().read(true).custom_flags(O_DIRECTORY).open(&self.cgroup.0)?.into();
        let netns = PooledNetns::take(&self.orch)?;
        let process = spawn::spawn(&spawn::Command {
            state_dir: &self.orch.dir_c,
            overlay: &self.state.try_lock().unwrap().overlay()?,
            cwd: c"/",
            cmd: None,
            join: None,
            env: &[],
            stdin: None,
            stdout: None,
            stderr: None,
            cgroup: &cgroup,
            userns: &self.orch.userns,
            netns: netns.0.as_ref().unwrap(),
            filter: &self.orch.filter,
        })?;
        Ok(Holder::new(process, netns))
    }

    pub async fn fork(&self, processes: bool) -> io::Result<Sandbox> {
        let _alone = self.running.clone().write_owned().await;
        let mut state = self.state.clone().lock_owned().await;
        let orch = self.orch.clone();
        let (live, cgroup, image) = (self.live, self.cgroup.0.clone(), self.image.clone());
        spawn_blocking(move || {
            state.settle(&cgroup);
            let written = fs::read_dir(orch.dir.join(&state.upper.name))?.next().is_some();
            if written && state.lowers.len() >= MAX_LAYERS {
                return Err(Error::other(format!("sandbox is {MAX_LAYERS} layers deep, the limit; start from a fresh one")));
            }
            if let Some(holder) = &state.holder {
                let mut frozen = Some(Frozen::new(&cgroup)?);
                let deadline = Instant::now() + Duration::from_secs(5);
                while processes && procs::is_starting_a_child(&cgroup)? && Instant::now() < deadline {
                    drop(frozen.take());
                    std::thread::sleep(Duration::from_millis(1));
                    frozen = Some(Frozen::new(&cgroup)?);
                }
                let mut lowers = state.lowers.clone();
                if written {
                    let copy = orch.new_layer()?;
                    copy_layer(&orch.dir.join(&state.upper.name), &orch.dir.join(&copy.name))?;
                    lowers.insert(0, copy);
                }
                let child = orch.sandbox(lowers, image, live)?;
                if processes {
                    let started = child.start_holder()?;
                    let target = procs::Target { cgroup: &child.cgroup.0, holder: &started.process, userns: &orch.userns, filter: &orch.filter };
                    context("this sandbox has running programs that can't be forked; fork(processes=False) copies only the files", spawn::isolated(|| {
                        let mut running = procs::Running::seize(&cgroup, &holder.process)?;
                        frozen = None;
                        running.capture()?;
                        running.copy_to(&holder.process, &target)
                    }))?;
                    child.state.try_lock().unwrap().holder = Some(started);
                }
                return Ok(child);
            }
            if written {
                let fresh = orch.new_layer()?;
                let frozen = std::mem::replace(&mut state.upper, fresh);
                state.lowers.insert(0, frozen);
            }
            orch.sandbox(state.lowers.clone(), image, live)
        })
        .await?
    }

    pub async fn reset(&self) -> io::Result<()> {
        let _alone = self.running.clone().write_owned().await;
        let mut state = self.state.clone().lock_owned().await;
        let orch = self.orch.clone();
        spawn_blocking(move || {
            let fresh = orch.new_layer()?;
            state.holder = None;
            state.upper = fresh;
            state.lowers = state.origin.clone();
            Ok(())
        })
        .await?
    }
}

fn copy_layer(from: &Path, to: &Path) -> io::Result<()> {
    let out = Command::new("cp").arg("-a").arg(from.join(".")).arg(to).output()?;
    match out.status.success() {
        true => Ok(()),
        false => Err(Error::other(format!("copying a layer: {}", String::from_utf8_lossy(&out.stderr).trim()))),
    }
}

fn empty_root_cgroup() -> io::Result<()> {
    let home = Path::new(CGROOT).join("init");
    fs::create_dir_all(&home)?;
    for _ in 0..100 {
        let procs = fs::read_to_string(format!("{CGROOT}/cgroup.procs"))?;
        if procs.is_empty() {
            break;
        }
        for pid in procs.lines() {
            let _ = fs::write(home.join("cgroup.procs"), pid);
        }
    }
    Ok(())
}

pub fn free_memory() -> io::Result<u64> {
    let info = fs::read_to_string("/proc/meminfo")?;
    let kb = info.lines().find_map(|l| l.strip_prefix("MemAvailable:")?.split_whitespace().next()?.parse::<u64>().ok());
    kb.map(|kb| kb << 10).ok_or_else(|| Error::other("/proc/meminfo has no MemAvailable"))
}

fn oom_kills(cgroup: &Path) -> u64 {
    let events = fs::read_to_string(cgroup.join("memory.events")).unwrap_or_default();
    events.lines().find_map(|l| l.strip_prefix("oom_kill ")).and_then(|n| n.parse().ok()).unwrap_or(0)
}
