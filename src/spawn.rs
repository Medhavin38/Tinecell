use libc::*;
use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr::{null, null_mut};

pub const HOST_ID: u32 = 100_000;

pub struct Command<'a> {
    pub state_dir: &'a CStr,
    pub overlay: &'a CStr,
    pub cwd: &'a CStr,
    pub cmd: Option<&'a CStr>,
    pub join: Option<&'a Process>,
    pub env: &'a [CString],
    pub stdin: Option<&'a OwnedFd>,
    pub stdout: Option<&'a OwnedFd>,
    pub stderr: Option<&'a OwnedFd>,
    pub cgroup: &'a OwnedFd,
    pub userns: &'a OwnedFd,
    pub netns: &'a OwnedFd,
    pub filter: &'a [sock_filter],
}

pub struct Process {
    pub pidfd: OwnedFd,
    pid: pid_t,
    is_init: bool,
    reaped: bool,
}

impl Process {
    pub fn kill(&self) {
        unsafe {
            if !self.is_init {
                kill(-self.pid, SIGKILL);
            }
            syscall(SYS_pidfd_send_signal, self.pidfd.as_raw_fd(), SIGKILL, null::<siginfo_t>(), 0);
        }
    }

    pub fn is_running(&self) -> bool {
        let mut p = pollfd { fd: self.pidfd.as_raw_fd(), events: POLLIN, revents: 0 };
        unsafe { poll(&mut p, 1, 0) == 0 }
    }

    pub fn reap(&mut self) -> io::Result<i32> {
        let mut info: siginfo_t = unsafe { std::mem::zeroed() };
        loop {
            if unsafe { waitid(P_PIDFD, self.pidfd.as_raw_fd() as id_t, &mut info, WEXITED | __WALL) } == 0 {
                break;
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
        self.reaped = true;
        let status = unsafe { info.si_status() };
        Ok(if info.si_code == CLD_EXITED { status } else { 128 + status })
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if !self.reaped {
            self.kill();
            let _ = self.reap();
        }
    }
}

struct Ctx {
    state_dir: *const c_char,
    overlay: *const c_char,
    cwd: *const c_char,
    argv: *const *const c_char,
    envp: *const *const c_char,
    stdio: [RawFd; 3],
    userns: RawFd,
    netns: RawFd,
    join: RawFd,
    is_holder: bool,
    filter: sock_fprog,
    failed: Option<&'static str>,
    errno: c_int,
}

const NEW_NAMESPACES: c_int = CLONE_NEWNS | CLONE_NEWIPC | CLONE_NEWUTS | CLONE_NEWCGROUP;

pub fn spawn(c: &Command) -> io::Result<Process> {
    let (sh, dash_c, cmd) = (c"/bin/sh".as_ptr(), c"-c".as_ptr(), c.cmd.map_or(null(), CStr::as_ptr));
    let argv = match (c.cmd, c.join) {
        (None, _) => [c"/bin/sleep".as_ptr(), c"2147483647".as_ptr(), null(), null(), null(), null()],
        (_, Some(_)) => [sh, dash_c, cmd, null(), null(), null()],
        (_, None) => [sh, dash_c, c"/bin/sh -c \"$1\"; exit $?".as_ptr(), sh, cmd, null()],
    };
    let envp: Vec<_> = c.env.iter().map(|e| e.as_ptr()).chain([null()]).collect();
    let mut ctx = Ctx {
        state_dir: c.state_dir.as_ptr(),
        overlay: c.overlay.as_ptr(),
        cwd: c.cwd.as_ptr(),
        argv: argv.as_ptr(),
        envp: envp.as_ptr(),
        stdio: [c.stdin, c.stdout, c.stderr].map(|f| f.map_or(-1, |f| f.as_raw_fd())),
        userns: c.userns.as_raw_fd(),
        netns: c.netns.as_raw_fd(),
        join: c.join.map_or(-1, |p| p.pidfd.as_raw_fd()),
        is_holder: c.cmd.is_none(),
        filter: sock_fprog { len: c.filter.len() as u16, filter: c.filter.as_ptr() as *mut _ },
        failed: None,
        errno: 0,
    };

    const STACK: usize = 64 * 1024;
    let mut stack = Vec::<u128>::with_capacity(STACK / 16);
    let mut pidfd: RawFd = -1;
    let mut args: clone_args = unsafe { std::mem::zeroed() };
    args.flags = (CLONE_VM | CLONE_VFORK | CLONE_PIDFD) as u64 | CLONE_INTO_CGROUP | CLONE_CLEAR_SIGHAND;
    match c.join {
        Some(holder) => {
            if unsafe { setns(holder.pidfd.as_raw_fd(), CLONE_NEWPID) } == -1 {
                return Err(io::Error::last_os_error());
            }
        }
        None => args.flags |= NEW_NAMESPACES as u32 as u64 | CLONE_NEWPID as u64,
    }
    args.pidfd = &mut pidfd as *mut _ as u64;
    args.stack = stack.as_mut_ptr() as u64;
    args.stack_size = STACK as u64;
    args.cgroup = c.cgroup.as_raw_fd() as u64;

    let ret = unsafe {
        let (mut all, mut old): (sigset_t, sigset_t) = std::mem::zeroed();
        sigfillset(&mut all);
        pthread_sigmask(SIG_SETMASK, &all, &mut old);
        let ret = clone3(&args, child, &mut ctx);
        pthread_sigmask(SIG_SETMASK, &old, null_mut());
        ret
    };
    if ret < 0 {
        let e = io::Error::from_raw_os_error(-ret as i32);
        return Err(io::Error::new(e.kind(), format!("starting a process in the sandbox (EAGAIN means it is at its pids limit): {e}")));
    }
    let mut p = Process { pidfd: unsafe { OwnedFd::from_raw_fd(pidfd) }, pid: ret as pid_t, is_init: c.join.is_none(), reaped: false };
    if let Some(stage) = ctx.failed {
        p.reap()?;
        let e = io::Error::from_raw_os_error(ctx.errno);
        return Err(io::Error::new(e.kind(), format!("sandbox setup failed at {stage}: {e}")));
    }
    Ok(p)
}

unsafe fn clone3(args: &clone_args, f: unsafe extern "C" fn(*mut Ctx) -> !, ctx: *mut Ctx) -> c_long {
    let ret: c_long;
    #[cfg(target_arch = "x86_64")]
    unsafe {
        std::arch::asm!(
            "syscall", "test rax, rax", "jnz 2f",
            "xor ebp, ebp", "mov rdi, r12", "call r13", "ud2",
            "2:",
            inlateout("rax") SYS_clone3 => ret,
            in("rdi") args, in("rsi") size_of::<clone_args>(),
            in("r12") ctx, in("r13") f,
            lateout("rcx") _, lateout("r11") _,
        )
    };
    #[cfg(target_arch = "aarch64")]
    unsafe {
        std::arch::asm!(
            "svc 0", "cbnz x0, 2f",
            "mov x29, xzr", "mov x0, x20", "blr x21", "brk 1",
            "2:",
            inlateout("x0") args as *const _ as c_long => ret,
            in("x1") size_of::<clone_args>(), in("x8") SYS_clone3,
            in("x20") ctx, in("x21") f,
        )
    };
    ret
}

pub fn new_netns() -> io::Result<OwnedFd> {
    let make = || -> io::Result<OwnedFd> {
        unsafe {
            if unshare(CLONE_NEWNET) == -1 {
                return Err(io::Error::last_os_error());
            }
            let s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
            if s == -1 {
                return Err(io::Error::last_os_error());
            }
            let s = OwnedFd::from_raw_fd(s);
            let mut ifr: ifreq = std::mem::zeroed();
            ifr.ifr_name[0] = b'l' as c_char;
            ifr.ifr_name[1] = b'o' as c_char;
            ifr.ifr_ifru.ifru_flags = IFF_UP as c_short;
            if ioctl(s.as_raw_fd(), SIOCSIFFLAGS as _, &ifr) == -1 {
                return Err(io::Error::last_os_error());
            }
        }
        std::fs::write("/proc/sys/net/ipv4/tcp_max_tw_buckets", "0")?;
        Ok(std::fs::File::open("/proc/thread-self/ns/net")?.into())
    };
    std::thread::scope(|s| s.spawn(make).join().unwrap())
        .map_err(|e| io::Error::new(e.kind(), format!("creating a network namespace: {e}")))
}

unsafe extern "C" fn child(ctx: *mut Ctx) -> ! {
    unsafe {
        let c = &mut *ctx;
        macro_rules! check {
            ($stage:literal, $call:expr) => {
                if $call as c_long == -1 {
                    c.errno = *__errno_location();
                    c.failed = Some($stage);
                    _exit(127);
                }
            };
        }
        let none = null::<c_char>();
        let (dot, nil) = (c".".as_ptr(), null::<c_void>());

        check!("setsid", setsid());
        if c.join >= 0 {
            check!("join namespaces", setns(c.join, NEW_NAMESPACES | CLONE_NEWNET));
        } else {
            check!("private mounts", mount(none, c"/".as_ptr(), none, MS_REC | MS_PRIVATE, nil));
            check!("state dir", chdir(c.state_dir));
            check!("overlay", mount(c"overlay".as_ptr(), c"m".as_ptr(), c"overlay".as_ptr(), MS_NOSUID | MS_NODEV, c.overlay.cast()));
            check!("dev", mount(c"dev".as_ptr(), c"m/dev".as_ptr(), none, MS_BIND, nil));
            check!("dev read-only", mount(none, c"m/dev".as_ptr(), none, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NOEXEC, nil));
            check!("proc", mount(c"proc".as_ptr(), c"m/proc".as_ptr(), c"proc".as_ptr(), MS_NOSUID | MS_NODEV | MS_NOEXEC, nil));

            check!("network namespace", setns(c.netns, CLONE_NEWNET));
            check!("hostname", sethostname(c"sandbox".as_ptr(), 7));

            check!("new root", chdir(c"m".as_ptr()));
            check!("pivot_root", syscall(SYS_pivot_root, dot, dot));
            check!("detach host", umount2(dot, MNT_DETACH));
        }
        check!("root dir", chdir(c"/".as_ptr()));

        for (to, mut from) in c.stdio.into_iter().enumerate() {
            if from < 0 {
                from = open(c"/dev/null".as_ptr(), O_RDWR | O_CLOEXEC);
                check!("/dev/null", from);
            }
            check!("stdio", dup2(from, to as c_int));
        }

        check!("user namespace", setns(c.userns, CLONE_NEWUSER));
        for cap in 0..64 {
            if KEEP_CAPS & (1 << cap) == 0 && prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) == -1 && *__errno_location() != EINVAL {
                check!("drop capabilities", -1);
            }
        }
        check!("setgroups", syscall(SYS_setgroups, 0, nil));
        check!("setgid", syscall(SYS_setresgid, 0, 0, 0));
        check!("setuid", syscall(SYS_setresuid, 0, 0, 0));
        check!("cwd", chdir(c.cwd));

        umask(0o022);
        let nofile = rlimit { rlim_cur: 1024, rlim_max: 65536 };
        check!("nofile limit", setrlimit(RLIMIT_NOFILE, &nofile));
        check!("core limit", setrlimit(RLIMIT_CORE, &rlimit { rlim_cur: 0, rlim_max: 0 }));
        signal(SIGPIPE, SIG_DFL);
        if c.is_holder {
            signal(SIGCHLD, SIG_IGN);
        }
        let mut empty: sigset_t = std::mem::zeroed();
        sigemptyset(&mut empty);
        sigprocmask(SIG_SETMASK, &empty, null_mut());

        check!("close fds", syscall(SYS_close_range, 3, u32::MAX, 0));
        check!("no_new_privs", prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0));
        check!("seccomp", syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &c.filter));
        execve((*c.argv).cast(), c.argv, c.envp);
        check!("exec of /bin/sh, or /bin/sleep for a live sandbox", -1);
        _exit(127)
    }
}

const KEEP_CAPS: u64 = {
    let keep = [0, 1, 3, 4, 5, 6, 7, 8, 10, 18, 31];
    let (mut mask, mut i) = (0, 0);
    while i < keep.len() {
        mask |= 1 << keep[i];
        i += 1;
    }
    mask
};

const DENY: &[c_long] = &[
    SYS_unshare, SYS_setns, SYS_mount, SYS_umount2, SYS_pivot_root, SYS_move_mount, SYS_open_tree,
    SYS_fsopen, SYS_fsconfig, SYS_fsmount, SYS_fspick, SYS_mount_setattr,
    SYS_bpf, SYS_perf_event_open, SYS_userfaultfd, SYS_io_uring_setup, SYS_io_uring_enter, SYS_io_uring_register,
    SYS_keyctl, SYS_add_key, SYS_request_key, SYS_kexec_load, SYS_kexec_file_load,
    SYS_init_module, SYS_finit_module, SYS_delete_module, SYS_open_by_handle_at, SYS_name_to_handle_at,
    SYS_fanotify_init, SYS_reboot, SYS_swapon, SYS_swapoff, SYS_syslog, SYS_acct, SYS_quotactl, SYS_quotactl_fd,
    SYS_settimeofday, SYS_clock_settime, SYS_clock_adjtime, SYS_personality, SYS_kcmp, SYS_vhangup,
    #[cfg(target_arch = "x86_64")] SYS_iopl,
    #[cfg(target_arch = "x86_64")] SYS_ioperm,
    #[cfg(target_arch = "x86_64")] SYS_modify_ldt,
];

pub fn seccomp_filter() -> Vec<sock_filter> {
    #[cfg(target_arch = "x86_64")]
    const ARCH: u32 = 0xC000_003E;
    #[cfg(target_arch = "aarch64")]
    const ARCH: u32 = 0xC000_00B7;
    const LAST_REVIEWED_SYSCALL: u32 = 462;
    const NS_FLAGS: i32 = CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET;

    let op = |code: u32, k: u32, jt: u8, jf: u8| sock_filter { code: code as u16, jt, jf, k };
    let load = |offset| op(BPF_LD | BPF_W | BPF_ABS, offset, 0, 0);
    let ret = |action| op(BPF_RET | BPF_K, action, 0, 0);
    let fail = |errno: i32| ret(SECCOMP_RET_ERRNO | errno as u32);
    let jeq = |k, jt, jf| op(BPF_JMP | BPF_JEQ | BPF_K, k, jt, jf);
    let allow = ret(SECCOMP_RET_ALLOW);
    let (nr, arch, arg0) = (0, 4, 16);

    let mut f = vec![load(arch), jeq(ARCH, 1, 0), ret(SECCOMP_RET_KILL_PROCESS), load(nr)];
    f.extend([op(BPF_JMP | BPF_JGT | BPF_K, LAST_REVIEWED_SYSCALL, 0, 1), fail(ENOSYS)]);
    for &n in DENY {
        f.extend([jeq(n as u32, 0, 1), fail(EPERM)]);
    }
    f.extend([jeq(SYS_clone3 as u32, 0, 1), fail(ENOSYS)]);
    f.extend([jeq(SYS_clone as u32, 0, 4), load(arg0), op(BPF_JMP | BPF_JSET | BPF_K, NS_FLAGS as u32, 0, 1), fail(EPERM), allow]);
    f.extend([jeq(SYS_socket as u32, 0, 7), load(arg0)]);
    f.extend([jeq(AF_UNIX as u32, 3, 0), jeq(AF_INET as u32, 2, 0), jeq(AF_INET6 as u32, 1, 0), jeq(AF_NETLINK as u32, 0, 1)]);
    f.extend([allow, fail(EAFNOSUPPORT)]);
    f.push(allow);
    f
}
