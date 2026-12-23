use libc::*;
use std::fs::File;
use std::io::{self, Error, ErrorKind};
use std::os::unix::fs::FileExt;
use std::ptr::null;
use std::time::{Duration, Instant};

pub const PAGE: u64 = 4096;
const PATIENCE: Duration = Duration::from_secs(5);
const EVENT_STOP: c_int = 128;

#[cfg(target_arch = "aarch64")]
const REGSETS: &[c_int] = &[2, 0x401, 0x405, 0x40a, 0x407, 0x408, 0x409];
#[cfg(target_arch = "x86_64")]
const REGSETS: &[c_int] = &[0x202];

#[cfg(target_arch = "aarch64")]
const SYSCALL_INSN: &[u8] = &[0x01, 0x00, 0x00, 0xd4];
#[cfg(target_arch = "x86_64")]
const SYSCALL_INSN: &[u8] = &[0x0f, 0x05];

#[cfg(target_arch = "aarch64")]
std::arch::global_asm!(
    ".pushsection .rodata",
    ".balign 4",
    "tinecell_loop:",
    "1: cbz x20, 2f",
    "ldp x8, x0, [x19]",
    "ldp x1, x2, [x19, #16]",
    "ldp x3, x4, [x19, #32]",
    "ldr x5, [x19, #48]",
    "svc #0",
    "str x0, [x19, #56]",
    "add x19, x19, #64",
    "sub x20, x20, #1",
    "b 1b",
    "2: brk #0",
    "tinecell_loop_end:",
    ".popsection",
);
#[cfg(target_arch = "x86_64")]
std::arch::global_asm!(
    ".pushsection .rodata",
    "tinecell_loop:",
    "2: test r13, r13",
    "jz 3f",
    "mov rax, [r12]",
    "mov rdi, [r12 + 8]",
    "mov rsi, [r12 + 16]",
    "mov rdx, [r12 + 24]",
    "mov r10, [r12 + 32]",
    "mov r8, [r12 + 40]",
    "mov r9, [r12 + 48]",
    "syscall",
    "mov [r12 + 56], rax",
    "add r12, 64",
    "dec r13",
    "jmp 2b",
    "3: int3",
    "tinecell_loop_end:",
    ".popsection",
);
unsafe extern "C" {
    static tinecell_loop: u8;
    static tinecell_loop_end: u8;
}

fn loop_code() -> &'static [u8] {
    unsafe {
        let (a, b) = (&raw const tinecell_loop, &raw const tinecell_loop_end);
        std::slice::from_raw_parts(a, b.offset_from(a) as usize)
    }
}

pub fn cvt(ret: impl Into<i64>) -> io::Result<i64> {
    match ret.into() {
        -1 => Err(Error::last_os_error()),
        n => Ok(n),
    }
}

fn decode(ret: u64) -> io::Result<u64> {
    match ret as i64 {
        e @ -4095..=-1 => Err(Error::from_raw_os_error(-e as i32)),
        _ => Ok(ret),
    }
}

pub fn round_up(n: u64) -> u64 {
    n.div_ceil(PAGE) * PAGE
}

#[derive(Clone)]
pub struct ThreadState {
    regs: user_regs_struct,
    sets: Vec<(c_int, Vec<u8>)>,
    pub mask: u64,
}

impl ThreadState {
    pub fn restarted(mut self) -> Self {
        #[cfg(target_arch = "x86_64")]
        {
            let r = &mut self.regs;
            if r.orig_rax as i64 >= 0 && matches!(r.rax as i64, -516 | -514..=-512) {
                (r.rax, r.rip) = (r.orig_rax, r.rip - 2);
            }
            r.orig_rax = u64::MAX;
        }
        let _ = &mut self;
        self
    }
}

pub struct Tracee {
    pub tid: pid_t,
    syscall_at: u64,
}

impl Tracee {
    pub fn seize(tid: pid_t, options: c_int) -> io::Result<Self> {
        cvt(unsafe { ptrace(PTRACE_SEIZE, tid, null::<c_void>(), (options | PTRACE_O_TRACESYSGOOD) as c_long) })?;
        Ok(Self { tid, syscall_at: 0 })
    }

    pub fn attached(tid: pid_t, sibling: &Tracee) -> Self {
        Self { tid, syscall_at: sibling.syscall_at }
    }

    pub fn wait(&self) -> io::Result<c_int> {
        let deadline = Instant::now() + PATIENCE;
        unsafe {
            let mut chld: sigset_t = std::mem::zeroed();
            sigemptyset(&mut chld);
            sigaddset(&mut chld, SIGCHLD);
            loop {
                let mut status = 0;
                if cvt(waitpid(self.tid, &mut status, __WALL | WNOHANG))? != 0 {
                    return match WIFSTOPPED(status) {
                        true => Ok(status >> 8),
                        false => Err(Error::other("it exited or was killed")),
                    };
                }
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(Error::new(ErrorKind::TimedOut, "it did not stop in time"));
                }
                let ts = timespec { tv_sec: left.as_secs() as _, tv_nsec: left.subsec_nanos() as _ };
                sigtimedwait(&chld, std::ptr::null_mut(), &ts);
            }
        }
    }

    fn resume(&self, how: c_uint) -> io::Result<()> {
        cvt(unsafe { ptrace(how as _, self.tid, null::<c_void>(), 0 as c_long) }).map(drop)
    }

    pub fn interrupt(&self) -> io::Result<()> {
        cvt(unsafe { ptrace(PTRACE_INTERRUPT, self.tid, null::<c_void>(), 0 as c_long) }).map(drop)
    }

    pub fn wait_interrupted(&self) -> io::Result<()> {
        loop {
            let stop = self.wait()?;
            if stop >> 8 == EVENT_STOP {
                return match stop & 0xff {
                    SIGTRAP => Ok(()),
                    _ => Err(Error::other("it is suspended (SIGSTOP)")),
                };
            }
            if stop >> 8 == 0 && stop & 0xff != SIGTRAP | 0x80 {
                cvt(unsafe { ptrace(PTRACE_CONT, self.tid, null::<c_void>(), (stop & 0xff) as c_long) })?;
            } else {
                self.resume(PTRACE_CONT as _)?;
            }
        }
    }

    pub fn wait_exec(&self) -> io::Result<()> {
        while self.wait()? != SIGTRAP | (PTRACE_EVENT_EXEC << 8) {
            self.resume(PTRACE_CONT as _)?;
        }
        self.resume(PTRACE_SYSCALL as _)?;
        self.wait().map(drop)
    }

    pub fn settle(&self) -> io::Result<()> {
        self.interrupt()?;
        self.resume(PTRACE_CONT as _)?;
        self.wait_interrupted()
    }

    pub fn detach(&self) {
        unsafe { ptrace(PTRACE_DETACH, self.tid, null::<c_void>(), 0 as c_long) };
    }

    fn regset(&self, request: c_uint, set: c_int, buf: &mut [u8]) -> io::Result<usize> {
        let mut iov = iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
        cvt(unsafe { ptrace(request as _, self.tid, set as usize as *mut c_void, &mut iov) })?;
        Ok(iov.iov_len)
    }

    fn regs(&self) -> io::Result<user_regs_struct> {
        let mut r: user_regs_struct = unsafe { std::mem::zeroed() };
        let bytes = unsafe { std::slice::from_raw_parts_mut((&raw mut r).cast(), size_of_val(&r)) };
        self.regset(PTRACE_GETREGSET as _, 1, bytes)?;
        Ok(r)
    }

    fn set_regs(&self, r: &user_regs_struct) -> io::Result<()> {
        let mut r = *r;
        let bytes = unsafe { std::slice::from_raw_parts_mut((&raw mut r).cast(), size_of_val(&r)) };
        self.regset(PTRACE_SETREGSET as _, 1, bytes).map(drop)
    }

    pub fn set_mask(&self, mask: u64) -> io::Result<()> {
        cvt(unsafe { ptrace(PTRACE_SETSIGMASK as _, self.tid, 8usize as *mut c_void, &mask) }).map(drop)
    }

    pub fn save(&self) -> io::Result<ThreadState> {
        let mut mask = 0u64;
        cvt(unsafe { ptrace(PTRACE_GETSIGMASK as _, self.tid, 8usize as *mut c_void, &mut mask) })?;
        let mut sets = vec![];
        for &set in REGSETS {
            let mut buf = vec![0; 16384];
            if let Ok(n) = self.regset(PTRACE_GETREGSET as _, set, &mut buf) {
                buf.truncate(n);
                sets.push((set, buf));
            }
        }
        Ok(ThreadState { regs: self.regs()?, sets, mask })
    }

    pub fn load(&self, s: &ThreadState) -> io::Result<()> {
        for (set, bytes) in &s.sets {
            self.regset(PTRACE_SETREGSET as _, *set, &mut bytes.clone())?;
        }
        self.set_regs(&s.regs)?;
        self.set_mask(s.mask)
    }

    pub fn find_syscall(&mut self, mem: &File, vdso: (u64, u64)) -> io::Result<()> {
        let mut code = vec![0; (vdso.1 - vdso.0) as usize];
        mem.read_exact_at(&mut code, vdso.0)?;
        let step = if cfg!(target_arch = "aarch64") { 4 } else { 1 };
        let at = (0..code.len()).step_by(step).find(|&i| code[i..].starts_with(SYSCALL_INSN));
        self.syscall_at = vdso.0 + at.ok_or_else(|| Error::other("the vdso has no system call instruction"))? as u64;
        Ok(())
    }

    pub fn syscall(&self, nr: c_long, args: [u64; 6]) -> io::Result<u64> {
        self.start_syscall(nr, args)?;
        self.finish_syscall()
    }

    pub fn start_syscall(&self, nr: c_long, args: [u64; 6]) -> io::Result<()> {
        let mut r = self.regs()?;
        #[cfg(target_arch = "aarch64")]
        {
            r.regs[..6].copy_from_slice(&args);
            (r.regs[8], r.pc) = (nr as u64, self.syscall_at);
        }
        #[cfg(target_arch = "x86_64")]
        {
            [r.rdi, r.rsi, r.rdx, r.r10, r.r8, r.r9] = args;
            (r.rax, r.orig_rax, r.rip) = (nr as u64, u64::MAX, self.syscall_at);
        }
        self.set_regs(&r)?;
        self.resume(PTRACE_SYSCALL as _)?;
        self.expect(SIGTRAP | 0x80)?;
        self.resume(PTRACE_SYSCALL as _)
    }

    pub fn finish_syscall(&self) -> io::Result<u64> {
        self.expect(SIGTRAP | 0x80)?;
        let r = self.regs()?;
        #[cfg(target_arch = "aarch64")]
        return decode(r.regs[0]);
        #[cfg(target_arch = "x86_64")]
        return decode(r.rax);
    }

    pub fn expect(&self, want: c_int) -> io::Result<()> {
        match self.wait()? {
            got if got == want => Ok(()),
            got => Err(Error::other(format!("unexpected stop {got:#x} instead of {want:#x}"))),
        }
    }
}

pub struct Script {
    pub base: u64,
    data: Vec<u8>,
    calls: Vec<[u64; 8]>,
    labels: Vec<(&'static str, Option<u64>)>,
}

impl Script {
    pub fn new(base: u64) -> Self {
        Self { base, data: vec![], calls: vec![], labels: vec![] }
    }

    pub fn data(&mut self, bytes: &[u8]) -> u64 {
        self.data.resize(self.data.len().next_multiple_of(16), 0);
        let at = self.base + PAGE + self.data.len() as u64;
        self.data.extend(bytes);
        at
    }

    pub fn call<const N: usize>(&mut self, label: &'static str, nr: c_long, args: [u64; N]) {
        let mut c = [0; 8];
        c[0] = nr as u64;
        c[1..=N].copy_from_slice(&args);
        self.calls.push(c);
        self.labels.push((label, None));
    }

    pub fn returning(&mut self, value: u64) {
        self.labels.last_mut().unwrap().1 = Some(value);
    }

    fn table(&self) -> u64 {
        PAGE + (self.data.len() as u64).next_multiple_of(64)
    }

    pub fn size(&self) -> u64 {
        round_up(self.table() + self.calls.len() as u64 * 64)
    }

    pub fn map(&self, t: &Tracee, size: u64) -> io::Result<()> {
        let prot = (PROT_READ | PROT_WRITE | PROT_EXEC) as u64;
        let flags = (MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE) as u64;
        t.syscall(SYS_mmap, [self.base, size, prot, flags, u64::MAX, 0]).map(drop)
    }

    pub fn unmap(&self, t: &Tracee, size: u64) -> io::Result<()> {
        t.syscall(SYS_munmap, [self.base, size, 0, 0, 0, 0]).map(drop)
    }

    pub fn run(&mut self, t: &Tracee, mem: &File) -> io::Result<Vec<u64>> {
        let table = self.base + self.table();
        let bytes = |c: &[[u64; 8]]| c.iter().flatten().flat_map(|n| n.to_ne_bytes()).collect::<Vec<u8>>();
        mem.write_all_at(loop_code(), self.base)?;
        mem.write_all_at(&self.data, self.base + PAGE)?;
        mem.write_all_at(&bytes(&self.calls), table)?;

        let mut r = t.regs()?;
        #[cfg(target_arch = "aarch64")]
        {
            (r.pc, r.regs[19], r.regs[20]) = (self.base, table, self.calls.len() as u64);
        }
        #[cfg(target_arch = "x86_64")]
        {
            (r.rip, r.r12, r.r13, r.orig_rax) = (self.base, table, self.calls.len() as u64, u64::MAX);
        }
        t.set_regs(&r)?;
        t.resume(PTRACE_CONT as _)?;
        t.expect(SIGTRAP)?;

        let mut back = vec![0; self.calls.len() * 64];
        mem.read_exact_at(&mut back, table)?;
        mem.read_exact_at(&mut self.data, self.base + PAGE)?;
        let mut out = vec![];
        for (row, (label, want)) in back.chunks(64).zip(&self.labels) {
            let got = decode(u64::from_ne_bytes(row[56..].try_into().unwrap())).map_err(|e| Error::new(e.kind(), format!("{label}: {e}")))?;
            if want.is_some_and(|w| w != got) {
                return Err(Error::other(format!("{label}: got {got:#x}, not {:#x}", want.unwrap())));
            }
            out.push(got);
        }
        Ok(out)
    }

    pub fn read(&self, at: u64, len: usize) -> &[u8] {
        let i = (at - self.base - PAGE) as usize;
        &self.data[i..i + len]
    }
}
