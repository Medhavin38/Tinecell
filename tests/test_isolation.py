import asyncio
import glob
import os
import subprocess
import sys
import time

import pytest

from tinecell import Orchestrator

PY = "python3 -c {!r}"


def sh(orch, cmd, **kw):
    async def go():
        return await (await orch.create()).step(cmd, **kw)

    return asyncio.run(asyncio.wait_for(go(), 50))


def test_timeout_kills_background_processes_too(orch):
    start, secs = time.monotonic(), 10**6 + os.getpid()
    r = sh(orch, f"echo hi; (setsid sleep {secs} &) ; sleep {secs}", timeout=0.5)
    assert r.timed_out and r.stdout == "hi\n" and time.monotonic() - start < 3
    assert subprocess.run(["grep", "-lsz", str(secs), *glob.glob("/proc/[0-9]*/cmdline")], capture_output=True, text=True).stdout.split() == []


def test_background_process_does_not_outlive_step(orch):
    start = time.monotonic()
    assert sh(orch, "sleep 30 & echo ok").stdout == "ok\n"
    assert time.monotonic() - start < 3


def test_memory_bomb(orch):
    r = sh(orch, PY.format("x = bytearray(1 << 30)"), timeout=30)
    assert r.oom_killed and r.exit_code == 137


@pytest.mark.parametrize("cmd", ["cat /dev/zero > /tmp/fill", "cat /dev/zero"], ids=["disk", "stdout"])
def test_filling_disk_or_stdout_hits_own_limit(orch, cmd):
    async def go():
        env = await orch.create()
        r = await env.step(cmd, timeout=30, max_output=1000)
        assert r.oom_killed and len(r.stdout_view) <= 1000
        await env.reset()
        for _ in range(50):
            r = await env.step("echo recovered")
            if r.exit_code == 0:
                return
            await asyncio.sleep(0.05)
        raise AssertionError("sandbox unusable after reset")

    asyncio.run(asyncio.wait_for(go(), 50))


def test_fork_bomb(orch):
    async def go():
        env = await orch.create()
        await env.step("f() { f | f & }; f; sleep 2", timeout=5)
        refused = [int(open(p).read().split()[1]) for p in glob.glob(f"/sys/fs/cgroup/tinecell-{os.getpid()}-*/[0-9]*/pids.events")]
        assert max(refused) > 0
        assert (await env.step("echo ok")).stdout == "ok\n"

    asyncio.run(asyncio.wait_for(go(), 50))


def test_default_ceiling_leaves_memory_for_other_programs():
    def ceilings():
        return {p: open(p).read().strip() for p in glob.glob("/sys/fs/cgroup/tinecell*/memory.max")}

    before = ceilings()
    free = next(int(l.split()[1]) for l in open("/proc/meminfo") if l.startswith("MemAvailable")) << 10
    with Orchestrator("/images/base"):
        new = [int(v) for p, v in ceilings().items() if p not in before]
    assert len(new) == 1 and 0.7 * free < new[0] < 0.9 * free


def test_total_memory_ceiling_protects_the_host():
    with Orchestrator("/images/base", memory_mb=4096, total_memory_mb=64) as o:
        r = sh(o, PY.format("x = bytearray(1 << 28)"), timeout=30)
        assert r.oom_killed and r.exit_code == 137


def test_cpu_limit(orch):
    code = "import time,os\ne=time.time()+1\nwhile time.time()<e: pass\n"
    r = sh(orch, f"for i in 1 2 3 4; do python3 -c '{code}' & done; wait; cat /proc/self/cgroup; times")
    user = sum(float(t.split("m")[0]) * 60 + float(t.split("m")[1].rstrip("s")) for t in r.stdout.splitlines()[-1].split())
    assert user < 1.6, r.stdout


def test_no_network_but_loopback_works(orch):
    code = """
import socket, threading
s = socket.create_server(("127.0.0.1", 8000))
threading.Thread(target=lambda: s.accept()[0].send(b"lo"), daemon=True).start()
print(socket.create_connection(("127.0.0.1", 8000)).recv(2))
for target in [("1.1.1.1", 443), ("172.17.0.1", 80), ("169.254.169.254", 80)]:
    try: socket.create_connection(target, 2); print("REACHED", target)
    except OSError as e: print(e.errno)
for family in (socket.AF_VSOCK, socket.AF_ALG, socket.AF_PACKET):
    try: socket.socket(family, socket.SOCK_STREAM); print("OPENED", family)
    except OSError as e: print(e.errno)
import fcntl, struct
q = socket.socket()
up = lambda n: struct.unpack("16xh", fcntl.ioctl(q, 0x8913, struct.pack("16s16x", n.encode()))[:18])[0] & 1
print([n for _, n in socket.if_nameindex() if up(n)], len(open("/proc/net/route").readlines()))
"""
    r = sh(orch, "python3 -", stdin=code.encode())
    assert r.stdout == "b'lo'\n" + "101\n" * 3 + "97\n" * 3 + "['lo'] 1\n", r.stderr


def test_reused_network_namespace_carries_nothing_over(orch):
    code = """
import os, socket
print(os.readlink("/proc/self/ns/net"))
s = socket.socket(); s.bind(("127.0.0.1", 8000)); s.listen()
c = socket.create_connection(("127.0.0.1", 8000)); a = s.accept()[0]
a.close(); c.recv(1); c.close()
socket.socket(socket.AF_UNIX).bind("\\0abstract")
os.fork() or os.execvp("sleep", ["sleep", "60"])
"""
    rs = [sh(orch, "python3 -", stdin=code.encode()) for _ in range(5)]
    assert all(r.exit_code == 0 for r in rs), rs
    assert len({r.stdout for r in rs}) == 1


def test_cannot_see_or_touch_host(orch):
    fd = os.open("/etc/shadow", os.O_RDONLY)
    os.set_inheritable(fd, True)
    os.environ["HOST_SECRET"] = "leak"
    try:
        r = sh(orch, "ls /proc/self/fd | wc -l; ls -d /proc/[0-9]* | wc -l; env; hostname; ls /work /images /run/tinecell; wc -l < /proc/self/mounts; cat /proc/self/cgroup")
    finally:
        os.close(fd)
    out = r.stdout.splitlines()
    assert out[0] == "4"
    assert int(out[1]) <= 5
    assert "leak" not in r.stdout and "sandbox" in out
    assert out[-2:] == ["3", "0::/"], out


@pytest.mark.parametrize("cmd", [
    "unshare -m true", "unshare -U true", "mount -t tmpfs x /mnt", "mount -o remount,rw /dev", "umount /proc",
    "mknod /tmp/sda b 8 0", "echo 1 > /proc/sys/kernel/panic", "echo x > /proc/sys/kernel/core_pattern",
    "echo b > /proc/sysrq-trigger", "hostname pwned", "touch /dev/x", "chmod 777 /dev/null",
    "echo 200000 > /proc/1/uid_map", "nsenter -t 1 -m true", "dmesg",
])
def test_privileged_operations_fail(orch, cmd):
    r = sh(orch, cmd)
    assert r.exit_code not in (0, 127), (r.exit_code, r.stdout, r.stderr)


def test_seccomp_and_credentials(orch):
    code = """
import ctypes, os, platform
libc = ctypes.CDLL(None, use_errno=True)
def call(n, *a):
    ctypes.set_errno(0); r = libc.syscall(n, *a); return r if r >= 0 else -ctypes.get_errno()
arm = platform.machine() == "aarch64"
keyctl, bpf, clone = (219, 280, 220) if arm else (250, 321, 56)
print(call(keyctl, 0, -4, 1), call(bpf, 0, 0, 0), call(425, 1, 0), call(435, 0, 0), call(9999), call(clone, 0x10000000 | 17, 0, 0, 0, 0))
s = dict(l.split(":\\t", 1) for l in open("/proc/self/status").read().splitlines() if ":\\t" in l)
print(s["Seccomp"], s["NoNewPrivs"], int(s["CapEff"], 16) >> 21 & 1, s["Groups"].strip())
print(open("/proc/self/uid_map").read().split(), os.getuid(), os.stat("/etc/passwd").st_uid, os.stat("/").st_uid)
os.chown("/etc/passwd", 1000, 1000); print(os.stat("/etc/passwd").st_uid)
"""
    r = sh(orch, "python3 -", stdin=code.encode())
    assert r.stdout.splitlines() == ["-1 -1 -1 -38 -38 -1", "2 1 0 ", "['0', '100000', '65536'] 0 0 0", "1000"], r.stdout + r.stderr


def test_image_is_never_modified(orch):
    before = os.stat("/images/base/etc/passwd")
    sh(orch, "rm -rf /etc /usr/share; echo x > /new")
    after = os.stat("/images/base/etc/passwd")
    assert (before.st_mtime_ns, before.st_uid, before.st_ino) == (after.st_mtime_ns, after.st_uid, after.st_ino)
    assert not os.path.exists("/images/base/new")


def test_sigkilled_orchestrator_is_swept_by_the_next_one():
    code = """
import asyncio, os, signal, tinecell
async def go():
    o = tinecell.Orchestrator("/images/base")
    envs = [await o.create() for _ in range(3)]
    ts = [asyncio.ensure_future(e.step("sleep 4242")) for e in envs]
    await asyncio.sleep(0.5); print(os.getpid(), flush=True); os.kill(os.getpid(), signal.SIGKILL)
asyncio.run(go())
"""
    p = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    name = f"tinecell-{p.stdout.strip()}-0"
    assert os.path.exists(f"/sys/fs/cgroup/{name}"), p.stderr
    subprocess.run([sys.executable, "-c", "import tinecell; tinecell.Orchestrator('/images/base')"], check=True)
    assert not os.path.exists(f"/sys/fs/cgroup/{name}") and not os.path.exists(f"/run/tinecell/{name}")
    assert name not in open("/proc/mounts").read()
