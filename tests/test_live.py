import asyncio
import glob
import os
import time

import pytest

from test_isolation import PY

SERVER = "mkdir -p /srv && cd /srv && echo v1 > index.html && (python3 -m http.server 8000 >/dev/null 2>&1 &)"
GET = "python3 -c \"import urllib.request as u; print(u.urlopen('http://127.0.0.1:8000/index.html', timeout=5).read().decode(), end='')\""
WAIT = f"for i in $(seq 100); do {GET} 2>/dev/null && exit; sleep 0.05; done; exit 1"


def run(coro):
    return asyncio.run(asyncio.wait_for(coro, 50))


def procs(marker):
    found = []
    for p in glob.glob("/proc/[0-9]*/cmdline"):
        try:
            if marker.encode() in open(p, "rb").read():
                found.append(int(p.split("/")[2]))
        except OSError:
            pass
    return found


async def started(marker):
    for _ in range(100):
        if procs(marker):
            return True
        await asyncio.sleep(0.02)
    return False


async def gone(marker):
    for _ in range(100):
        if not procs(marker):
            return True
        await asyncio.sleep(0.02)
    return False


def marker():
    marker.n = getattr(marker, "n", 0) + 1
    return str(10**7 + os.getpid() * 100 + marker.n)


def test_server_survives_steps_and_sees_new_files(orch):
    async def go():
        env = await orch.create(live=True)
        assert (await env.step(SERVER)).exit_code == 0
        assert (await env.step(WAIT)).stdout == "v1\n"
        await env.step("echo v2 > /srv/index.html")
        assert (await env.step(GET)).stdout == "v2\n"
        r = await env.step("cat; echo e >&2; exit 7", stdin=b"in", cwd="/srv", env={"A": "b"})
        assert (r.exit_code, r.stdout, r.stderr) == (7, "in", "e\n")
        assert (await env.step("kill -TERM $$")).exit_code == 143
        with pytest.raises(FileNotFoundError, match="cwd"):
            await env.step("true", cwd="/nope")
        assert (await env.step(GET)).stdout == "v2\n"

    run(go())


def test_idle_live_sandbox_has_no_processes(orch):
    async def go():
        env, m = await orch.create(live=True), marker()
        path = max(glob.glob(f"/sys/fs/cgroup/tinecell-{os.getpid()}-*/[0-9]*"), key=lambda p: os.stat(p).st_ino)
        count = lambda: int(open(f"{path}/pids.current").read())
        await env.step("touch /a")
        assert count() == 0
        await env.step(f"sleep {m} & echo $! > /pid")
        assert count() == 2
        await env.step("kill $(cat /pid); sleep 0.1")
        assert count() == 0
        await env.step("sleep 1000 & echo $! > /pid")
        for _ in range(10):
            await env.step("for i in 1 2 3 4 5 6 7 8 9 10; do (true &) ; done; sleep 0.02")
        assert count() == 2
        await env.step("kill $(cat /pid); sleep 0.1")
        assert count() == 0
        assert (await env.step("ls /a")).stdout == "/a\n"

    run(go())


def test_reset_and_drop_kill_processes(orch):
    async def go():
        env, m = await orch.create(live=True), marker()
        await env.step(f"touch /x; setsid sleep {m} &")
        assert await started(m)
        await env.reset()
        assert not procs(m)
        assert (await env.step("ls /x")).exit_code != 0
        await env.step(f"sleep {m} &")
        assert await started(m)
        del env
        assert await gone(m)

    run(go())


def test_steps_run_side_by_side_and_fork_waits_for_them(orch):
    async def go():
        env = await orch.create(live=True)
        t = time.monotonic()
        slow = [asyncio.ensure_future(env.step(f"echo {i} > /tmp/{i}; sleep 1; cat /tmp/*")) for i in range(5)]
        quick = asyncio.ensure_future(env.step("sleep 9", timeout=0.3))
        await asyncio.sleep(0.4)
        child = await env.fork()
        assert (await child.step("cat /tmp/*")).stdout.split() == list("01234") and 0.9 < time.monotonic() - t < 2
        assert [(r.exit_code, r.stdout.split()) for r in await asyncio.gather(*slow)] == [(0, list("01234"))] * 5
        assert (await quick).timed_out
        for _ in range(20):
            rs = await asyncio.gather(*(env.step(f"echo {i}") for i in range(20)))
            assert [r.stdout for r in rs] == [f"{i}\n" for i in range(20)]
        jobs = [asyncio.ensure_future(env.step("sleep 0.2")) for _ in range(3)]
        await asyncio.sleep(0.05)
        await env.reset()
        assert all(j.done() for j in jobs) and (await env.step("ls /tmp")).stdout == ""

    run(go())


def test_timeout_and_cancel_spare_earlier_processes(orch):
    async def go():
        env, old, new = await orch.create(live=True), marker(), marker()
        await env.step(f"sleep {old} &")
        r = await env.step(f"echo hi; sleep {new} & sleep {new}", timeout=0.5)
        assert r.timed_out and r.stdout == "hi\n" and await gone(new) and procs(old)
        for delay in (0, 0.001, 0.003, 0.2):
            t = asyncio.ensure_future(env.step(f"sleep {new}"))
            await asyncio.sleep(delay)
            t.cancel()
            await asyncio.gather(t, return_exceptions=True)
        assert await gone(new) and procs(old)
        assert (await env.step("echo ok")).stdout == "ok\n"

    run(go())


def test_fork_while_running(orch):
    async def go():
        a = await orch.create(live=True)
        await a.step("rm /etc/hostname; rm -rf /etc/apt && mkdir /etc/apt && touch /etc/apt/only; mv /usr/share/doc /usr/share/moved; echo h > /h1; ln /h1 /h2")
        await a.step(SERVER)
        assert (await a.step(WAIT)).stdout == "v1\n"
        look = "ls -d /etc/hostname /usr/share/doc 2>&1 | grep -c 'No such'; ls /etc/apt; ls /usr/share/moved | wc -l; stat -c %h /h1; cat /srv/index.html"
        expected = (await a.step(look)).stdout
        assert expected.startswith("2\nonly\n") and expected.endswith("\n2\nv1\n"), expected
        b = await a.fork(processes=False)
        assert (await b.step(look)).stdout == expected
        assert (await b.step(GET)).exit_code != 0
        await b.step("echo b > /srv/index.html")
        await a.step("echo a > /srv/index.html")
        assert (await a.step(GET)).stdout == "a\n"
        assert (await b.step("cat /srv/index.html")).stdout == "b\n"
        await b.reset()
        assert (await b.step(look)).stdout == expected
        await b.step(SERVER)
        assert (await b.step(WAIT)).stdout == "v1\n" and (await a.step(GET)).stdout == "a\n"

    run(go())


def test_oom_spares_the_server(orch):
    async def go():
        env = await orch.create(live=True)
        await env.step(SERVER)
        await env.step(WAIT)
        r = await env.step(PY.format("x = bytearray(1 << 30)"), timeout=30)
        assert r.oom_killed and r.exit_code == 137
        assert (await env.step(GET)).stdout == "v1\n"

    run(go())


def test_joining_command_is_confined_like_any_other(orch):
    async def go():
        env, plain = await orch.create(live=True), await orch.create()
        await env.step("sleep 1000 &")
        fd = os.open("/etc/shadow", os.O_RDONLY)
        os.set_inheritable(fd, True)
        look = (
            "ls /proc/self/fd | wc -l; grep -E '^(Uid|Gid|Groups|Cap|Seccomp:|NoNewPrivs)' /proc/self/status; cat /proc/self/uid_map /proc/self/cgroup;"
            "for n in cgroup ipc mnt net pid user uts; do [ $(readlink /proc/self/ns/$n) = $(readlink /proc/1/ns/$n) ] || echo differs $n; done;"
            "wc -l < /proc/self/mounts; ls /work /images; hostname; umask; ulimit -c; ulimit -n; pwd; env | sort;"
            "mount -t tmpfs x /mnt; unshare -m true; echo 1 > /proc/sys/kernel/panic; touch /dev/x"
        )
        try:
            joined, fresh = await env.step(look), await plain.step(look)
        finally:
            os.close(fd)
        assert joined.stdout == fresh.stdout and "sandbox" in joined.stdout
        strip = lambda e: [line.split(": ", 2)[-1] for line in e.splitlines()]
        assert strip(joined.stderr) == strip(fresh.stderr) and joined.exit_code == fresh.exit_code != 0

    run(go())


def test_resident_process_cannot_spy_on_joining_commands(orch):
    spy = """
import os, time
own, seen, end = str(os.getpid()), set(), time.time() + 60
print("ready", flush=True)
while time.time() < end:
    for p in os.listdir("/proc"):
        if not p.isdigit() or p in (own, "1"): continue
        try:
            for f in os.listdir(f"/proc/{p}/fd"):
                t = os.readlink(f"/proc/{p}/fd/{f}")
                if t not in seen: seen.add(t); print("fd", t, flush=True)
        except OSError: pass
        try:
            m = open(f"/proc/{p}/maps").read()
            if "_tinecell" in m or "/venv" in m: print("LEAK maps", flush=True)
        except OSError: pass
        try:
            if os.path.exists(f"/proc/{p}/root/images/base") or os.path.exists(f"/proc/{p}/cwd/images/base"): print("LEAK root", flush=True)
        except OSError: pass
"""

    async def go():
        env = await orch.create(live=True)
        await env.step("cat > /spy.py", stdin=spy.encode())
        await env.step("python3 /spy.py > /seen 2>&1 & python3 /spy.py > /seen2 2>&1 &")
        await env.step("until grep -q ready /seen; do sleep 0.05; done")
        for _ in range(400):
            assert (await env.step("true")).exit_code == 0
        out = (await env.step("sort -u /seen /seen2")).stdout.splitlines()
        assert "ready" in out and "LEAK" not in "".join(out)
        links = {line[3:] for line in out if line.startswith("fd ")}
        assert links, "the spy never caught a command, so this proves nothing"
        ok = ("/memfd:std", "/dev/null", "pipe:", "/seen", "/spy.py", "/proc", "/usr/", "/lib", "/etc/")
        assert all(link.startswith(ok) for link in links), links

    run(go())


def test_works_again_after_a_blocked_command_is_cleared(orch):
    stop = b"import os, signal\nwhile True:\n  for p in os.listdir('/proc'):\n    if p.isdigit() and int(p) not in (1, os.getpid()):\n      try: os.kill(int(p), signal.SIGSTOP)\n      except OSError: pass"

    async def one():
        env = await orch.create(live=True)
        for _ in range(6):
            await env.step("cat > /a.py", stdin=stop)
            await env.step("setsid python3 /a.py >/dev/null 2>&1 &", timeout=2)
            await asyncio.sleep(0.1)
            for _ in range(3):
                await env.step("true", timeout=0.2)
            await env.reset()
            assert (await env.step("echo ok", timeout=5)).stdout == "ok\n"

    async def go():
        await asyncio.gather(*(one() for _ in range(4)))

    run(go())


@pytest.mark.parametrize("attack", [
    "import os, signal\nwhile True:\n  for p in os.listdir('/proc'):\n    if p.isdigit() and int(p) not in (1, os.getpid()):\n      try: os.kill(int(p), signal.SIGSTOP)\n      except OSError: pass",
    "import os\nfor _ in range(5): os.fork()\nwhile True: pass",
], ids=["sigstop", "cpu"])
def test_hostile_resident_only_hurts_its_own_sandbox(orch, attack):
    async def go():
        bad = [await orch.create(live=True) for _ in range(4)]
        good = await orch.create()
        for env in bad:
            await env.step("cat > /a.py", stdin=attack.encode())
            await env.step("setsid python3 /a.py >/dev/null 2>&1 &")
        await asyncio.sleep(0.3)
        stuck = [asyncio.ensure_future(env.step("true", timeout=5)) for env in bad]
        worst = 0
        for _ in range(100):
            t = time.monotonic()
            assert (await good.step("echo ok")).stdout == "ok\n"
            worst = max(worst, time.monotonic() - t)
        assert worst < 4
        await asyncio.wait_for(asyncio.gather(*stuck), 15)
        for env in bad:
            await asyncio.wait_for(env.reset(), 10)
            assert (await env.step("echo ok", timeout=5)).stdout == "ok\n"

    run(go())
