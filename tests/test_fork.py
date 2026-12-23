import asyncio
import base64

import pytest

from tinecell import Orchestrator

IMAGE = "/images/base"
WAIT = "\nimport os, time\ndef wait():\n    open('/tmp/ready', 'w').close()\n    while not os.path.exists('/tmp/go'): time.sleep(0.01)\ndef say(x):\n    open('/tmp/t', 'w').write(repr(x)); os.rename('/tmp/t', '/tmp/o')\n"
GO = "touch /tmp/go; for i in $(seq 500); do [ -e /tmp/o ] && break; sleep 0.01; done; cat /tmp/o /tmp/log"


@pytest.fixture(scope="module")
def big():
    with Orchestrator(IMAGE, memory_mb=512, cpus=2) as o:
        yield o


def run(coro):
    return asyncio.run(asyncio.wait_for(coro, 50))


async def start(orch, code):
    sb = await orch.create(live=True)
    text = base64.b64encode((WAIT + code).encode()).decode()
    r = await sb.step(
        f"echo {text} | base64 -d > /tmp/p.py; python3 /tmp/p.py >/tmp/log 2>&1 & "
        "for i in $(seq 500); do [ -e /tmp/ready ] && exit; sleep 0.01; done; cat /tmp/log; exit 1"
    )
    assert r.exit_code == 0, r.stdout
    return sb


async def both(orch, code):
    parent = await start(orch, code)
    copy = await parent.fork()
    out = await asyncio.gather(*(s.step(GO, timeout=15) for s in (parent, copy)))
    return [r.stdout for r in out]


def same(orch, code, want):
    assert run(both(orch, code)) == [want, want]


def test_memory_pid_and_open_files(big):
    same(
        big,
        "import tempfile\nd = {i: str(i) for i in range(50000)}; pid = os.getpid()\n"
        "f = open('/tmp/data', 'w+'); f.write('abcdef'); f.seek(2)\n"
        "t = tempfile.TemporaryFile(); t.write(b'unlinked'); t.seek(0)\nos.chdir('/usr'); os.umask(0o77)\nwait()\n"
        "say((sum(map(len, d.values())) == 238890, pid == os.getpid(), f.read(), t.read(), os.getcwd(), os.umask(0)))",
        "(True, True, 'cdef', b'unlinked', '/usr', 63)",
    )


def test_copies_change_separately(orch):
    async def main():
        a = await start(orch, "n = 0\nwait()\nwhile True:\n    n += 1; say(n); time.sleep(0.01)")
        await a.step(GO)
        b = await a.fork()
        await a.step("pkill python3 || kill $(ls /proc | grep -E '^[0-9]+$' | sort -n | sed -n 2p)")
        first = int((await b.step("cat /tmp/o")).stdout)
        await b.step("sleep 0.2")
        c = await b.fork()
        await c.step("sleep 0.2")
        second, nested = int((await b.step("cat /tmp/o")).stdout), int((await c.step("cat /tmp/o")).stdout)
        await c.reset()
        left = await c.step("ls /proc | grep -c '^[0-9]'; a=$(cat /tmp/o); sleep 0.1; [ $a = $(cat /tmp/o) ] && echo still")
        return first, second, nested, left.stdout.split()

    first, second, nested, left = run(main())
    assert 0 < first < second and first < nested
    assert int(left[0]) <= 5 and left[1] == "still"


def test_threads(big):
    same(
        big,
        "import threading\nlock = threading.Lock(); lock.acquire(); q = []; ids = []\n"
        "def w(i):\n    ids.append(threading.get_native_id())\n    with lock: q.append(i)\n    q.append(threading.get_native_id() == ids[i])\n"
        "ts = []\nfor i in range(8):\n    ts.append(threading.Thread(target=w, args=(i,))); ts[-1].start()\n    while len(ids) <= i: time.sleep(0.001)\n"
        "wait(); lock.release(); [t.join() for t in ts]; say((sum(x for x in q if x is not True), q.count(True)))",
        "(28, 9)",
    )


def test_children_pipes_and_exit_codes(big):
    same(
        big,
        "import subprocess as s\np = s.Popen(['cat'], stdin=s.PIPE, stdout=s.PIPE); r, w = os.pipe(); os.write(w, b'in flight')\n"
        "z = s.Popen(['sh', '-c', 'exit 7']); k = s.Popen(['sh', '-c', 'kill -9 $$']); time.sleep(0.2)\nwait()\n"
        "p.stdin.write(b'hi\\n'); p.stdin.flush(); a = p.stdout.readline(); p.stdin.close(); say((a, os.read(r, 99), z.wait(), k.wait(), p.wait()))",
        "(b'hi\\n', b'in flight', 7, -9, 0)",
    )


def test_signals_timers_and_shared_memory(big):
    same(
        big,
        "import mmap, signal, socket\na, b = socket.socketpair(); a.send(b'queued'); e = os.eventfd(7)\n"
        "m = mmap.mmap(-1, 4096); m[:6] = b'shared'; hits = []\n"
        "signal.signal(signal.SIGALRM, lambda *x: hits.append(1)); signal.setitimer(signal.ITIMER_REAL, 0.02, 0.02)\n"
        "wait(); n = len(hits); time.sleep(0.3); say((b.recv(9), os.eventfd_read(e), m[:6], len(hits) > n))",
        "(b'queued', 7, b'shared', True)",
    )


def test_fast_timers_never_stop_in_the_copy(big):
    async def main():
        parent = await start(
            big,
            "import signal\nn = 0\ndef tick(*_):\n    global n; n += 1\nsignal.signal(signal.SIGALRM, tick); signal.setitimer(signal.ITIMER_REAL, 0.0005, 0.0005)\n"
            "open('/tmp/ready', 'w').close()\nwhile True:\n    say(n); time.sleep(0.005)",
        )
        look = "a=$(cat /tmp/o); sleep 0.15; [ $(cat /tmp/o) -gt $a ] && echo ticking"
        return [(await (await parent.fork()).step(look)).stdout for _ in range(40)]

    assert run(main()) == ["ticking\n"] * 40


def test_server_keeps_serving(big):
    code = (
        "import asyncio\nn = 0\nasync def h(r, w):\n    global n; n += 1; w.write(str(n).encode()); await w.drain(); w.close()\n"
        "async def m():\n    a = await asyncio.start_server(h, '127.0.0.1', 9000); b = await asyncio.start_unix_server(h, '/tmp/sock')\n"
        "    open('/tmp/ready', 'w').close()\n    async with a, b: await asyncio.gather(a.serve_forever(), b.serve_forever())\nasyncio.run(m())"
    )
    ask = (
        "python3 -c 'import socket as s\nfor f, a in ((s.AF_INET, (\"127.0.0.1\", 9000)), (s.AF_UNIX, \"/tmp/sock\")):\n"
        " c = s.socket(f); c.settimeout(5); c.connect(a); print(c.recv(9).decode())'"
    )

    async def main():
        a = await start(big, code)
        first = (await a.step(ask)).stdout
        b = await a.fork()
        return first, (await b.step(ask)).stdout, (await b.step(ask)).stdout, (await a.step(ask)).stdout

    assert run(main()) == ("1\n2\n", "3\n4\n", "5\n6\n", "3\n4\n")


def test_copy_is_confined(orch):
    async def main():
        a = await start(
            orch,
            "import ctypes\nwait()\nc = ctypes.CDLL(None, use_errno=True)\n"
            "s = dict(l.split(':', 1) for l in open('/proc/self/status'))\n"
            "ns = [os.readlink(f'/proc/self/ns/{n}') == os.readlink(f'/proc/1/ns/{n}') for n in ('pid', 'mnt', 'net', 'ipc', 'uts')]\n"
            "say((c.unshare(0x10000000), s['Seccomp'].strip(), s['NoNewPrivs'].strip(), int(s['CapEff'], 16) >> 21 & 1, sorted(os.listdir('/proc/self/fd')), all(ns)))",
        )
        await a.step("sleep 300 & true")
        b = await a.fork()
        seen = "ls /proc | grep -c '^[0-9]'; readlink /proc/1/ns/pid; readlink /proc/1/ns/net"
        x, y = (await a.step(seen)).stdout.split(), (await b.step(seen)).stdout.split()
        out = (await b.step(GO)).stdout
        await b.step("kill -9 -1")
        alive = (await a.step(GO)).stdout
        return x, y, out, alive

    x, y, out, alive = run(main())
    assert x[0] == y[0] and x[1] != y[1] and x[2] != y[2]
    assert out == alive == "(-1, '2', '1', 0, ['0', '1', '2', '3'], True)"


@pytest.mark.parametrize(
    "code, why",
    [
        ("import socket as s\nl = s.create_server(('127.0.0.1', 9001)); c = s.create_connection(('127.0.0.1', 9001)); d = l.accept()", "open network connections"),
        ("import ctypes\nctypes.CDLL(None).inotify_init()", "inotify"),
        ("import fcntl\nf = open('/tmp/l', 'w'); fcntl.flock(f, 2)", "file lock"),
        ("os.makedirs('/tmp/r'); os.chroot('/tmp/r'); os.makedirs('/tmp')", "chroot"),
    ],
)
def test_refuses_what_it_cannot_copy(orch, code, why):
    async def main():
        a = await start(orch, code + "\nwait()\nsay('alive')") if why != "chroot" else await start(
            orch, "wait_ = wait\nopen('/tmp/ready', 'w').close()\n" + code + "\nopen('/tmp/o', 'w').write('x')\ntime.sleep(99)"
        )
        await a.step("sleep 0.3")
        with pytest.raises(OSError, match=why):
            await a.fork()
        files = await a.fork(processes=False)
        n = int((await files.step("ls /proc | grep -c '^[0-9]'")).stdout)
        return n, (await a.step(GO)).stdout if why != "chroot" else "'alive'"

    n, out = run(main())
    assert n <= 5 and out == "'alive'"
