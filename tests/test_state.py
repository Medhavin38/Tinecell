import asyncio
import glob
import os
import time

import pytest

from tinecell import Orchestrator


def run(coro):
    return asyncio.run(asyncio.wait_for(coro, 50))


def test_step_result(orch):
    async def go():
        env = await orch.create()
        r = await env.step("echo out; echo err >&2; exit 3")
        assert (r.exit_code, r.stdout, r.stderr) == (3, "out\n", "err\n")
        assert (await env.step("cat; pwd; echo $X", stdin=b"in ", cwd="/tmp", env={"X": "a b"})).stdout == "in /tmp\na b\n"
        assert (await env.step("kill -TERM $$")).exit_code == 143
        view = (await env.step("printf '\\377\\000x'")).stdout_view
        assert view.readonly and bytes(view) == b"\xff\x00x"
        with pytest.raises(FileNotFoundError, match="cwd"):
            await env.step("true", cwd="/nope")
        with pytest.raises(OSError, match="NUL"):
            await env.step("echo \0")

    run(go())


def test_reset_undoes_everything(orch):
    async def go():
        env = await orch.create()
        r = await env.step("echo hi > /tmp/f; rm -rf /etc/apt; echo x >> /etc/passwd; mv /usr/share /usr/moved")
        assert r.exit_code == 0, r.stderr
        r = await env.step("cat /tmp/f; ls -d /etc/apt /usr/share")
        assert r.stdout == "hi\n" and r.exit_code != 0
        await env.reset()
        r = await env.step("ls /tmp; ls -d /etc/apt /usr/share; tail -1 /etc/passwd")
        assert r.stdout.startswith("/etc/apt\n/usr/share\n") and not r.stdout.endswith("x\n")

    run(go())


def test_fork_diverges_both_ways(orch):
    async def go():
        a = await orch.create()
        await a.step("mkdir /w && echo base > /w/f && echo del > /w/gone")
        b = await a.fork()
        await asyncio.gather(a.step("echo a > /w/f"), b.step("rm /w/gone; mv /w /v; echo b >> /v/f"))
        assert (await a.step("cat /w/f /w/gone")).stdout == "a\ndel\n"
        assert (await b.step("cat /v/f; ls /v; ls /w")).stdout == "base\nb\nf\n"
        c = await b.fork()
        assert (await c.step("cat /v/f; ls /v; ls /w")).stdout == "base\nb\nf\n"
        await c.step("rm -rf /v")
        await c.reset()
        assert (await c.step("cat /v/f")).stdout == "base\nb\n"
        await a.reset()
        assert (await a.step("ls -d /w")).exit_code != 0
        assert (await b.step("cat /v/f")).stdout == "base\nb\n"

    run(go())


def test_tree_search(orch):
    async def go():
        nodes = [(await orch.create(), "")]
        await nodes[0][0].step("touch /path")
        for _ in range(4):
            async def expand(env, path, move):
                child = await env.fork()
                await child.step(f"printf {move} >> /path")
                return child, path + move

            nodes = await asyncio.gather(*(expand(e, p, m) for e, p in nodes for m in "LR"))
        got = await asyncio.gather(*(e.step("cat /path") for e, _ in nodes))
        assert [r.stdout for r in got] == [p for _, p in nodes] and len(nodes) == 16

    run(go())


def test_fork_depth(orch):
    async def go():
        env = await orch.create()
        with pytest.raises(OSError, match="layers deep"):
            for i in range(250):
                await env.step(f"echo {i} >> /log")
                await env.fork()
        assert i == 198
        assert (await env.step("wc -l < /log")).stdout == "199\n"
        clean = await orch.create()
        for _ in range(250):
            clean = await clean.fork()

    run(go())


def test_git(orch):
    async def go():
        env = await orch.create()
        r = await env.step("git init -q r && cd r && echo 1 > a && git add a && git commit -qm one && git log --oneline | wc -l")
        assert (r.exit_code, r.stdout) == (0, "1\n"), r.stderr
        kids = await asyncio.gather(*(env.fork() for _ in range(8)))
        rs = await asyncio.gather(*(k.step(f"git checkout -qb b{i} && echo new{i} > a && git commit -qam {i} && git status -sb", cwd="/r") for i, k in enumerate(kids)))
        assert [r.stdout for r in rs] == [f"## b{i}\n" for i in range(8)]
        assert (await env.step("git branch", cwd="/r")).stdout == "* main\n"

    run(go())


def test_cancel_kills_step_and_frees_sandbox(orch):
    async def go():
        env = await orch.create()
        for delay in (0, 0.001, 0.005, 0.3):
            t = asyncio.ensure_future(env.step("sleep 60; touch /late"))
            await asyncio.sleep(delay)
            t.cancel()
            with pytest.raises(asyncio.CancelledError):
                await t
        start = time.monotonic()
        assert (await env.step("ls /late")).exit_code != 0
        assert time.monotonic() - start < 5

    run(go())


def test_dropping_an_old_sandbox_leaves_a_newer_orchestrator_alone():
    async def go():
        old = []
        for _ in range(3):
            with Orchestrator("/images/base") as orch:
                envs = [await orch.create() for _ in range(5)]
                old.clear()
                await asyncio.sleep(0.1)
                for env in envs:
                    assert (await env.step("echo ok > /f && cat /f")).stdout == "ok\n"
                    await env.fork()
                old += envs
        with pytest.raises(OSError, match="closed"):
            await old[0].step("true")

    run(go())


def test_layers_and_cgroups_are_freed():
    others = set(glob.glob("/run/tinecell/tinecell-*"))

    async def go(orch):
        env = await orch.create()
        await env.step("touch /x")
        kids = await asyncio.gather(*(env.fork() for _ in range(50)))
        await asyncio.gather(*(k.step("touch /y") for k in kids))
        for call in (lambda: env.step("sleep 60"), env.fork):
            for delay in (0, 0.0001, 0.001, 0.1):
                t = asyncio.ensure_future(call())
                await asyncio.sleep(delay)
                t.cancel()
                await asyncio.gather(t, return_exceptions=True)
        return live()

    with Orchestrator("/images/base") as orch:
        name = next(os.path.basename(d) for d in set(glob.glob(f"/run/tinecell/tinecell-{os.getpid()}-*[0-9]")) - others)

        def live():
            return len(glob.glob(f"/run/tinecell/{name}/[0-9]*")), len(glob.glob(f"/sys/fs/cgroup/{name}/[0-9]*"))

        assert min(run(go(orch))) >= 51
        end = time.monotonic() + 5
        while live() != (0, 0) and time.monotonic() < end:
            time.sleep(0.02)
        assert live() == (0, 0)
