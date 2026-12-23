import asyncio
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor

BIG = "mkdir /big && cd /big && for i in $(seq 2000); do head -c 50000 /dev/urandom > $i; done"
ROLLOUT = [
    "git init -q /repo && cd /repo && printf 'def f(x):\\n    return x\\n' > m.py && git add . && git commit -qm init",
    "cd /repo && ls -la && cat m.py && git status --short",
    "cd /repo && sed -i 's/return x/return x + 1/' m.py && git diff",
    "cd /repo && python3 -c 'import m; assert m.f(1) == 2'",
    "cd /repo && git commit -qam fix && git log --oneline",
    "cd /repo && grep -rn return . --include=*.py | wc -l",
]


class Tinecell:
    def __init__(self):
        import tinecell

        self.orch = tinecell.Orchestrator("/images/base", memory_mb=256, cpus=1, pids=128)

    async def create(self):
        return await self.orch.create()

    async def step(self, env, cmd):
        return (await env.step(cmd)).exit_code

    async def fork(self, env):
        return await env.fork()

    async def reset(self, env):
        await env.reset()
        return env

    def close(self):
        self.orch.close()


class Docker:
    def __init__(self):
        import docker

        self.client = docker.from_env(max_pool_size=64, timeout=300)
        self.pool = ThreadPoolExecutor(64)
        self.sweep()

    def _call(self, f, *a, **kw):
        return asyncio.get_running_loop().run_in_executor(self.pool, lambda: f(*a, **kw))

    def _start(self, image="tinecell-base"):
        return self.client.containers.run(
            image, ["sleep", "infinity"], detach=True, init=True, network_mode="none",
            mem_limit="256m", nano_cpus=10**9, pids_limit=128, labels=["tinecell-bench"],
        )

    def _fork(self, env):
        return self._start(env.commit().id)

    def _reset(self, env):
        env.remove(force=True)
        return self._start()

    def create(self):
        return self._call(self._start)

    async def step(self, env, cmd):
        return (await self._call(env.exec_run, ["/bin/sh", "-c", cmd])).exit_code

    def fork(self, env):
        return self._call(self._fork, env)

    def reset(self, env):
        return self._call(self._reset, env)

    def sweep(self):
        mine = {"label": "tinecell-bench"}
        ids = [c["Id"] for c in self.client.api.containers(all=True, filters=mine)]
        list(self.pool.map(lambda i: self.client.api.remove_container(i, force=True), ids))
        for i in self.client.api.images(quiet=True, all=True, filters=mine):
            self.client.api.remove_image(i, force=True)

    def close(self):
        self.pool.shutdown(wait=True, cancel_futures=True)
        self.pool = ThreadPoolExecutor(16)
        self.sweep()


def available_mb():
    return next(int(l.split()[1]) for l in open("/proc/meminfo") if l.startswith("MemAvailable")) / 1024


def wait_until_quiet(want=88, limit=120):
    def cpu():
        v = [int(x) for x in open("/proc/stat").readline().split()[1:]]
        return sum(v), v[3] + v[4]

    end = time.time() + limit
    while True:
        a = cpu()
        time.sleep(3)
        b = cpu()
        idle = round(100 * (b[1] - a[1]) / (b[0] - a[0]))
        if idle >= want or time.time() > end:
            return idle


async def timed(samples, coro):
    t = time.perf_counter()
    r = await coro
    samples.append((time.perf_counter() - t) * 1000)
    return r


def summary(samples):
    s = sorted(samples)
    return {"p50_ms": round(s[len(s) // 2], 2), "p99_ms": round(s[int(len(s) * 0.99)], 2), "n": len(s)}


async def micro(b, _):
    n = 200 if isinstance(b, Tinecell) else 12
    t = {k: [] for k in ("create", "step", "fork", "reset", "fork_100mb_dirty", "reset_100mb_dirty")}
    for _ in range(n):
        env = await timed(t["create"], b.create())
        await timed(t["step"], b.step(env, "true"))
        await timed(t["fork"], b.fork(env))
        await timed(t["reset"], b.reset(env))
    big = await b.create()
    assert await b.step(big, BIG) == 0
    for _ in range(n // 4):
        await b.step(big, "touch /big/again")
        child = await timed(t["fork_100mb_dirty"], b.fork(big))
        await timed(t["reset_100mb_dirty"], b.reset(child))
    return {k: summary(v) for k, v in t.items()}


async def rollouts(b, n):
    steps, resets, envs = [], [], []
    before = available_mb()
    t0 = time.perf_counter()
    for i in range(0, n, 50):
        envs += await asyncio.gather(*(b.create() for _ in range(min(50, n - i))))
        if available_mb() < 600:
            raise SystemExit(f"stopping at {len(envs)} environments: only {available_mb():.0f} MB left on this machine")
    created = time.perf_counter() - t0

    hold = [asyncio.ensure_future(b.step(e, "sleep 6")) for e in (envs if isinstance(b, Tinecell) else [])]
    await asyncio.sleep(4)
    held = before - available_mb()
    await asyncio.gather(*hold)

    low = [available_mb()]

    async def watch():
        while True:
            low.append(available_mb())
            await asyncio.sleep(0.1)

    async def rollout(env):
        for cmd in ROLLOUT:
            assert await timed(steps, b.step(env, cmd)) == 0, cmd
        await timed(resets, b.reset(env))

    w = asyncio.ensure_future(watch())
    t0 = time.perf_counter()
    await asyncio.gather(*map(rollout, envs))
    took = time.perf_counter() - t0
    w.cancel()
    return {
        "envs": n, "create_all_s": round(created, 2), "all_running_a_process_mb": round(held), "peak_mb": round(before - min(low)),
        "steps_per_s": round(len(steps) / took), "rollouts_per_s": round(n / took, 1), "step": summary(steps), "reset": summary(resets),
    }


async def scale(b, n):
    root = await b.create()
    assert await b.step(root, ROLLOUT[0]) == 0
    before, forks, steps, envs = available_mb(), [], [], []
    t0 = time.perf_counter()
    gate = asyncio.Semaphore(64)

    async def one(i):
        async with gate:
            if available_mb() < 500:
                raise SystemExit(f"stopping at {len(envs)}: memory low")
            env = await timed(forks, b.fork(root))
            assert await timed(steps, b.step(env, f"echo {i} > /repo/id")) == 0
            envs.append(env)

    await asyncio.gather(*map(one, range(n)))
    took = time.perf_counter() - t0
    used = before - available_mb()
    return {"live": len(envs), "seconds": round(took, 1), "mb": round(used), "kb_each": round(used * 1024 / n), "fork": summary(forks), "step": summary(steps)}


async def live(b, _):
    t = {k: [] for k in ("step_plain", "step_live_idle", "step_live_busy", "fork_live_idle", "fork_live_busy", "fork_live_busy_100mb", "reset_live_busy")}
    plain, idle, busy = await b.create(), await b.orch.create(live=True), await b.orch.create(live=True)
    await b.step(busy, "sleep 1000 &")
    for _ in range(200):
        await timed(t["step_plain"], b.step(plain, "true"))
        await timed(t["step_live_idle"], b.step(idle, "true"))
        await timed(t["step_live_busy"], b.step(busy, "true"))
    for _ in range(50):
        for env, name in ((idle, "fork_live_idle"), (busy, "fork_live_busy")):
            await b.step(env, "touch /again")
            await timed(t[name], env.fork(processes=False))
    assert await b.step(busy, BIG) == 0
    for _ in range(10):
        await timed(t["fork_live_busy_100mb"], busy.fork(processes=False))
    for _ in range(50):
        await timed(t["reset_live_busy"], b.reset(busy))
        await b.step(busy, "sleep 1000 &")
    await asyncio.sleep(3)
    before = available_mb()
    envs = [await b.orch.create(live=True) for _ in range(300)]
    await asyncio.gather(*(b.step(e, "sleep 1000 &") for e in envs))
    await asyncio.sleep(1)
    used = before - available_mb()
    return {**{k: summary(v) for k, v in t.items()}, "kb_each_with_a_process": round(used * 1024 / len(envs))}


async def procs(b, _):
    programs = {
        "sleep": "sleep 1000",
        "python": "python3 -c 'import json, http.server, asyncio, time; time.sleep(1000)'",
        "python_4_threads": "python3 -c 'import threading, time; [threading.Thread(target=time.sleep, args=(1000,)).start() for _ in range(3)]; time.sleep(1000)'",
        "python_100mb": "python3 -c 'import os, time; x = os.urandom(100 << 20); time.sleep(1000)'",
    }
    out = {}
    for name, program in programs.items():
        env, t = await b.orch.create(live=True), []
        await b.step(env, f"{program} >/dev/null 2>&1 & sleep 1.5")
        for _ in range(30 if "100mb" in name else 100):
            await timed(t, env.fork())
        out[name] = summary(t)
        if name == "python":
            await asyncio.sleep(1)
            before, start = available_mb(), time.perf_counter()
            kids = [await env.fork() for _ in range(200)]
            out["python_200_copies"] = {"seconds": round(time.perf_counter() - start, 2), "mb_each": round((before - available_mb()) / len(kids), 1)}
            del kids
            await asyncio.sleep(1)
    return out


async def image(b, _):
    import shutil
    import tempfile

    import tinecell

    out, stores = {}, []
    for ref in ("python:3.12-slim", "redis:7"):
        stores.append(store := tempfile.mkdtemp(dir="/images"))
        t0 = time.perf_counter()
        img = await asyncio.to_thread(tinecell.pull, ref, store=store)
        out[ref] = {"layers": len(img.layers), "pull_s": round(time.perf_counter() - t0, 1)}
        t = {k: [] for k in ("first_create", "create", "step", "step_plain_dir", "fork", "reset")}
        await timed(t["first_create"], b.orch.create(img))
        plain = await b.create()
        for _ in range(200):
            env = await timed(t["create"], b.orch.create(img))
            await timed(t["step"], b.step(env, "true"))
            await timed(t["step_plain_dir"], b.step(plain, "true"))
            await b.step(env, "touch /x")
            kid = await timed(t["fork"], b.fork(env))
            await b.step(kid, "touch /y")
            await timed(t["reset"], b.reset(kid))
        out[ref] |= {k: summary(v) for k, v in t.items()}
    b.close()
    for store in stores:
        shutil.rmtree(store)
    return out


async def parent(b, _):
    out, env = {}, await b.create()
    for mb in (0, 1024):
        ballast = bytearray(b"x") * (mb << 20)
        t = []
        for _ in range(300):
            await timed(t, b.step(env, "true"))
        out[f"step_with_{mb}mb_parent"] = summary(t)
        del ballast
    return out


if __name__ == "__main__":
    mode, side, n = sys.argv[1], sys.argv[2], int((sys.argv + ["1000"])[3])
    b = {"tinecell": Tinecell, "docker": Docker}[side]()
    try:
        idle = wait_until_quiet()
        print(json.dumps({"bench": mode, "side": side, "idle_cpu_before_pct": idle, **asyncio.run(globals()[mode](b, n))}))
    finally:
        b.close()
