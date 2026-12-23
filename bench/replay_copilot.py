import asyncio
import glob
import gzip
import json
import random
import sys
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from multiprocessing import Pool

from bench import Docker, Tinecell, available_mb, summary

READ = "get_file read_file code_search file_search text_search find_symbol get_symbols_by_name get_files_in_project get_projects_in_solution get_errors get_tests get_currentfile"
WRITE = "replace_string_in_file apply_patch create_file multi_replace_string_in_file edit_file remove_file"
RUN = "run_command_in_terminal run_build run_tests"
KIND = {n: kind for kind, names in (("read", READ), ("write", WRITE), ("run", RUN)) for n in names.split()}
REPO = "mkdir /repo && cd /repo && git init -q && for i in $(seq 200); do printf 'import os\\n\\nx = %d\\n\\ndef f%d(y):\\n    return x + y\\n' $i $i > m$i.py; done && git add . && git commit -qm init"
COMMANDS = {
    "read": "cd /repo && cat m{n}.py && grep -rn 'def f{n}(' .",
    "write": "cd /repo && sed -i 's/^x = .*/x = {n}/' m{n}.py && git diff --stat",
    "run": "cd /repo && python3 -c 'import m{n}; assert m{n}.f{n}(0)' && sleep {hold}",
}
WINDOW, WARMUP = 60, 6


def seconds(stamp):
    return datetime.fromisoformat(stamp[:26].rstrip("Z") + "+00:00").timestamp()


def sessions(path):
    found = []
    for line in gzip.open(path, "rt"):
        turns, calls, last = json.loads(line)["turns"], [], 0
        for turn in turns:
            for c in turn["llm_calls"]:
                last = max(last, seconds(c["timestamp"]) + (c["duration_ms"] or 0) / 1000)
            for batch in turn["tool_batches"]:
                at = seconds(batch["timestamp"])
                calls += [(at, (c["duration_ms"] or 0) / 1000, KIND[c["name"]]) for c in batch["function_calls"] if c["name"] in KIND]
        if calls:
            found.append((sorted(calls), max(last, *(at + took for at, took, _ in calls))))
    return found


def extract(folder, day, out):
    midnight = seconds(day + "T00:00:00.000000Z")
    with Pool() as pool:
        every = [s for part in pool.imap(sessions, sorted(glob.glob(f"{folder}/*.jsonl.gz"))) for s in part]
    busy = Counter(int(at - midnight) for calls, _ in every for at, _, _ in calls if 0 <= at - midnight < 86400)
    start = midnight + max(range(86400 - WINDOW), key=lambda s: sum(busy[s + i] for i in range(WINDOW)))
    rows = []
    for calls, end in every:
        if calls[0][0] < start + WINDOW and end > start:
            seen = [(round(at - start, 3), round(took, 3), kind) for at, took, kind in calls if at < start + WINDOW and at + took > start]
            rows.append({"start": round(calls[0][0] - start, 3), "end": round(end - start, 3), "calls": seen})
    with gzip.open(out, "wt") as f:
        json.dump({"source": "GitHub Copilot Coding Agent Traces 2026, Microsoft, CC-BY", "day": day, "second": int(start - midnight), "sessions": rows}, f)
    print(len(rows), "sessions,", sum(len(r["calls"]) for r in rows), "calls, busiest minute starts at", start - midnight)


class Containers(Docker):
    def __init__(self):
        super().__init__()
        self.pool = ThreadPoolExecutor(400)

    async def prepare(self):
        root = await self.create()
        assert await self.step(root, REPO) == 0
        self.image = (await self._call(root.commit, conf={"Labels": {"tinecell-bench": ""}})).id

    def open(self):
        return self._call(self._start, self.image)

    async def shut(self, env):
        await self._call(env.remove, force=True)


class Sandboxes(Tinecell):
    async def prepare(self):
        self.root = await self.orch.create(live=True)
        assert await self.step(self.root, REPO) == 0

    def open(self):
        return self.fork(self.root)

    async def shut(self, env):
        pass


async def replay(b, rows, scale, floor=1500):
    rng = random.Random(0)
    copies = [(r, rng.uniform(0, WINDOW) if i else 0) for i in range(int(scale) or 1) for r in rows]
    if scale < 1:
        copies = rng.sample(copies, round(len(copies) * scale))
    before, low, envs = available_mb(), [available_mb()], {}
    delays, late, errors, waiting = defaultdict(list), [], Counter(), Counter()
    gate = asyncio.Semaphore(64)

    async def opened(i):
        async with gate:
            if available_mb() < floor:
                raise SystemExit(f"stopped at {len(envs)} open sessions: {available_mb():.0f} MB left")
            envs[i] = await b.open()
            assert await b.step(envs[i], "cd /repo && echo hi > note") == 0

    t0 = time.perf_counter()
    await asyncio.gather(*(opened(i) for i, (r, _) in enumerate(copies) if r["start"] <= 0))
    setup, idle = time.perf_counter() - t0, before - available_mb()
    opened_first = len(envs)
    zero = time.perf_counter() + WARMUP

    async def until(t):
        await asyncio.sleep(max(0, zero + t - time.perf_counter()))

    async def call(i, at, took, kind, counted=True):
        await until(at)
        if counted:
            late.append((time.perf_counter() - zero - at) * 1000)
        while i not in envs:
            await asyncio.sleep(0.001)
        waiting[i] += 1
        overlapped, hold = waiting[i] > 1, round(min(took, WINDOW - at + rng.uniform(0, 5)), 3) if kind == "run" else 0
        t = time.perf_counter()
        try:
            code = await b.step(envs[i], COMMANDS[kind].format(n=rng.randint(1, 200), hold=hold))
            errors[f"exit {code}"] += code != 0
        except Exception as e:
            errors[repr(e)[:90]] += 1
        waiting[i] -= 1
        if not counted:
            return
        delays[kind].append((time.perf_counter() - t - hold) * 1000)
        delays["overlapping" if overlapped else "alone"].append(delays[kind][-1])

    async def session(i, row, shift):
        jobs = []
        for at, took, kind in row["calls"]:
            if at < 0:
                jobs.append(call(i, rng.uniform(1 - WARMUP, -1), at + took, kind, False))
            else:
                jobs.append(call(i, (at + shift) % WINDOW, took, kind))
        if row["start"] > 0:
            await until(max(0, min((at + shift) % WINDOW for at, _, _ in row["calls"]) - 0.05))
            await opened(i)
        await asyncio.gather(*jobs)
        if row["end"] < WINDOW and not shift:
            await until(row["end"])
            await b.shut(envs.pop(i))

    async def watch():
        while True:
            low.append(available_mb())
            if low[-1] < floor - 200:
                print("low memory", flush=True)
            await asyncio.sleep(0.2)

    w = asyncio.ensure_future(watch())
    await asyncio.gather(*(session(i, r, s) for i, (r, s) in enumerate(copies)))
    took = time.perf_counter() - zero
    w.cancel()
    calls = sum(len(delays[k]) for k in COMMANDS)
    return {
        "scale": scale, "sessions": len(copies), "open_at_start": opened_first, "calls": calls, "calls_per_s": round(calls / WINDOW, 1), "took_s": round(took, 1),
        "open_all_s": round(setup, 1), "idle_mb": round(idle), "peak_mb": round(before - min(low)), "running_before": sum(at < 0 for r, _ in copies for at, _, _ in r["calls"]),
        "started_late": summary(late), **{k: summary(v) for k, v in sorted(delays.items())}, "errors": {k: n for k, n in errors.items() if n},
    }


async def main(path, which, scale):
    b = {"tinecell": Sandboxes, "docker": Containers}[which]()
    try:
        await b.prepare()
        print(json.dumps({"bench": "copilot", "backend": which, **await replay(b, json.load(gzip.open(path))["sessions"], float(scale))}), flush=True)
    finally:
        b.close()


if __name__ == "__main__":
    if sys.argv[1] == "extract":
        extract(*sys.argv[2:])
    else:
        asyncio.run(main(*sys.argv[1:]))
