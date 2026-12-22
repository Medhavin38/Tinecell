# Tinecell

Copy-on-write Linux sandboxes for agentic RL, in Rust with an async Python API. Fork an
environment mid-trajectory or reset it, typically in under a millisecond, and keep thousands
alive on one machine.

```python
import asyncio
from tinecell import Orchestrator

async def main(patches):
    with Orchestrator("/images/base", memory_mb=256, cpus=1, pids=128) as orch:
        env = await orch.create()
        await env.step("mkdir /repo && tar -x -C /repo", stdin=open("repo.tar", "rb").read())

        async def attempt(patch):
            child = await env.fork()
            await child.step("git apply", cwd="/repo", stdin=patch)
            return await child.step("python3 test.py", cwd="/repo", timeout=60)

        results = await asyncio.gather(*map(attempt, patches))
        await env.reset()
        return [r.exit_code == 0 for r in results]
```

This unpacks a repo, forks one sandbox per patch and tests them all in parallel from the same starting
point. Sandboxes have no network, so files go in through stdin.

## How it works

A sandbox is a stack of overlayfs layers and a cgroup. There is no container process sitting
behind it.

- **`step(cmd)`** starts the command in fresh mount, pid, ipc and uts namespaces on top of the
  sandbox's layers, waits for it and kills whatever it left running. Files persist to the next
  step. Processes do too in a [live sandbox](#live-sandboxes).
- **`fork()`** freezes the top layer read-only and gives both sides a new empty one. No file is
  copied, so the cost is the same for 100 MB of changes as for none.
- **`reset()`** drops everything written since the sandbox was created or forked. Set up an
  environment once, fork it a thousand times, and each fork resets to the prepared state.

Layers are reference counted and deleted in the background when nothing uses them.

### Docker images

`pull()` fetches an image from Docker Hub or any other registry. Docker doesn't need to be installed.

```python
image = await asyncio.to_thread(tinecell.pull, "python:3.12-slim")
env = await orch.create(image)
await env.step("python --version")
```

Each image layer is unpacked once into `/var/lib/tinecell` and shared by every image that uses it.
After that, `pull()` answers from disk until you pass `refresh=True`. Downloads are checked against
their digests. Steps get the image's environment variables and working directory. Its `USER`,
`ENTRYPOINT` and `CMD` are not applied: steps run as root inside the sandbox. For a private
registry, pass `auth=(user, token)`.

[`bench/compare_docker.py`](bench/compare_docker.py) runs an image under Docker and under Tinecell and
compares every path's type, mode, owner, links and contents. `alpine:3.20`, `redis:7`,
`python:3.12-slim` and `node:22-slim` came out identical, 17,610 paths in all.

### Live sandboxes

`orch.create(live=True)` keeps background processes, such as a dev server, running between steps:

```python
env = await orch.create(live=True)
await env.step("python3 -m http.server 8000 >/dev/null 2>&1 &", cwd="/srv")
await env.step("curl -s localhost:8000")
```

The namespaces stay open only while something is running in them, so a live sandbox with nothing
running is still just directories. Later commands join the open namespaces. `reset()` kills
everything. A step that times out is killed along with what it started, but processes from earlier
steps carry on.

`fork()` copies files, not processes: they stay with the parent, and the fork starts with none.
While processes are running the filesystem can't be swapped under them, so fork pauses them and
copies what was written since the last fork instead of sharing it.

### What makes it fast

Three choices do most of the work for speed at scale:

- Processes start with `clone3(CLONE_VM | CLONE_VFORK | CLONE_INTO_CGROUP)`. A plain fork copies
  page tables, which gets slow when the caller is a trainer with many GB mapped.
- Network namespaces are pooled. The kernel destroys them on one worker thread, and creating one
  per step left 1.6 GB of dead ones queued in testing. Reuse is safe
  because sandboxes have no rights over the namespace, and leftover TIME_WAIT ports are turned off.
- Output goes to memfds, so a running step needs no reader. Output is copied out of the kernel
  once. `stdout_view` then exposes that buffer to Python without copying it again, while `stdout`
  decodes to `str`, which does copy.

## Isolation

| Threat | What stops it |
|---|---|
| Memory bomb, filling the disk, flooding stdout | cgroup `memory.max`. Layers and output live in memory, so they count too |
| All sandboxes together exhausting the host | A ceiling on the parent cgroup, 80% of RAM by default |
| Fork bomb, CPU hogging | `pids.max`, `cpu.max` |
| Network egress | A network namespace with only loopback. Socket families are allowlisted, because vsock ignores network namespaces |
| Root in the sandbox acting on the host | Root maps to an unprivileged host uid and has no rights over its own mount, pid or network namespace |
| Kernel attack surface | seccomp blocks mount, bpf, io_uring, keyrings, new namespaces and others, plus any syscall newer than the list |
| Processes outliving a step, timeout or cancel | Killing pid 1 takes down the pid namespace |
| A process in a live sandbox attacking the next command as it joins | The kernel refuses it access to the joining process. If it stalls the command, only that sandbox waits, and a timeout or reset clears it |

Sandboxes share the host kernel, as Docker containers do. That suits runaway or careless agent
code. For code you believe is actively trying to escape, run this inside a VM.

## Results

8 cores and 7.7 GB in Docker Desktop's VM on an Apple silicon laptop, with about 17 unrelated containers
running. Raw output is in [`bench/results.jsonl`](bench/results.jsonl). The Docker side is docker-py with one
long-lived container per environment, `docker exec` for steps and `docker commit` for forks.

One operation at a time, median (p99). Docker's sample is small (12 runs, 3 for the 100 MB rows).

| | Tinecell | Docker + Python |
|---|---|---|
| Create | 0.22 ms (13.2 ms) | 528 ms (1,074 ms) |
| Run `true` | 1.15 ms (2.82 ms) | 101 ms (411 ms) |
| Fork | 0.23 ms (1.01 ms) | 1,942 ms (2,574 ms) |
| Fork with 100 MB written | 0.24 ms (0.57 ms) | 4,772 ms (5,276 ms) |
| Reset | 0.13 ms (0.33 ms) | 847 ms (1,479 ms) |
| Reset with 100 MB written | 0.14 ms (0.43 ms) | 515 ms (1,689 ms) |

Concurrent rollouts: six shell, git and Python steps each, then a reset, all started at once.

| | Tinecell, 50 | Docker, 50 | Tinecell, 1,000 |
|---|---|---|---|
| Rollouts per second, resets included | 105.4 | 2.2 | 79.6 |
| Step latency, p50 | 44.7 ms | 805 ms | 1,865 ms |
| Step latency, p99 | 247 ms | 1,546 ms | 3,611 ms |
| Reset, p50 | 0.34 ms | 12,535 ms | 97.6 ms |
| Memory with every environment running a process | 145 MB | 512 MB | 1,238 MB |
| Peak memory during rollouts | 263 MB | 1,153 MB | 1,264 MB |

At 1,000 the machine is out of CPU, so step latency is mostly waiting for one of 8 cores. Throughput
there varied between runs, from 65 to 134 rollouts per second. Docker was not run at 1,000: at about
10 MB per idle container it would not have fit in memory.

- **10,000 live sandboxes** forked from one prepared git repo, each having run a step, took 1.0 GB
  (104 KB each) and 12.5 seconds to start. They were idle between steps, with 64 started at a time. Under that
  load fork took 35.2 ms at the median and 257 ms at p99.
- **Live sandboxes**, median (p99): a step takes 1.11 ms (2.34 ms) with nothing running and
  0.54 ms (0.93 ms) with a process running, against 0.98 ms (3.39 ms) for a normal one.
  Fork takes 0.21 ms (11.8 ms) with nothing running, 2.47 ms (3.1 ms) with a process running, and
  41.8 ms (94.1 ms) with 100 MB written as well. Each one with a process running used about 1 MB.
- **Pulled images** run as fast as a plain directory. On `redis:7`, 7 layers, a step takes 1.08 ms against
  1.01 ms, a fork 0.22 ms and a reset 0.13 ms. The first sandbox from an image took up to 3.9 ms. Pulling it took 9 s.
- **Caller size does not matter:** a step takes 1.04 ms from a small process and 0.99 ms from one holding 1 GB.

## Running it

It needs root on Linux 6.3 or newer with cgroup v2. On a Mac or any machine with Docker:

```bash
./run.sh pytest -q
```

```bash
./run.sh bench/all.sh
```

An image is what `pull()` returns, or any directory holding a root filesystem. Either way it must be on
ext4, xfs, btrfs or tmpfs. It is mounted read-only and never changed.

With [Inspect AI](https://inspect.aisi.org.uk), use `sandbox=("tinecell", "python:3.12-slim")`.

## Limits

- **Forks copy files, not running processes.** Copying memory would need CRIU or Firecracker.
- In a live sandbox, redirect a background process's output to a file. Otherwise it keeps writing to
  the finished step's output, which uses memory and can't be read.
- Everything a sandbox writes is held in RAM and counts against its memory limit.
- A sandbox can be at most 200 layers deep, counting the image's own layers and one per fork. Forking
  without writing adds no layer.
- Pulled images lose extended attributes, so programs relying on file capabilities run without them.
  Layers compressed with zstd need the `zstd` program installed. Old layers are never cleaned up:
  delete `/var/lib/tinecell` while nothing is running to reclaim the space.
- No terminal (pty), so interactive programs such as `vim` or `tmux` will not work.
- x86_64 is compile-checked only. All tests and numbers are from arm64.
