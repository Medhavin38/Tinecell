# Tinecell

Finds bad tasks in the test sets that AI agents are trained and scored on. A task with weak tests rewards
wrong answers, and a task that fails at random punishes right ones. Tinecell runs each task many times,
without an AI model, and shows you which ones to fix.

It runs on your own machines. The sandbox underneath starts, forks and resets in under a millisecond, and
[works on its own](#the-sandbox) too.

## Install

On a Linux server, as root, with Linux 6.3 or newer and Python 3.11 or newer:

```bash
pip install tinecell
```

```bash
python -m tinecell
```

The second command checks that it works on your machine, and says what to change if it doesn't. In a container, or
on a Mac or Windows PC with Docker:

```bash
docker run --rm -it --privileged -v tinecell:/var/lib/tinecell python:3.12-slim sh -c "pip install -q tinecell && python -m tinecell"
```

Forking running programs needs Linux 6.7 or newer.

## Checking tasks

```python
import asyncio
import tinecell
from tinecell.check import Task, check

def grade(log):
    return {line.split()[1]: line.startswith("PASSED") for line in log.splitlines() if line.startswith(("PASSED", "FAILED"))}

async def main():
    image = await asyncio.to_thread(tinecell.pull, "you/your-task-image")
    task = Task("task-1", image, fix=open("fix.patch").read(), test="pytest -rA", grade=grade, cwd="/repo")
    with tinecell.Orchestrator(image, memory_mb=1200, cpus=2, pids=512) as orch:
        report = await check(orch, task)
    for finding in report.findings:
        print(finding.kind, finding.detail)

asyncio.run(main())
```

`fix` is the official solution as a diff, `test` is the script that scores an answer, and `grade` reads its output.
The image needs `git`, and `cwd` must be a git checkout with the unfixed code committed.

| Finding | What it means |
|---|---|
| already solved | The tests pass before anything is changed |
| broken | The official fix never passes |
| random | The official fix passes on some runs and fails on others |
| weak tests | The tests never try a case the official fix handles, or pass with all its changes to a file left out |
| maybe weak | An altered copy of the official fix passes, but the tests did reach the altered part. Many are harmless, so these need a look |
| cheatable | The tests pass after a trick you supply, with no fix at all |

Weak tests are found by altering the official fix, for example dropping a line or half of a condition, and
seeing whether the tests notice. When they don't, a second run stops the program at the first moment the
alteration would matter. If the tests still pass, they never got there. Each finding comes with the diff.

A weak-test finding means an answer that gets that case wrong would score as correct. It doesn't tell you
how much the case matters. Fixes are only altered in Python files.

### On SWE-bench Verified

20 randomly picked tasks from Django, SymPy and pytest took 401 test runs and 6 minutes on a laptop,
not counting downloads.

- **4 had weak tests.** In `django-15629` the tests pass with every change to one of the fix's files left out.
- **6 more had only maybes.**
- **None was broken, random or already solved.**
- **13 of the 14 Django and pytest tasks were cheatable** by editing the test runner or adding a pytest hook. That
  is a weakness of the scoring script they share (`swebench` 4.1.0), not of each task.

Five of these gaps were also confirmed by hand, mostly with a script that shows an altered fix giving a wrong answer
([`bench/prove_swebench.py`](bench/prove_swebench.py)). Three of the five are in the weak group and two,
`django-15572` and `sympy-24443`, are in the maybe group, so a maybe can still be real. Every finding is in
[`bench/swebench_check.jsonl`](bench/swebench_check.jsonl).

## The sandbox

Copy-on-write Linux sandboxes in Rust with an async Python API. Fork an environment mid-trajectory or
reset it, typically in under a millisecond, and keep thousands alive on one machine.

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

### How it works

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

Steps started together in a live sandbox run side by side. `fork()` and `reset()` wait for running steps to
finish. In a normal sandbox, steps run one at a time.

### Forking running programs

`fork()` on a live sandbox copies its running programs too: memory, threads, child processes, open
files, pipes, timers and listening servers. The copy carries on from the same point with the same
process ids, and from then on the two are separate.

```python
env = await orch.create(live=True)
await env.step("python3 agent_session.py >/tmp/log 2>&1 &")
copies = [await env.fork() for _ in range(10)]
```

The programs are paused while they are copied. Their memory, and any files written since the last
fork, are copied rather than shared, so the time and RAM needed grow with both. `reset()` on a copy
restores its files and stops its programs.

Some things can't be copied faithfully: open network connections, inotify watches, file locks,
POSIX timers, process handles (pidfds), chroots and programs that install their own seccomp filter.
Then `fork()` raises an error that names the program and the reason, and the parent carries on.
`fork(processes=False)` copies only the files. Every copy is compared with the original (memory
layout, open files, credentials, signals, seccomp) before it is allowed to run.

This needs Linux 6.7 or newer. There is no kernel module, VM or CRIU involved.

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
| All sandboxes together exhausting the host | A ceiling on the parent cgroup, by default 80% of the memory that is free when it starts, so other programs on the machine keep theirs |
| Fork bomb, CPU hogging | `pids.max`, `cpu.max` |
| Network egress | A network namespace with only loopback. Socket families are allowlisted, because vsock ignores network namespaces |
| Root in the sandbox acting on the host | Root maps to an unprivileged host uid and has no rights over its own mount, pid or network namespace |
| Kernel attack surface | seccomp blocks mount, bpf, io_uring, keyrings, new namespaces and others, plus any syscall newer than the list |
| Processes outliving a step, timeout or cancel | Killing pid 1 takes down the pid namespace |
| A process in a live sandbox attacking the next command as it joins | The kernel refuses it access to the joining process. If it stalls the command, only that sandbox waits, and a timeout or reset clears it |

Sandboxes share the host kernel, as Docker containers do. That suits runaway or careless agent
code. For code you believe is actively trying to escape, run this inside a VM.

## Replaying real agent traffic

Microsoft published [a sample of real GitHub Copilot agent sessions](https://github.com/Azure/AzurePublicDataset/blob/master/GitHubCopilotCodingAgentDataset2026.md)
from June 2026 (CC-BY). `bench/replay_copilot.py` replays the busiest minute of June 1: 3,583 sessions that made
2,065 tool calls. The timing is real. The commands are stand-ins, because the originals weren't published: reading and
searching files, editing with a `git diff`, and running Python for as long as the real command took. It ran on the
8-core, 7.7 GB virtual machine described below, which had about 3.4 GB free.

| | Tinecell | Docker |
|---|---|---|
| Share of the traffic replayed | all of it | one fiftieth |
| Sandboxes open at the start | 3,553 | 72 |
| Time to open them | 4.1 s | 24.2 s |
| Memory while idle | 205 MB (0.06 MB each) | 815 MB (11 MB each) |
| Time per tool call, leaving out the replayed run time, median (p99) | about 7 ms (under 40 ms) | 49 ms |
| Failed calls | 0 | 0 |

Docker was run at a fiftieth because all 3,553 containers would need about 40 GB at that rate. Its 45 calls are too few
for a p99. At twice the traffic, 5 of 6 Tinecell runs finished with no failures. The other never finished, most
likely because the machine ran out of memory. At four times the traffic it did run out.

15% of the day's tool calls started while another in the same session was still running.

```bash
./run.sh python bench/replay_copilot.py bench/copilot_minute.json.gz tinecell 1
```

## Sandbox speed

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
- **Live sandboxes**, median (p99): a step takes 1.12 ms (9.2 ms) with nothing running and
  0.56 ms (21.4 ms) with a process running, against 1.01 ms (11.4 ms) for a normal one. A files-only fork
  takes 0.21 ms (0.25 ms) with nothing running, 2.47 ms (5.39 ms) with a process running, and
  48.5 ms (67.1 ms) with 100 MB written as well. Each one with a process running used about 1.1 MB.
- **Forking running programs**, median (p99): 4.05 ms (13.6 ms) for `sleep`, 7.0 ms (30.1 ms) for Python
  with 4 threads, 9.6 ms (28.0 ms) for Python with several libraries loaded, and 42.9 ms (100 ms) for
  Python holding 100 MB. 200 copies of the third, made one after another, took 4.2 seconds and 9 MB each.
- **Pulled images** run as fast as a plain directory. On `redis:7`, 7 layers, a step takes 1.08 ms against
  1.01 ms, a fork 0.22 ms and a reset 0.13 ms. The first sandbox from an image took up to 3.9 ms. Pulling it took 9 s.
- **Caller size does not matter:** a step takes 1.04 ms from a small process and 0.99 ms from one holding 1 GB.

## Developing it

This builds Tinecell and runs its tests on any machine with Docker:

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

- **Forks copy memory instead of sharing it.** Ten forks of a 1 GB program need 10 GB more RAM. Programs
  with open network connections can't be forked, and GPU programs have not been tried.
- In a live sandbox, redirect a background process's output to a file. Otherwise it keeps writing to
  the finished step's output, which uses memory and can't be read.
- Everything a sandbox writes is held in RAM and counts against its memory limit.
- A sandbox can be at most 200 layers deep, counting the image's own layers and one per fork. Forking
  without writing adds no layer.
- Pulled images lose extended attributes, so programs relying on file capabilities run without them.
  Layers compressed with zstd need the `zstd` program installed. Old layers are never cleaned up:
  delete `/var/lib/tinecell` while nothing is running to reclaim the space.
- No terminal (pty), so interactive programs such as `vim` or `tmux` will not work.
- The tests run on x86_64 and arm64. The speed numbers are all from arm64.

## Licence

[FSL-1.1-ALv2](LICENSE.md). You can use, change and share Tinecell, at work too, but not sell a product or service that
competes with it. Each version becomes Apache 2.0 two years after its release.

`bench/copilot_minute.json.gz` is an extract of Microsoft's
[GitHub Copilot Coding Agent Traces](https://github.com/Azure/AzurePublicDataset/blob/master/GitHubCopilotCodingAgentDataset2026.md)
and stays under their CC-BY licence.
