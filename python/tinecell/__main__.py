import asyncio
import os
import sys
import time

from . import Orchestrator, pull


async def main():
    image = await asyncio.to_thread(pull, "alpine:3.20")
    with Orchestrator(image, memory_mb=128) as orch:
        env = await orch.create()
        result = await env.step("echo hello > /note && cat /note")
        if result.stdout != "hello\n":
            sys.exit(f"Tinecell started but a command failed: {result.stderr or result.exit_code}")
        start = time.perf_counter()
        copies = [await env.fork() for _ in range(100)]
        took = (time.perf_counter() - start) * 10
        if (await copies[-1].step("cat /note")).stdout != "hello\n":
            sys.exit("Tinecell started but a copied sandbox lost its files")
        print(f"Tinecell works here. A command took {result.duration * 1000:.1f} ms and a copy {took:.2f} ms.")


if os.geteuid() != 0:
    sys.exit("Tinecell needs root. Try: sudo " + sys.executable + " -m tinecell")
try:
    asyncio.run(main())
except OSError as e:
    sys.exit(f"Tinecell can't run here: {e}")
