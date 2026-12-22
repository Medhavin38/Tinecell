import asyncio
import sys

import docker

import tinecell

SKIP = {"/etc/hosts", "/etc/hostname", "/etc/resolv.conf", "/etc/mtab", "/.dockerenv"}
PRUNE = r"find / \( -path /proc -o -path /sys -o -path /dev \) -prune -o"
LIST = f"""
{PRUNE} -type d -exec stat -c '%n|%F|%a|%u|%g' {{}} +
{PRUNE} ! -type d -exec stat -c '%n|%F|%a|%u|%g|%s|%h' {{}} +
{PRUNE} -type l -exec sh -c 'for l; do echo "$l|-> $(readlink "$l")"; done' sh {{}} +
{PRUNE} -type f -exec sha256sum {{}} + | sed -E 's/^([0-9a-f]+) .(.*)/\\2|\\1/'
"""


def parse(text):
    return {line for line in text.splitlines() if line.split("|")[0] not in SKIP}


async def main(refs):
    client, failed = docker.from_env(timeout=300), False
    for ref in refs:
        image = await asyncio.to_thread(tinecell.pull, ref)
        with tinecell.Orchestrator(image, memory_mb=1024, cpus=4) as orch:
            env = await orch.create()
            r = await env.step(LIST, cwd="/", max_output=1 << 28)
            assert r.exit_code == 0 and not r.truncated, r.stderr[:500]
        ours = parse(r.stdout)
        out = await asyncio.to_thread(client.containers.run, ref, ["-c", LIST], entrypoint="/bin/sh", working_dir="/", user="0", network_mode="none", remove=True)
        theirs = parse(out.decode(errors="replace"))
        same = ours == theirs
        failed |= not same
        print(f"{ref}: {'identical' if same else 'DIFFERENT'}, {len({x.split('|')[0] for x in theirs})} paths", flush=True)
        for side, extra in (("docker", theirs - ours), ("tinecell", ours - theirs)):
            for line in sorted(extra)[:8]:
                print(f"   only {side}: {line}")
    return failed


if __name__ == "__main__":
    sys.exit(asyncio.run(main(sys.argv[1:])))
