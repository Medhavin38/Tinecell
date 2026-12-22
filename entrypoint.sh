#!/bin/sh
set -e
mkdir -p /sys/fs/cgroup/init
for p in $(cat /sys/fs/cgroup/cgroup.procs); do echo "$p" > /sys/fs/cgroup/init/cgroup.procs 2>/dev/null || true; done
echo '+cpu +memory +pids' > /sys/fs/cgroup/cgroup.subtree_control
maturin develop --release -q
exec "$@"
