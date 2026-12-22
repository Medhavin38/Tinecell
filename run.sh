#!/bin/sh
set -e
cd "$(dirname "$0")"
docker build -q --target base -t tinecell-base . >/dev/null
docker build -q --target dev -t tinecell-dev . >/dev/null
exec docker run --rm --privileged --cgroupns=private --tmpfs /run --ulimit nofile=1048576:1048576 \
  -v "$PWD":/work -v tinecell-target:/target -v tinecell-cargo:/usr/local/cargo/registry -v /images \
  -v tinecell-store:/var/lib/tinecell \
  -v /var/run/docker.sock:/var/run/docker.sock tinecell-dev "$@"
