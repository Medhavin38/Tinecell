#!/bin/sh
set -e
maturin develop --release -q
exec "$@"
