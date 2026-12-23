#!/bin/sh
for a in "micro tinecell" "parent tinecell" "live tinecell" "procs tinecell" "image tinecell" "rollouts tinecell 50" "rollouts tinecell 1000" "scale tinecell 10000" "micro docker" "rollouts docker 50"; do
  python bench/bench.py $a
done
