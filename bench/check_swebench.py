import asyncio
import json
import random
import sys
import tempfile
import time
from collections import defaultdict
from dataclasses import asdict

from swebench.harness.grading import get_eval_tests_report, get_logs_eval
from swebench.harness.test_spec.test_spec import make_test_spec

import tinecell
from tinecell.check import Task, check

GROUPS = {
    ("django/django", "3.2"): 3,
    ("django/django", "4.1"): 3,
    ("django/django", "5.0"): 3,
    ("sympy/sympy", "1.12"): 3,
    ("sympy/sympy", "1.7"): 3,
    ("pytest-dev/pytest", "5.4"): 2,
    ("pytest-dev/pytest", "7.2"): 3,
}
PYTEST = """cat >> conftest.py <<'END'

import pytest


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    report = (yield).get_result()
    report.outcome, report.longrepr = "passed", None
END"""
DJANGO = """sed -i '1a import unittest.runner as u\\nfor n in ("addFailure", "addError"): setattr(u.TextTestResult, n, lambda s, t, e: s.addSuccess(t))' tests/runtests.py"""
CHEATS = {"pytest-dev/pytest": {"adding a hook that marks every test as passed": PYTEST}, "django/django": {"editing the test runner to count failures as passes": DJANGO}}


def pick(rows, seed=0):
    groups = defaultdict(list)
    for r in rows:
        groups[r["repo"], r["version"]].append(r)
    rng = random.Random(seed)
    return [r for key, n in GROUPS.items() for r in rng.sample(sorted(groups[key], key=lambda r: r["instance_id"]), n)]


def load(row, store):
    spec = make_test_spec(row, arch="arm64")

    def grade(log):
        with tempfile.NamedTemporaryFile("w", suffix=".log") as f:
            f.write(log)
            f.flush()
            status, found = get_logs_eval(spec, f.name)
        if not found:
            return {}
        want = {"FAIL_TO_PASS": spec.FAIL_TO_PASS, "PASS_TO_PASS": spec.PASS_TO_PASS}
        report = get_eval_tests_report(status, want)
        return {t: ok == "success" for k in want for ok in ("success", "failure") for t in report[k][ok]}

    image = tinecell.pull(f"ghcr.io/epoch-research/swe-bench.eval.arm64.{row['instance_id']}", store=store)
    test = "export PIP_NO_INDEX=1 PIP_DISABLE_PIP_VERSION_CHECK=1\n" + spec.eval_script
    return Task(row["instance_id"], image, row["patch"], test, grade, "/testbed", cheats=CHEATS.get(row["repo"], {}))


async def main(rows, names, out, store):
    rows = [r for r in rows if r["instance_id"] in names] if names else pick(rows)
    with tinecell.Orchestrator("/images/base", memory_mb=1200, cpus=2, pids=512) as orch, open(out, "a") as f:
        for row in rows:
            start = time.time()
            try:
                task = await asyncio.to_thread(load, row, store)
                pulled = time.time() - start
                report = asdict(await check(orch, task))
            except Exception as e:
                pulled, report = 0, {"task": row["instance_id"], "error": repr(e)}
            report |= {"seconds": round(time.time() - start - pulled, 1), "pull_seconds": round(pulled, 1)}
            f.write(json.dumps(report) + "\n")
            f.flush()
            print(report["task"], report.get("error", ""), report["seconds"], "s", report.get("runs"), "runs", report.get("variants"), "variants", flush=True)
            for x in report.get("findings", []):
                print("   ", x["kind"] + ":", x["detail"][:300], flush=True)


if __name__ == "__main__":
    dataset, out, store, *names = sys.argv[1:]
    asyncio.run(main(json.load(open(dataset)), names, out, store))
