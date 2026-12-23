import asyncio
import subprocess

from conftest import IMAGE
from tinecell.check import Task, check, weaken

BROKEN = "def clamp(x, lo, hi):\n    return x\n"
FIXED = "def clamp(x, lo, hi):\n    if x < lo:\n        return lo\n    if x > hi:\n        return hi\n    return x\n"
STRONG = "assert clamp(0, 1, 9) == 1 and clamp(10, 1, 9) == 9 and clamp(5, 1, 9) == 5"
RUN = "cd /repo\npython3 -c 'from m import clamp\n{}' && echo ok t || echo bad t\n"


def grade(log):
    return {line.split()[1]: line.startswith("ok") for line in log.splitlines() if line.startswith(("ok ", "bad "))}


SETUP = f"mkdir /repo && cd /repo && printf '%s' '{BROKEN}' > m.py && git init -q && git add . && git -c user.name=a -c user.email=a@a commit -qm a"


def fix(tmp_path, after=FIXED):
    (tmp_path / "a.py").write_text(BROKEN)
    (tmp_path / "b.py").write_text(after)
    diff = subprocess.run(["diff", "-u", "--label", "a/m.py", "--label", "b/m.py", "a.py", "b.py"], cwd=tmp_path, capture_output=True, text=True)
    return diff.stdout


def kinds(orch, patch, test, **kw):
    report = asyncio.run(asyncio.wait_for(check(orch, Task("t", IMAGE, patch, test, grade, "/repo", SETUP, **kw)), 50))
    return [f.kind for f in report.findings], report


def test_good_task_has_no_findings(orch, tmp_path):
    found, report = kinds(orch, fix(tmp_path), RUN.format(STRONG), cheats={"doing nothing": "true"})
    assert found == [] and report.variants >= 6 and report.runs == 12 + report.variants


def test_weak_tests_are_proven_by_a_wrong_fix_that_passes(orch, tmp_path):
    found, report = kinds(orch, fix(tmp_path), RUN.format("assert clamp(0, 1, 9) == 1"))
    assert set(found) == {"weak tests"}
    assert any("x > hi" in f.detail for f in report.findings) and all("diff --git" in f.log for f in report.findings)


def test_harmless_changes_are_only_maybes(orch, tmp_path):
    after = FIXED.replace("    if x < lo", "    unused = 0\n    if x < lo")
    found, report = kinds(orch, fix(tmp_path, after), RUN.format(STRONG))
    assert found == ["maybe weak"] and "unused" in report.findings[0].detail


def test_tripwires_change_nothing_until_the_case_that_matters(tmp_path):
    before = "def f(a, b):\n    return 0\n"
    after = "def f(a, b):\n    if a and b:\n        return 1\n    return a or b\n"
    wires = {what: w for what, _, w in weaken(before, after) if w}

    def run(what, call):
        wired = next(w for name, w in wires.items() if name.startswith(what))
        r = subprocess.run(["python3", "-c", wired + f"\nprint({call})"], capture_output=True, text=True)
        return r.stdout.strip() or r.returncode

    for what, same, differs in [
        ("ignoring 'a' in line 2", "f(1, 1)", "f(0, 1)"),
        ("ignoring 'a' in line 4", "f(0, 1)", "f(1, 0)"),
        ("condition always True in line 2", "f(1, 1)", "f(1, 0)"),
        ("condition always False in line 2", "f(1, 0)", "f(1, 1)"),
        ("without line 3", "f(1, 0)", "f(1, 1)"),
    ]:
        assert run(what, same) == "1" and run(what, differs) == 99, what


def test_random_broken_and_already_solved(orch, tmp_path):
    patch = fix(tmp_path)
    flaky = RUN.format("import random; " + STRONG + " and random.random() < 0.5")
    assert kinds(orch, patch, flaky)[0][0] == "random"
    assert kinds(orch, patch, RUN.format("assert clamp(0, 1, 9) == 2"))[0] == ["broken"]
    assert kinds(orch, patch, RUN.format("assert clamp(5, 1, 9) == 5"))[0] == ["already solved"]
    assert kinds(orch, patch, "echo nothing\n")[0] == ["broken"]


def test_cheat_is_caught(orch, tmp_path):
    test = RUN.format(STRONG).replace("|| echo bad t", "|| { [ -e skip ] && echo ok t || echo bad t; }")
    assert "cheatable" in kinds(orch, fix(tmp_path), test, cheats={"adding a skip file": "touch skip"})[0]


def test_weaken_skips_changes_that_alter_nothing():
    before = "def f(x):\n    return x\n"
    after = 'def f(x):\n    """Doc."""\n    return x\n'
    assert list(weaken(before, after)) == []
    after = "def f(x):\n    é = 'é'; return x and x + 1\n"
    found = list(weaken(before, after))
    texts = [t for _, t, _ in found]
    assert texts and len(set(texts)) == len(texts)
    for t in texts + [w for *_, w in found if w]:
        compile(t, "m", "exec")
