import ast
import asyncio
import copy
import difflib
import shlex
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from .images import Image


@dataclass
class Task:
    name: str
    image: Image | str
    fix: str
    test: str
    grade: Callable[[str], dict[str, bool]]
    cwd: str = "/"
    setup: str = ""
    cheats: dict[str, str] = field(default_factory=dict)
    timeout: float = 600


@dataclass
class Finding:
    kind: str
    detail: str
    log: str = ""


@dataclass
class Report:
    task: str
    findings: list[Finding]
    runs: int
    variants: int


@dataclass
class Run:
    tests: dict[str, bool]
    log: str

    @property
    def solved(self):
        return bool(self.tests) and all(self.tests.values())

    @property
    def failed(self):
        return sorted(t for t, ok in self.tests.items() if not ok) or ["no results"]


def _shape(tree):
    tree = copy.deepcopy(tree)
    for node in ast.walk(tree):
        if isinstance(getattr(node, "body", None), list):
            node.body = [n for n in node.body if not isinstance(n, ast.Pass) and not (isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant))]
    return ast.dump(tree)


def _edits(node):
    if isinstance(node, (ast.Assign, ast.AugAssign, ast.Expr, ast.Raise, ast.Return, ast.If, ast.For, ast.With, ast.Try)):
        yield "without", ast.Pass()
    if isinstance(node, (ast.If, ast.IfExp, ast.While)):
        for value in (True, False):
            changed = copy.deepcopy(node)
            changed.test = ast.copy_location(ast.Constant(value), node.test)
            yield f"condition always {value} in", changed
    if isinstance(node, ast.BoolOp):
        for i, part in enumerate(node.values):
            changed = copy.deepcopy(node)
            del changed.values[i]
            yield f"ignoring {ast.unparse(part)!r} in", changed.values[0] if len(changed.values) == 1 else changed


def weaken(before, after):
    old, new = before.splitlines(True), after.splitlines(True)
    blocks = [o for o in difflib.SequenceMatcher(None, old, new, False).get_opcodes() if o[0] != "equal"]
    seen = {_shape(ast.parse(before)), _shape(ast.parse(after))}

    def fresh(text):
        try:
            shape = _shape(ast.parse(text))
        except SyntaxError:
            return False
        return shape not in seen and not seen.add(shape)

    if len(blocks) > 1:
        for _, a, b, c, d in blocks:
            text = "".join(new[:c] + old[a:b] + new[d:])
            if fresh(text):
                yield f"without the change at line {c + 1}", text
    added = {n for _, _, _, c, d in blocks for n in range(c + 1, d + 1)}
    raw = [line.encode() for line in new]
    starts = [sum(map(len, raw[:i])) for i in range(len(raw))]
    data = after.encode()
    for node in ast.walk(ast.parse(after)):
        if getattr(node, "lineno", None) not in added or node.end_lineno not in added:
            continue
        a, b = starts[node.lineno - 1] + node.col_offset, starts[node.end_lineno - 1] + node.end_col_offset
        source = data[a:b].decode()
        for what, edit in _edits(node):
            body = ast.unparse(edit)
            body = f"({body})" if isinstance(edit, ast.expr) else body.replace("\n", "\n" + " " * node.col_offset)
            text = (data[:a] + body.encode() + data[b:]).decode()
            if fresh(text):
                yield f"{what} line {node.lineno}: {source.splitlines()[0][:100]}", text


async def check(orch, task, repeats=10, max_variants=12, at_once=4):
    gate, runs = asyncio.Semaphore(at_once), 0
    base = await orch.create(task.image)
    if task.setup:
        r = await base.step(task.setup, timeout=task.timeout)
        if r.exit_code:
            raise RuntimeError(f"{task.name}: setup failed: {r.stderr[-500:]}")

    async def sh(box, cmd, **kw):
        r = await box.step(cmd, cwd=task.cwd, **kw)
        if r.exit_code:
            raise RuntimeError(f"{task.name}: {cmd[:80]} failed: {r.stderr[-500:] or r.stdout[-500:]}")
        return r.stdout

    async def test(start):
        nonlocal runs
        async with gate:
            box = await start.fork()
            r = await box.step("bash /tmp/tinecell-test.sh 2>&1", cwd=task.cwd, timeout=task.timeout)
            runs += 1
            note = "\n[timed out]" * r.timed_out + "\n[out of memory]" * r.oom_killed
            return Run(task.grade(r.stdout) if not r.timed_out else {}, r.stdout + note)

    async def changed(start, files):
        box = await start.fork()
        for path, text in files.items():
            await sh(box, f"cat > {shlex.quote(path)}", stdin=text.encode())
        return box

    await sh(base, "cat > /tmp/tinecell-test.sh", stdin=task.test.encode())
    fixed = await base.fork()
    await sh(fixed, "git apply -", stdin=task.fix.encode())
    untouched, *results = await asyncio.gather(test(base), *(test(fixed) for _ in range(repeats)))

    findings = []
    if untouched.solved:
        findings.append(Finding("already solved", "the tests pass without any change", untouched.log))
    solved = [r for r in results if r.solved]
    failed = [r for r in results if not r.solved]
    if failed:
        names = sorted({t for r in failed for t in r.failed})
        kind = "random" if solved else "broken"
        findings.append(Finding(kind, f"the official fix failed {len(failed)} of {repeats} runs: {', '.join(names[:5])}", failed[0].log))
    variants = []
    if solved and not untouched.solved:
        for path in (await sh(fixed, "git diff --name-only --diff-filter=M")).split():
            if Path(path).suffix == ".py":
                before, after = await sh(base, f"cat {shlex.quote(path)}"), await sh(fixed, f"cat {shlex.quote(path)}")
                variants += [(path, what, text) for what, text in weaken(before, after)]
        variants = variants[:max_variants]

        async def survives(path, what, text):
            box = await changed(fixed, {path: text})
            first = await test(box)
            if first.solved and (await test(box)).solved:
                diff = await sh(box, "git diff")
                return Finding("weak tests", f"still passes {what} ({path})", diff)

        async def fools(what, script):
            box = await base.fork()
            await sh(box, script)
            run = await test(box)
            if run.solved:
                return Finding("cheatable", f"passes without a fix by {what}", run.log)

        found = await asyncio.gather(*(survives(*v) for v in variants), *(fools(*c) for c in task.cheats.items()))
        findings += [f for f in found if f]
    return Report(task.name, findings, runs, len(variants))
