import asyncio
import os
import posixpath
import shlex

from inspect_ai.util import (
    ExecResult,
    OutputLimitExceededError,
    SandboxEnvironment,
    SandboxEnvironmentLimits,
    sandboxenv,
)
from inspect_ai.util._sandbox.environment import SandboxUserUnsupportedError

from . import Orchestrator, Sandbox, pull

_orchestrator: Orchestrator | None = None


def _raise_for(result, file: str) -> None:
    if result.exit_code == 0:
        return
    for text, error in (
        ("No such file", FileNotFoundError),
        ("Is a directory", IsADirectoryError),
        ("Permission denied", PermissionError),
    ):
        if text in result.stderr:
            raise error(file)
    raise RuntimeError(f"{file}: exit {result.exit_code}: {result.stderr.strip()}")


def _check_user(user: str | None) -> None:
    if user not in (None, "root", "0"):
        raise SandboxUserUnsupportedError(f"tinecell runs everything as the sandbox's root, not {user!r}")


@sandboxenv(name="tinecell")
class TinecellSandboxEnvironment(SandboxEnvironment):
    def __init__(self, sandbox: Sandbox, workdir: str):
        super().__init__()
        self.sandbox = sandbox
        self.workdir = workdir

    @classmethod
    async def sample_init(cls, task_name, config, metadata):
        global _orchestrator
        image = config or os.environ.get("TINECELL_IMAGE")
        if not isinstance(image, str):
            raise ValueError('name an image: sandbox=("tinecell", "python:3.12-slim"), or set TINECELL_IMAGE')
        workdir = "/root"
        if not os.path.isdir(image):
            image = await asyncio.to_thread(pull, image)
            workdir = image.workdir
        if _orchestrator is None:
            _orchestrator = Orchestrator(image)
        return {"default": cls(await _orchestrator.create(image, live=True), workdir)}

    @classmethod
    async def sample_cleanup(cls, task_name, config, environments, interrupted):
        environments.clear()

    async def exec(self, cmd, input=None, cwd=None, env=None, user=None, timeout=None, timeout_retry=True, concurrency=True):
        _check_user(user)
        limit = SandboxEnvironmentLimits.MAX_EXEC_OUTPUT_SIZE
        r = await self.sandbox.step(
            shlex.join(cmd),
            stdin=input.encode() if isinstance(input, str) else input,
            cwd=posixpath.join(self.workdir, cwd or ""),
            env=env,
            timeout=timeout,
            max_output=limit,
        )
        if r.timed_out:
            raise TimeoutError(f"command timed out after {timeout}s")
        if r.truncated:
            raise OutputLimitExceededError(SandboxEnvironmentLimits.MAX_EXEC_OUTPUT_SIZE_STR, r.stdout)
        return ExecResult(r.exit_code == 0, r.exit_code, r.stdout, r.stderr)

    async def write_file(self, file, contents, *, user=None):
        _check_user(user)
        path = posixpath.join(self.workdir, file)
        data = contents.encode() if isinstance(contents, str) else contents
        parent, target = shlex.quote(posixpath.dirname(path)), shlex.quote(path)
        cmd = f"mkdir -p {parent} && if [ -d {target} ]; then echo Is a directory >&2; exit 1; fi && cat > {target}"
        _raise_for(await self.sandbox.step(cmd, stdin=data), file)

    async def read_file(self, file, text=True, *, user=None):
        _check_user(user)
        path = shlex.quote(posixpath.join(self.workdir, file))
        r = await self.sandbox.step(f"cat {path}", max_output=SandboxEnvironmentLimits.MAX_READ_FILE_SIZE)
        _raise_for(r, file)
        if r.truncated:
            raise OutputLimitExceededError(SandboxEnvironmentLimits.MAX_READ_FILE_SIZE_STR, None)
        data = bytes(r.stdout_view)
        return data.decode() if text else data
