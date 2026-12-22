import pytest
from inspect_ai import Task, eval
from inspect_ai.dataset import Sample
from inspect_ai.scorer import Score, accuracy, scorer
from inspect_ai.solver import solver
from inspect_ai.util import OutputLimitExceededError, sandbox

import tinecell.inspect


@solver
def use_sandbox():
    async def solve(state, generate):
        sb = sandbox()
        assert (await sb.exec(["cat", "seeded.txt"])).stdout == "from sample"
        await sb.write_file("a/b c.txt", "x\r\ny")
        assert await sb.read_file("a/b c.txt") == "x\r\ny"
        await sb.write_file("bin", b"\xff\x00")
        assert await sb.read_file("bin", text=False) == b"\xff\x00"
        r = await sb.exec(["sh", "-c", 'echo "$1 $V"; cat; exit 4', "sh", "it's"], input="in", env={"V": "v"}, cwd="a")
        assert (r.success, r.returncode, r.stdout) == (False, 4, "it's v\nin")
        for bad, err in (("missing", FileNotFoundError), ("a", IsADirectoryError)):
            with pytest.raises(err):
                await sb.read_file(bad)
        with pytest.raises(IsADirectoryError):
            await sb.write_file("a", "x")
        with pytest.raises(TimeoutError):
            await sb.exec(["sleep", "30"], timeout=1)
        with pytest.raises(OutputLimitExceededError):
            await sb.exec(["head", "-c", "11000000", "/dev/zero"])
        await sb.exec(["sh", "-c", "sleep 1000 & echo $! > pid"])
        assert (await sb.exec(["sh", "-c", "kill -0 $(cat pid)"])).success
        state.metadata["ok"] = True
        return state

    return solve


@scorer(metrics=[accuracy()])
def reached_end():
    async def score(state, target):
        return Score(value=1 if state.metadata.get("ok") else 0)

    return score


def test_eval():
    samples = [Sample(input=str(i), files={"seeded.txt": "from sample"}) for i in range(8)]
    task = Task(dataset=samples, solver=use_sandbox(), scorer=reached_end(), sandbox=("tinecell", "/images/base"))
    log = eval(task, model="mockllm/model", display="none", log_dir="/tmp/logs")[0]
    assert log.status == "success", log.error
    assert log.results.scores[0].metrics["accuracy"].value == 1
