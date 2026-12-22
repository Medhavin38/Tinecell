import pytest

from tinecell import Orchestrator

IMAGE = "/images/base"


@pytest.fixture(scope="session")
def orch():
    with Orchestrator(IMAGE, memory_mb=128, cpus=1, pids=64) as o:
        yield o
