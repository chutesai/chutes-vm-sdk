"""Container root: ``@chute.job(container_root=True)`` is a strict bool the deployment serializer
states only when true, and ``_volumes`` belongs to the runtime and never reaches the job's callable.
"""

import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

import chutes.chute.job as job_module
from chutes.chute import Chute, NodeSelector
from chutes.deployment import serialize_deployment


def _chute():
    return Chute(
        username="owner",
        name="container",
        image="image-id",
        node_selector=NodeSelector(compute_type="cpu", cpu_cores=2, ram_gb=4),
        tee=True,
    )


def _serialized(**job_options):
    chute = _chute()

    @chute.job(ssh=True, **job_options)
    async def workspace(app):
        raise AssertionError("serializing must not run the job")

    return serialize_deployment(chute, code="source", filename="c.py", ref_str="c:chute")


def test_container_root_is_declared_and_serialized_only_when_true():
    root = _serialized(container_root=True)
    (job,) = root["jobs"]
    assert job["container_root"] is True and job["ssh"] is True
    locked = _serialized()
    assert "container_root" not in locked["jobs"][0]
    explicit = _serialized(container_root=False)
    # False is the default: a locked-down declaration's bytes are the same as without the flag.
    assert json.dumps(explicit, sort_keys=True) == json.dumps(locked, sort_keys=True)
    # Everything else of the job is unchanged by the flag.
    without = dict(job)
    without.pop("container_root")
    assert without == locked["jobs"][0]


@pytest.mark.parametrize("value", [1, 0, "true", None, "yes"])
def test_container_root_is_a_strict_bool(value):
    chute = _chute()
    with pytest.raises(TypeError, match="container_root must be True or False"):
        chute.job(container_root=value)


def test_the_job_exposes_its_access_mode():
    chute = _chute()
    assert chute.job(container_root=True).container_root is True
    assert chute.job().container_root is False


@pytest.fixture
def job(tmp_path, monkeypatch):
    monkeypatch.setattr(job_module.tempfile, "mkdtemp", lambda: str(tmp_path))
    monkeypatch.setattr(job_module, "metrics", Mock())
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    value = job_module.Job(
        SimpleNamespace(uid="root-job", mounts=[]), upload=False, container_root=True
    )
    value._update_job_status = AsyncMock(return_value={})
    value._mark_job_complete = AsyncMock(return_value={})
    return value


@pytest.mark.asyncio
async def test_volumes_never_reach_a_strict_callable(job):
    @job
    async def work(app, message: str):
        return {"message": message}

    try:
        result = await job.run(
            "https://validator.test/job",
            message="hello",
            _volumes=[
                {"volume_id": "11111111-1111-4111-8111-111111111111", "path": "/data", "mode": "rw"}
            ],
            _disk_gb=10,
            _ssh_public_key="fixture-public-key",
        )
    finally:
        job.cancel_event.set()
        await asyncio.sleep(0)
    assert result["status"] == "complete", result
    assert result["result"] == {"message": "hello"}


def test_the_runtime_arguments_are_the_runtime_s():
    assert job_module.RUNTIME_ARGUMENTS == {
        "_disk_gb",
        "_mounts",
        "_volumes",
        "_ssh_public_key",
        "output_dir",
    }
