"""Real Job.run boundary: runtime inputs must not break strict user signatures."""

import asyncio
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
import chutes.chute.job as job_module
from chutes.deployment import job_input_schema


@pytest.fixture
def job(tmp_path, monkeypatch):
    monkeypatch.setattr(job_module.tempfile, "mkdtemp", lambda: str(tmp_path))
    monkeypatch.setattr(job_module, "metrics", Mock())
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    value = job_module.Job(SimpleNamespace(uid="strict-job", mounts=[]), upload=False)
    value._update_job_status = AsyncMock(return_value={})
    value._mark_job_complete = AsyncMock(return_value={})
    return value


async def run(job, **arguments):
    try:
        return await job.run("https://validator.test/job", **arguments)
    finally:
        job.cancel_event.set()
        await asyncio.sleep(0)


@pytest.mark.asyncio
async def test_strict_job_receives_only_user_arguments(job):
    @job
    async def work(app, message: str, count: int = 3):
        return {"message": message, "count": count}

    result = await run(
        job,
        message="schema form",
        count=11,
        _disk_gb=10,
        _mounts=[{"mount_path": "/data"}],
        _ssh_public_key="fixture-public-key",
    )
    assert result["status"] == "complete"
    assert result["result"] == {"message": "schema form", "count": 11}
    job._update_job_status.assert_awaited_once()
    job._mark_job_complete.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("signature", ["explicit", "kwargs"])
async def test_output_path_remains_runtime_owned_when_supported(job, tmp_path, signature):
    async def explicit(app, *, message: str, output_dir: str):
        assert output_dir == str(tmp_path)
        (Path(output_dir) / "result.txt").write_text(message)
        return message

    async def kwargs(app, **values):
        assert values == {"message": "ok", "output_dir": str(tmp_path)}
        return "ok"

    job(explicit if signature == "explicit" else kwargs)
    result = await run(
        job,
        message="ok",
        output_dir="/caller/cannot/select",
        _disk_gb=10,
        _mounts=[],
        _ssh_public_key="fixture-public-key",
    )
    assert result["status"] == "complete" and result["result"] == "ok"
    if signature == "explicit":
        assert (tmp_path / "result.txt").read_text() == "ok"
        schema = job_input_schema(job)
        assert schema["required"] == ["message"]
        assert "output_dir" not in schema["properties"]


@pytest.mark.asyncio
async def test_unexpected_user_argument_is_reported_and_finalized(job):
    @job
    async def work(app, message: str):
        raise AssertionError("Binding must fail before the body runs")

    result = await run(job, message="ok", misspelled=1, _mounts=[], _disk_gb=10)
    assert result["status"] == "error"
    assert "unexpected keyword argument 'misspelled'" in result["detail"]
    job._update_job_status.assert_awaited_once()
    job._mark_job_complete.assert_awaited_once()
