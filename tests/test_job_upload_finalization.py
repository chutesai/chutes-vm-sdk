"""A permanent upload error settles the other files, then the job's manifest is finalized."""

import asyncio
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import aiohttp
import pytest

import chutes.chute.job as job_module


@pytest.mark.asyncio
async def test_permanent_upload_error_settles_other_files_then_finalizes(tmp_path, monkeypatch):
    monkeypatch.setattr(job_module.tempfile, "mkdtemp", lambda: str(tmp_path))
    monkeypatch.setattr(job_module, "metrics", Mock())
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    job = job_module.Job(SimpleNamespace(uid="chute-test", mounts=[]))

    async def work(app, output_dir):
        for name in ("a.txt", "b.txt"):
            (Path(output_dir) / name).write_text(name)
        return "complete"

    job(work)
    job._update_job_status = AsyncMock(return_value={"output_storage_urls": {
        "a.txt": "https://validator/a", "b.txt": "https://validator/b",
    }})
    settled = []
    async def upload(full_path, relative_filename, url):
        if relative_filename == "a.txt":
            raise aiohttp.ClientResponseError(Mock(), (), status=413)
        await asyncio.sleep(0)
        settled.append(relative_filename)
    async def finalize(url):
        assert settled == ["b.txt"]
        return {"status": "partial_failure"}
    job._upload_job_file = upload
    job._mark_job_complete = AsyncMock(side_effect=finalize)
    try:
        result = await job.run("https://validator/job")
        assert result["status"] == "partial_failure"
        job._mark_job_complete.assert_awaited_once()
    finally:
        job.cancel_event.set()
        await asyncio.sleep(0)
