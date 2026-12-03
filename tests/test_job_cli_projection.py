from contextlib import asynccontextmanager
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from chutes.entrypoint import jobs
from chutes.entrypoint.jobs import _project_job_status
from chutes.entrypoint.ssh import _sshd_config, _validated_image_path

JOB_ID = "11111111-1111-4111-8111-111111111111"


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        ({"status": "pending"}, "pending"),
        ({"status": "pending", "instance": {"verified": True}}, "verified"),
        ({"status": "pending", "instance": {"active": True}}, "active"),
        ({"status": "pending", "active": True}, "active"),
        ({"status": "complete", "finished_at": "2026-08-24T00:00:00Z"}, "complete"),
        ({"finished_at": "2026-08-24T00:00:00Z"}, "finished"),
        ({"status": "pending", "finished_at": "2026-08-24T00:00:00Z"}, "finished"),
        ({"status": "error", "instance": {"active": True}}, "error"),
    ],
)
def test_project_job_status_uses_live_instance_and_persisted_execution_state(
    data, expected
):
    assert _project_job_status(data) == expected


def _jobs_get(monkeypatch, record):
    """`chutes jobs get` against a fake API answering ``record``; its stdout."""

    async def answer():
        return {"job_id": JOB_ID, "chute_id": "chute", "method": "run", **record}

    @asynccontextmanager
    async def get(path, headers=None):
        assert path == f"/jobs/{JOB_ID}"
        yield SimpleNamespace(status=200, json=answer)

    @asynccontextmanager
    async def session(config):
        yield SimpleNamespace(get=get)

    monkeypatch.setattr(jobs, "get_config", lambda: None)
    monkeypatch.setattr(jobs, "sign_request", lambda purpose: ({}, None))
    monkeypatch.setattr(jobs, "api_session", session)
    outcome = CliRunner().invoke(jobs.jobs_app, ["get", JOB_ID])
    assert outcome.exit_code == 0, outcome.output
    return outcome.output


def test_jobs_get_prints_the_error_detail_of_a_failed_job(monkeypatch):
    output = _jobs_get(
        monkeypatch,
        {
            "status": "error",
            "finished_at": "2026-10-27T00:00:00Z",
            "result": None,
            "error_detail": "Job failed: boom\nTraceback (most recent call last):\n  ValueError: boom",
        },
    )
    assert f"job {JOB_ID}  status=error" in output
    assert "  finished_at=2026-10-27T00:00:00Z  result=null\n" in output
    # Each further line of the detail is indented under it.
    assert (
        "  error_detail=Job failed: boom\n"
        "    Traceback (most recent call last):\n"
        "      ValueError: boom\n"
    ) in output


def test_jobs_get_prints_the_error_detail_inert(monkeypatch):
    hostile = "[bold]x[/bold] :smile: \x1b]52;c;Y3VybA==\x1b\\ [/red] done"
    output = _jobs_get(monkeypatch, {"status": "error", "error_detail": hostile})
    assert "\x1b" not in output
    assert (
        "  error_detail=[bold]x[/bold] :smile: \\x1b]52;c;Y3VybA==\\x1b\\ [/red] done"
        in output
    )


def test_jobs_get_without_an_error_detail_prints_no_line(monkeypatch):
    output = _jobs_get(monkeypatch, {"status": "pending", "error_detail": None})
    assert "error_detail" not in output and "not scheduled onto a server yet" in output


def test_jobs_get_prints_the_result_without_markup(monkeypatch):
    """The job's result is printed as text, like error_detail: no [link=...] tag, style or emoji
    code in it is interpreted."""
    result = {"text": "[link=https://evil.invalid]click[/link] [bold]x[/bold] :smile:"}
    output = _jobs_get(
        monkeypatch,
        {"status": "complete", "finished_at": "2026-10-27T00:00:00Z", "result": result},
    )
    assert (
        '  finished_at=2026-10-27T00:00:00Z  result={"text": "[link=https://evil.invalid]click'
        '[/link] [bold]x[/bold] :smile:"}\n'
    ) in output


HOSTILE_BODY = "[red]boom[/red] \x1b]52;c;Y3VybA==\x07 [link=https://evil.invalid]x[/link] :smile:\nnext"


def test_jobs_get_prints_an_error_body_inert(monkeypatch):
    """An API refusal's body is printed inert: no markup, emoji or control character acts on the
    terminal, and its newline cannot forge a line."""

    async def text():
        return HOSTILE_BODY

    @asynccontextmanager
    async def get(path, headers=None):
        yield SimpleNamespace(status=500, text=text)

    @asynccontextmanager
    async def session(config):
        yield SimpleNamespace(get=get)

    monkeypatch.setattr(jobs, "get_config", lambda: None)
    monkeypatch.setattr(jobs, "sign_request", lambda purpose: ({}, None))
    monkeypatch.setattr(jobs, "api_session", session)
    outcome = CliRunner().invoke(jobs.jobs_app, ["get", JOB_ID])
    assert outcome.exit_code == 1
    assert "\x1b" not in outcome.output and "\x07" not in outcome.output
    assert (
        "Failed to get job (500): [red]boom[/red] \\x1b]52;c;Y3VybA==\\x07 "
        "[link=https://evil.invalid]x[/link] :smile:\\nnext\n"
    ) in outcome.output


def test_jobs_run_prints_an_error_body_inert(monkeypatch):
    async def text():
        return HOSTILE_BODY

    @asynccontextmanager
    async def post(path, data=None, headers=None):
        yield SimpleNamespace(status=409, text=text)

    @asynccontextmanager
    async def session(config):
        yield SimpleNamespace(post=post)

    monkeypatch.setattr(jobs, "get_config", lambda: None)
    monkeypatch.setattr(jobs, "sign_request", lambda payload: ({}, "{}"))
    monkeypatch.setattr(jobs, "api_session", session)
    outcome = CliRunner().invoke(jobs.jobs_app, ["run", "chute", "method"])
    assert outcome.exit_code == 1
    assert "\x1b" not in outcome.output
    assert (
        "Failed to create job (409): [red]boom[/red] \\x1b]52;c;Y3VybA==\\x07 "
        in outcome.output
    )


def test_sshd_config_preserves_a_safe_image_path():
    image_path = "/opt/venv/bin:/usr/local/bin:/usr/bin:/bin"

    assert _validated_image_path(image_path) == image_path
    assert f"SetEnv PATH={image_path}" in _sshd_config("/tmp", 1000, image_path)


@pytest.mark.parametrize(
    "image_path",
    [
        "bin:/usr/bin",
        "/opt/venv/bin::/usr/bin",
        "/opt/venv/bin\nPermitRootLogin yes",
        "/opt/venv bin:/usr/bin",
    ],
)
def test_sshd_config_rejects_values_that_are_not_safe_single_tokens(image_path):
    assert _validated_image_path(image_path) is None
    assert "SetEnv PATH=" not in _sshd_config("/tmp", 1000, None)


def test_sshd_config_listen_address_is_container_internal():
    """`ListenAddress 0.0.0.0` is container-internal by design: reachability of :2202 is scoped by
    the guest's ingress policy and the runner's overlay-bound publish, not by this bind. A move to
    an overlay-only bind must be a deliberate edit of this expectation."""
    config = _sshd_config("/run/chutes-jobssh", 1000, None)
    assert "Port 2202" in config
    assert "ListenAddress 0.0.0.0" in config
    assert "StrictModes no" in config
