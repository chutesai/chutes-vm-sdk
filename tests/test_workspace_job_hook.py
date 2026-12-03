"""``Job.run`` and ``run.py`` hooks of the workspace: restore before user code, saves while it runs
and a bounded final save on Stop, SIGTERM, timeout and job end; a failure ends the job with
``workspace_<code>``; without the keys a job runs as before. Checks the fixture
``workspace_launch_answer.json``.
"""

import ast
import asyncio
import inspect
import json
import os
import signal
import textwrap
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

import chutes.chute.job as job_module
import chutes.entrypoint.run as run_module
from chutes.workspace import RELEASE_KEY, RESTRICTED_LAUNCH, archive, envelope, session, transport

import workspace_fakes as fakes

FIXTURES = Path(__file__).parent / "fixtures"
ANSWER_PATH = FIXTURES / "workspace_launch_answer.json"


@pytest.fixture
def world(tmp_path, monkeypatch):
    key = os.urandom(32)
    storage = fakes.FakeStorage(envelope)
    # A 3600 s interval (3.6 s here) keeps the interval out of the final saves' tests.
    website = fakes.FakeWebsite(storage, key, checkpoint_seconds=3600)

    def connect(origin, token):
        return transport.StateClient(origin, token, post=website.post(token)), storage

    monkeypatch.setattr(session, "connect", connect)
    monkeypatch.setattr(session, "TIME_SCALE", 0.001)
    monkeypatch.setattr(job_module, "metrics", Mock())
    machines = []

    def machine(seed=True):
        root = tmp_path / f"machine{len(machines)}" / "app"
        root.mkdir(parents=True)
        layout = archive.Layout(root, uid=os.geteuid(), gid=os.getegid())
        if seed:
            layout.workspace.mkdir(mode=0o700)
            (layout.workspace / "IMAGE-SEED").write_text("from the image\n")
        machines.append(layout)
        monkeypatch.setattr(session, "default_layout", lambda: layout)
        monkeypatch.setenv("CHUTES_WORKSPACE", str(layout.workspace))
        output = root.parent / "output"
        output.mkdir()
        monkeypatch.setattr(job_module.tempfile, "mkdtemp", lambda: str(output))
        monkeypatch.setenv("TMPDIR", str(output))
        return layout

    def job(timeout=None):
        value = job_module.Job(SimpleNamespace(uid="workspace-job", mounts=[]), upload=False)
        value._update_job_status = AsyncMock(return_value={})
        value._mark_job_complete = AsyncMock(return_value={})
        if timeout is not None:
            value._timeout = timeout  # below the setter's 30 s floor, for the test only
        return value

    def arguments(run, **changes):
        website.new_run(run)
        return {"_workspace": fakes.binding(run), "_workspace_release": fakes.release(key, run), **changes}

    return SimpleNamespace(key=key, storage=storage, website=website, machine=machine, job=job, arguments=arguments)


async def run_job(job, **arguments):
    try:
        return await job.run("https://validator.test/job", **arguments)
    finally:
        job.cancel_event.set()
        await asyncio.sleep(0)


def posted(job):
    """The final_result the job posted to the validator."""
    job._update_job_status.assert_awaited_once()
    return job._update_job_status.await_args.args[2]


def gated(monkeypatch, storage, method, marker=""):
    """``storage.<method>`` (for URLs containing ``marker``) waits on ``gate``; ``entered`` at the first."""
    gate, entered = threading.Event(), threading.Event()
    original = getattr(storage, method)

    def call(url, *args, **kwargs):
        if marker in url:
            entered.set()
            gate.wait(30)
        return original(url, *args, **kwargs)

    monkeypatch.setattr(storage, method, call)
    return gate, entered


async def committed_first_run(world):
    """Run 1 (genesis) saves progress.txt; returns its layout."""
    layout = world.machine()
    first = world.job()

    @first
    async def work(app):
        (layout.workspace / "progress.txt").write_text("step 41\n")

    result = await run_job(first, **world.arguments(1))
    assert result["status"] == "complete" and world.website.head["seq"] == 1
    return layout


# --- Without a workspace: the job is unchanged ----------------------------------------


@pytest.mark.asyncio
async def test_a_hermes_shaped_job_without_workspace_keys_builds_no_workspace(world, monkeypatch):
    """Env secrets, agent_state and no _workspace: the workspace code is never used."""

    class Refuse:
        @classmethod
        def pop(cls, *args, **kwargs):
            raise AssertionError("a job without workspace keys never builds a workspace")

    monkeypatch.setattr(session, "JobWorkspace", Refuse)
    monkeypatch.setenv("CHUTES_AGENT_STATE_KEY", "cas1:" + "A" * 43)
    monkeypatch.setenv("CHUTES_WEBSITE_AGENT_TOKEN", "cwa_" + "B" * 43)
    world.machine(seed=False)
    handler = signal.getsignal(signal.SIGTERM)
    job = world.job()
    received = {}

    @job
    async def hermes(self, model="m", instructions="", agent_report_origin=None, agent_state=None, **job_data):
        received.update(
            agent_state=agent_state,
            job_data=sorted(job_data),
            state_key=os.environ.get("CHUTES_AGENT_STATE_KEY"),
            sigterm=signal.getsignal(signal.SIGTERM),
        )
        return "hermes ran"

    agent_state = {"mode": "required", "origin": fakes.ORIGIN}
    result = await run_job(
        job,
        model="zai-org/GLM-5.1-TEE",
        instructions="",
        agent_state=agent_state,
        _disk_gb=10,
        _mounts=[],
        _ssh_public_key=None,
    )
    assert result["status"] == "complete" and result["result"] == "hermes ran"
    assert received["agent_state"] == agent_state
    assert received["job_data"] == ["output_dir"]
    assert received["state_key"] == "cas1:" + "A" * 43  # the agent-state env secret is untouched
    assert received["sigterm"] is handler  # no workspace SIGTERM handler
    assert world.website.requests == []


@pytest.mark.asyncio
async def test_a_job_without_workspace_keys_posts_the_plain_job_result(world):
    world.machine(seed=False)
    job = world.job()

    @job
    async def work(app, value):
        raise ValueError(f"bad {value}")

    result = await run_job(job, value=3)
    assert result["status"] == "error"
    assert result["detail"].startswith("Job failed: bad 3\nTraceback")
    assert posted(job) is result


# --- Genesis, then Continue -------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_genesis_run_then_a_restoring_run_whose_user_code_sees_the_files(world):
    layout = world.machine()
    job = world.job()
    seen = {}

    @job
    async def work(app, **values):
        seen["keys"] = sorted(values)
        seen["seed"] = (layout.workspace / "IMAGE-SEED").read_text()
        (layout.workspace / "IMAGE-SEED").unlink()  # deleted by the owner: stays deleted
        (layout.workspace / "progress.txt").write_text("step 41\n")
        return "first"

    result = await run_job(job, **world.arguments(1))
    assert result["status"] == "complete"
    assert seen["keys"] == ["output_dir"]  # the runtime's keys never reach user code
    assert seen["seed"] == "from the image\n"  # a genesis run starts from the image
    finals = [item for item in world.website.ops("begin") if item["final"]]
    assert len(finals) == 1 and world.website.head["seq"] == 1
    # Continue: a new run on a fresh machine restores the head before user code.
    second_layout = world.machine()
    second = world.job()

    @second
    async def resume(app):
        receipts = world.website.ops("restored")
        assert receipts and receipts[-1]["seq"] == 1
        assert not (second_layout.workspace / "IMAGE-SEED").exists()  # this image's seed: replaced
        return (second_layout.workspace / "progress.txt").read_text()

    result = await run_job(second, **world.arguments(2))
    assert (result["status"], result["result"]) == ("complete", "step 41\n")
    # Nothing changed since the restore: no final save for run 2.
    assert len([item for item in world.website.ops("begin") if item["final"]]) == 1
    assert world.website.tokens[-1] == fakes.token(2)


# --- Failures: user code never runs ------------------------------------------------------


@pytest.mark.asyncio
async def test_a_failed_restore_ends_the_job_with_a_fixed_detail_and_no_user_code(world):
    layout = world.machine()
    first = world.job()

    @first
    async def work(app):
        (layout.workspace / "data").write_text("saved\n")

    await run_job(first, **world.arguments(1))
    name = f"w1/{fakes.SID}/000000000001/c"
    data = bytearray(world.storage.latest(name)[1])
    data[10] ^= 1
    world.storage.replace(name, bytes(data))
    second_layout = world.machine()
    job = world.job()
    ran = []

    @job
    async def never(app):
        ran.append(True)

    result = await run_job(job, **world.arguments(2))
    assert ran == []
    assert result["status"] == "error" and result["detail"] == "workspace_restore_digest_mismatch"
    assert posted(job)["detail"] == "workspace_restore_digest_mismatch"
    job._mark_job_complete.assert_awaited_once()
    assert world.website.ops("restore_failed")[-1]["reason"] == "digest_mismatch"
    assert (second_layout.workspace / "IMAGE-SEED").exists()
    assert not (second_layout.workspace / "data").exists()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "case, detail",
    [
        ("release_missing", "workspace_release_missing"),
        ("binding_missing", "workspace_binding_missing"),
        ("restricted", "workspace_restricted_launch"),
        ("release_error", "workspace_key_missing"),
        ("other_run", "workspace_release_mismatch"),
        ("unusable", "workspace_unusable"),
    ],
)
async def test_a_run_that_cannot_use_its_workspace_never_runs_user_code(world, monkeypatch, case, detail):
    world.machine()
    arguments = world.arguments(1)
    if case == "release_missing":
        del arguments["_workspace_release"]
    elif case == "binding_missing":
        del arguments["_workspace"]
    elif case == "restricted":
        arguments["_workspace_release"] = RESTRICTED_LAUNCH
    elif case == "release_error":
        arguments["_workspace_release"] = {
            "v": 1,
            "workspace_id": fakes.WORKSPACE_ID,
            "run": 1,
            "error": "key_missing",
        }
    elif case == "other_run":
        arguments["_workspace_release"] = fakes.release(world.key, 2)
    elif case == "unusable":
        monkeypatch.setenv("CHUTES_WORKSPACE", "/elsewhere")
    job = world.job()
    ran = []

    @job
    async def never(app):
        ran.append(True)

    result = await run_job(job, **arguments)
    assert ran == [] and result == {"status": "error", "detail": detail, "output_filenames": []}
    reports = [(item["op"], item.get("reason")) for item in world.website.requests]
    assert reports == ([("state_unavailable", "workspace_unusable")] if case == "unusable" else [])


# --- Saves: Stop, SIGTERM, timeout, job end, and blocking user code ---------------------


@pytest.mark.asyncio
async def test_stop_gives_one_bounded_final_save_then_the_cancellation(world):
    layout = world.machine()
    job = world.job()
    written = asyncio.Event()

    @job
    async def work(app):
        (layout.workspace / "before-stop.txt").write_text("keep me\n")
        written.set()
        await asyncio.sleep(3600)

    task = asyncio.create_task(job.run("https://validator.test/job", **world.arguments(1)))
    await asyncio.wait_for(written.wait(), 10)  # fails, never hangs, without the hook
    job.cancel_event.set()  # /_shutdown
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, 30)
    finals = [item for item in world.website.ops("begin") if item["final"]]
    assert len(finals) == 1 and world.website.head is not None
    job._update_job_status.assert_not_awaited()  # the usual cancellation follows


@pytest.mark.asyncio
async def test_a_stop_save_never_outlasts_its_bound(world):
    layout = world.machine()
    job = world.job()
    written = asyncio.Event()

    @job
    async def work(app):
        (layout.workspace / "big.txt").write_text("x")
        written.set()
        await asyncio.sleep(3600)

    task = asyncio.create_task(job.run("https://validator.test/job", **world.arguments(1)))
    await asyncio.wait_for(written.wait(), 10)  # fails, never hangs, without the hook
    world.storage.put_delay = 1.0
    started = time.monotonic()
    job.cancel_event.set()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, 30)
    assert time.monotonic() - started < 0.8  # 20 s at TIME_SCALE 0.001
    assert world.website.head is None


@pytest.mark.asyncio
async def test_sigterm_gives_one_final_save_then_the_cancellation(world):
    layout = world.machine()
    job = world.job()
    before = signal.getsignal(signal.SIGTERM)
    installed = {}

    @job
    async def work(app):
        (layout.workspace / "before-sigterm.txt").write_text("keep me\n")
        installed["handler"] = signal.getsignal(signal.SIGTERM)
        if installed["handler"] in (signal.SIG_DFL, signal.SIG_IGN, None, before):
            raise RuntimeError("no workspace SIGTERM handler; not sending SIGTERM")
        os.kill(os.getpid(), signal.SIGTERM)
        await asyncio.sleep(3600)

    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(job.run("https://validator.test/job", **world.arguments(1)), 30)
    assert job.cancel_event.is_set()
    finals = [item for item in world.website.ops("begin") if item["final"]]
    assert len(finals) == 1 and world.website.head is not None
    assert signal.getsignal(signal.SIGTERM) is before  # removed with the session


@pytest.mark.asyncio
@pytest.mark.parametrize("stop", ["cancel_event", "sigterm"])
async def test_a_stop_during_the_job_end_save_ends_it_at_the_stop_bound(world, monkeypatch, stop):
    """The 300 s job-end save becomes the Stop's 20 s one, for the same save and its waiter."""
    monkeypatch.setattr(session, "TIME_SCALE", 0.01)  # 300 s: 3 s; 20 s: 0.2 s here
    layout = world.machine()
    job = world.job()
    gate, entered = gated(monkeypatch, world.storage, "put")
    before = signal.getsignal(signal.SIGTERM)

    @job
    async def work(app):
        (layout.workspace / "result.txt").write_text("done\n")
        return "done"

    task = asyncio.create_task(job.run("https://validator.test/job", **world.arguments(1)))
    try:
        assert await asyncio.to_thread(entered.wait, 10)  # the job-end save is in a part PUT
        stopped = time.monotonic()
        if stop == "cancel_event":
            job.cancel_event.set()  # /_shutdown
        else:
            if signal.getsignal(signal.SIGTERM) in (signal.SIG_DFL, signal.SIG_IGN, None, before):
                raise RuntimeError("no workspace SIGTERM handler; not sending SIGTERM")
            os.kill(os.getpid(), signal.SIGTERM)
        result = await asyncio.wait_for(task, 30)
        elapsed = time.monotonic() - stopped
    finally:
        gate.set()
        job.cancel_event.set()
    assert elapsed < 1.5  # the Stop's 20 s (0.2 s here), never the job end's 300 s (3 s)
    assert [item["final"] for item in world.website.ops("begin")] == [True]
    # The job had ended: its terminal handling follows, as for any Stop after the end.
    assert result["status"] == "complete" and posted(job) is result
    assert signal.getsignal(signal.SIGTERM) is before


@pytest.mark.asyncio
async def test_a_stop_during_the_restore_never_starts_user_code(world, monkeypatch):
    await committed_first_run(world)
    second_layout = world.machine()
    gate, entered = gated(monkeypatch, world.storage, "get", "/p0000?")
    job = world.job()
    ran = []

    @job
    async def never(app):
        ran.append(True)

    task = asyncio.create_task(job.run("https://validator.test/job", **world.arguments(2)))
    try:
        assert await asyncio.to_thread(entered.wait, 10)  # the restore is downloading
        job.cancel_event.set()  # /_shutdown
        await asyncio.sleep(0.05)
        gate.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 30)
    finally:
        gate.set()
    assert ran == []
    # The restore itself stopped too (its staging is gone once it ends), before any rename.
    deadline = time.monotonic() + 5
    while second_layout.restore.exists() and time.monotonic() < deadline:
        await asyncio.sleep(0.01)
    await asyncio.sleep(0.05)
    assert not second_layout.restore.exists()
    # Nothing renamed, nothing reported, no save: the usual cancellation followed.
    assert (second_layout.workspace / "IMAGE-SEED").exists()
    assert not (second_layout.workspace / "progress.txt").exists()
    assert not world.website.ops("restore_failed") and not world.website.ops("restored")
    assert [item["final"] for item in world.website.ops("begin")] == [True]  # run 1's only
    job._update_job_status.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_stop_just_after_the_restore_never_starts_user_code(world, monkeypatch):
    await committed_first_run(world)
    second_layout = world.machine()
    job = world.job()
    loop = asyncio.get_running_loop()
    receipt = world.website._restored

    def restored(body):
        loop.call_soon_threadsafe(job.cancel_event.set)  # /_shutdown as the receipt lands
        return receipt(body)

    monkeypatch.setattr(world.website, "_restored", restored)
    ran = []
    job.on_workspace_ready = AsyncMock()  # the sshd start never runs either

    @job
    async def never(app):
        ran.append(True)

    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(job.run("https://validator.test/job", **world.arguments(2)), 30)
    assert ran == []
    job.on_workspace_ready.assert_not_awaited()
    assert (second_layout.workspace / "progress.txt").exists()  # restored, never used
    assert [item["final"] for item in world.website.ops("begin")] == [True]  # run 1's only
    job._update_job_status.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_workspace_jobs_sshd_starts_only_once_its_workspace_is_restored(world):
    await committed_first_run(world)
    second_layout = world.machine()
    image_folder = os.lstat(second_layout.workspace).st_ino
    job = world.job()
    started = []

    @job
    async def resume(app):
        await asyncio.sleep(0.3)
        return "resumed"

    async def start_sshd():
        started.append(
            {
                "restored": (second_layout.workspace / "progress.txt").exists(),
                "image_folder": os.lstat(second_layout.workspace).st_ino == image_folder,
                "receipts": len(world.website.ops("restored")),
            }
        )

    job.on_workspace_ready = start_sshd  # as run.py sets it for an SSH workspace job
    try:
        result = await asyncio.wait_for(job.run("https://validator.test/job", **world.arguments(2)), 30)
    finally:
        job.cancel_event.set()
    assert result["status"] == "complete"
    # The restored tree had replaced the image's folder when sshd started.
    assert started == [{"restored": True, "image_folder": False, "receipts": 1}]


@pytest.mark.asyncio
async def test_a_workspace_jobs_sshd_has_started_before_user_code_that_never_yields(world):
    """User code that blocks the loop from its first line cannot hold back the sshd start."""
    await committed_first_run(world)
    second_layout = world.machine()
    job = world.job()
    events = []

    async def start_sshd():
        await asyncio.sleep(0)  # a start that yields is still awaited to its end, not just begun
        events.append(("sshd", (second_layout.workspace / "progress.txt").exists()))

    @job
    async def resume(app):
        events.append(("user code", list(events)))
        time.sleep(0.5)  # blocks the event loop without ever yielding
        events.append(("blocked", list(events)))
        return "resumed"

    job.on_workspace_ready = start_sshd  # as run.py sets it for an SSH workspace job
    try:
        result = await asyncio.wait_for(job.run("https://validator.test/job", **world.arguments(2)), 30)
    finally:
        job.cancel_event.set()
    assert result["status"] == "complete"
    # sshd started (in the restored tree) before the first line of user code, once.
    assert events[0] == ("sshd", True)
    assert events[1] == ("user code", [("sshd", True)])
    assert [name for name, _ in events] == ["sshd", "user code", "blocked"]


@pytest.mark.asyncio
async def test_a_job_without_a_workspace_never_calls_the_workspace_ready_start(world):
    """Without workspace keys run.py starts sshd inline; Job.run never calls the hook."""
    world.machine(seed=False)
    job = world.job()
    start = AsyncMock()

    @job
    async def work(app):
        return "ran"

    job.on_workspace_ready = start
    result = await run_job(job)
    assert (result["status"], result["result"]) == ("complete", "ran")
    start.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_workspace_job_that_cannot_restore_never_starts_its_sshd(world):
    await committed_first_run(world)
    name = f"w1/{fakes.SID}/000000000001/c"
    data = bytearray(world.storage.latest(name)[1])
    data[10] ^= 1
    world.storage.replace(name, bytes(data))
    world.machine()
    job = world.job()
    started = []

    @job
    async def never(app):
        raise AssertionError("user code never runs")

    async def start_sshd():
        started.append(True)

    job.on_workspace_ready = start_sshd
    try:
        result = await asyncio.wait_for(job.run("https://validator.test/job", **world.arguments(2)), 30)
    finally:
        job.cancel_event.set()
    assert result["detail"] == "workspace_restore_digest_mismatch"
    assert started == []


@pytest.mark.asyncio
async def test_a_timeout_gives_one_final_save(world):
    layout = world.machine()
    job = world.job(timeout=0.3)

    @job
    async def work(app):
        (layout.workspace / "partial.txt").write_text("half done\n")
        await asyncio.sleep(3600)

    try:
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(job.run("https://validator.test/job", **world.arguments(1)), 30)
    finally:
        job.cancel_event.set()
    finals = [item for item in world.website.ops("begin") if item["final"]]
    assert len(finals) == 1 and world.website.head is not None


@pytest.mark.asyncio
async def test_a_failing_job_still_gets_its_final_save(world):
    layout = world.machine()
    job = world.job()

    @job
    async def work(app):
        (layout.workspace / "partial.txt").write_text("before the error\n")
        raise RuntimeError("user code failed")

    result = await run_job(job, **world.arguments(1))
    assert result["status"] == "error" and result["detail"].startswith("Job failed: user code failed")
    assert [item["final"] for item in world.website.ops("begin")] == [True]


@pytest.mark.asyncio
async def test_blocking_user_code_cannot_stop_the_periodic_save(world):
    layout = world.machine()
    world.website.checkpoint_seconds = 300
    job = world.job()
    seen = {}

    @job
    async def work(app):
        (layout.workspace / "busy.txt").write_text("working\n")
        time.sleep(1.5)  # blocks the event loop; the save thread still runs (300 s -> 0.3 s)
        seen["head"] = world.website.head
        return "done"

    await run_job(job, **world.arguments(1))
    assert seen["head"] is not None and seen["head"]["seq"] >= 1
    assert world.website.ops("begin")[0]["final"] is False


@pytest.mark.asyncio
async def test_the_release_never_reaches_the_environment(world):
    world.machine()
    job = world.job()

    @job
    async def work(app):
        return sorted(value for value in os.environ.values() if "cws1:" in value or "cww_" in value)

    result = await run_job(job, **world.arguments(1))
    assert (result["status"], result["result"]) == ("complete", [])


# --- run.py: the launch answer's release -------------------------------------------------


def test_the_launch_answers_release_becomes_a_job_argument_only():
    release = fakes.release(os.urandom(32))
    assert run_module._workspace_release_argument({"workspace": release}, False) == {
        "_workspace_release": release
    }
    assert run_module._workspace_release_argument({"workspace": release}, True) == {
        "_workspace_release": RESTRICTED_LAUNCH
    }
    assert run_module._workspace_release_argument({}, False) == {}
    assert run_module._workspace_release_argument({"workspace": None}, True) == {}


def test_job_input_never_supplies_a_release():
    release = {"_workspace_release": {"v": 1}}
    job_input = {"prompt": "x", "_workspace": fakes.binding()}
    assert run_module._job_run_arguments(job_input, {}) is job_input  # unchanged without either
    forged = {**job_input, "_workspace_release": {"key": "user-supplied"}}
    assert run_module._job_run_arguments(forged, {}) == job_input
    assert run_module._job_run_arguments(forged, release) == {**job_input, **release}


def test_a_job_has_a_workspace_exactly_when_job_run_takes_one():
    release = {RELEASE_KEY: fakes.release(os.urandom(32))}
    assert run_module._workspace_job({"_workspace": fakes.binding()}, {}) is True
    assert run_module._workspace_job({"prompt": "x"}, release) is True
    assert run_module._workspace_job({"prompt": "x"}, {}) is False
    # A release in the job input is dropped, so it makes no workspace job.
    assert run_module._workspace_job({"prompt": "x", RELEASE_KEY: {"key": "user-supplied"}}, {}) is False


def _run_chute_tree():
    return ast.parse(textwrap.dedent(inspect.getsource(run_module.run_chute)))


def test_run_chute_starts_a_workspace_jobs_sshd_only_after_its_restore():
    """sshd before the restore would let SSH edits land in the image's folder, then be discarded.

    A workspace job's start is Job.run's awaited step between the restore and user code;
    any other job's is awaited inline.
    """
    (starter,) = [
        node
        for node in ast.walk(_run_chute_tree())
        if isinstance(node, ast.AsyncFunctionDef) and node.name == "start_job_with_monitoring"
    ]
    (branch,) = [
        node
        for node in ast.walk(starter)
        if isinstance(node, ast.If) and ast.unparse(node.test) == "_workspace_job(kwargs, workspace_release)"
    ]
    assert [ast.unparse(node) for node in branch.body] == ["job_obj.on_workspace_ready = start_ssh"]
    assert [ast.unparse(node) for node in branch.orelse] == ["await start_ssh()"]
    (outer,) = [
        node for node in ast.walk(starter) if isinstance(node, ast.If) and ast.unparse(node.test) == "job_obj.ssh"
    ]
    assert outer.body == [branch]
    # The hook is set before the coroutine first yields, so before Job.run's first step.
    before = [
        node for node in starter.body[: starter.body.index(outer)] if not isinstance(node, ast.AsyncFunctionDef)
    ]
    assert any("job_obj.run(" in ast.unparse(node) for node in before)
    assert not any(isinstance(inner, ast.Await) for node in before for inner in ast.walk(node))
    # sshd starts only through start_ssh; the job's end stops one that started.
    sshd = [
        node
        for node in ast.walk(starter)
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "setup_ssh_access"
    ]
    (start_ssh,) = [
        node for node in ast.walk(starter) if isinstance(node, ast.AsyncFunctionDef) and node.name == "start_ssh"
    ]
    assert len(sshd) == 1 and sshd[0] in list(ast.walk(start_ssh))
    (monitor,) = [
        node for node in ast.walk(starter) if isinstance(node, ast.AsyncFunctionDef) and node.name == "monitor_job"
    ]
    assert "ssh_process.terminate()" in ast.unparse(monitor)


def test_run_chute_passes_the_release_to_the_job_and_never_to_the_environment():
    source = inspect.getsource(run_module.run_chute)
    tree = _run_chute_tree()
    calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "_workspace_release_argument"
    ]
    assert len(calls) == 1
    assert [ast.unparse(arg) for arg in calls[0].args] == ["response", "job_input_marked"]
    (starter,) = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.AsyncFunctionDef) and node.name == "start_job_with_monitoring"
    ]
    (run_call,) = [
        node
        for node in ast.walk(starter)
        if isinstance(node, ast.Call) and getattr(node.func, "attr", None) == "run"
    ]
    assert ast.unparse(run_call) == (
        "job_obj.run(job_status_url=job_status_url, **_job_run_arguments(kwargs, workspace_release))"
    )
    # The answer's workspace is read only by the helper; os.environ is written only from secrets.
    assert '"workspace"' not in source
    environ_writes = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Assign)
        and any(
            isinstance(target, ast.Subscript) and ast.unparse(target.value) == "os.environ"
            for target in node.targets
        )
    ]
    assert sorted(ast.unparse(node) for node in environ_writes) == [
        "os.environ['CHUTES_DEV_MODE'] = 'true'",
        "os.environ[secret_key] = secret_value",
    ]
    (loop,) = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.For) and ast.unparse(node.target) == "(secret_key, secret_value)"
    ]
    assert ast.unparse(loop.iter) == "response['secrets'].items()"


def test_the_cited_serving_log_message_is_unchanged():
    """The Chutes validator's documentation quotes this log message, so it must keep its text."""
    source = Path(run_module.__file__).read_text(encoding="utf-8")
    messages = [
        node.args[0].value
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Call)
        and ast.unparse(node.func) == "logger.success"
        and node.args
        and isinstance(node.args[0], ast.Constant)
    ]
    assert messages.count(
        "TD-native: serving TLS with the agent-issued delegated workload leaf "
        "(validator pins it; host-routed transport is now encrypted + integrity-protected)."
    ) == 1


# --- the launch answer fixture ----------------------------------------------------------


def _answer_fixture():
    return json.loads(ANSWER_PATH.read_text())


def _walk(value, key):
    if isinstance(value, dict):
        for name, item in value.items():
            if name == key:
                yield item
            yield from _walk(item, key)
    elif isinstance(value, list):
        for item in value:
            yield from _walk(item, key)


def _binding_is_invalid(answer):
    """The fixture's binding_invalid example: a binding the job refuses, answered with null ids."""
    release = answer.get("workspace")
    return isinstance(release, dict) and release.get("error") == "binding_invalid"


def _vectors_binding(fixture):
    """The binding of the fixture's vectors (a restricted launch's activation input carries it)."""
    vectors = fixture["vectors"]
    return {"v": 1, "workspace_id": vectors["workspace_id"], "run": vectors["run"], "origin": vectors["origin"]}


# What each fixture answer gives, through run.py's helpers and Job.run: None, the run
# uses its workspace; "unbound", a job without one; else the job's fixed error detail.
ANSWER_OUTCOMES = {
    "released": None,
    "unbound": "unbound",
    "disabled": "workspace_disabled",
    "binding_invalid": "workspace_binding_invalid",
    "restricted_launch": "workspace_restricted_launch",
    "custody_mode_conflict": "workspace_custody_mode_conflict",
    "key_missing": "workspace_key_missing",
    "key_invalid": "workspace_key_invalid",
    "token_missing": "workspace_token_missing",
}


def _answer_job(world, layout, name, seen):
    """A job whose user code records its arguments and writes to the workspace, if any."""
    job = world.job()

    @job
    async def work(app, **values):
        seen["values"] = sorted(values)
        if layout.workspace.is_dir():  # no workspace without a binding
            (layout.workspace / "out.txt").write_text(name)
        return name

    return job


@pytest.mark.asyncio
async def test_every_launch_answer_takes_the_real_path_to_its_outcome(world, monkeypatch):
    """Each answer through run.py (claim, activation, release argument) and Job.run, against the fakes."""
    fixture = _answer_fixture()
    assert set(fixture["answers"]) == set(ANSWER_OUTCOMES)
    vectors = fixture["vectors"]
    key = bytes.fromhex(vectors["key_bytes_hex"])
    website = fakes.FakeWebsite(world.storage, key, run=vectors["run"], checkpoint_seconds=3600)
    website.workspace_id = vectors["workspace_id"]
    connected = []

    def connect(origin, token):
        connected.append((origin, token))
        return transport.StateClient(origin, token, post=website.post(token)), world.storage

    monkeypatch.setattr(session, "connect", connect)
    for name, answer in fixture["answers"].items():
        layout = world.machine(seed=False)
        marked = answer.get("job_input") == run_module.JOB_INPUT_AT_ACTIVATION
        release = run_module._workspace_release_argument(answer, marked)
        job_input = run_module._job_input_at_claim(answer)
        if marked:
            # A restricted launch's input arrives with the activation answer, after the seal.
            assert job_input is None
            activation = {"job_data": {"_disk_gb": 10, "_workspace": _vectors_binding(fixture)}}
            job_input = run_module._job_input_at_activation(True, activation)
        arguments = run_module._job_run_arguments(job_input, release)
        seen = {}
        job = _answer_job(world, layout, name, seen)
        requests, connects = len(website.requests), len(connected)
        result = await run_job(job, **arguments)
        outcome = ANSWER_OUTCOMES[name]
        if outcome is None:
            assert (result["status"], result["result"]) == ("complete", name)
            assert connected[connects:] == [(vectors["origin"], vectors["token"])]
            assert website.ops("describe") and website.head["statement"]["incarnation"] == vectors["run"]
            assert seen["values"] == ["output_dir"]
        elif outcome == "unbound":
            assert (result["status"], result["result"]) == ("complete", name)
            assert not run_module._workspace_job(job_input, release)
            assert seen["values"] == ["output_dir", "prompt"]
            assert website.requests[requests:] == [] and connected[connects:] == []
        else:
            assert (result["status"], result["detail"]) == ("error", outcome), name
            assert seen == {}, name
            # No usable token: no connection, no report.
            assert website.requests[requests:] == [] and connected[connects:] == [], name


def test_every_release_in_the_launch_answer_fixture_is_one_the_job_reads():
    fixture = _answer_fixture()
    releases = [item for item in _walk(fixture, "workspace") if isinstance(item, dict) and "v" in item]
    assert releases, "the fixture carries workspace releases"
    answers = [answer for answer in fixture["answers"].values() if "workspace" in answer]
    assert [answer["workspace"] for answer in answers] == releases, "every release is in an answer"
    assert any(map(_binding_is_invalid, answers)), "the fixture carries the binding_invalid example"
    for answer in answers:
        release = answer["workspace"]
        if _binding_is_invalid(answer):
            # The job refuses the binding before it compares the release.
            assert release == {"v": 1, "workspace_id": None, "run": None, "error": "binding_invalid"}
            with pytest.raises(session.WorkspaceFailed) as failed:
                session.parse_binding(answer["job_data"]["_workspace"])
            assert failed.value.code == "binding_invalid"
            continue
        if answer.get("job_input") == run_module.JOB_INPUT_AT_ACTIVATION:
            # A restricted launch: run.py hands the job the restricted marker, never this release.
            assert release["error"] == "restricted_launch" and "job_data" not in answer
            assert run_module._workspace_release_argument(answer, True) == {RELEASE_KEY: RESTRICTED_LAUNCH}
            with pytest.raises(session.WorkspaceFailed) as failed:
                session.parse_release(_vectors_binding(fixture), RESTRICTED_LAUNCH)
            assert failed.value.code == "restricted_launch"
            continue
        # The answer's own binding (its job_data), paired with its own release.
        binding = session.parse_binding(answer["job_data"]["_workspace"])
        if "error" in release:
            assert release["error"] in session.RELEASE_ERRORS
            with pytest.raises(session.WorkspaceFailed) as failed:
                session.parse_release(binding, release)
            assert failed.value.code == release["error"]
        else:
            key_value, token = session.parse_release(binding, release)
            assert len(envelope.parse_key(envelope.WORKSPACE, key_value)) == 32
            assert transport.valid_token(token)


def test_every_binding_in_the_launch_answer_fixture_is_one_the_job_reads():
    """Every valid binding parses unchanged; the binding_invalid example's is refused."""
    fixture = _answer_fixture()
    bindings = list(_walk(fixture, "_workspace"))
    assert bindings, "the fixture carries job_args._workspace bindings"
    answers = [answer for answer in fixture["answers"].values() if "_workspace" in answer.get("job_data", {})]
    assert [answer["job_data"]["_workspace"] for answer in answers] == bindings, "every binding is in an answer"
    invalid = [answer for answer in answers if _binding_is_invalid(answer)]
    assert invalid, "the fixture carries the binding_invalid example"
    assert len(invalid) < len(answers), "the fixture carries valid bindings"
    for answer in answers:
        binding = answer["job_data"]["_workspace"]
        if _binding_is_invalid(answer):
            with pytest.raises(session.WorkspaceFailed) as failed:
                session.parse_binding(binding)
            assert failed.value.code == "binding_invalid"
        else:
            assert session.parse_binding(binding) == binding
