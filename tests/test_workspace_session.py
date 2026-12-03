"""One workspace run end to end.

The SDK's Session runs against the fake website (requests checked against the workspace contract,
statements verified from raw primitives) and fake Cloud Storage: round trips, tampering,
isolation, the restore-pause rule, the save triggers and the logs. The workspace contract fixture
``workspace_state_contract.json`` is checked here.
"""

import base64
import errno
import hashlib
import io
import json
import os
import tarfile
import threading
import time
import zlib
from pathlib import Path
from types import SimpleNamespace

import pytest
from loguru import logger

from chutes.workspace import archive, envelope, session, transport
from chutes.workspace.session import Session, WorkspaceFailed

import workspace_fakes as fakes
from workspace_fakes import build_names_tree, build_tree, snapshot

FIXTURES = Path(__file__).parent / "fixtures"
CONTRACT_PATH = FIXTURES / "workspace_state_contract.json"
MiB = 1024 * 1024


@pytest.fixture
def env(tmp_path, monkeypatch):
    key = os.urandom(32)
    storage = fakes.FakeStorage(envelope)
    # A 3600 s interval (3.6 s here) keeps the interval out of the other saves' tests.
    website = fakes.FakeWebsite(storage, key, checkpoint_seconds=3600)
    clients = []

    def connect(origin, token):
        assert origin == fakes.ORIGIN
        client = transport.StateClient(origin, token, post=website.post(token))
        clients.append(client)
        return client, storage

    monkeypatch.setattr(session, "connect", connect)
    monkeypatch.setattr(session, "TIME_SCALE", 0.001)
    machines = []

    def machine(seed=True):
        """A fresh machine: /app with the image's seeded /app/workspace."""
        root = tmp_path / f"machine{len(machines)}" / "app"
        root.mkdir(parents=True)
        layout = archive.Layout(root, uid=os.geteuid(), gid=os.getegid())
        if seed:
            layout.workspace.mkdir(mode=0o700)
            (layout.workspace / "IMAGE-SEED").write_text("from the image\n")
        machines.append(layout)
        return layout

    def new_session(layout, run=1, **changes):
        website.new_run(run)
        options = {
            "binding": fakes.binding(run),
            "release": fakes.release(key, run),
            "environ": {"CHUTES_WORKSPACE": str(layout.workspace)},
            **changes,
        }
        return Session(options["binding"], options["release"], layout=layout, environ=options["environ"])

    return SimpleNamespace(
        key=key, storage=storage, website=website, machine=machine, session=new_session, clients=clients
    )


def save(run_session):
    current = archive.fingerprint(run_session.layout)
    return run_session.checkpointer.attempt(fingerprint_before=current)


def committed_run(env, tree=build_tree):
    """Run 1: genesis on a machine seeded by the image, then one save."""
    layout = env.machine(seed=False)
    tree(layout.workspace)
    first = env.session(layout, run=1)
    first.prepare()
    assert first.restored is None
    outcome = save(first)
    assert outcome["result"] == "committed", outcome
    return layout, first


# --- Round trips --------------------------------------------------------------------


def test_a_genesis_run_then_a_restoring_run_on_a_fresh_machine(env):
    source, first = committed_run(env)
    assert env.website.ops("begin")[0]["parent_seq"] is None
    assert not env.website.ops("restored")  # genesis sends no receipt
    names = {name for name, _ in env.storage.puts}
    assert names == {f"w1/{fakes.SID}/000000000001/{part}" for part in ("p0000", "m", "c")}
    layout = env.machine()
    second = env.session(layout, run=2)
    second.prepare()
    restored, original = snapshot(layout.workspace), snapshot(source.workspace)
    del original["pipe"], original["sock"]
    assert set(restored) == set(original)  # the image's seed is gone
    for name, entry in original.items():
        if entry[0] == "file":
            assert restored[name][:4] == ("file", entry[1] & 0o777, entry[2], entry[3]), name
        else:
            assert restored[name] == entry, name
    assert restored["notes.txt"][4] == restored["deep/notes-link.txt"][4]
    receipt = env.website.ops("restored")[-1]
    assert (receipt["seq"], receipt["statement_sha256"]) == (1, env.website.head["sha"])
    assert not layout.restore.exists()
    # The second run's saves chain from the restored head.
    (layout.workspace / "notes.txt").write_text("second run\n")
    assert save(second)["result"] == "committed"
    begin = env.website.ops("begin")[-1]
    assert (begin["parent_seq"], begin["final"]) == (1, False)
    assert env.website.head["seq"] == 2 and env.website.head["statement"]["incarnation"] == 2


def _same_entries(restored, original):
    assert set(restored) == set(original)
    for name, entry in original.items():
        if entry[0] == "file":
            assert restored[name][:4] == ("file", entry[1] & 0o777, entry[2], entry[3]), name
        else:
            assert restored[name] == entry, name


def test_a_tree_with_any_posix_names_saves_and_restores(env):
    """Backslashes and non-UTF-8 bytes in names: a head the SDK commits is one it restores."""
    source, first = committed_run(env, build_names_tree)
    layout = env.machine()
    second = env.session(layout, run=2)
    second.prepare()
    _same_entries(snapshot(layout.workspace), snapshot(source.workspace))
    # The restored tree is the run's baseline: unchanged, it gives no final save.
    second.start()
    assert second.final(session.FINAL_END_SECONDS) is None
    second.close()
    assert not [item for item in env.website.ops("begin") if item["final"]]


def test_a_metadata_only_change_is_saved_and_restored(env):
    """Folder and link mtimes alone are a change; Continue gets them back (escaping links too)."""
    committed_run(env)
    layout = env.machine()
    second = env.session(layout, run=2)
    second.prepare()
    second.start()
    os.utime(layout.workspace / "empty", (1, fakes.MTIME + 11))
    os.utime(layout.workspace / "latest", (1, fakes.MTIME + 12), follow_symlinks=False)
    os.utime(layout.workspace / "venv-python", (1, fakes.MTIME + 13), follow_symlinks=False)
    outcome = second.final(session.FINAL_END_SECONDS)
    second.close()
    assert outcome["result"] == "committed"
    third = env.machine()
    env.session(third, run=3).prepare()
    assert os.lstat(third.workspace / "empty").st_mtime == fakes.MTIME + 11
    assert os.lstat(third.workspace / "latest").st_mtime == fakes.MTIME + 12
    assert os.lstat(third.workspace / "venv-python").st_mtime == fakes.MTIME + 13
    _same_entries(snapshot(third.workspace), snapshot(layout.workspace))


def test_a_multi_part_checkpoint_round_trips(env, monkeypatch):
    monkeypatch.setattr(archive, "WRITE_RECORDS", 1)

    def tree(workspace):
        workspace.mkdir(mode=0o700)
        (workspace / "random.bin").write_bytes(os.urandom(3 * MiB + 123))
        (workspace / "small.txt").write_text("small\n")

    source, _ = committed_run(env, tree)
    assert len(env.website.head["parts"]) >= 4
    layout = env.machine()
    env.session(layout, run=2).prepare()
    assert (layout.workspace / "random.bin").read_bytes() == (source.workspace / "random.bin").read_bytes()
    assert (layout.workspace / "small.txt").read_text() == "small\n"


def test_the_workspace_vector_restores_through_the_session(env):
    """The fixture's published objects restore as a real head (w1/ names, generations)."""
    vector = json.loads((FIXTURES / "workspace_format_vector.json").read_text())
    key = bytes.fromhex(vector["key_hex"])
    website = fakes.FakeWebsite(env.storage, key)
    website.sid = vector["sid"]
    for name, data, generation in (
        ("p0000", vector["part"], vector["p_generation"]),
        ("m", vector["m"], vector["m_generation"]),
    ):
        env.storage.objects[vector["object_names"][name]] = {generation: base64.b64decode(data)}
    c = base64.b64decode(vector["c"])
    env.storage.objects[vector["object_names"]["c"]] = {1792000000000103: c}
    website.head = {
        "seq": 1,
        "sha": vector["statement_sha256"],
        "c": 1792000000000103,
        "m": vector["m_generation"],
        "parts": [vector["p_generation"]],
    }
    website.first_committed_at = 1792000000
    layout = env.machine()
    described = website({"protocol": 1, "op": "describe", "selftest": envelope.selftest()})[1]
    described = transport.parse_response("describe", described)
    assert session.restore(described, env.storage, key, layout) == (1, vector["statement_sha256"])
    assert (layout.workspace / "hello.txt").read_text() == "hello from a persistent workspace\n"
    assert os.readlink(layout.workspace / "python") == "/usr/bin/python3"
    assert os.readlink(layout.workspace / "latest") == "hello.txt"
    assert os.lstat(layout.workspace / "data" / "hello-again.txt").st_ino == os.lstat(
        layout.workspace / "hello.txt"
    ).st_ino


# --- Tampering ------------------------------------------------------------------------


def _expect_restore_refused(env, reason, run=2):
    layout = env.machine()
    before = snapshot(layout.workspace)
    with pytest.raises(WorkspaceFailed) as failed:
        env.session(layout, run=run).prepare()
    assert failed.value.code == f"restore_{reason}"
    assert failed.value.detail == f"workspace_restore_{reason}"
    assert env.website.ops("restore_failed")[-1]["reason"] == reason
    # Nothing was renamed: the image's workspace is untouched, staging is gone.
    assert snapshot(layout.workspace) == before
    assert not layout.restore.exists()
    assert not env.website.ops("restored")
    return layout


def _object(env, seq, name):
    return f"w1/{env.website.sid}/{seq:012d}/{name}"


def _flip(data, offset):
    data = bytearray(data)
    data[offset] ^= 1
    return bytes(data)


def test_a_bit_flip_in_the_statement_is_a_digest_mismatch(env):
    committed_run(env)
    name = _object(env, 1, "c")
    env.storage.replace(name, _flip(env.storage.latest(name)[1], 40))
    _expect_restore_refused(env, "digest_mismatch")


def test_a_statement_signed_by_another_key_is_refused(env):
    committed_run(env)
    name = _object(env, 1, "c")
    statement = json.loads(env.storage.latest(name)[1])["statement"]
    forged = envelope.sign_statement(envelope.WORKSPACE, os.urandom(32), statement)
    env.storage.replace(name, forged)
    env.website.head["sha"] = hashlib.sha256(forged).hexdigest()
    _expect_restore_refused(env, "authentication_failed")


def test_a_bit_flip_in_the_manifest_is_a_digest_mismatch(env):
    committed_run(env)
    name = _object(env, 1, "m")
    env.storage.replace(name, _flip(env.storage.latest(name)[1], 120))
    _expect_restore_refused(env, "digest_mismatch")


@pytest.mark.parametrize("offset", [0, 100, -1])
def test_a_bit_flip_in_a_part_fails_authentication(env, offset):
    committed_run(env)
    name = _object(env, 1, "p0000")
    data = env.storage.latest(name)[1]
    env.storage.replace(name, _flip(data, offset % len(data)))
    _expect_restore_refused(env, "authentication_failed")


def test_a_truncated_part_is_refused(env):
    committed_run(env)
    name = _object(env, 1, "p0000")
    env.storage.replace(name, env.storage.latest(name)[1][:-7])
    _expect_restore_refused(env, "digest_mismatch")


def _random_tree(workspace):
    workspace.mkdir(mode=0o700)
    (workspace / "random.bin").write_bytes(os.urandom(3 * MiB))


def test_reordered_records_fail_authentication(env):
    committed_run(env, _random_tree)
    name = _object(env, 1, "p0000")
    data = env.storage.latest(name)[1]
    record = envelope.RECORD_CIPHER
    assert len(data) > 2 * record
    env.storage.replace(name, data[record : 2 * record] + data[:record] + data[2 * record :])
    _expect_restore_refused(env, "authentication_failed")


def test_swapped_parts_fail_authentication(env, monkeypatch):
    monkeypatch.setattr(archive, "WRITE_RECORDS", 1)
    committed_run(env, _random_tree)
    first, second = _object(env, 1, "p0000"), _object(env, 1, "p0001")
    a, b = env.storage.latest(first)[1], env.storage.latest(second)[1]
    assert len(a) == len(b)
    env.storage.replace(first, b)
    env.storage.replace(second, a)
    _expect_restore_refused(env, "authentication_failed")


def _copy_head(env, sid, seq):
    """Serve the committed head's objects under another sid or seq."""
    head = env.website.head
    for name in ["c", "m", *[f"p{index:04d}" for index in range(len(head["parts"]))]]:
        generation, data = env.storage.latest(_object(env, head["seq"], name))
        env.storage.objects[f"w1/{sid}/{seq:012d}/{name}"] = {generation: data}
    env.website.sid = sid
    env.website.head = {**head, "seq": seq}


def test_another_workspaces_sid_is_refused(env):
    committed_run(env)
    _copy_head(env, fakes.OTHER_SID, 1)
    _expect_restore_refused(env, "format_invalid")


def test_another_seq_is_refused(env):
    committed_run(env)
    _copy_head(env, fakes.SID, 7)
    _expect_restore_refused(env, "format_invalid")


def test_a_manifest_moved_from_another_attempt_is_refused(env):
    layout, first = committed_run(env)
    (layout.workspace / "notes.txt").write_text("second save\n")
    assert save(first)["result"] == "committed"
    # The bucket alone: seq 1's manifest in seq 2's place no longer matches the statement.
    older = env.storage.latest(_object(env, 1, "m"))[1]
    current = env.storage.latest(_object(env, 2, "m"))[1]
    env.storage.replace(_object(env, 2, "m"), older)
    _expect_restore_refused(env, "digest_mismatch")
    # Even re-signed by the key holder, seq 1's manifest header binds seq 1.
    env.storage.replace(_object(env, 2, "m"), current)
    statement = dict(env.website.head["statement"])
    statement["manifest"] = {**statement["manifest"], "sha256": hashlib.sha256(older).hexdigest(), "bytes": len(older)}
    forged = envelope.sign_statement(envelope.WORKSPACE, env.key, statement)
    env.storage.replace(_object(env, 2, "m"), older)
    env.storage.replace(_object(env, 2, "c"), forged)
    env.website.head["sha"] = hashlib.sha256(forged).hexdigest()
    _expect_restore_refused(env, "format_invalid", run=3)


def _publish(env, profile, key, tar_bytes, *, files, size, seq=1):
    """A checkpoint written directly with ``profile`` and ``key`` (a key holder's)."""
    compressor = zlib.compressobj(6)
    plain = compressor.compress(tar_bytes) + compressor.flush()
    salt = os.urandom(32)
    vector = {
        "k_state": key.hex(),
        "salt": salt.hex(),
        "sid": env.website.sid,
        "seq": seq,
        "m_generation": 1792000000000501,
        "p_generation": 1792000000000502,
        "plaintext": base64.b64encode(plain).decode(),
        "body": {
            "tar_sha256": hashlib.sha256(tar_bytes).hexdigest(),
            "tar_bytes": len(tar_bytes),
            "restore_space_bytes": size,
            "workspace": {"files": files, "bytes": size, "special": 0},
            "incarnation": 1,
            "created_at": 1792000000,
        },
    }
    part, m, c = envelope.encode_vector(profile, vector)
    env.storage.objects[_object(env, seq, "p0000")] = {1792000000000502: part}
    env.storage.objects[_object(env, seq, "m")] = {1792000000000501: m}
    env.storage.objects[_object(env, seq, "c")] = {1792000000000503: c}
    env.website.head = {
        "seq": seq,
        "sha": hashlib.sha256(c).hexdigest(),
        "c": 1792000000000503,
        "m": 1792000000000501,
        "parts": [1792000000000502],
    }
    env.website.first_committed_at = 1792000000
    env.website.seq_allocated = seq


def _tar(*members):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name, kind, extra, data in members:
            member = tarfile.TarInfo(name)
            member.type, member.mode = kind, 0o700 if kind == tarfile.DIRTYPE else 0o644
            for field, value in extra.items():
                setattr(member, field, value)
            if data is not None:
                member.size = len(data)
                tar.addfile(member, io.BytesIO(data))
            else:
                tar.addfile(member)
    return buffer.getvalue()


def test_the_wrong_profiles_label_is_refused(env):
    tar_bytes = _tar(("workspace", tarfile.DIRTYPE, {}, None), ("workspace/a", tarfile.REGTYPE, {}, b"abc"))
    _publish(env, envelope.AGENT, env.key, tar_bytes, files=1, size=3)
    _expect_restore_refused(env, "authentication_failed")


@pytest.mark.parametrize(
    "member",
    [
        ("workspace/../../../escape", tarfile.REGTYPE, {}, b"x"),
        ("/etc/evil", tarfile.REGTYPE, {}, b"x"),
        (".chutes-agent/state.json", tarfile.REGTYPE, {}, b"{}"),
        ("hermes-backup.zip", tarfile.REGTYPE, {}, b"PK"),
        ("workspace/dev", tarfile.CHRTYPE, {"devmajor": 1, "devminor": 3}, None),
        ("workspace/escape", tarfile.SYMTYPE, {"linkname": "/etc"}, None),
    ],
    ids=["dotdot", "absolute", "agent_state_member", "hermes_member", "device", "absolute_in_place_link"],
)
def test_unsafe_tar_members_are_refused_even_when_authentic(env, tmp_path, member):
    tar_bytes = _tar(("workspace", tarfile.DIRTYPE, {}, None), member)
    _publish(env, envelope.WORKSPACE, env.key, tar_bytes, files=0, size=0)
    _expect_restore_refused(env, "unsafe_archive")
    assert not (tmp_path / "escape").exists()


# --- Isolation ------------------------------------------------------------------------


def test_another_workspaces_checkpoint_under_this_key_fails(env):
    """Y's checkpoint, served as X's head, never opens under X's key."""
    other_key = os.urandom(32)
    tar_bytes = _tar(("workspace", tarfile.DIRTYPE, {}, None), ("workspace/y", tarfile.REGTYPE, {}, b"y's"))
    _publish(env, envelope.WORKSPACE, other_key, tar_bytes, files=1, size=3)
    _expect_restore_refused(env, "authentication_failed")


@pytest.mark.parametrize(
    "change", [{"workspace_id": fakes.OTHER_WORKSPACE_ID}, {"run": 2}], ids=["workspace_id", "run"]
)
def test_a_release_for_another_workspace_or_run_is_refused(env, change):
    layout = env.machine()
    release = {**fakes.release(env.key, 1), **change}
    with pytest.raises(WorkspaceFailed) as failed:
        env.session(layout, run=1, release=release).prepare()
    assert failed.value.detail == "workspace_release_mismatch"
    assert env.website.requests == []


def test_a_website_answer_for_another_workspace_or_run_is_refused(env):
    layout = env.machine()
    env.website.workspace_id = fakes.OTHER_WORKSPACE_ID
    with pytest.raises(WorkspaceFailed) as failed:
        env.session(layout, run=1).prepare()
    assert failed.value.detail == "workspace_describe_mismatch"
    assert [item["op"] for item in env.website.requests] == ["describe"]


def test_each_run_speaks_with_its_own_token(env):
    committed_run(env)
    env.session(env.machine(), run=2).prepare()
    assert set(env.website.tokens) == {fakes.token(1), fakes.token(2)}


# --- Binding and release ----------------------------------------------------------


@pytest.mark.parametrize(
    "binding",
    [
        None,
        {**fakes.binding(), "v": 2},
        {**fakes.binding(), "v": True},
        {**fakes.binding(), "run": True},
        {**fakes.binding(), "run": 0},
        {**fakes.binding(), "run": 2**31},
        {**fakes.binding(), "workspace_id": fakes.WORKSPACE_ID.upper()},
        {**fakes.binding(), "workspace_id": "not-a-uuid"},
        {**fakes.binding(), "origin": fakes.ORIGIN + "/"},
        {**fakes.binding(), "origin": "http://chutes.ai"},
        {**fakes.binding(), "origin": "https://Chutes.ai"},
        {**fakes.binding(), "extra": 1},
        {key: value for key, value in fakes.binding().items() if key != "origin"},
    ],
)
def test_an_invalid_binding_fails_closed(binding):
    with pytest.raises(WorkspaceFailed) as failed:
        session.parse_binding(binding)
    assert failed.value.detail == "workspace_binding_invalid"


def test_loopback_http_origins_are_valid():
    for origin in ("http://127.0.0.1:4321", "http://localhost:8080", "https://chutes.ai"):
        assert session.parse_binding(fakes.binding(origin=origin))["origin"] == origin


@pytest.mark.parametrize(
    "error",
    sorted(session.RELEASE_ERRORS),
)
def test_every_release_error_fails_closed_without_a_report(env, error):
    layout = env.machine()
    release = {"v": 1, "workspace_id": fakes.WORKSPACE_ID, "run": 1, "error": error}
    with pytest.raises(WorkspaceFailed) as failed:
        env.session(layout, run=1, release=release).prepare()
    assert failed.value.detail == f"workspace_{error}"
    assert env.website.requests == [] and env.clients == []


@pytest.mark.parametrize(
    "release, detail",
    [
        ("restricted_launch", "workspace_restricted_launch"),
        (None, "workspace_release_invalid"),
        ({"v": 1, "workspace_id": fakes.WORKSPACE_ID, "run": 1, "error": "other"}, "workspace_release_invalid"),
        ({"v": 2, "workspace_id": fakes.WORKSPACE_ID, "run": 1, "error": "disabled"}, "workspace_release_invalid"),
        ("cws1:key", "workspace_release_invalid"),
    ],
)
def test_other_releases_fail_closed_without_a_report(env, release, detail):
    with pytest.raises(WorkspaceFailed) as failed:
        env.session(env.machine(), run=1, release=release).prepare()
    assert failed.value.detail == detail
    assert env.website.requests == []


def test_a_release_with_extra_fields_or_a_bad_token_fails_closed(env):
    good = fakes.release(env.key, 1)
    for release in (
        {**good, "extra": True},
        {**good, "token": "cwa_" + "B" * 43},
        {**good, "token": good["token"][:-1]},
        {key: value for key, value in good.items() if key != "token"},
    ):
        with pytest.raises(WorkspaceFailed) as failed:
            env.session(env.machine(), run=1, release=release).prepare()
        assert failed.value.detail == "workspace_release_invalid"
    assert env.website.requests == []


def test_a_binding_without_a_release_and_a_release_without_a_binding_fail_closed(env):
    layout = env.machine()
    missing = Session(fakes.binding(), session._ABSENT, layout=layout, environ={})
    with pytest.raises(WorkspaceFailed, match="release_missing"):
        missing.prepare()
    orphan = Session(session._ABSENT, fakes.release(env.key), layout=layout, environ={})
    with pytest.raises(WorkspaceFailed, match="binding_missing"):
        orphan.prepare()
    assert env.website.requests == []


# --- Reports before describe --------------------------------------------------------


def test_a_failed_selftest_is_reported_and_nothing_else_happens(env, monkeypatch):
    monkeypatch.setattr(session, "selftest", lambda: {"passed": False, "cryptography": "50.0.1"})
    with pytest.raises(WorkspaceFailed) as failed:
        env.session(env.machine(), run=1).prepare()
    assert failed.value.detail == "workspace_selftest_failed"
    assert env.website.requests == [
        {
            "protocol": 1,
            "op": "state_unavailable",
            "reason": "selftest_failed",
            "selftest": {"passed": False, "cryptography": "50.0.1"},
        }
    ]


def test_an_invalid_key_is_reported(env):
    release = {**fakes.release(env.key, 1), "key": "cas1:" + "A" * 43}
    with pytest.raises(WorkspaceFailed) as failed:
        env.session(env.machine(), run=1, release=release).prepare()
    assert failed.value.detail == "workspace_key_invalid"
    assert [(item["op"], item["reason"]) for item in env.website.requests] == [
        ("state_unavailable", "key_invalid")
    ]


def test_an_unusable_path_is_reported_and_never_described(env):
    layout = env.machine()
    with pytest.raises(WorkspaceFailed) as failed:
        env.session(layout, run=1, environ={"CHUTES_WORKSPACE": "/somewhere/else"}).prepare()
    assert failed.value.detail == "workspace_unusable"
    assert [(item["op"], item["reason"]) for item in env.website.requests] == [
        ("state_unavailable", "workspace_unusable")
    ]


def test_a_workspace_that_is_a_link_is_unusable(env, tmp_path):
    layout = env.machine(seed=False)
    (tmp_path / "elsewhere").mkdir()
    layout.workspace.symlink_to(tmp_path / "elsewhere")
    with pytest.raises(WorkspaceFailed, match="workspace_unusable"):
        env.session(layout, run=1).prepare()
    assert not env.website.ops("describe")


def test_a_genesis_run_creates_an_absent_workspace(env):
    layout = env.machine(seed=False)
    env.session(layout, run=1).prepare()
    assert layout.workspace.is_dir() and not layout.workspace.is_symlink()
    assert os.stat(layout.workspace).st_mode & 0o777 == 0o700


# --- The restore-pause rule -------------------------------------------------------


def test_missing_objects_end_in_restore_failed_transport(env):
    committed_run(env)
    env.storage.missing = {name for name in env.storage.objects}
    started = time.monotonic()
    _expect_restore_refused(env, "transport")
    assert time.monotonic() - started < 10
    assert len(env.website.ops("describe")) > 2  # retried with fresh URLs


def test_a_head_that_disappears_between_retries_is_never_genesis(env):
    committed_run(env)
    env.storage.missing = {_object(env, 1, "c")}
    layout = env.machine()
    env.website.new_run(2)
    first = env.website({"protocol": 1, "op": "describe", "selftest": envelope.selftest()})
    env.website.requests.clear()
    env.website.fail("describe", first, (200, {**first[1], "head": None}))
    before = snapshot(layout.workspace)
    with pytest.raises(WorkspaceFailed) as failed:
        env.session(layout, run=2).prepare()
    assert failed.value.detail == "workspace_head_vanished"
    assert snapshot(layout.workspace) == before
    assert not env.website.ops("begin") and not env.website.ops("restored")
    # Reported, so ending the run leaves the workspace Paused (never Stopped).
    assert [item["reason"] for item in env.website.ops("restore_failed")] == ["transport"]


def test_a_paused_workspace_answers_409_and_the_run_fails_closed(env):
    committed_run(env)
    env.website.head = None  # first_committed_at stays set: store_inconsistent
    layout = env.machine()
    seen = len(env.website.requests)
    with pytest.raises(WorkspaceFailed) as failed:
        env.session(layout, run=2).prepare()
    assert failed.value.detail == "workspace_paused"
    assert (layout.workspace / "IMAGE-SEED").exists()  # never an empty or image start
    assert [item["op"] for item in env.website.requests[seen:]] == ["describe"]


def test_too_little_space_for_the_restore_is_refused_before_any_download(env, monkeypatch):
    committed_run(env)
    monkeypatch.setattr(session, "free_bytes", lambda path: archive.RESERVE_BYTES)
    gets = len(env.storage.gets)
    _expect_restore_refused(env, "insufficient_space")
    assert all("p0000" not in name for name in env.storage.gets[gets:])


def test_a_restore_without_a_receipt_answer_fails_closed(env):
    committed_run(env)
    env.website.fail("restored", (401, None))
    layout = env.machine()
    with pytest.raises(WorkspaceFailed, match="credential_ended"):
        env.session(layout, run=2).prepare()


def test_an_image_workspace_without_owner_write_access_still_restores(env):
    """The image's folder (0555, which the path contract accepts) moves aside all the same."""
    committed_run(env)
    layout = env.machine()
    os.chmod(layout.workspace, 0o555)
    try:
        env.session(layout, run=2).prepare()
    finally:
        os.chmod(layout.workspace, 0o700)
    assert (layout.workspace / "notes.txt").read_text() == "first notes\n"
    assert not (layout.workspace / "IMAGE-SEED").exists()
    assert not env.website.ops("restore_failed") and not layout.restore.exists()


@pytest.mark.parametrize("step", ["free_space", "staging", "switch"])
def test_a_local_filesystem_failure_during_the_restore_is_unusable_not_invalid(env, monkeypatch, step):
    """The save is intact: report state_unavailable {workspace_unusable}, never format_invalid."""
    committed_run(env)
    layout = env.machine()
    if step == "free_space":

        def free_bytes(path):
            raise PermissionError(errno.EACCES, "statvfs")

        monkeypatch.setattr(session, "free_bytes", free_bytes)
    elif step == "staging":
        # A stale /app/.chutes-restore that cannot be listed, so it cannot be cleared.
        layout.restore.mkdir()
        (layout.restore / "stale").write_text("left by the image\n")
        os.chmod(layout.restore, 0)
    else:

        def switch(layout, restored):
            raise PermissionError(errno.EACCES, "rename")

        monkeypatch.setattr(archive, "switch", switch)
    before = snapshot(layout.workspace)
    try:
        with pytest.raises(WorkspaceFailed) as failed:
            env.session(layout, run=2).prepare()
    finally:
        if layout.restore.exists():
            os.chmod(layout.restore, 0o700)
    assert failed.value.detail == "workspace_unusable"
    reports = [
        (item["op"], item["reason"])
        for item in env.website.requests
        if item["op"] in {"restore_failed", "state_unavailable"}
    ]
    assert reports == [("state_unavailable", "workspace_unusable")]
    assert snapshot(layout.workspace) == before
    assert not env.website.ops("restored")


def test_a_stop_during_the_restore_ends_it_with_nothing_renamed_or_reported(env, monkeypatch):
    committed_run(env)
    stop = threading.Event()
    fetch = env.storage.get

    def get(url, timeout=None):
        if "/p0000?" in url:
            stop.set()  # the Stop arrives while the parts download
        return fetch(url, timeout)

    monkeypatch.setattr(env.storage, "get", get)
    layout = env.machine()
    before = snapshot(layout.workspace)
    seen = len(env.website.requests)
    with pytest.raises(WorkspaceFailed) as failed:
        env.session(layout, run=2).prepare(stop)
    assert failed.value.detail == "workspace_stopped"
    assert snapshot(layout.workspace) == before and not layout.restore.exists()
    # No receipt and no report: a stopped run is not a failed restore.
    assert [item["op"] for item in env.website.requests[seen:]] == ["describe"]


def test_a_stop_ends_the_describe_retries(env):
    layout = env.machine()
    stop = threading.Event()
    env.website.fail("describe", *[(503, None)] * 10000)
    timer = threading.Timer(0.05, stop.set)
    timer.start()
    try:
        with pytest.raises(WorkspaceFailed) as failed:
            env.session(layout, run=1).prepare(stop)
    finally:
        timer.cancel()
    assert failed.value.detail == "workspace_stopped"
    assert {item["op"] for item in env.website.requests} == {"describe"}


# --- Saves ------------------------------------------------------------------------------


def test_a_save_larger_than_max_bytes_is_skipped_as_too_large(env):
    env.website.max_bytes = 4096
    layout = env.machine()
    run = env.session(layout, run=1)
    run.prepare()
    outcome = save(run)
    assert outcome == {"result": "skipped", "code": "too_large"}
    skipped = env.website.ops("checkpoint_skipped")[-1]
    assert skipped["reason"] == "too_large" and skipped["limit_bytes"] == 4096
    assert skipped["need_bytes"] > 4096 and skipped["free_bytes"] is None
    assert not env.website.ops("begin")


def test_an_unreadable_file_skips_the_save(env):
    layout = env.machine()
    run = env.session(layout, run=1)
    run.prepare()
    secret = layout.workspace / "locked"
    secret.write_text("x")
    os.chmod(secret, 0)
    try:
        assert save(run) == {"result": "skipped", "code": "unreadable_files"}
    finally:
        os.chmod(secret, 0o600)
    assert env.website.ops("checkpoint_skipped")[-1]["reason"] == "unreadable_files"
    assert env.website.ops("abort")


def test_a_name_too_long_to_restore_skips_the_save_and_keeps_the_head(env):
    """A head the SDK commits is one it restores: the bound is the restore's staging path."""
    layout = env.machine(seed=False)
    layout.workspace.mkdir(mode=0o700)
    longest = archive.longest_name(layout)
    name = fakes.build_deep_file(layout.workspace, longest)
    run = env.session(layout, run=1)
    run.prepare()
    assert save(run)["result"] == "committed"
    fakes.build_deep_file(layout.workspace, longest + 1)
    assert save(run) == {"result": "skipped", "code": "unreadable_files"}
    assert env.website.ops("checkpoint_skipped")[-1]["reason"] == "unreadable_files"
    assert env.website.ops("abort") and env.website.head["seq"] == 1
    # Continue on a fresh machine: the kept head restores, its longest name included.
    second = env.machine()
    env.session(second, run=2).prepare()
    assert env.website.ops("restored")[-1]["seq"] == 1
    assert (second.workspace / name).read_text() == "deep\n"
    assert not (second.workspace / "IMAGE-SEED").exists()


def _wait(predicate, seconds=5.0):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return False


def test_checkpoint_now_gives_one_immediate_save_echoing_its_request(env):
    layout = env.machine()
    run = env.session(layout, run=1)
    run.prepare()
    request_id = "3f2b1c0d-9e8f-4a7b-8c6d-5e4f3a2b1c0d"
    env.website.checkpoint_now = {"request_id": request_id}
    run._observe(env.website({"protocol": 1, "op": "poll", "head_seq": None, "checked_at": None})[1])
    run.start()
    try:
        assert _wait(lambda: env.website.head is not None)
        time.sleep(0.2)  # later answers repeat the same request: no second save
    finally:
        run.close()
    begins = env.website.ops("begin")
    assert [item["request_id"] for item in begins] == [request_id]
    assert begins[0]["final"] is False


def test_the_interval_saves_only_when_the_tree_changed(env):
    layout = env.machine()
    run = env.session(layout, run=1)
    env.website.checkpoint_seconds = 300
    run.prepare()
    run.start()  # 300 s interval at TIME_SCALE 0.001: 0.3 s
    try:
        assert _wait(lambda: env.website.head is not None)
        time.sleep(1.0)
        assert len(env.website.ops("begin")) == 1  # nothing changed since
        (layout.workspace / "new.txt").write_text("new\n")
        assert _wait(lambda: env.website.head["seq"] == 2)
    finally:
        run.close()
    assert env.website.ops("poll")


def test_the_final_save_is_one_bounded_begin_final(env):
    layout = env.machine()
    run = env.session(layout, run=1)
    run.prepare()
    run.start()
    (layout.workspace / "late.txt").write_text("written just before the stop\n")
    outcome = run.final(session.FINAL_END_SECONDS)
    assert outcome["result"] == "committed"
    assert run.final(session.FINAL_STOP_SECONDS) == outcome  # joins, never a second save
    finals = [item for item in env.website.ops("begin") if item["final"]]
    assert len(finals) == 1
    run.close()


def test_the_final_save_is_skipped_when_nothing_changed_since_the_last_commit(env):
    source, _ = committed_run(env)
    layout = env.machine()
    run = env.session(layout, run=2)
    run.prepare()
    run.start()
    assert run.final(session.FINAL_STOP_SECONDS) is None
    run.close()
    assert not [item for item in env.website.ops("begin") if item["final"]]


def test_the_final_save_stops_at_its_bound(env):
    layout = env.machine()
    run = env.session(layout, run=1)
    run.prepare()
    run.start()
    (layout.workspace / "late.txt").write_text("x")
    env.storage.put_delay = 0.5  # every upload takes longer than the whole bound
    started = time.monotonic()
    run.final(session.FINAL_STOP_SECONDS)  # 20 s at TIME_SCALE 0.001: 0.02 s
    assert time.monotonic() - started < 0.4
    run.close()
    assert _wait(lambda: env.website.ops("abort"))
    assert env.website.head is None  # a failed final save leaves the last commit as head


REQUEST_ID = "3f2b1c0d-9e8f-4a7b-8c6d-5e4f3a2b1c0d"


def _checkpoint_now(env, run, request_id=REQUEST_ID):
    """A /state answer carrying checkpoint_now, as a poll would bring it."""
    env.website.checkpoint_now = {"request_id": request_id}
    run._observe(env.website({"protocol": 1, "op": "poll", "head_seq": None, "checked_at": None})[1])


def _blocked_puts(storage):
    """Every object PUT waits on ``gate``; ``entered`` is set at the first one."""
    gate, entered = threading.Event(), threading.Event()

    def on_put(url, data):
        entered.set()
        gate.wait(30)

    storage.on_put = on_put
    return gate, entered


def test_a_new_checkpoint_now_is_not_held_back_by_an_interval_saves_backoff(env):
    layout = env.machine()
    run = env.session(layout, run=1)
    env.website.checkpoint_seconds = 300  # 0.3 s here
    run.prepare()
    (layout.workspace / "changed.txt").write_text("x")
    env.website.fail("begin", env.website.error(429, "rate_limited", 86400))  # 86.4 s here
    run.start()
    try:
        assert _wait(lambda: env.website.ops("begin"))  # the interval save, refused
        _checkpoint_now(env, run)  # the owner's Stop asks for a save
        assert _wait(lambda: env.website.head is not None)
    finally:
        run.close()
    assert [item["request_id"] for item in env.website.ops("begin")] == [None, REQUEST_ID]


@pytest.mark.parametrize("changed_meanwhile", [False, True], ids=["unchanged", "changed_meanwhile"])
def test_the_final_save_lets_a_save_in_flight_finish(env, monkeypatch, changed_meanwhile):
    """Stop's final save never aborts the checkpoint_now save it asked for; it follows only if needed."""
    monkeypatch.setattr(session, "TIME_SCALE", 0.1)  # the 20 s Stop bound: 2 s here
    layout = env.machine()
    run = env.session(layout, run=1)
    run.prepare()
    (layout.workspace / "work.txt").write_text("before the stop\n")
    gate, entered = _blocked_puts(env.storage)
    _checkpoint_now(env, run)
    run.start()
    try:
        assert entered.wait(5)  # the checkpoint_now save is in its first part PUT
        if changed_meanwhile:
            (layout.workspace / "after.txt").write_text("after that save read the tree\n")
        stopping = threading.Thread(target=run.final, args=(session.FINAL_STOP_SECONDS,))
        stopping.start()
        time.sleep(0.1)
        gate.set()
        stopping.join(10)
        assert not stopping.is_alive()
    finally:
        gate.set()
        run.close()
    begins = env.website.ops("begin")
    assert not env.website.ops("abort")  # the save in flight was never stopped
    assert env.website.attempts[1]["status"] == "committed" and begins[0]["request_id"] == REQUEST_ID
    if changed_meanwhile:
        assert [item["final"] for item in begins] == [False, True]
        assert env.website.head["seq"] == 2
    else:
        assert [item["final"] for item in begins] == [False]
        assert env.website.head["seq"] == 1


def test_a_stop_during_the_job_end_save_shortens_that_save_to_the_stop_bound(env, monkeypatch):
    monkeypatch.setattr(session, "TIME_SCALE", 0.01)  # 300 s: 3 s; 20 s: 0.2 s here
    layout = env.machine()
    run = env.session(layout, run=1)
    run.prepare()
    run.start()
    (layout.workspace / "late.txt").write_text("x")
    gate, entered = _blocked_puts(env.storage)
    ended = {}

    def job_end():
        ended["outcome"] = run.final(session.FINAL_END_SECONDS)
        ended["at"] = time.monotonic()

    waiter = threading.Thread(target=job_end)
    waiter.start()
    try:
        assert entered.wait(5)  # the job-end save is blocked in a part PUT
        stopped = time.monotonic()
        run.final(session.FINAL_STOP_SECONDS, wait=False)  # what SIGTERM does
        waiter.join(10)
        assert not waiter.is_alive()
        assert ended["at"] - stopped < 1.0  # the 20 s bound (0.2 s), never the 300 s one (3 s)
    finally:
        gate.set()
        waiter.join(10)
        run.close()
    assert [item["final"] for item in env.website.ops("begin")] == [True]
    assert _wait(lambda: env.website.ops("abort"))
    assert env.website.head is None  # a failed final save leaves the last commit as head


def test_a_save_failure_never_raises(env, monkeypatch):
    layout = env.machine()
    run = env.session(layout, run=1)
    run.prepare()
    env.website.fail("begin", (503, None))
    assert save(run) == {"result": "failed", "code": "http_503"}
    env.website.fail("begin", (401, None))
    assert save(run) == {"result": "ended"}


# --- Logs -------------------------------------------------------------------------------


def test_logs_carry_fixed_codes_only(env, monkeypatch):
    lines = []
    sink = logger.add(lambda message: lines.append(str(message)), level="DEBUG")
    try:
        layout, first = committed_run(env)
        second = env.session(env.machine(), run=2)
        second.prepare()
        (second.layout.workspace / "x").write_text("x")
        second.start()
        second.final(session.FINAL_END_SECONDS)
        second.close()
        name = _object(env, 2, "c")
        env.storage.replace(name, _flip(env.storage.latest(name)[1], 30))
        with pytest.raises(WorkspaceFailed):
            env.session(env.machine(), run=3).prepare()
    finally:
        logger.remove(sink)
    text = "\n".join(lines)
    assert "workspace outcome=committed" in text and "workspace outcome=restored" in text
    signature = json.loads(env.storage.latest(_object(env, 1, "c"))[1])["signature"]
    for secret in (
        fakes.key_value(env.key),
        fakes.key_value(env.key)[5:20],
        fakes.token(1),
        fakes.token(2),
        "storage.googleapis.com",
        "X-Goog",
        signature,
        env.key.hex(),
    ):
        assert secret not in text


# --- the workspace contract fixture -------------------------------------------------


def _contract():
    return json.loads(CONTRACT_PATH.read_text())


def test_the_contract_constants_are_the_clients():
    contract = _contract()
    assert contract["path"] == transport.STATE_PATH
    assert contract["protocol"] == transport.PROTOCOL
    assert contract["error_status"] == transport.ERROR_STATUS
    limits = contract.get("limits", {})
    for name, value in (
        ("record_bytes", envelope.RECORD_BYTES),
        ("tag_bytes", envelope.TAG_BYTES),
        ("part_records", envelope.PART_RECORDS),
        ("max_parts", envelope.MAX_PARTS),
        ("manifest_header_bytes", envelope.HEADER_BYTES),
        ("statement_max_bytes", envelope.STATEMENT_MAX_BYTES),
        ("poll_min_seconds", transport.POLL_MIN),
        ("poll_max_seconds", transport.POLL_MAX),
        ("checkpoint_min_seconds", transport.CHECKPOINT_MIN),
        ("checkpoint_max_seconds", transport.CHECKPOINT_MAX),
        ("max_bytes_cap", transport.MAX_BYTES),
        ("max_run", envelope.MAX_INCARNATION),
        ("manifest_max_bytes", envelope.MANIFEST_MAX_BYTES),
        ("part_max_bytes", envelope.PART_RECORDS * envelope.RECORD_CIPHER),
    ):
        # The fixture carries every one of these limits.
        assert name in limits and limits[name] == value, name


def test_the_client_reads_every_contract_response():
    contract = _contract()
    for example in contract["exchanges"]:
        op = example["request"]["op"]
        assert transport.parse_response(op, example["response"]) == example["response"], example["name"]


# The client accepts a binding's workspace_id as a canonical UUID of any version (only the
# website's describe answer must name a UUID4: transport._workspace_id).
BINDINGS_THE_CLIENT_ACCEPTS = {"binding_workspace_id_not_uuid4"}


def test_the_client_refuses_every_invalid_contract_answer():
    contract = _contract()
    kinds = set()
    for example in contract.get("invalid", []):
        kinds.add(example["kind"])
        if example["kind"] == "response":
            assert transport.parse_response(example["op"], example["value"]) is None, example["name"]
        elif example["kind"] == "error":
            assert transport.parse_error(example["value"]) is None, example["name"]
        elif example["kind"] == "binding":
            if example["name"] in BINDINGS_THE_CLIENT_ACCEPTS:
                assert session.parse_binding(example["value"]) == example["value"], example["name"]
                continue
            with pytest.raises(WorkspaceFailed) as failed:
                session.parse_binding(example["value"])
            assert failed.value.code == "binding_invalid", example["name"]
    # Requests are checked below; every other kind the fixture carries is checked here.
    assert kinds == {"request", "response", "error", "binding"}
    names = {example["name"] for example in contract["invalid"] if example["kind"] == "binding"}
    assert BINDINGS_THE_CLIENT_ACCEPTS <= names


def test_the_job_reads_every_contract_binding():
    binding = _contract()["binding"]
    examples = [*binding["valid"], *(item["value"]["_workspace"] for item in binding["job_args"])]
    assert len(examples) >= 3
    for example in examples:
        assert session.parse_binding(example) == example


def test_the_client_reads_contract_errors_and_short_forms():
    contract = _contract()
    for example in contract["errors"]:
        error = transport.parse_error(example["response"])
        assert error == example["response"], example["name"]
        assert transport.ERROR_STATUS[error["code"]] == example["status"]
    for example in contract.get("defaults", []):
        if example["kind"] == "response":
            assert transport.parse_response(example["op"], example["value"]) == example["canonical"]
        elif example["kind"] == "error":
            assert transport.parse_error(example["value"]) == example["canonical"]


def test_the_clients_requests_have_the_contracts_canonical_fields():
    """Every request the client sends carries exactly the contract's canonical fields."""
    contract = _contract()
    for example in contract["exchanges"] + contract["errors"]:
        fakes.check_request(example["request"])
    for example in contract.get("invalid", []):
        if example["kind"] == "request":
            with pytest.raises((AssertionError, KeyError, TypeError)):
                fakes.check_request(example["value"])
