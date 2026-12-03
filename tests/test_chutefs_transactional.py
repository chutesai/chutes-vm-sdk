"""SDK contract tests for immutable ChuteFS upload generations."""

import asyncio
import base64
import hashlib
import multiprocessing
import os
import queue
import threading
import tracemalloc
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from aiohttp import web
from pydantic import ValidationError

os.environ.setdefault("CHUTES_API_URL", "https://validator.test")

from chutes.util import cache_fs as cache_fs_module  # noqa: E402
from chutes.util import chutefs as chutefs_module  # noqa: E402
from chutes.util import hf as hf_module  # noqa: E402
from chutes.util import auth as auth_module  # noqa: E402
from chutes.entrypoint.api_key import (  # noqa: E402
    Action,
    _build_scopes,
)
from chutes.chute.template.storage import (  # noqa: E402
    MAX_INLINE_PUT_B64_CHARS,
    PutInput,
)
from chutes.util.chutefs import (  # noqa: E402
    ChuteFSError,
    ChuteFSPutError,
    ChuteFSClient,
)


@pytest.fixture(autouse=True)
def shared_model_volume_fixtures(monkeypatch):
    # These object tests all use shared_model volumes. The real metadata preflight and
    # private rejection are covered in test_private_storage_client.
    async def volume(_self, volume_id):
        return {"volume_id": volume_id, "mode": "shared_model"}
    monkeypatch.setattr(ChuteFSClient, "get_volume", volume)


class RecordingClient(ChuteFSClient):
    def __init__(self):
        super().__init__(api_base_url="https://validator.test")
        self.generation_id = "generation-new"
        self.salt = base64.b64encode(b"s" * 32).decode()
        self.validator_calls = []
        self.primary_calls = []
        self.fail_first_primary = True
        self.commit_error = None
        self.payloads = []

    async def _validator(self, method, path, **kwargs):
        self.validator_calls.append((method, path, kwargs))
        if path.endswith("/objects/placement"):
            return {
                "object_id": self.generation_id,
                "generation": "generation-token-new",
                "expected_predecessor_id": "generation-old",
                "lifecycle_state": "pending",
                "salt": self.salt,
                "replicas": [
                    {"server_id": "primary-a"},
                    {"server_id": "primary-b"},
                ],
            }
        if path.endswith("/objects/commit"):
            if self.commit_error is not None:
                raise self.commit_error
            return {
                "object_id": self.generation_id,
                "generation": "generation-token-new",
                "lifecycle_state": "committed",
                "size_bytes": 7,
                "replicas_confirmed": 2,
                "replication_factor": 2,
                "under_replicated": False,
            }
        if path.endswith("/objects/delete"):
            return {
                "deleted": True,
                "object_id": "generation-current",
                "used_bytes": 0,
                "erase_tasks_pending": 1,
                "purge_pending": True,
            }
        raise AssertionError(f"unexpected validator call: {method} {path}")

    async def _grant(
        self,
        volume_id,
        ops,
        *,
        object_id=None,
        object_generation=None,
    ):
        assert object_id == self.generation_id
        assert object_generation == "generation-token-new"
        return f"{volume_id}:{','.join(ops)}"

    async def _push_to_primary(
        self,
        volume_id,
        object_id,
        object_generation,
        key,
        body_factory,
        grant,
        primary,
    ):
        assert object_generation == "generation-token-new"
        self.primary_calls.append((object_id, primary["server_id"]))
        if self.fail_first_primary:
            self.fail_first_primary = False
            raise TimeoutError("primary response lost")
        body = body_factory()
        if isinstance(body, bytes):
            payload = body
        else:
            chunks = []
            async for chunk in body:
                chunks.append(chunk)
            payload = b"".join(chunks)
        self.payloads.append(payload)
        return {
            "object_id": object_id,
            "sha256": "a" * 64,
            "plaintext_sha256": "b" * 64,
            "salt": self.salt,
            "holders": ["primary-a", "primary-b"],
        }


def test_put_failover_reuses_one_immutable_generation_and_cas_commits():
    client = RecordingClient()

    result = asyncio.run(client.put("volume", "key", b"payload"))

    assert client.primary_calls == [
        ("generation-new", "primary-a"),
        ("generation-new", "primary-b"),
    ]
    commit_call = next(
        call for call in client.validator_calls if call[1].endswith("/objects/commit")
    )
    # The commit names the ciphertext the successful primary stored.
    assert commit_call[2]["json"] == {
        "object_id": "generation-new",
        "key": "key",
        "salt": client.salt,
        "client_ciphertext_sha256": "a" * 64,
    }
    placement_call = next(
        call
        for call in client.validator_calls
        if call[1].endswith("/objects/placement")
    )
    assert uuid.UUID(placement_call[2]["json"]["request_id"]).version == 4
    assert placement_call[2]["json"]["size_bytes"] == 7
    assert result["lifecycle_state"] == "committed"
    assert result["expected_predecessor_id"] == "generation-old"


@pytest.mark.parametrize("returned", [None, "A" * 64, "a" * 63, "g" * 64, 7])
def test_commit_refuses_malformed_primary_ciphertext_hash(returned):
    class MalformedHashClient(RecordingClient):
        async def _push_to_primary(self, *args, **kwargs):
            result = await super()._push_to_primary(*args, **kwargs)
            result["sha256"] = returned
            return result

    client = MalformedHashClient()
    client.fail_first_primary = False

    with pytest.raises(ChuteFSError, match="invalid ciphertext SHA-256"):
        asyncio.run(client.put("volume", "key", b"payload"))
    assert not any(call[1].endswith("/objects/commit") for call in client.validator_calls)


class _PutResponse:
    def __init__(self, status, body):
        self.status = status
        self._body = body

    async def text(self):
        return self._body

    async def read(self):
        return self._body.encode()

    async def json(self):
        import json

        return json.loads(self._body)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_args):
        return None


class _PutSession:
    def __init__(self, responses, **_kwargs):
        self._responses = responses

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_args):
        return None

    def post(self, url, **_kwargs):
        return self._responses.pop(0)


def _install_put_session(monkeypatch, responses):
    monkeypatch.setattr(chutefs_module, "_server_pin_ctx", lambda _pem: object())
    monkeypatch.setattr(chutefs_module.aiohttp, "TCPConnector", lambda **_kwargs: None)
    monkeypatch.setattr(
        chutefs_module.aiohttp,
        "ClientSession",
        lambda **kwargs: _PutSession(responses, **kwargs),
    )


class _RealPushClient(RecordingClient):
    """The real ``_push_to_primary`` (its 409 parsing) behind the recording validator."""

    _push_to_primary = ChuteFSClient._push_to_primary

    async def _validator(self, method, path, **kwargs):
        response = await super()._validator(method, path, **kwargs)
        if path.endswith("/objects/placement"):
            response["replicas"] = [
                {
                    "server_id": server_id,
                    "host": f"{server_id}.invalid",
                    "port": 443,
                    "attested_cert": "certificate",
                }
                for server_id in ("primary-a", "primary-b")
            ]
        return response


def test_all_candidates_plaintext_conflict_is_not_replayable(monkeypatch):
    conflict = '{"detail": {"code": "generation_plaintext_conflict", "message": "x"}}'
    _install_put_session(
        monkeypatch, [_PutResponse(409, conflict), _PutResponse(409, conflict)]
    )
    client = _RealPushClient()

    with pytest.raises(ChuteFSError) as refused:
        asyncio.run(client.put("volume", "key", b"payload", request_id=str(uuid.uuid4())))

    assert isinstance(refused.value, chutefs_module.ChuteFSGenerationConflictError)
    assert not isinstance(refused.value, ChuteFSPutError)
    assert "start a new PUT" in str(refused.value)
    assert "request_id" not in str(refused.value)
    assert not any(call[1].endswith("/objects/commit") for call in client.validator_calls)
    # Any other 409 body stays an ordinary (replayable) failure.
    assert chutefs_module._plaintext_conflict_code(conflict)
    for body in ('{"detail": "Immutable object generation"}', "not json", "[]"):
        assert not chutefs_module._plaintext_conflict_code(body)


def test_lost_response_then_replica_holder_503_stays_replayable(monkeypatch):
    class LostThenReplicaClient(_RealPushClient):
        async def _push_to_primary(self, *args, **kwargs):
            primary = args[-1]
            self.primary_calls.append(primary["server_id"])
            if primary["server_id"] == "primary-a":
                raise TimeoutError("primary response lost")
            return await ChuteFSClient._push_to_primary(self, *args, **kwargs)

    _install_put_session(
        monkeypatch,
        [
            _PutResponse(
                503, '{"detail": "Tracker did not accept the primary target\'s receipt."}'
            )
        ],
    )
    client = LostThenReplicaClient()
    request_id = str(uuid.uuid4())

    with pytest.raises(ChuteFSPutError) as failed:
        asyncio.run(client.put("volume", "key", b"payload", request_id=request_id))

    assert failed.value.request_id == request_id
    assert not isinstance(failed.value, chutefs_module.ChuteFSGenerationConflictError)
    assert client.primary_calls == ["primary-a", "primary-b"]
    assert not any(call[1].endswith("/objects/commit") for call in client.validator_calls)


def test_failed_validator_commit_is_not_reported_as_a_success():
    client = RecordingClient()
    client.commit_error = ChuteFSError("generation CAS failed")

    with pytest.raises(ChuteFSError, match="generation CAS failed"):
        asyncio.run(client.put("volume", "key", b"payload"))


def test_put_file_streams_a_restartable_source(tmp_path):
    source = tmp_path / "large-object"
    source.write_bytes(b"payload")
    client = RecordingClient()

    result = asyncio.run(client.put_file("volume", "key", str(source), chunk_size=2))

    assert result["size_bytes"] == 7
    assert client.payloads == [b"payload"]


@pytest.mark.parametrize(
    "chunk_size",
    [0, -1, True, 1.5, chutefs_module.FILE_STREAM_CHUNK_MAX_BYTES + 1],
)
def test_put_file_rejects_unbounded_chunk_size_before_touching_source(
    tmp_path, chunk_size
):
    source = tmp_path / "large-object"
    source.write_bytes(b"payload")
    client = RecordingClient()

    with patch.object(chutefs_module.os.path, "getsize") as getsize:
        with pytest.raises(ChuteFSError, match="chunk_size must be an integer"):
            asyncio.run(
                client.put_file(
                    "volume",
                    "key",
                    str(source),
                    chunk_size=chunk_size,
                )
            )

    getsize.assert_not_called()


def test_put_file_keeps_memory_bounded_for_large_stream(tmp_path):
    source = tmp_path / "large-object"
    with source.open("wb") as handle:
        for _ in range(32):
            handle.write(b"x" * (1024 * 1024))

    class StreamingSink(RecordingClient):
        def __init__(self):
            super().__init__()
            self.fail_first_primary = False
            self.total = 0
            self.max_chunk = 0

        async def _push_to_primary(
            self,
            volume_id,
            object_id,
            object_generation,
            key,
            body_factory,
            grant,
            primary,
        ):
            assert object_generation == "generation-token-new"
            async for chunk in body_factory():
                self.total += len(chunk)
                self.max_chunk = max(self.max_chunk, len(chunk))
            return {
                "object_id": object_id,
                "sha256": "a" * 64,
                "plaintext_sha256": "b" * 64,
                "salt": self.salt,
                "holders": [primary["server_id"]],
            }

    client = StreamingSink()
    tracemalloc.start()
    try:
        asyncio.run(
            client.put_file(
                "volume",
                "key",
                str(source),
                chunk_size=64 * 1024,
            )
        )
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert client.total == source.stat().st_size
    assert client.max_chunk == 64 * 1024
    assert peak < 8 * 1024 * 1024


def test_inline_put_enforces_memory_ceiling(monkeypatch):
    monkeypatch.setattr(chutefs_module, "INLINE_OBJECT_MAX_BYTES", 3)
    with pytest.raises(ChuteFSError, match="put_file"):
        asyncio.run(RecordingClient().put("volume", "key", b"four"))


def test_delete_uses_atomic_tombstone_response_without_prior_locate():
    client = RecordingClient()

    result = asyncio.run(client.delete("volume", "key"))

    object_calls = [
        (method, path)
        for method, path, _kwargs in client.validator_calls
        if "/objects/" in path
    ]
    assert object_calls == [("POST", "/storage/volumes/volume/objects/delete")]
    assert result["object_id"] == "generation-current"


def test_delete_retry_is_idempotent_and_never_calls_nodes_directly():
    client = RecordingClient()

    first = asyncio.run(client.delete("volume", "missing-or-deleted"))
    second = asyncio.run(client.delete("volume", "missing-or-deleted"))

    assert first["deleted"] and second["deleted"]
    assert [(method, path) for method, path, _kwargs in client.validator_calls] == [
        ("POST", "/storage/volumes/volume/objects/delete"),
        ("POST", "/storage/volumes/volume/objects/delete"),
    ]


class VolumeClient(ChuteFSClient):
    def __init__(self):
        super().__init__(api_base_url="https://validator.test")
        self.calls = []

    async def _validator(self, method, path, **kwargs):
        self.calls.append((method, path, kwargs))
        if method == "POST":
            return {"volume_id": "created"}
        after = kwargs.get("params", {}).get("after")
        if after is None:
            return {
                "volumes": [{"volume_id": "a"}, {"volume_id": "b"}],
                "next_cursor": "b",
            }
        return {"volumes": [{"volume_id": "c"}], "next_cursor": None}


def test_volume_create_uses_server_quota_and_list_follows_keyset_pages():
    client = VolumeClient()

    created = asyncio.run(client.create_volume("name", replication_factor=2))
    volumes = asyncio.run(client.list_volumes())

    assert created["volume_id"] == "created"
    assert client.calls[0][2]["json"] == {
        "name": "name",
        "replication_factor": 2,
    }
    assert "quota_bytes" not in client.calls[0][2]["json"]
    assert [volume["volume_id"] for volume in volumes] == ["a", "b", "c"]
    assert client.calls[-1][2]["params"]["after"] == "b"


def test_hotkey_pagination_signs_exact_encoded_request_target(monkeypatch):
    monkeypatch.delenv("CHUTES_API_KEY", raising=False)
    config = SimpleNamespace(
        auth=SimpleNamespace(
            user_id="user",
            hotkey_seed="0x" + "11" * 32,
            hotkey_ss58address="5DtDLm5rQHShDqojQpsvcN8tRXHVFaecfDoRet1SU6BFD9Fi",
        )
    )
    signed_targets = []
    sent_targets = []
    cursor = "generation /?&+"

    async def run():
        app = web.Application()

        async def volumes(request):
            sent_targets.append(request.raw_path)
            if request.query.get("after") is None:
                return web.json_response(
                    {
                        "volumes": [{"volume_id": "a"}],
                        "next_cursor": cursor,
                    }
                )
            return web.json_response(
                {
                    "volumes": [{"volume_id": "b"}],
                    "next_cursor": None,
                }
            )

        app.router.add_get("/storage/volumes", volumes)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]

        def record_signature(**kwargs):
            signed_targets.append(kwargs["path"])
            return auth_module.sign_request(**kwargs)

        try:
            with (
                patch.object(auth_module, "get_config", return_value=config),
                patch.object(
                    chutefs_module,
                    "sign_request",
                    side_effect=record_signature,
                ),
                patch.object(
                    chutefs_module,
                    "_in_chute_validator_connector",
                    return_value=None,
                ),
            ):
                return await ChuteFSClient(
                    api_base_url=f"http://127.0.0.1:{port}"
                ).list_volumes()
        finally:
            await runner.cleanup()

    volumes = asyncio.run(run())
    assert [volume["volume_id"] for volume in volumes] == ["a", "b"]
    assert signed_targets == sent_targets
    assert signed_targets[0] == "/storage/volumes?limit=100"
    assert signed_targets[1].startswith("/storage/volumes?limit=100&after=")
    assert signed_targets[1] != "/storage/volumes"


class _PeerResponse:
    def __init__(self, status, payload):
        self.status = status
        self._payload = payload

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_args):
        return None

    async def json(self):
        return self._payload


class _PeerSession:
    def __init__(self):
        self.calls = []

    def get(self, url, *, params):
        self.calls.append((url, params))
        if url.endswith("/storage/peers/local"):
            return _PeerResponse(200, {"peers": []})
        return _PeerResponse(200, {"peers": [{"server_id": "remote-storage"}]})


def test_stale_or_nonstorage_host_id_falls_back_to_remote_model_peers(monkeypatch):
    monkeypatch.setenv("CHUTES_HOST_ID", "gpu-server-without-storage")
    session = _PeerSession()

    peer = asyncio.run(chutefs_module._storage_peer(session, "org/model", "a" * 40))

    assert peer == {"server_id": "remote-storage"}
    assert [url.rsplit("/", 2)[-2:] for url, _params in session.calls] == [
        ["peers", "local"],
        ["peers", "model-target"],
    ]


def test_nested_revision_ref_is_written_atomically(tmp_path):
    repo_root = tmp_path / "models--org--model"
    commit = "a" * 40

    chutefs_module._write_ref_atomic(repo_root, "feature/x", commit)

    assert (repo_root / "refs" / "feature" / "x").read_text() == commit
    assert not list(repo_root.rglob("*.tmp"))


def test_staged_revision_promotion_preserves_unrelated_snapshots_and_refs(tmp_path):
    repo_root = tmp_path / "hub" / "models--org--model"
    old_commit = "1" * 40
    new_commit = "2" * 40
    old_blob = repo_root / "blobs" / ("a" * 40)
    old_snapshot = repo_root / "snapshots" / old_commit
    old_blob.parent.mkdir(parents=True)
    old_blob.write_bytes(b"old")
    old_snapshot.mkdir(parents=True)
    (old_snapshot / "config.json").symlink_to(
        os.path.relpath(old_blob, old_snapshot)
    )
    chutefs_module._write_ref_atomic(repo_root, "stable", old_commit)

    stage_root = tmp_path / "hub" / ".models--org--model.stage"
    staged_blob = stage_root / "blobs" / ("b" * 40)
    staged_snapshot = stage_root / "snapshots" / new_commit
    staged_blob.parent.mkdir(parents=True)
    staged_snapshot.mkdir(parents=True)
    staged_blob.write_bytes(b"new")
    (staged_snapshot / "config.json").symlink_to(
        os.path.relpath(staged_blob, staged_snapshot)
    )

    chutefs_module._promote_staged_repo(
        stage_root,
        repo_root,
        commit_hash=new_commit,
        requested_revision="main",
    )

    assert (old_snapshot / "config.json").read_bytes() == b"old"
    assert (repo_root / "refs" / "stable").read_text() == old_commit
    assert (repo_root / "snapshots" / new_commit / "config.json").read_bytes() == b"new"
    assert (repo_root / "refs" / "main").read_text() == new_commit


def test_staged_revision_replaces_stale_snapshot_symlink_without_following_it(
    tmp_path,
):
    repo_root = tmp_path / "hub" / "models--org--model"
    commit = "8" * 40
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "sentinel").write_bytes(b"untouched")
    target = repo_root / "snapshots" / commit
    target.parent.mkdir(parents=True)
    target.symlink_to(outside, target_is_directory=True)

    stage_root = tmp_path / "hub" / ".models--org--model.stage"
    staged_blob = stage_root / "blobs" / ("c" * 40)
    staged_snapshot = stage_root / "snapshots" / commit
    staged_blob.parent.mkdir(parents=True)
    staged_snapshot.mkdir(parents=True)
    staged_blob.write_bytes(b"replacement")
    (staged_snapshot / "config.json").symlink_to(
        os.path.relpath(staged_blob, staged_snapshot)
    )

    chutefs_module._promote_staged_repo(
        stage_root,
        repo_root,
        commit_hash=commit,
        requested_revision=commit,
    )

    assert (outside / "sentinel").read_bytes() == b"untouched"
    assert not target.is_symlink()
    assert (target / "config.json").read_bytes() == b"replacement"


def test_incomplete_staged_revision_does_not_touch_existing_cache(tmp_path):
    repo_root = tmp_path / "hub" / "models--org--model"
    old_commit = "3" * 40
    old_snapshot = repo_root / "snapshots" / old_commit
    old_snapshot.mkdir(parents=True)
    (old_snapshot / "config.json").write_bytes(b"retained")
    chutefs_module._write_ref_atomic(repo_root, "main", old_commit)
    stage_root = tmp_path / "hub" / ".models--org--model.stage"
    (stage_root / "blobs").mkdir(parents=True)

    with pytest.raises(RuntimeError, match="staged model snapshot"):
        chutefs_module._promote_staged_repo(
            stage_root,
            repo_root,
            commit_hash="4" * 40,
            requested_revision="main",
        )

    assert (old_snapshot / "config.json").read_bytes() == b"retained"
    assert (repo_root / "refs" / "main").read_text() == old_commit


def test_failed_revision_cleanup_preserves_unrelated_cache_content(tmp_path):
    repo_id = "org/model"
    old_commit = "5" * 40
    failed_commit = "6" * 40
    repo_root = tmp_path / "hub" / "models--org--model"
    shared_content = b"shared"
    shared_hash = hashlib.sha1(usedforsecurity=False)
    shared_hash.update(f"blob {len(shared_content)}\0".encode())
    shared_hash.update(shared_content)
    shared_hash = shared_hash.hexdigest()
    expected_bad_content = b"expected"
    bad_hash = hashlib.sha1(usedforsecurity=False)
    bad_hash.update(f"blob {len(expected_bad_content)}\0".encode())
    bad_hash.update(expected_bad_content)
    bad_hash = bad_hash.hexdigest()

    shared_blob = repo_root / "blobs" / shared_hash
    bad_blob = repo_root / "blobs" / bad_hash
    shared_blob.parent.mkdir(parents=True)
    shared_blob.write_bytes(shared_content)
    bad_blob.write_bytes(b"tampered")
    old_snapshot = repo_root / "snapshots" / old_commit
    failed_snapshot = repo_root / "snapshots" / failed_commit
    old_snapshot.mkdir(parents=True)
    failed_snapshot.mkdir(parents=True)
    (old_snapshot / "shared.bin").symlink_to(
        os.path.relpath(shared_blob, old_snapshot)
    )
    (failed_snapshot / "shared.bin").symlink_to(
        os.path.relpath(shared_blob, failed_snapshot)
    )
    (failed_snapshot / "bad.bin").symlink_to(
        os.path.relpath(bad_blob, failed_snapshot)
    )
    chutefs_module._write_ref_atomic(repo_root, "stable", old_commit)
    chutefs_module._write_ref_atomic(repo_root, "main", failed_commit)
    manifest = {
        "commit_hash": failed_commit,
        "requested_revision": "main",
        "files": [
            {
                "path": "shared.bin",
                "size": len(shared_content),
                "is_lfs": False,
                "blob_id": shared_hash,
            },
            {
                "path": "bad.bin",
                "size": len(expected_bad_content),
                "is_lfs": False,
                "blob_id": bad_hash,
            },
        ],
    }

    assert hf_module.purge_model_revision(
        repo_id,
        failed_commit,
        "main",
        cache_dir=str(tmp_path),
        manifest=manifest,
    )

    assert (old_snapshot / "shared.bin").read_bytes() == shared_content
    assert shared_blob.read_bytes() == shared_content
    assert (repo_root / "refs" / "stable").read_text() == old_commit
    assert not failed_snapshot.exists()
    assert not (repo_root / "refs" / "main").exists()
    assert not bad_blob.exists()


def test_failed_revision_cleanup_rejects_unsafe_ref_path(tmp_path):
    repo_root = tmp_path / "hub" / "models--org--model"
    failed_commit = "7" * 40
    snapshot = repo_root / "snapshots" / failed_commit
    snapshot.mkdir(parents=True)
    outside = repo_root / "outside"
    outside.write_text(failed_commit)
    manifest = {"commit_hash": failed_commit, "files": []}

    with pytest.raises(cache_fs_module.CachePathError, match="revision"):
        hf_module.purge_model_revision(
            "org/model",
            failed_commit,
            "../outside",
            cache_dir=str(tmp_path),
            manifest=manifest,
        )

    assert snapshot.is_dir()
    assert outside.read_text() == failed_commit


def _single_file_manifest(commit, requested_revision, path, content):
    digest = hashlib.sha1(usedforsecurity=False)
    digest.update(f"blob {len(content)}\0".encode())
    digest.update(content)
    return {
        "commit_hash": commit,
        "requested_revision": requested_revision,
        "files": [
            {
                "path": path,
                "size": len(content),
                "is_lfs": False,
                "blob_id": digest.hexdigest(),
            }
        ],
    }


def _write_manifest_snapshot(cache_dir, repo_id, manifest, content):
    snapshot = (
        cache_dir
        / "hub"
        / f"models--{repo_id.replace('/', '--')}"
        / "snapshots"
        / manifest["commit_hash"]
    )
    target = snapshot / manifest["files"][0]["path"]
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content)
    return snapshot


def test_advancing_main_cache_hit_atomically_repoints_original_ref(tmp_path):
    repo_id = "org/model"
    first_commit = "1" * 40
    second_commit = "2" * 40
    content = b"verified"
    manifest = _single_file_manifest(second_commit, "main", "config.json", content)
    snapshot = _write_manifest_snapshot(tmp_path, repo_id, manifest, content)
    repo_root = snapshot.parent.parent
    chutefs_module._write_ref_atomic(repo_root, "main", first_commit)

    assert asyncio.run(
        chutefs_module.fetch_model(
            repo_id,
            "main",
            cache_dir=str(tmp_path),
            manifest=manifest,
        )
    )
    assert (repo_root / "refs" / "main").read_text() == second_commit


def test_interrupted_peer_fallback_writes_original_ref_only_after_verified_hf_snapshot(
    tmp_path, monkeypatch
):
    import huggingface_hub

    repo_id = "org/model"
    old_commit = "3" * 40
    new_commit = "4" * 40
    content = b"verified-fallback"
    manifest = _single_file_manifest(
        new_commit, "release/v2", "__metadata__.json", content
    )
    snapshot = _write_manifest_snapshot(tmp_path, repo_id, manifest, content)
    repo_root = snapshot.parent.parent
    chutefs_module._write_ref_atomic(repo_root, "release/v2", old_commit)

    async def _manifest(*_args, **_kwargs):
        return manifest

    async def _peer_interrupted(*_args, **_kwargs):
        return False

    monkeypatch.setattr(hf_module, "fetch_repo_manifest", _manifest)
    monkeypatch.setattr(chutefs_module, "fetch_model", _peer_interrupted)
    monkeypatch.setattr(
        huggingface_hub,
        "snapshot_download",
        lambda **_kwargs: str(snapshot),
    )

    result = asyncio.run(
        hf_module.verified_model_download(
            repo_id,
            "release/v2",
            cache_dir=str(tmp_path),
            attempts=1,
            retry_delay=0,
        )
    )

    assert result == str(snapshot)
    assert (repo_root / "refs" / "release" / "v2").read_text() == new_commit
    assert not list((repo_root / "refs").rglob("*.tmp"))


def test_verify_cache_hashes_underscore_non_lfs_content(tmp_path):
    cache_dir = tmp_path / "cache"
    commit = "b" * 40
    snapshot = cache_dir / "hub" / "models--org--model" / "snapshots" / commit
    snapshot.mkdir(parents=True)
    package_file = snapshot / "__init__.py"
    package_file.write_bytes(b"alpha")
    blob_id = hf_module.git_blob_hash(package_file)
    manifest = {
        "commit_hash": commit,
        "files": [
            {
                "path": "__init__.py",
                "size": 5,
                "is_lfs": False,
                "blob_id": blob_id,
            }
        ],
    }

    result = asyncio.run(
        hf_module.verify_cache(
            "org/model",
            commit,
            cache_dir=str(cache_dir),
            full_hash_check=True,
            manifest=manifest,
        )
    )
    assert result["verified"] == 1

    package_file.write_bytes(b"omega")
    with pytest.raises(hf_module.CacheVerificationError):
        asyncio.run(
            hf_module.verify_cache(
                "org/model",
                commit,
                cache_dir=str(cache_dir),
                full_hash_check=True,
                manifest=manifest,
            )
        )


def test_put_retry_can_reuse_one_logical_request_id():
    client = RecordingClient()
    logical_request_id = str(uuid.uuid4())
    client.commit_error = ChuteFSError("commit response lost")

    with pytest.raises(ChuteFSError, match="commit response lost"):
        asyncio.run(
            client.put(
                "volume",
                "key",
                b"payload",
                request_id=logical_request_id,
            )
        )

    client.commit_error = None
    result = asyncio.run(
        client.put(
            "volume",
            "key",
            b"payload",
            request_id=logical_request_id,
        )
    )
    placements = [
        call[2]["json"]["request_id"]
        for call in client.validator_calls
        if call[1].endswith("/objects/placement")
    ]
    assert placements == [logical_request_id, logical_request_id]
    assert result["request_id"] == logical_request_id


def test_default_put_failure_exposes_its_replayable_request_id():
    client = RecordingClient()
    client.commit_error = ChuteFSError("commit response lost")

    with pytest.raises(ChuteFSPutError, match="retry with request_id=") as failure:
        asyncio.run(client.put("volume", "key", b"payload"))

    logical_request_id = failure.value.request_id
    assert str(uuid.UUID(logical_request_id)) == logical_request_id
    client.commit_error = None
    result = asyncio.run(
        client.put(
            "volume",
            "key",
            b"payload",
            request_id=logical_request_id,
        )
    )
    placements = [
        call[2]["json"]["request_id"]
        for call in client.validator_calls
        if call[1].endswith("/objects/placement")
    ]
    assert placements == [logical_request_id, logical_request_id]
    assert result["request_id"] == logical_request_id


def test_default_put_cancellation_exposes_sent_request_id_and_stays_cancelled():
    async def exercise():
        client = RecordingClient()
        placement_accepted = asyncio.Event()
        sent_request_id = None

        async def validator(_method, path, **kwargs):
            nonlocal sent_request_id
            assert path.endswith("/objects/placement")
            sent_request_id = kwargs["json"]["request_id"]
            placement_accepted.set()
            await asyncio.Future()

        client._validator = validator
        task = asyncio.create_task(client.put("volume", "key", b"payload"))
        await placement_accepted.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError) as failure:
            await task
        return sent_request_id, failure.value, task.cancelled()

    sent_request_id, cancellation, task_cancelled = asyncio.run(exercise())

    assert str(uuid.UUID(sent_request_id)) == sent_request_id
    assert cancellation.request_id == sent_request_id
    assert task_cancelled is True


def test_put_rejects_noncanonical_request_id_before_placement():
    client = RecordingClient()
    with pytest.raises(ChuteFSError, match="canonical UUID"):
        asyncio.run(
            client.put(
                "volume",
                "key",
                b"payload",
                request_id=f"{{{uuid.uuid4()}}}",
            )
        )
    assert client.validator_calls == []


@pytest.mark.parametrize("method", ["get", "get_to_file"])
def test_get_requires_tracker_plaintext_hash(method, tmp_path):
    class LocateClient(ChuteFSClient):
        async def _validator(self, _method, path, **_kwargs):
            assert path.endswith("/objects/locate")
            return {
                "object_id": "object-1",
                "generation": "generation-token-1",
                "size_bytes": 1,
                "salt": "tracker-salt",
                "peers": [],
            }

    client = LocateClient(api_base_url="https://validator.test")
    operation = (
        client.get("volume", "key")
        if method == "get"
        else client.get_to_file("volume", "key", str(tmp_path / "result"))
    )
    with pytest.raises(ChuteFSError, match="required plaintext SHA-256"):
        asyncio.run(operation)


@pytest.mark.parametrize("method", ["get", "get_to_file"])
def test_located_object_without_tracker_salt_is_refused(method, tmp_path):
    """A located object without a salt (an object format this client does not read) is refused
    before any peer request."""

    class SaltlessLocateClient(ChuteFSClient):
        grants = 0

        async def _validator(self, _method, path, **_kwargs):
            assert path.endswith("/objects/locate")
            return {
                "object_id": "object-1",
                "generation": "generation-token-1",
                "size_bytes": 1,
                "plaintext_sha256": "c" * 64,
                "peers": [
                    {
                        "server_id": "storage-1",
                        "host": "storage.invalid",
                        "port": 443,
                        "attested_cert": "certificate",
                    }
                ],
            }

        async def _grant(self, *_args, **_kwargs):
            self.grants += 1
            raise AssertionError("a salt-less object reached the grant/peer request")

    client = SaltlessLocateClient(api_base_url="https://validator.test")
    operation = (
        client.get("volume", "key")
        if method == "get"
        else client.get_to_file("volume", "key", str(tmp_path / "result"))
    )
    with pytest.raises(ChuteFSError, match="required tracker salt"):
        asyncio.run(operation)
    assert client.grants == 0


class _ObjectContent:
    def __init__(self, payload):
        self._payload = payload

    async def iter_chunked(self, _size):
        yield self._payload


class _ObjectResponse:
    status = 200

    def __init__(self, payload):
        self.content = _ObjectContent(payload)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_args):
        return None


class _ObjectSession:
    def __init__(self, payload, **_kwargs):
        self._payload = payload

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_args):
        return None

    def post(self, *_args, **_kwargs):
        return _ObjectResponse(self._payload)


class _LocatedObjectClient(ChuteFSClient):
    def __init__(self, *, expected_size, payload):
        super().__init__(api_base_url="https://validator.test")
        self.expected_size = expected_size
        self.payload = payload

    async def _validator(self, _method, path, **_kwargs):
        assert path.endswith("/objects/locate")
        return {
            "object_id": "object-1",
            "generation": "generation-token-1",
            "size_bytes": self.expected_size,
            "salt": "tracker-salt",
            "plaintext_sha256": hashlib.sha256(self.payload).hexdigest(),
            "peers": [
                {
                    "server_id": "storage-1",
                    "host": "storage.invalid",
                    "port": 443,
                    "attested_cert": "certificate",
                }
            ],
        }

    async def _grant(
        self,
        _volume_id,
        _ops,
        *,
        object_id=None,
        object_generation=None,
    ):
        assert object_id == "object-1"
        assert object_generation == "generation-token-1"
        return "grant"


def _install_object_session(monkeypatch, payload):
    monkeypatch.setattr(chutefs_module, "_server_pin_ctx", lambda _pem: object())
    monkeypatch.setattr(
        chutefs_module.aiohttp,
        "TCPConnector",
        lambda **_kwargs: None,
    )
    monkeypatch.setattr(
        chutefs_module.aiohttp,
        "ClientSession",
        lambda **kwargs: _ObjectSession(payload, **kwargs),
    )


def test_inline_get_rejects_peer_bytes_beyond_tracker_size(monkeypatch):
    payload = b"four"
    _install_object_session(monkeypatch, payload)
    client = _LocatedObjectClient(expected_size=3, payload=payload)

    with pytest.raises(ChuteFSError, match="exceeded tracker size"):
        asyncio.run(client.get("volume", "key"))


def test_stream_get_rejects_truncation_and_keeps_destination_absent(
    monkeypatch, tmp_path
):
    payload = b"four"
    _install_object_session(monkeypatch, payload)
    client = _LocatedObjectClient(expected_size=5, payload=payload)
    destination = tmp_path / "object"

    with pytest.raises(ChuteFSError, match="size mismatch"):
        asyncio.run(client.get_to_file("volume", "key", str(destination)))

    assert not destination.exists()
    assert not list(tmp_path.glob("*.part"))


def test_cpu_tee_validator_context_never_falls_back_without_pin(monkeypatch):
    monkeypatch.delenv("CHUTES_TEE_TLS_CERT", raising=False)
    monkeypatch.delenv("CHUTES_TEE_TLS_KEY", raising=False)
    with (
        patch("chutes.entrypoint._shared.is_cpu_tee_env", return_value=True),
        patch(
            "chutes.entrypoint._shared.pinned_validator_ssl_context",
            return_value=None,
        ),
    ):
        with pytest.raises(ChuteFSError, match="requires a measured pinned"):
            chutefs_module._in_chute_validator_connector()


def test_cpu_tee_rejects_plaintext_validator_before_connection(monkeypatch):
    monkeypatch.setenv("CHUTES_TEE_TLS_CERT", "certificate")
    monkeypatch.setenv("CHUTES_TEE_TLS_KEY", "private-key")
    monkeypatch.setenv("CHUTES_API_CA_B64", "measured-ca")
    with patch("chutes.entrypoint._shared.is_cpu_tee_env", return_value=True):
        with pytest.raises(ChuteFSError, match="requires an HTTPS URL"):
            ChuteFSClient(api_base_url="http://validator.test")


def test_cpu_tee_rejects_https_without_complete_attested_identity(monkeypatch):
    monkeypatch.delenv("CHUTES_TEE_TLS_CERT", raising=False)
    monkeypatch.delenv("CHUTES_TEE_TLS_KEY", raising=False)
    monkeypatch.setenv("CHUTES_API_CA_B64", "measured-ca")
    with patch("chutes.entrypoint._shared.is_cpu_tee_env", return_value=True):
        with pytest.raises(ChuteFSError, match="attestation-bound client"):
            ChuteFSClient(api_base_url="https://validator.test")


def test_off_td_validator_connector_honors_configured_private_ca():
    context = object()
    with (
        patch("chutes.entrypoint._shared.is_tee_env", return_value=False),
        patch.object(
            chutefs_module,
            "api_ssl_context",
            return_value=context,
        ) as get_context,
    ):
        assert chutefs_module._in_chute_validator_ctx() is context
    get_context.assert_called_once_with()


def test_gpu_tee_launch_token_path_uses_system_webpki_without_cpu_mtls_material():
    with (
        patch("chutes.entrypoint._shared.is_cpu_tee_env", return_value=False),
        patch.object(
            chutefs_module, "_validator_base", return_value="https://validator.test"
        ),
        patch.object(chutefs_module, "_in_chute_validator_ctx", return_value=None),
    ):
        assert chutefs_module._validator_connector() is None


def test_inline_get_enforces_memory_ceiling(monkeypatch):
    class LocateClient(ChuteFSClient):
            async def _validator(self, _method, path, **_kwargs):
                assert path.endswith("/objects/locate")
                # A located format-4 object always carries its salt and plaintext hash.
                return {
                    "object_id": "object-1",
                    "generation": "generation-token-1",
                    "size_bytes": 4,
                    "salt": "tracker-salt",
                    "plaintext_sha256": "c" * 64,
                    "peers": [],
                }

    monkeypatch.setattr(chutefs_module, "INLINE_OBJECT_MAX_BYTES", 3)
    with pytest.raises(ChuteFSError, match="get_to_file"):
        asyncio.run(
            LocateClient(api_base_url="https://validator.test").get("volume", "key")
        )


def test_cli_builds_first_class_volume_scoped_storage_key():
    assert _build_scopes(
        images=False,
        chutes=False,
        storage=False,
        image_ids=None,
        chute_ids=None,
        storage_volume_ids=["volume-a"],
        action=Action.read,
    ) == [
        {
            "object_type": "storage",
            "object_id": "volume-a",
            "action": "read",
        }
    ]


def test_storage_template_rejects_unbounded_inline_payloads():
    with pytest.raises(ValidationError):
        PutInput(
            key="key",
            data_b64="A" * (MAX_INLINE_PUT_B64_CHARS + 1),
        )


def _create_secure_stage(stage_root, commit_hash, manifest, content):
    cache_fs_module.create_stage_repo(stage_root, commit_hash)
    blob_name = manifest["files"][0]["blob_id"]
    descriptor = cache_fs_module.open_stage_blob(stage_root, blob_name)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())
    cache_fs_module.link_stage_file(
        stage_root,
        commit_hash,
        manifest["files"][0]["path"],
        blob_name,
    )
    cache_fs_module.fsync_stage_repo(stage_root)


def _publish_revision_process(
    stage_root,
    repo_root,
    commit_hash,
    requested_revision,
    ready,
    release,
    result,
):
    cache_lock = None
    try:
        cache_lock = cache_fs_module.acquire_revision_lock(
            Path(repo_root),
            commit_hash,
            requested_revision,
        )
        ready.put("locked")
        if not release.wait(10):
            raise TimeoutError("publisher release was not signaled")
        cache_fs_module.publish_staged_revision(
            Path(stage_root),
            Path(repo_root),
            commit_hash,
            requested_revision,
            cache_lock=cache_lock,
        )
        result.put(("published", None))
    except BaseException as exc:  # noqa: BLE001 - child reports exact failure
        result.put(("error", repr(exc)))
    finally:
        if cache_lock is not None:
            cache_lock.release()


def _purge_revision_process(
    cache_dir,
    repo_id,
    commit_hash,
    requested_revision,
    manifest,
    started,
    result,
):
    try:
        started.put("attempting")
        removed = hf_module.purge_model_revision(
            repo_id,
            commit_hash,
            requested_revision,
            cache_dir=cache_dir,
            manifest=manifest,
        )
        result.put(("purged", removed))
    except BaseException as exc:  # noqa: BLE001 - child reports exact failure
        result.put(("error", repr(exc)))


@pytest.mark.parametrize("component", ["repo", "blobs", "snapshots", "refs"])
def test_promotion_rejects_symlinked_cache_components_without_escape(
    tmp_path,
    component,
):
    hub_root = tmp_path / "hub"
    hub_root.mkdir()
    repo_root = hub_root / "models--org--model"
    outside = tmp_path / f"outside-{component}"
    outside.mkdir()
    (outside / "sentinel").write_bytes(b"untouched")
    if component == "repo":
        repo_root.symlink_to(outside, target_is_directory=True)
    else:
        repo_root.mkdir()
        (repo_root / component).symlink_to(outside, target_is_directory=True)

    commit = "9" * 40
    content = b"new"
    requested_revision = "main" if component == "refs" else commit
    manifest = _single_file_manifest(
        commit,
        requested_revision,
        "config.json",
        content,
    )
    stage_root = hub_root / ".stage"
    _create_secure_stage(stage_root, commit, manifest, content)

    with pytest.raises(cache_fs_module.CachePathError):
        chutefs_module._promote_staged_repo(
            stage_root,
            repo_root,
            commit_hash=commit,
            requested_revision=requested_revision,
        )

    assert (outside / "sentinel").read_bytes() == b"untouched"


def test_promotion_rejects_nested_symlinked_ref_before_publication(tmp_path):
    repo_root = tmp_path / "hub" / "models--org--model"
    outside = tmp_path / "outside-refs"
    outside.mkdir()
    (outside / "v2").write_text("outside")
    (repo_root / "refs").mkdir(parents=True)
    (repo_root / "refs" / "release").symlink_to(
        outside,
        target_is_directory=True,
    )

    commit = "a" * 40
    content = b"new"
    manifest = _single_file_manifest(commit, "release/v2", "config.json", content)
    stage_root = tmp_path / "hub" / ".stage"
    _create_secure_stage(stage_root, commit, manifest, content)

    with pytest.raises(cache_fs_module.CachePathError):
        chutefs_module._promote_staged_repo(
            stage_root,
            repo_root,
            commit_hash=commit,
            requested_revision="release/v2",
        )

    assert (outside / "v2").read_text() == "outside"
    assert not (repo_root / "snapshots" / commit).exists()


def test_verification_and_cleanup_never_follow_snapshot_escape(tmp_path):
    repo_id = "org/model"
    commit = "b" * 40
    content = b"expected"
    manifest = _single_file_manifest(commit, "main", "config.json", content)
    repo_root = tmp_path / "hub" / "models--org--model"
    snapshot = repo_root / "snapshots" / commit
    outside = tmp_path / "outside-file"
    outside.write_bytes(b"outside-secret")
    (repo_root / "blobs").mkdir(parents=True)
    snapshot.mkdir(parents=True)
    (snapshot / "config.json").symlink_to(outside)
    chutefs_module._write_ref_atomic(repo_root, "main", commit)

    with pytest.raises(hf_module.CacheVerificationError, match="unsafe target"):
        asyncio.run(
            hf_module.verify_cache(
                repo_id,
                commit,
                cache_dir=str(tmp_path),
                manifest=manifest,
            )
        )

    assert hf_module.purge_model_revision(
        repo_id,
        commit,
        "main",
        cache_dir=str(tmp_path),
        manifest=manifest,
    )
    assert outside.read_bytes() == b"outside-secret"
    assert not snapshot.exists()


def test_atomic_exchange_keeps_target_visible_to_readers(tmp_path, monkeypatch):
    source = tmp_path / "source"
    target = tmp_path / "target"
    source.mkdir()
    target.mkdir()
    (source / "value").write_bytes(b"new")
    (target / "value").write_bytes(b"old")
    parent_fd = cache_fs_module._open_directory_path(tmp_path)
    exchanged = threading.Event()
    release = threading.Event()
    failures = []
    original_fsync = cache_fs_module._fsync_dir

    def pause_after_exchange(descriptor):
        exchanged.set()
        if not release.wait(5):
            raise TimeoutError("reader did not release publisher")
        original_fsync(descriptor)

    def publish():
        try:
            cache_fs_module._atomic_publish_entry(
                parent_fd,
                "source",
                parent_fd,
                "target",
            )
        except BaseException as exc:  # noqa: BLE001 - asserted below
            failures.append(exc)

    monkeypatch.setattr(cache_fs_module, "_fsync_dir", pause_after_exchange)
    worker = threading.Thread(target=publish)
    worker.start()
    try:
        assert exchanged.wait(5)
        assert target.is_dir()
        assert (target / "value").read_bytes() == b"new"
        assert (source / "value").read_bytes() == b"old"
        release.set()
        worker.join(5)
        assert not worker.is_alive()
        assert failures == []
        assert (target / "value").read_bytes() == b"new"
    finally:
        release.set()
        worker.join(5)
        os.close(parent_fd)


def test_atomic_exchange_rolls_back_on_parent_fsync_failure(tmp_path, monkeypatch):
    source = tmp_path / "source"
    target = tmp_path / "target"
    source.mkdir()
    target.mkdir()
    (source / "value").write_bytes(b"new")
    (target / "value").write_bytes(b"old")
    parent_fd = cache_fs_module._open_directory_path(tmp_path)

    def fail_fsync(_descriptor):
        raise OSError("injected parent fsync failure")

    monkeypatch.setattr(cache_fs_module, "_fsync_dir", fail_fsync)
    try:
        with pytest.raises(OSError, match="injected"):
            cache_fs_module._atomic_publish_entry(
                parent_fd,
                "source",
                parent_fd,
                "target",
            )
    finally:
        os.close(parent_fd)

    assert (target / "value").read_bytes() == b"old"
    assert (source / "value").read_bytes() == b"new"


def test_atomic_exchange_fails_closed_when_renameat2_is_unavailable(
    tmp_path,
    monkeypatch,
):
    source = tmp_path / "source"
    target = tmp_path / "target"
    source.mkdir()
    target.mkdir()
    (source / "value").write_bytes(b"new")
    (target / "value").write_bytes(b"old")
    parent_fd = cache_fs_module._open_directory_path(tmp_path)
    monkeypatch.setattr(cache_fs_module, "_RENAMEAT2", None)
    try:
        with pytest.raises(OSError) as raised:
            cache_fs_module._atomic_publish_entry(
                parent_fd,
                "source",
                parent_fd,
                "target",
            )
    finally:
        os.close(parent_fd)

    assert raised.value.errno == getattr(os, "ENOSYS", 38)
    assert (target / "value").read_bytes() == b"old"
    assert (source / "value").read_bytes() == b"new"


def test_stale_cross_process_cleanup_preserves_concurrent_publication(tmp_path):
    context = multiprocessing.get_context("fork")
    repo_id = "org/model"
    commit = "c" * 40
    content = b"published"
    manifest = _single_file_manifest(commit, "main", "config.json", content)
    repo_root = tmp_path / "hub" / "models--org--model"
    stage_root = tmp_path / "hub" / ".publisher-stage"
    _create_secure_stage(stage_root, commit, manifest, content)

    publisher_ready = context.Queue()
    publisher_release = context.Event()
    publisher_result = context.Queue()
    cleanup_started = context.Queue()
    cleanup_result = context.Queue()
    publisher = context.Process(
        target=_publish_revision_process,
        args=(
            str(stage_root),
            str(repo_root),
            commit,
            "main",
            publisher_ready,
            publisher_release,
            publisher_result,
        ),
    )
    cleanup = context.Process(
        target=_purge_revision_process,
        args=(
            str(tmp_path),
            repo_id,
            commit,
            "main",
            manifest,
            cleanup_started,
            cleanup_result,
        ),
    )
    publisher.start()
    assert publisher_ready.get(timeout=5) == "locked"
    cleanup.start()
    assert cleanup_started.get(timeout=5) == "attempting"
    with pytest.raises(queue.Empty):
        cleanup_result.get(timeout=0.25)

    publisher_release.set()
    publisher.join(10)
    cleanup.join(10)
    assert not publisher.is_alive()
    assert not cleanup.is_alive()
    assert publisher_result.get(timeout=1) == ("published", None)
    assert cleanup_result.get(timeout=1) == ("purged", False)
    assert (repo_root / "refs" / "main").read_text() == commit
    assert (repo_root / "snapshots" / commit / "config.json").read_bytes() == content
    assert (
        repo_root / "blobs" / manifest["files"][0]["blob_id"]
    ).read_bytes() == content


def test_cleanup_does_not_unlink_blob_replaced_after_hash(tmp_path, monkeypatch):
    repo_id = "org/model"
    commit = "d" * 40
    expected = b"valid replacement"
    manifest = _single_file_manifest(commit, "main", "config.json", expected)
    blob_name = manifest["files"][0]["blob_id"]
    repo_root = tmp_path / "hub" / "models--org--model"
    blobs = repo_root / "blobs"
    snapshot = repo_root / "snapshots" / commit
    blobs.mkdir(parents=True)
    snapshot.mkdir(parents=True)
    (snapshot / "config.json").write_bytes(b"invalid")
    blob = blobs / blob_name
    blob.write_bytes(b"x" * len(expected))
    original = cache_fs_module._inspect_blob_for_cleanup

    def replace_after_hash(*args, **kwargs):
        result = original(*args, **kwargs)
        blob.write_bytes(expected)
        return result

    monkeypatch.setattr(
        cache_fs_module,
        "_inspect_blob_for_cleanup",
        replace_after_hash,
    )
    assert hf_module.purge_model_revision(
        repo_id,
        commit,
        "main",
        cache_dir=str(tmp_path),
        manifest=manifest,
    )
    assert blob.read_bytes() == expected


def test_cleanup_does_not_unlink_ref_replaced_after_read(tmp_path, monkeypatch):
    repo_id = "org/model"
    commit = "e" * 40
    newer_commit = "f" * 40
    expected = b"expected"
    manifest = _single_file_manifest(commit, "main", "config.json", expected)
    repo_root = tmp_path / "hub" / "models--org--model"
    (repo_root / "blobs").mkdir(parents=True)
    snapshot = repo_root / "snapshots" / commit
    snapshot.mkdir(parents=True)
    (snapshot / "config.json").write_bytes(b"invalid")
    chutefs_module._write_ref_atomic(repo_root, "main", commit)
    original = cache_fs_module._ref_to_remove

    def replace_after_read(*args, **kwargs):
        result = original(*args, **kwargs)
        (repo_root / "refs" / "main").write_text(newer_commit)
        return result

    monkeypatch.setattr(cache_fs_module, "_ref_to_remove", replace_after_read)
    assert hf_module.purge_model_revision(
        repo_id,
        commit,
        "main",
        cache_dir=str(tmp_path),
        manifest=manifest,
    )
    assert (repo_root / "refs" / "main").read_text() == newer_commit


def test_failed_download_cleanup_runs_off_event_loop(tmp_path, monkeypatch):
    import huggingface_hub

    repo_id = "org/model"
    commit = "1" * 40
    content = b"expected"
    manifest = _single_file_manifest(commit, "main", "config.json", content)
    main_thread = threading.get_ident()
    cleanup_threads = []

    async def fetch_manifest(*_args, **_kwargs):
        return manifest

    async def no_peer(*_args, **_kwargs):
        return False

    def fail_download(**_kwargs):
        raise OSError("download failed")

    def record_cleanup(*_args, **_kwargs):
        cleanup_threads.append(threading.get_ident())
        return False

    monkeypatch.setattr(hf_module, "fetch_repo_manifest", fetch_manifest)
    monkeypatch.setattr(chutefs_module, "fetch_model", no_peer)
    monkeypatch.setattr(huggingface_hub, "snapshot_download", fail_download)
    monkeypatch.setattr(hf_module, "purge_model_revision", record_cleanup)

    with pytest.raises(RuntimeError, match="Failed to download"):
        asyncio.run(
            hf_module.verified_model_download(
                repo_id,
                "main",
                cache_dir=str(tmp_path),
                attempts=1,
                retry_delay=0,
            )
        )

    assert cleanup_threads
    assert all(thread_id != main_thread for thread_id in cleanup_threads)


def test_hf_fallback_rejects_symlinked_layout_before_download(tmp_path, monkeypatch):
    import huggingface_hub

    repo_id = "org/model"
    commit = "2" * 40
    content = b"expected"
    manifest = _single_file_manifest(commit, "main", "config.json", content)
    repo_root = tmp_path / "hub" / "models--org--model"
    outside = tmp_path / "outside-hf"
    outside.mkdir()
    (outside / "sentinel").write_bytes(b"untouched")
    repo_root.mkdir(parents=True)
    (repo_root / "blobs").symlink_to(outside, target_is_directory=True)
    download_calls = []

    async def fetch_manifest(*_args, **_kwargs):
        return manifest

    def record_download(**kwargs):
        download_calls.append(kwargs)
        raise AssertionError("download must not run through a symlinked cache")

    monkeypatch.setattr(hf_module, "fetch_repo_manifest", fetch_manifest)
    monkeypatch.setattr(huggingface_hub, "snapshot_download", record_download)

    with pytest.raises(RuntimeError, match="Failed to download"):
        asyncio.run(
            hf_module.verified_model_download(
                repo_id,
                "main",
                cache_dir=str(tmp_path),
                attempts=1,
                retry_delay=0,
            )
        )

    assert download_calls == []
    assert (outside / "sentinel").read_bytes() == b"untouched"


async def _wait_for_thread_event(event, timeout=5):
    deadline = asyncio.get_running_loop().time() + timeout
    while not event.is_set():
        if asyncio.get_running_loop().time() >= deadline:
            raise AssertionError("thread event was not signaled")
        await asyncio.sleep(0.01)


def test_cancelled_blocked_lock_acquisition_releases_eventual_owner(
    tmp_path,
    monkeypatch,
):
    repo_root = tmp_path / "hub" / "models--org--model"
    commit = "3" * 40
    original_acquire = cache_fs_module.acquire_revision_lock
    first = original_acquire(repo_root, commit, "main")
    attempted = threading.Event()

    def marked_acquire(*args, **kwargs):
        attempted.set()
        return original_acquire(*args, **kwargs)

    monkeypatch.setattr(
        cache_fs_module,
        "acquire_revision_lock",
        marked_acquire,
    )

    async def run():
        task = asyncio.create_task(
            cache_fs_module.acquire_revision_lock_async(
                repo_root,
                commit,
                "main",
            )
        )
        await _wait_for_thread_event(attempted)
        task.cancel()
        await asyncio.sleep(0)
        assert not task.done()

        first.release()
        with pytest.raises(asyncio.CancelledError):
            await task

        replacement = await asyncio.wait_for(
            cache_fs_module.acquire_revision_lock_async(
                repo_root,
                commit,
                "main",
            ),
            timeout=2,
        )
        replacement.assert_owner()
        replacement.release()

    try:
        asyncio.run(run())
    finally:
        first.release()


def test_cancelled_publish_drains_worker_before_stage_or_lock_cleanup(
    tmp_path,
    monkeypatch,
):
    commit = "4" * 40
    content = b"published after cancellation"
    manifest = _single_file_manifest(commit, "main", "config.json", content)
    repo_root = tmp_path / "hub" / "models--org--model"
    stage_root = tmp_path / "hub" / ".cancelled-publisher"
    _create_secure_stage(stage_root, commit, manifest, content)
    entered = threading.Event()
    release = threading.Event()
    original_promote = chutefs_module._promote_staged_repo

    def blocked_promote(*args, **kwargs):
        entered.set()
        if not release.wait(5):
            raise TimeoutError("publish test did not release worker")
        assert stage_root.is_dir()
        return original_promote(*args, **kwargs)

    monkeypatch.setattr(
        chutefs_module,
        "_promote_staged_repo",
        blocked_promote,
    )

    async def run():
        cache_lock = await cache_fs_module.acquire_revision_lock_async(
            repo_root,
            commit,
            "main",
        )
        task = asyncio.create_task(
            chutefs_module._promote_staged_repo_async(
                stage_root,
                repo_root,
                commit_hash=commit,
                requested_revision="main",
                _cache_lock=cache_lock,
            )
        )
        try:
            await _wait_for_thread_event(entered)
            task.cancel()
            await asyncio.sleep(0)
            assert not task.done()
            assert stage_root.is_dir()
            cache_lock.assert_owner()

            release.set()
            with pytest.raises(asyncio.CancelledError):
                await task

            cache_lock.assert_owner()
            assert (
                repo_root / "snapshots" / commit / "config.json"
            ).read_bytes() == content
            assert (repo_root / "refs" / "main").read_text() == commit
        finally:
            release.set()
            if not task.done():
                try:
                    await task
                except BaseException:
                    pass
            await cache_fs_module.release_revision_lock_async(cache_lock)
            if stage_root.exists():
                await cache_fs_module.run_blocking_cancellation_safe(
                    cache_fs_module.remove_stage_repo,
                    stage_root,
                )

    asyncio.run(run())


def test_cancelled_purge_drains_worker_before_lock_release(tmp_path, monkeypatch):
    repo_id = "org/model"
    commit = "5" * 40
    expected = b"expected"
    manifest = _single_file_manifest(commit, "main", "config.json", expected)
    repo_root = tmp_path / "hub" / "models--org--model"
    (repo_root / "blobs").mkdir(parents=True)
    snapshot = repo_root / "snapshots" / commit
    snapshot.mkdir(parents=True)
    (snapshot / "config.json").write_bytes(b"invalid!")
    chutefs_module._write_ref_atomic(repo_root, "main", commit)
    entered = threading.Event()
    release = threading.Event()
    original_purge = hf_module.purge_model_revision

    def blocked_purge(*args, **kwargs):
        entered.set()
        if not release.wait(5):
            raise TimeoutError("purge test did not release worker")
        return original_purge(*args, **kwargs)

    monkeypatch.setattr(hf_module, "purge_model_revision", blocked_purge)

    async def run():
        cache_lock = await cache_fs_module.acquire_revision_lock_async(
            repo_root,
            commit,
            "main",
        )
        task = asyncio.create_task(
            hf_module._purge_failed_revision(
                repo_id,
                commit,
                "main",
                cache_dir=str(tmp_path),
                manifest=manifest,
                _cache_lock=cache_lock,
            )
        )
        try:
            await _wait_for_thread_event(entered)
            task.cancel()
            await asyncio.sleep(0)
            assert not task.done()
            assert snapshot.is_dir()
            cache_lock.assert_owner()

            release.set()
            with pytest.raises(asyncio.CancelledError):
                await task

            cache_lock.assert_owner()
            assert not snapshot.exists()
            assert not (repo_root / "refs" / "main").exists()
        finally:
            release.set()
            if not task.done():
                try:
                    await task
                except BaseException:
                    pass
            await cache_fs_module.release_revision_lock_async(cache_lock)

    asyncio.run(run())


def test_cancelled_snapshot_download_drains_before_lock_release(
    tmp_path,
    monkeypatch,
):
    import huggingface_hub

    repo_id = "org/model"
    commit = "6" * 40
    manifest = _single_file_manifest(commit, "main", "config.json", b"expected")
    repo_root = tmp_path / "hub" / "models--org--model"
    entered = threading.Event()
    release = threading.Event()
    finished = threading.Event()

    async def fetch_manifest(*_args, **_kwargs):
        return manifest

    async def no_peer(*_args, **_kwargs):
        return False

    def blocked_snapshot_download(**_kwargs):
        entered.set()
        if not release.wait(5):
            raise TimeoutError("snapshot test did not release worker")
        finished.set()
        return str(tmp_path / "downloaded")

    monkeypatch.setattr(hf_module, "fetch_repo_manifest", fetch_manifest)
    monkeypatch.setattr(chutefs_module, "fetch_model", no_peer)
    monkeypatch.setattr(
        huggingface_hub,
        "snapshot_download",
        blocked_snapshot_download,
    )

    async def run():
        task = asyncio.create_task(
            hf_module.verified_model_download(
                repo_id,
                "main",
                cache_dir=str(tmp_path),
                attempts=1,
                retry_delay=0,
            )
        )
        await _wait_for_thread_event(entered)
        task.cancel()
        await asyncio.sleep(0)
        assert not task.done()

        contender_attempted = threading.Event()
        original_acquire = cache_fs_module.acquire_revision_lock

        def marked_contender(*args, **kwargs):
            contender_attempted.set()
            return original_acquire(*args, **kwargs)

        monkeypatch.setattr(
            cache_fs_module,
            "acquire_revision_lock",
            marked_contender,
        )
        contender = asyncio.create_task(
            cache_fs_module.acquire_revision_lock_async(
                repo_root,
                commit,
                "main",
            )
        )
        await _wait_for_thread_event(contender_attempted)
        await asyncio.sleep(0)
        assert not contender.done()

        release.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert finished.is_set()

        contender_lock = await asyncio.wait_for(contender, timeout=2)
        contender_lock.assert_owner()
        contender_lock.release()

    try:
        asyncio.run(run())
    finally:
        release.set()
