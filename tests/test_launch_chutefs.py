import asyncio
import inspect
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from aiohttp import web

from chutes.chute.template.storage import build_default_storage_chute
from chutes.util import chutefs as chutefs_module
from chutes.util.chutefs import ChuteFSError, ChuteFSClient, ChuteFSVolume
from chutes.util.launch_context import (
    LaunchContextError,
    _clear_launch_context_for_tests,
    _get_launch_session_state,
    get_launch_context,
    install_launch_context,
)


FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def shared_model_object_fixtures(monkeypatch):
    # These launch fixtures use the shared default volume; mode rejection has
    # dedicated wire tests in test_private_storage_client.
    async def volume(_self, volume_id):
        return {"volume_id": volume_id, "mode": "shared_model"}
    monkeypatch.setattr(ChuteFSClient, "get_volume", volume)


def test_exact_api_launch_storage_exchange_fixture_is_accepted():
    raw = (FIXTURES / "launch_storage_exchange_v1.json").read_bytes()
    payload = json.loads(raw)
    assert raw == (
        json.dumps(payload, ensure_ascii=True, separators=(",", ":")) + "\n"
    ).encode("ascii")
    assert list(payload) == ["launch_context", "storage_session"]
    assert list(payload["storage_session"]) == [
        "schema",
        "version",
        "access_token",
        "access_expires_at",
        "refresh_token",
        "refresh_expires_at",
        "reexchange_token",
        "allowed_operations",
        "generation",
    ]
    assert payload["storage_session"]["allowed_operations"] == [
        "put",
        "get",
        "list",
        "delete",
    ]
    context = install_launch_context(payload)
    assert context.default_volume_id == "volume-1"
    assert context.management_mode == "miner"


def _verified_response():
    return {
        "chute_id": "chute-1",
        "instance_id": "instance-1",
        "verified_at": "2026-07-25T00:00:00+00:00",
        "launch_context": {
            "schema": "chutes.launch-context",
            "version": 1,
            "user_id": "user-1",
            "chute_id": "chute-1",
            "config_id": "config-1",
            "instance_id": "instance-1",
            "job_id": None,
            "compute_type": "gpu",
            "management_mode": "miner",
            "server_id": "server-1",
            "default_volume_id": "volume-1",
            "storage_session_exchange_allowed": True,
            "verified_at": "2026-07-25T00:00:00+00:00",
        },
        "storage_session": {
            "schema": "chutes.chutefs-launch-session",
            "version": 1,
            "access_token": "access-super-secret",
            "access_expires_at": "2099-07-25T00:15:00+00:00",
            "refresh_token": "refresh-super-secret",
            "refresh_expires_at": "2099-07-26T00:00:00+00:00",
            "reexchange_token": "reexchange-super-secret",
            "allowed_operations": ["put", "get", "list", "delete"],
            "generation": 1,
        },
    }


def _rotated_response(now: datetime, generation: int = 2):
    payload = _verified_response()
    payload["storage_session"].update(
        {
            "access_token": f"access-{generation}",
            "access_expires_at": (now + timedelta(minutes=15)).isoformat(),
            "refresh_token": f"refresh-{generation}",
            "refresh_expires_at": (now + timedelta(hours=24)).isoformat(),
            "reexchange_token": f"reexchange-{generation}",
            "generation": generation,
        }
    )
    return {
        "launch_context": payload["launch_context"],
        "storage_session": payload["storage_session"],
    }


@pytest.fixture(autouse=True)
def clear_launch_context():
    _clear_launch_context_for_tests()
    yield
    _clear_launch_context_for_tests()


def test_context_is_immutable_authoritative_and_redaction_safe():
    context = install_launch_context(_verified_response())
    assert context == get_launch_context()
    with pytest.raises((AttributeError, TypeError)):
        context.user_id = "attacker"
    state_repr = repr(_get_launch_session_state())
    assert "access-super-secret" not in state_repr
    assert "refresh-super-secret" not in state_repr
    assert "reexchange-super-secret" not in state_repr
    assert "<redacted>" in state_repr

    forged = _verified_response()
    forged["launch_context"]["default_volume_id"] = None
    with pytest.raises(LaunchContextError):
        install_launch_context(forged)


@pytest.mark.parametrize(
    "value", [None, 123, [], {}, "not-a-timestamp", "2026-07-25T00:15:00"]
)
def test_session_timestamps_always_raise_launch_context_error(value):
    response = _verified_response()
    response["storage_session"]["access_expires_at"] = value
    with pytest.raises(LaunchContextError):
        install_launch_context(response)


def test_launch_auth_is_explicit_and_ignores_user_and_launch_bearers(monkeypatch):
    install_launch_context(_verified_response())
    monkeypatch.setenv("CHUTES_API_URL", "https://validator.example")
    monkeypatch.setenv("CHUTES_API_KEY", "durable-user-key-must-not-be-used")
    monkeypatch.setenv("CHUTES_LAUNCH_JWT", "reusable-launch-jwt-must-not-be-used")
    client = ChuteFSClient.from_launch()
    assert client._auth_mode == "launch"
    assert client._api_key is None
    assert client._launch_state.access_token == "access-super-secret"
    assert "durable-user-key-must-not-be-used" not in repr(client)
    assert "reusable-launch-jwt-must-not-be-used" not in repr(client)


def test_verified_cpu_launch_cannot_downgrade_validator_to_plaintext(monkeypatch):
    response = _verified_response()
    response["launch_context"]["compute_type"] = "cpu"
    response["launch_context"]["management_mode"] = "platform"
    install_launch_context(response)
    monkeypatch.setenv("CHUTES_API_URL", "http://validator.example")
    monkeypatch.delenv("CHUTES_TEE_TLS_CERT", raising=False)
    monkeypatch.delenv("CHUTES_TEE_TLS_KEY", raising=False)
    monkeypatch.delenv("CHUTES_API_CA_B64", raising=False)

    with pytest.raises(ChuteFSError, match="requires an HTTPS URL"):
        ChuteFSClient.from_launch()


def test_platform_gpu_validator_calls_present_attested_mtls(monkeypatch):
    from chutes.entrypoint import _shared

    sentinel = object()
    monkeypatch.setenv("CHUTES_TEE_TLS_CERT", "cert")
    monkeypatch.setenv("CHUTES_TEE_TLS_KEY", "key")
    monkeypatch.setenv("CHUTES_API_CA_B64", "measured-ca")
    monkeypatch.setenv("CHUTES_NVIDIA_DEVICES", "GPU-1")
    monkeypatch.setattr(_shared, "cpu_tee_client_ssl_context", lambda: sentinel)
    assert chutefs_module._in_chute_validator_ctx() is sentinel


@pytest.mark.asyncio
async def test_bound_handle_uses_only_default_routes_and_omits_volume_id(monkeypatch):
    install_launch_context(_verified_response())
    monkeypatch.setenv("CHUTES_API_URL", "https://validator.example")
    client = ChuteFSClient.from_launch()
    client._validator = AsyncMock(
        side_effect=[
            {
                "volume": {"volume_id": "volume-1"},
                "launch_context": _verified_response()["launch_context"],
            },
            {
                "object_id": "object-1",
                "generation": "generation-token-1",
                "salt": "salt-1",
                "expected_predecessor_id": None,
                "replicas": [{"server_id": "storage-1"}],
            },
            {"grant": "one-op-grant"},
            {
                "object_id": "object-1",
                "generation": "generation-token-1",
                "size_bytes": 3,
                "lifecycle_state": "committed",
                "replicas_confirmed": 1,
                "replication_factor": 3,
                "under_replicated": True,
            },
        ]
    )
    client._push_to_primary = AsyncMock(
        # The commit names the primary's 64-hex ciphertext hash (shape-checked).
        return_value={"object_id": "object-1", "salt": "salt-1", "sha256": "a" * 64}
    )
    volume = await client.default_volume()
    result = await volume.put("key", b"abc")
    assert result["object_id"] == "object-1"
    calls = client._validator.await_args_list
    assert [call.args[1] for call in calls] == [
        "/storage/default-volume",
        "/storage/default-volume/objects/placement",
        "/storage/default-volume/grant",
        "/storage/default-volume/objects/commit",
    ]
    assert all("volume-1" not in call.args[1] for call in calls)
    assert calls[1].kwargs["json"] == {
        "request_id": calls[1].kwargs["json"]["request_id"],
        "key": "key",
        "size_bytes": 3,
    }
    assert calls[2].kwargs["json"] == {
        "op": "put",
        "object_id": "object-1",
        "generation": "generation-token-1",
    }


@pytest.mark.asyncio
async def test_concurrent_401s_rotate_once_and_all_retry_without_token_leakage(
    monkeypatch,
):
    install_launch_context(_verified_response())
    refreshes = 0
    successful_retries = 0
    observed_authorizations = []

    async def default_volume(request):
        nonlocal successful_retries
        authorization = request.headers.get("Authorization")
        observed_authorizations.append(authorization)
        if authorization == "Bearer access-super-secret":
            return web.json_response({"detail": "expired"}, status=401)
        assert authorization == "Bearer access-rotated"
        successful_retries += 1
        return web.json_response({"ok": True})

    async def refresh(request):
        nonlocal refreshes
        refreshes += 1
        assert request.headers.get("Authorization") == "Bearer refresh-super-secret"
        payload = _verified_response()
        payload["storage_session"].update(
            {
                "access_token": "access-rotated",
                "refresh_token": "refresh-rotated",
                "reexchange_token": "reexchange-rotated",
                "generation": 2,
            }
        )
        return web.json_response(
            {
                "launch_context": payload["launch_context"],
                "storage_session": payload["storage_session"],
            }
        )

    app = web.Application()
    app.router.add_get("/storage/default-volume", default_volume)
    app.router.add_post("/storage/default-volume/session/refresh", refresh)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    monkeypatch.setattr(chutefs_module, "_in_chute_validator_connector", lambda: None)
    monkeypatch.setenv("CHUTES_API_URL", f"http://127.0.0.1:{port}")
    try:
        client = ChuteFSClient.from_launch()
        results = await asyncio.gather(
            *[client._validator("GET", "/storage/default-volume") for _ in range(12)]
        )
    finally:
        await runner.cleanup()

    assert results == [{"ok": True}] * 12
    assert refreshes == 1
    assert successful_retries == 12
    assert _get_launch_session_state().generation == 2
    assert all(
        value in {"Bearer access-super-secret", "Bearer access-rotated"}
        for value in observed_authorizations
    )


def test_reexchange_credential_is_required_and_redacted():
    response = _verified_response()
    response["storage_session"].pop("reexchange_token")
    with pytest.raises(LaunchContextError, match="unexpected shape"):
        install_launch_context(response)


@pytest.mark.asyncio
async def test_proactive_refresh_is_one_flight_before_access_expiry(monkeypatch):
    now = datetime(2035, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    initial = _verified_response()
    initial["storage_session"]["access_expires_at"] = (
        now + timedelta(seconds=30)
    ).isoformat()
    initial["storage_session"]["refresh_expires_at"] = (
        now + timedelta(hours=1)
    ).isoformat()
    install_launch_context(initial)
    refreshes = 0
    observed = []

    async def refresh(request):
        nonlocal refreshes
        refreshes += 1
        observed.append(("refresh", request.headers.get("Authorization")))
        await asyncio.sleep(0.01)
        return web.json_response(_rotated_response(now))

    async def default_volume(request):
        observed.append(("default", request.headers.get("Authorization")))
        return web.json_response({"ok": True})

    app = web.Application()
    app.router.add_post("/storage/default-volume/session/refresh", refresh)
    app.router.add_get("/storage/default-volume", default_volume)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    monkeypatch.setattr(chutefs_module, "_in_chute_validator_connector", lambda: None)
    monkeypatch.setattr(
        ChuteFSClient, "_utc_now", staticmethod(lambda: now)
    )
    monkeypatch.setenv("CHUTES_API_URL", f"http://127.0.0.1:{port}")
    try:
        client = ChuteFSClient.from_launch()
        results = await asyncio.gather(
            *[client._validator("GET", "/storage/default-volume") for _ in range(16)]
        )
    finally:
        await runner.cleanup()

    assert results == [{"ok": True}] * 16
    assert refreshes == 1
    assert observed.count(("refresh", "Bearer refresh-super-secret")) == 1
    assert all(
        authorization == "Bearer access-2"
        for kind, authorization in observed
        if kind == "default"
    )
    assert _get_launch_session_state().generation == 2


@pytest.mark.asyncio
async def test_clock_window_is_bounded_and_refresh_5xx_fails_closed(monkeypatch):
    now = datetime(2035, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    initial = _verified_response()
    initial["storage_session"]["access_expires_at"] = (
        now + timedelta(seconds=61)
    ).isoformat()
    initial["storage_session"]["refresh_expires_at"] = (
        now + timedelta(hours=1)
    ).isoformat()
    install_launch_context(initial)
    monkeypatch.setenv("CHUTES_API_URL", "https://validator.example")
    monkeypatch.setattr(
        ChuteFSClient, "_utc_now", staticmethod(lambda: now)
    )
    client = ChuteFSClient.from_launch()
    client._request_session_rotation = AsyncMock()

    await client._ensure_launch_session_current()
    client._request_session_rotation.assert_not_awaited()

    _get_launch_session_state().access_expires_at = (
        now + timedelta(seconds=60)
    ).isoformat()
    client._request_session_rotation.return_value = (503, None)
    with pytest.raises(ChuteFSError, match="refresh failed with HTTP 503"):
        await client._ensure_launch_session_current()
    client._request_session_rotation.assert_awaited_once_with(
        "refresh", "refresh-super-secret"
    )


@pytest.mark.asyncio
async def test_long_idle_reexchanges_without_using_expired_refresh(monkeypatch):
    now = datetime(2035, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    initial = _verified_response()
    initial["storage_session"]["access_expires_at"] = (
        now - timedelta(hours=25)
    ).isoformat()
    initial["storage_session"]["refresh_expires_at"] = (
        now - timedelta(hours=1)
    ).isoformat()
    install_launch_context(initial)
    refreshes = 0
    exchanges = 0

    async def refresh(_request):
        nonlocal refreshes
        refreshes += 1
        return web.json_response({"detail": "expired"}, status=401)

    async def exchange(request):
        nonlocal exchanges
        exchanges += 1
        assert request.headers.get("Authorization") == (
            "Bearer reexchange-super-secret"
        )
        assert await request.json() == {"config_id": "config-1"}
        return web.json_response(_rotated_response(now))

    async def default_volume(request):
        assert request.headers.get("Authorization") == "Bearer access-2"
        return web.json_response({"ok": True})

    app = web.Application()
    app.router.add_post("/storage/default-volume/session/refresh", refresh)
    app.router.add_post("/storage/default-volume/session/exchange", exchange)
    app.router.add_get("/storage/default-volume", default_volume)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    monkeypatch.setattr(chutefs_module, "_in_chute_validator_connector", lambda: None)
    monkeypatch.setattr(
        ChuteFSClient, "_utc_now", staticmethod(lambda: now)
    )
    monkeypatch.setenv("CHUTES_API_URL", f"http://127.0.0.1:{port}")
    try:
        result = await ChuteFSClient.from_launch()._validator(
            "GET", "/storage/default-volume"
        )
    finally:
        await runner.cleanup()

    assert result == {"ok": True}
    assert refreshes == 0
    assert exchanges == 1


def test_rotation_accepts_only_exact_replay_or_fresh_direct_successor(monkeypatch):
    now = datetime(2035, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    install_launch_context(_verified_response())
    monkeypatch.setenv("CHUTES_API_URL", "https://validator.example")
    client = ChuteFSClient.from_launch()
    state = _get_launch_session_state()
    exact_replay = {
        "launch_context": _verified_response()["launch_context"],
        "storage_session": client._current_session_payload(state),
    }
    client._accept_rotated_session(exact_replay, now=now)
    assert state.generation == 1

    changed_replay = {
        "launch_context": exact_replay["launch_context"],
        "storage_session": dict(exact_replay["storage_session"]),
    }
    changed_replay["storage_session"]["access_token"] = "different"
    with pytest.raises(ChuteFSError, match="replay changed"):
        client._accept_rotated_session(changed_replay, now=now)

    reused_credential = _rotated_response(now)
    reused_credential["storage_session"]["reexchange_token"] = (
        state.reexchange_token
    )
    with pytest.raises(ChuteFSError, match="reused reexchange_token"):
        client._accept_rotated_session(reused_credential, now=now)
    assert state.generation == 1


@pytest.mark.asyncio
async def test_put_reacquires_retired_grant_and_preserves_logical_request_id(
    monkeypatch,
):
    now = datetime(2035, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    install_launch_context(_verified_response())
    monkeypatch.setenv("CHUTES_API_URL", "https://validator.example")
    client = ChuteFSClient.from_launch()
    logical_request_id = "38dd8297-bf67-4f93-bfeb-ccd33a4022bb"
    validator_calls = []
    grants = []
    pushes = []
    rotation_started = asyncio.Event()

    async def validator(method, path, **kwargs):
        validator_calls.append((method, path, kwargs))
        if path.endswith("/objects/placement"):
            return {
                "object_id": "object-1",
                "generation": "generation-token-1",
                "expected_predecessor_id": None,
                "salt": "salt-1",
                "replicas": [{"server_id": "storage-1"}],
            }
        if path.endswith("/objects/commit"):
            return {
                "object_id": "object-1",
                "generation": "generation-token-1",
                "size_bytes": 3,
                "lifecycle_state": "committed",
                "replicas_confirmed": 1,
                "replication_factor": 1,
                "under_replicated": False,
            }
        raise AssertionError(path)

    async def grant(
        _volume_id,
        _ops,
        *,
        object_id=None,
        object_generation=None,
    ):
        assert object_id == "object-1"
        assert object_generation == "generation-token-1"
        token = f"grant-{_get_launch_session_state().generation}"
        grants.append(token)
        return token

    async def push(
        _volume_id,
        _object_id,
        object_generation,
        _key,
        _body_factory,
        grant_token,
        _primary,
    ):
        assert object_generation == "generation-token-1"
        pushes.append(grant_token)
        if len(pushes) == 1:
            async def rotate_after_peer_observes_successor():
                state = _get_launch_session_state()
                async with state.refresh_lock:
                    rotation_started.set()
                    await asyncio.sleep(0.01)
                    state.replace_tokens(
                        _rotated_response(now)["storage_session"]
                    )

            asyncio.create_task(rotate_after_peer_observes_successor())
            await rotation_started.wait()
            raise chutefs_module._PeerGrantRejected("retired generation")
        return {"object_id": "object-1", "salt": "salt-1", "sha256": "a" * 64}

    client._validator = validator
    client._grant = grant
    client._push_to_primary = push
    result = await client.put(
        "volume-1", "key", b"abc", request_id=logical_request_id
    )

    placements = [
        call
        for call in validator_calls
        if call[1].endswith("/objects/placement")
    ]
    assert len(placements) == 1
    assert placements[0][2]["json"]["request_id"] == logical_request_id
    assert result["request_id"] == logical_request_id
    assert grants == ["grant-1", "grant-2"]
    assert pushes == ["grant-1", "grant-2"]


@pytest.mark.asyncio
async def test_bound_inline_and_stream_methods_delegate_without_public_volume_argument():
    client = AsyncMock(spec=ChuteFSClient)
    volume = ChuteFSVolume(client, "volume-1")
    await volume.put("inline", b"bytes")
    await volume.put_file("stream", "/tmp/source", chunk_size=4096)
    await volume.get("inline")
    await volume.get_to_file("stream", "/tmp/dest")
    await volume.file("alias", "/tmp/alias")
    await volume.list(prefix="prefix/")
    await volume.delete("old")
    client.put.assert_awaited_once_with("volume-1", "inline", b"bytes")
    client.put_file.assert_awaited_once_with(
        "volume-1", "stream", "/tmp/source", chunk_size=4096
    )
    client.get.assert_awaited_once_with("volume-1", "inline")
    assert client.get_to_file.await_args_list[0].args == (
        "volume-1",
        "stream",
        "/tmp/dest",
    )
    assert client.get_to_file.await_args_list[1].args == (
        "volume-1",
        "alias",
        "/tmp/alias",
    )
    client.list.assert_awaited_once_with("volume-1", prefix="prefix/")
    client.delete.assert_awaited_once_with("volume-1", "old")


def test_explicit_client_signatures_and_template_behavior_remain_separate():
    assert list(inspect.signature(ChuteFSClient.put).parameters)[:4] == [
        "self",
        "volume_id",
        "key",
        "data",
    ]
    assert list(inspect.signature(ChuteFSClient.get).parameters)[:3] == [
        "self",
        "volume_id",
        "key",
    ]
    source = inspect.getsource(build_default_storage_chute)
    assert "ChuteFSClient.from_launch()" in source
    assert "CHUTES_API_KEY" not in source
