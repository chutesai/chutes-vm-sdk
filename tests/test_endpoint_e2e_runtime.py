"""E2E v2 on the runtime's side (``chutes.entrypoint.endpoint_e2e`` and its wiring in run.py):
binding, replay and time-window refusals before the application, a bounded replay cache, a job's
runtime taking v2 only and sealing everything, other runtimes serving v1, and the validator's relay
passing the v2 forms unchanged.
"""

import ast
import asyncio
import base64
import gzip
import json
import os
import re
from pathlib import Path

import httpx
import pytest

pytest.importorskip("pqcrypto.kem.ml_kem_768")

from fastapi import FastAPI, Request  # noqa: E402
from fastapi.responses import JSONResponse, StreamingResponse  # noqa: E402

import chutes.entrypoint.run as run  # noqa: E402
from chutes.endpoint import crypto  # noqa: E402
from chutes.endpoint import trust as endpoint_trust  # noqa: E402
from chutes.entrypoint import cpu_e2e, endpoint_e2e  # noqa: E402
from chutes.entrypoint.cpu_e2e import CpuE2EHandle  # noqa: E402
from chutes.endpoint import EndpointClient, EndpointHTTPError  # noqa: E402
from endpoint_support import (  # noqa: E402
    ENDPOINT_ID,
    KEY,
    FakeResponse,
    FakeValidator,
    Instance,
    endpoint_document,
    endpoint_trust_object,
    endpoint_view,
    gcp_deployment,
)
from runtime_statement_support import attest_fixture, pass_hardware  # noqa: E402, F401

ENDPOINT = "11111111-1111-4111-8111-111111111111"
INSTANCE = "22222222-2222-4222-8222-222222222222"
OTHER_ENDPOINT = "33333333-3333-4333-8333-333333333333"
OWN = endpoint_e2e.Identity(required=True, endpoint_id=ENDPOINT, instance_id=INSTANCE)
ROUTES = {
    ("/v1/compress", "POST", False): "/endpoint_0",
    ("/v1/stream", "POST", True): "/endpoint_1",
    ("/v1/fail", "POST", False): "/endpoint_2",
}
NOW_MS = 1_800_000_000_000
USAGE = {"prompt_tokens": 7, "completion_tokens": 11, "marker": "usage-secret-417"}
# Headers the application sets on its own responses: v2 never carries them beside the answer.
APP_HEADERS = {"set-cookie": "session=app-secret-918", "x-app-secret": "app-secret-918"}


def _instance():
    handle = CpuE2EHandle()
    return handle, handle.e2e_init()


def _seal(pubkey, body, *, path="/v1/compress", stream=False, now=NOW_MS / 1000, **changes):
    binding = {"endpoint_id": ENDPOINT, "instance_id": INSTANCE, "path": path, "stream": stream}
    binding.update(changes)
    return crypto.encrypt_request(pubkey, body, now=now, **binding)


def _seal_envelope(pubkey, envelope):
    """A v2 blob around any envelope (the malformed cases): the client never builds these."""
    server_pk = base64.b64decode(pubkey)
    mlkem_ct, shared = cpu_e2e.mlkem_encapsulate(server_pk)
    key = cpu_e2e._derive_key(shared, mlkem_ct, cpu_e2e.INFO_REQ_V2)
    if isinstance(envelope, bytes):
        plain = envelope
    else:
        plain = gzip.compress(json.dumps(envelope).encode())
    ciphertext, tag = cpu_e2e._chacha_seal(key, b"\x01" * 12, plain, cpu_e2e.AAD_REQUEST_V2)
    return mlkem_ct + b"\x01" * 12 + ciphertext + tag


def _response_pk():
    from pqcrypto.kem.ml_kem_768 import generate_keypair

    return generate_keypair()[0]


def _envelope(**changes):
    value = {
        "v": 2,
        "endpoint_id": ENDPOINT,
        "instance_id": INSTANCE,
        "path": "/v1/compress",
        "stream": False,
        "nonce": "n" * 43,
        "ts": NOW_MS,
        "e2e_response_pk": base64.b64encode(_response_pk()).decode(),
        "body": {"a": 1},
    }
    value.update(changes)
    return value


def _open(
    handle, blob, *, presented="/v1/compress", method="POST", cache=None, now=NOW_MS, own=OWN
):
    ctx = handle.e2e_new_ctx()
    opened = endpoint_e2e.open_request(
        handle,
        ctx,
        blob,
        presented_path=presented,
        method=method,
        routes=ROUTES,
        cache=cache if cache is not None else endpoint_e2e.ReplayCache(),
        now_ms=now,
        own=own,
    )
    return opened, ctx


def _v1_blob(pubkey, body, response_pk=None):
    """A v1 request as the Chutes e2ee proxy and its clients build it."""
    response_pk = response_pk or _response_pk()
    mlkem_ct, shared = cpu_e2e.mlkem_encapsulate(base64.b64decode(pubkey))
    key = cpu_e2e._derive_key(shared, mlkem_ct, cpu_e2e.INFO_REQ)
    payload = {**body, "e2e_response_pk": base64.b64encode(response_pk).decode()}
    nonce = os.urandom(12)
    ciphertext, tag = cpu_e2e._chacha_seal(key, nonce, gzip.compress(json.dumps(payload).encode()))
    return mlkem_ct + nonce + ciphertext + tag


def _v1_open_answer(sk, blob):
    ct_end = cpu_e2e.MLKEM_CT_SIZE
    nonce_end = ct_end + cpu_e2e.NONCE_SIZE
    shared = cpu_e2e.mlkem_decapsulate(sk, blob[:ct_end])
    key = cpu_e2e._derive_key(shared, blob[:ct_end], cpu_e2e.INFO_RESP)
    return gzip.decompress(
        cpu_e2e._chacha_open(key, blob[ct_end:nonce_end], blob[nonce_end:-16], blob[-16:])
    )


# --- open_request: the bindings ---------------------------------------------------------------------


def test_a_bound_request_is_admitted_on_the_route_it_binds():
    handle, pubkey = _instance()
    blob, secret = _seal(pubkey, {"text": "hi"})
    opened, ctx = _open(handle, blob)
    assert (opened.body, opened.path, opened.stream, opened.internal_path) == (
        {"text": "hi"},
        "/v1/compress",
        False,
        "/endpoint_0",
    )
    sealed = handle.e2e_encrypt_response_v2(ctx, gzip.compress(cpu_e2e.encode_answer(200, b"{}")))
    assert secret.open_answer(sealed) == (200, b"{}")
    blob, _ = _seal(pubkey, {"stream": True}, path="/v1/stream", stream=True)
    opened, _ = _open(handle, blob, presented="/v1/stream")
    assert opened.internal_path == "/endpoint_1" and opened.stream is True


NO_IDENTITY = endpoint_e2e.Identity(required=True)


@pytest.mark.parametrize(
    "seal, presented, method, own, status, code",
    [
        pytest.param(
            {"endpoint_id": OTHER_ENDPOINT}, "/v1/compress", "POST", OWN, 403,
            "e2e_v2_wrong_endpoint", id="wrong-endpoint",
        ),
        pytest.param(
            {"instance_id": "another-instance"}, "/v1/compress", "POST", OWN, 403,
            "e2e_v2_wrong_instance", id="wrong-instance",
        ),
        # The relay delivers the request to another declared route of the same endpoint.
        pytest.param({}, "/v1/stream", "POST", OWN, 403, "e2e_v2_wrong_path", id="other-route"),
        pytest.param({}, "/v1/fail", "POST", OWN, 403, "e2e_v2_wrong_path", id="other-route-2"),
        pytest.param({}, None, "POST", OWN, 403, "e2e_v2_wrong_path", id="no-presented-path"),
        # Bound to a route this runtime does not serve (or serves only the other way).
        pytest.param(
            {"path": "/v1/other"}, "/v1/other", "POST", OWN, 404, "e2e_v2_route_not_served",
            id="undeclared-route",
        ),
        pytest.param(
            {"stream": True}, "/v1/compress", "POST", OWN, 404, "e2e_v2_route_not_served",
            id="stream-flag",
        ),
        pytest.param({}, "/v1/compress", "PUT", OWN, 405, "e2e_v2_method", id="method"),
        pytest.param(
            {}, "/v1/compress", "POST", NO_IDENTITY, 503, "e2e_v2_identity_unknown",
            id="no-identity",
        ),
    ],
)  # fmt: skip
def test_a_request_bound_elsewhere_is_refused(seal, presented, method, own, status, code):
    handle, pubkey = _instance()
    blob, _ = _seal(pubkey, {"text": "x"}, **seal)
    with pytest.raises(endpoint_e2e.Refusal) as raised:
        _open(handle, blob, presented=presented, method=method, own=own)
    assert (raised.value.status, raised.value.code) == (status, code)


def test_the_body_s_stream_must_agree_with_the_binding():
    handle, pubkey = _instance()
    blob, _ = _seal(pubkey, {"stream": True})
    with pytest.raises(endpoint_e2e.Refusal, match="e2e_v2_stream_mismatch"):
        _open(handle, blob)
    blob, _ = _seal(pubkey, {}, path="/v1/stream", stream=True)
    with pytest.raises(endpoint_e2e.Refusal, match="e2e_v2_stream_mismatch"):
        _open(handle, blob, presented="/v1/stream")


def test_a_replayed_request_is_refused_and_a_refused_one_keeps_its_nonce():
    handle, pubkey = _instance()
    cache = endpoint_e2e.ReplayCache()
    blob, _ = _seal(pubkey, {"a": 1})
    # Misdirected first: refused before the replay check, so the nonce is not spent.
    with pytest.raises(endpoint_e2e.Refusal, match="e2e_v2_wrong_path"):
        _open(handle, blob, presented="/v1/fail", cache=cache)
    _open(handle, blob, cache=cache)
    with pytest.raises(endpoint_e2e.Refusal) as raised:
        _open(handle, blob, cache=cache)
    assert (raised.value.status, raised.value.code) == (409, "e2e_v2_replayed")
    # The same envelope sealed again (another blob, the same nonce) is the same replay.
    envelope = _envelope()
    _open(handle, _seal_envelope(pubkey, envelope), cache=cache)
    with pytest.raises(endpoint_e2e.Refusal, match="e2e_v2_replayed"):
        _open(handle, _seal_envelope(pubkey, envelope), cache=cache)


@pytest.mark.parametrize(
    "offset_ms, code",
    [
        (-120_001, "e2e_v2_stale"),
        (-119_000, None),
        (59_000, None),
        (60_001, "e2e_v2_from_the_future"),
        (-300_000, "e2e_v2_stale"),
        (299_000, "e2e_v2_from_the_future"),
    ],
)
def test_the_caller_s_time_must_be_within_the_window(offset_ms, code):
    handle, pubkey = _instance()
    blob, _ = _seal(pubkey, {"a": 1}, now=(NOW_MS + offset_ms) / 1000)
    if code is None:
        _open(handle, blob)
        return
    with pytest.raises(endpoint_e2e.Refusal) as raised:
        _open(handle, blob)
    assert (raised.value.status, raised.value.code) == (400, code)


def test_a_v1_blob_never_opens_in_a_job_s_runtime():
    handle, pubkey = _instance()
    with pytest.raises(endpoint_e2e.Refusal) as raised:
        _open(handle, _v1_blob(pubkey, {"a": 1}))
    assert (raised.value.status, raised.value.code) == (400, "e2e_v2_undecryptable")


@pytest.mark.parametrize(
    "envelope",
    [
        pytest.param(_envelope(extra=1), id="extra-field"),
        pytest.param({k: v for k, v in _envelope().items() if k != "nonce"}, id="no-nonce"),
        pytest.param(_envelope(v=1), id="v1"),
        pytest.param(_envelope(v=True), id="v-bool"),
        pytest.param(_envelope(ts=float(NOW_MS)), id="ts-float"),
        pytest.param(_envelope(ts=str(NOW_MS)), id="ts-text"),
        pytest.param(_envelope(nonce="short"), id="nonce-short"),
        pytest.param(_envelope(nonce="n" * 42), id="nonce-42"),
        pytest.param(_envelope(nonce="n" * 44), id="nonce-44"),
        pytest.param(_envelope(nonce="n" * 42 + "!"), id="nonce-alphabet"),
        pytest.param(_envelope(stream=1), id="stream-int"),
        pytest.param(_envelope(path="v1/compress"), id="path-relative"),
        pytest.param(
            _envelope(e2e_response_pk=base64.b64encode(b"x" * 1183).decode()), id="pk-size"
        ),
        pytest.param(_envelope(body=["a"]), id="body-list"),
        pytest.param(gzip.compress(b"[1, 2]"), id="not-an-object"),
        pytest.param(gzip.compress(b"{not json"), id="not-json"),
        pytest.param(b"not gzip at all", id="not-gzip"),
        pytest.param(gzip.compress(b"{}")[:-4], id="truncated-gzip"),
    ],
)
def test_a_malformed_envelope_is_refused(envelope):
    handle, pubkey = _instance()
    with pytest.raises(endpoint_e2e.Refusal) as raised:
        _open(handle, _seal_envelope(pubkey, envelope))
    assert (raised.value.status, raised.value.code) == (400, "e2e_v2_malformed")


def test_the_well_formed_envelope_of_the_malformed_cases_is_admitted():
    handle, pubkey = _instance()
    opened, _ = _open(handle, _seal_envelope(pubkey, _envelope()))
    assert opened.body == {"a": 1}


# --- the replay cache ---------------------------------------------------------------------------


def test_a_full_cache_of_live_entries_refuses_busy_and_evicts_nothing():
    """A live entry is never evicted to admit another request; the new one is
    refused busy, with the time the oldest leaves the window, and every kept one stays a
    replay."""
    cache = endpoint_e2e.ReplayCache(max_entries=4)
    for n in range(1, 5):
        cache.admit(f"nonce-{n}", NOW_MS + n, NOW_MS + 10)
    with pytest.raises(endpoint_e2e.Refusal) as raised:
        cache.admit("fresh", NOW_MS + 5, NOW_MS + 10)
    busy = raised.value
    assert (busy.status, busy.code) == (503, "e2e_v2_busy")
    # nonce-1 leaves the window 120 s after its time.
    assert busy.retry_after == 120 and len(cache) == 4 and cache.floor == -1
    for n in range(1, 5):
        with pytest.raises(endpoint_e2e.Refusal, match="e2e_v2_replayed"):
            cache.admit(f"nonce-{n}", NOW_MS + n, NOW_MS + 10)
    # Once nonce-1 left the window, one request is admitted again; nonce-1 stays refused.
    later = NOW_MS + 1 + 120_000 + 1
    cache.admit("fresh", later, later)
    assert len(cache) == 4 and cache.floor == NOW_MS + 1
    with pytest.raises(endpoint_e2e.Refusal, match="e2e_v2_stale"):
        cache.admit("nonce-1", NOW_MS + 1, later)


def test_a_future_dated_flood_makes_the_runtime_busy_only_while_it_lasts():
    """A flood that fills the cache with requests dated a minute ahead. Honest requests
    (dated now) are refused busy, not stale, and only until the flood's entries leave the window;
    the floor never passes the present."""
    cache = endpoint_e2e.ReplayCache(max_entries=100)
    flood_ts = NOW_MS + 59_000
    for n in range(100):
        cache.admit(f"flood-{n}", flood_ts, NOW_MS)
    for t in (NOW_MS, NOW_MS + 60_000, NOW_MS + 178_000):
        with pytest.raises(endpoint_e2e.Refusal) as raised:
            cache.admit(f"honest-{t}", t, t)
        assert raised.value.code == "e2e_v2_busy"
        assert 1 <= raised.value.retry_after <= 180
        assert cache.floor < t
    after = flood_ts + 120_000 + 1
    cache.admit("honest-after", after, after)
    assert len(cache) == 1 and cache.floor == flood_ts < after


def test_the_replay_cache_forgets_only_what_left_the_window():
    cache = endpoint_e2e.ReplayCache(max_entries=100, max_age_ms=1000, max_future_ms=1000)
    cache.admit("a", NOW_MS, NOW_MS)
    cache.admit("b", NOW_MS + 500, NOW_MS)
    assert len(cache) == 2
    later = NOW_MS + 1200
    cache.admit("c", later, later)
    # "a" left the window (and the floor rose to it, in the past); "b" is still kept.
    assert len(cache) == 2 and cache.floor == NOW_MS < later
    with pytest.raises(endpoint_e2e.Refusal, match="e2e_v2_replayed"):
        cache.admit("b", NOW_MS + 500, later)
    # A clock stepped back after "a" was forgotten still refuses it.
    with pytest.raises(endpoint_e2e.Refusal, match="e2e_v2_stale"):
        cache.admit("a", NOW_MS, NOW_MS)


@pytest.mark.parametrize(
    "skew_ms, code",
    [
        (-119_000, None),
        (59_000, None),
        (-121_000, "e2e_v2_stale"),
        (61_000, "e2e_v2_from_the_future"),
    ],
)
def test_clock_skew_under_heavy_load(skew_ms, code):
    """Honest load: a cache nearly full of honest requests still admits a
    caller whose clock is within the windows (no look-back shrinks under load), and refuses one
    outside them for what it is; at capacity it answers busy, never stale."""
    cache = endpoint_e2e.ReplayCache(max_entries=1000)
    for n in range(999):
        cache.admit(f"load-{n}", NOW_MS - 60_000 + n * 60, NOW_MS)
    if code is None:
        cache.admit("skewed", NOW_MS + skew_ms, NOW_MS)
        with pytest.raises(endpoint_e2e.Refusal, match="e2e_v2_busy"):
            cache.admit("one-more", NOW_MS, NOW_MS)
        return
    with pytest.raises(endpoint_e2e.Refusal) as raised:
        cache.admit("skewed", NOW_MS + skew_ms, NOW_MS)
    assert (raised.value.status, raised.value.code) == (400, code)


def test_the_default_window_bound_and_supported_rate():
    """The admitted rate per instance a full window supports is the
    entry count over the retention; it must exceed 10,000 calls a minute twice over even when
    every request is dated a full minute ahead."""
    assert endpoint_e2e.MAX_AGE_SECONDS == 120 and endpoint_e2e.MAX_FUTURE_SECONDS == 60
    assert endpoint_e2e.REPLAY_CACHE_MAX == 65536
    assert endpoint_e2e.REPLAY.max_entries == endpoint_e2e.REPLAY_CACHE_MAX
    worst = endpoint_e2e.REPLAY_CACHE_MAX / (
        endpoint_e2e.MAX_AGE_SECONDS + endpoint_e2e.MAX_FUTURE_SECONDS
    )
    honest = endpoint_e2e.REPLAY_CACHE_MAX / endpoint_e2e.MAX_AGE_SECONDS
    assert worst * 60 >= 2 * 10_000 and honest * 60 >= 3 * 10_000
    assert endpoint_e2e.NONCE.pattern == r"[A-Za-z0-9_-]{43}"


# --- where v2 is required --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "token, claim, required",
    [
        ({"chute_id": ENDPOINT, "job_id": "job-1"}, {"instance_id": INSTANCE}, True),
        ({"chute_id": ENDPOINT}, {"instance_id": INSTANCE, "job_id": "job-1"}, True),
        ({"chute_id": ENDPOINT}, {"instance_id": INSTANCE}, False),
        ({"chute_id": ENDPOINT, "job_id": None}, {"instance_id": INSTANCE, "job_id": ""}, False),
    ],
)
def test_a_job_s_launch_requires_v2_and_names_its_identity(monkeypatch, token, claim, required):
    monkeypatch.setattr(endpoint_e2e, "_identity", endpoint_e2e.Identity())
    assert endpoint_e2e.required() is False
    own = endpoint_e2e.configure(token, claim)
    assert endpoint_e2e.required() is required and own == endpoint_e2e.identity()
    assert (own.endpoint_id, own.instance_id) == (ENDPOINT, INSTANCE)


def test_run_chute_configures_the_identity_from_its_launch():
    """run_chute calls ``endpoint_e2e.configure(token_data, response)`` after the claim, and its
    TD-native TLS log line keeps its exact message."""
    source = Path(run.__file__).read_text(encoding="utf-8")
    calls = [
        node
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Call) and ast.unparse(node.func) == "endpoint_e2e.configure"
    ]
    assert [ast.unparse(call) for call in calls] == ["endpoint_e2e.configure(token_data, response)"]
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


def test_run_chute_installs_the_completion_record_inside_the_transport():
    """The v2 end is sealed only with ``E2EV2CompletionMiddleware``'s record, so run_chute must add
    it right before ``NativeTransportMiddleware`` (Starlette: the later one is the outer)."""
    source = Path(run.__file__).read_text(encoding="utf-8")
    added = [
        ast.unparse(node.args[0])
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Call)
        and ast.unparse(node.func) == "chute.add_middleware"
        and node.args
    ]
    assert added[-2:] == ["E2EV2CompletionMiddleware", "NativeTransportMiddleware"]


# --- the runtime middleware over ASGI ---------------------------------------------------------------


def _wire_path(path):
    """The path as the validator's relay sends it to a CPU-TEE instance (hex, padded with '?')."""
    return "/" + path.ljust(24, "?").encode().hex()


def _stream_pieces(body):
    return [
        b'data: {"choices": [{"text": "a"}]}\n\n',
        f"data: {json.dumps({'usage': USAGE, 'got': body.get('text')})}\n\n".encode(),
        b"data: [DONE]\n\n",
    ]


class _Runtime:
    pass


@pytest.fixture
def runtime(monkeypatch):
    """The runtime's main app with NativeTransportMiddleware over three E2E routes (the vllm
    template set, so v1's usage copy-out is on); the transport authentication is stubbed (its own
    tests cover it). ``job(True|False)`` sets the launch; ``calls`` records what the application
    received."""
    handle = CpuE2EHandle()
    pubkey = handle.e2e_init()
    monkeypatch.setattr(cpu_e2e, "_cpu_e2e_handle", handle)
    monkeypatch.setattr(run, "_public_api_path_map", dict(ROUTES))
    monkeypatch.setattr(run, "_e2e_allowed_paths", set(ROUTES.values()))
    monkeypatch.setattr(run, "_active_standard_template", "vllm")
    monkeypatch.setattr(endpoint_e2e, "_identity", endpoint_e2e.Identity())
    monkeypatch.setattr(endpoint_e2e, "REPLAY", endpoint_e2e.ReplayCache())

    async def authenticated(request):
        return await request.body(), None

    monkeypatch.setattr(run, "authenticate_request", authenticated)
    calls = []
    app = FastAPI()

    @app.post("/endpoint_0")
    async def compress(request: Request):
        body = request.state.decrypted
        calls.append(("/endpoint_0", body))
        if body.get("fail"):
            return JSONResponse({"detail": "the app refused"}, 422, headers=APP_HEADERS)
        if body.get("partial"):

            async def partial():
                yield b'{"received": '
                raise RuntimeError("the application failed mid-answer")

            return StreamingResponse(partial(), media_type="application/json")
        return JSONResponse({"received": body, "usage": USAGE}, headers=APP_HEADERS)

    @app.post("/endpoint_1")
    async def stream(request: Request):
        body = request.state.decrypted
        calls.append(("/endpoint_1", body))
        pieces = _stream_pieces(body)

        async def generate():
            for index, piece in enumerate(pieces):
                if body.get("crash") and index == 1:
                    raise RuntimeError("the application failed mid-stream")
                yield piece

        return StreamingResponse(generate(), media_type="text/event-stream", headers=APP_HEADERS)

    @app.post("/endpoint_2")
    async def fail(request: Request):
        calls.append(("/endpoint_2", request.state.decrypted))
        return JSONResponse({"detail": "the app refused", "usage": USAGE}, status_code=422)

    # As run_chute composes them: the completion record inside the transport.
    app.add_middleware(run.E2EV2CompletionMiddleware)
    app.add_middleware(run.NativeTransportMiddleware, concurrency=4)

    def job(is_job, endpoint=ENDPOINT, instance=INSTANCE):
        token = {"chute_id": endpoint, **({"job_id": "job-1"} if is_job else {})}
        endpoint_e2e.configure(token, {"instance_id": instance})

    def serve_as(instance):
        """This runtime is ``instance`` (an ``endpoint_support.Instance``): its key and identity."""
        monkeypatch.setattr(cpu_e2e, "_cpu_e2e_handle", instance.handle)
        job(True, endpoint=ENDPOINT_ID, instance=instance.instance_id)

    state = _Runtime()
    state.handle, state.pubkey, state.calls, state.app, state.job = handle, pubkey, calls, app, job
    state.serve_as = serve_as
    return state


async def _post(app, path, data, method="POST", raise_app_exceptions=True):
    transport = httpx.ASGITransport(
        app=app, client=("203.0.113.5", 4242), raise_app_exceptions=raise_app_exceptions
    )
    async with httpx.AsyncClient(transport=transport, base_url="https://instance") as client:
        return await client.request(
            method,
            _wire_path(path),
            content=base64.b64encode(data) if data is not None else None,
            headers={"X-E2E-Encrypted": "true"},
        )


def _relay_answer(wire: bytes) -> bytes:
    """The validator relay's answer parse for a CPU-TEE instance: base64 off, the
    envelope's ``e2e`` blob."""
    envelope = json.loads(base64.b64decode(wire))
    return base64.b64decode(envelope["e2e"], validate=True)


def _client_stream(secret, wire: bytes, presented=200):
    """The client's stream reading (``EndpointClient._decrypt_stream``) of the SSE wire."""
    key, order, out = None, crypto.StreamReader(presented), []
    for line in wire.split(b"\n"):
        if not line.startswith(b"data:"):
            continue
        event = json.loads(line[5:].strip())
        if "e2e_init" in event:
            key = secret.stream_key(event["e2e_init"])
        else:
            value = order.chunk(*key.open_chunk(event["e2e"]))
            if value is not None:
                out.append(value)
    order.finish()
    return out


@pytest.mark.asyncio
async def test_a_job_s_runtime_serves_a_v2_request_on_its_bound_route(runtime):
    runtime.job(True)
    blob, secret = _seal(runtime.pubkey, {"text": "hi"}, now=None)
    response = await _post(runtime.app, "/v1/compress", blob)
    assert response.status_code == 200, response.text
    # The application received the body alone, on the bound route.
    assert runtime.calls == [("/endpoint_0", {"text": "hi"})]
    status, body = secret.open_answer(_relay_answer(response.content))
    assert status == 200 and json.loads(body) == {"received": {"text": "hi"}, "usage": USAGE}


@pytest.mark.asyncio
async def test_no_part_of_a_v2_answer_travels_in_plaintext(runtime):
    """For endpoint calls the runtime copies nothing out, not even a top-level ``usage``: the
    wire envelope is ``{"e2e": …}`` alone (the usage stays inside the encryption)."""
    runtime.job(True)
    blob, _ = _seal(runtime.pubkey, {"text": "hi"}, now=None)
    response = await _post(runtime.app, "/v1/compress", blob)
    envelope = json.loads(base64.b64decode(response.content))
    assert set(envelope) == {"e2e"}
    decoded = base64.b64decode(response.content)
    for leak in (b"usage", b"usage-secret-417", b"prompt_tokens", b"received"):
        assert leak not in decoded and leak not in response.content


@pytest.mark.asyncio
async def test_a_v2_stream_is_sealed_numbered_and_ended_with_no_plaintext_event(runtime):
    runtime.job(True)
    blob, secret = _seal(
        runtime.pubkey, {"text": "s", "stream": True}, path="/v1/stream", stream=True, now=None
    )
    response = await _post(runtime.app, "/v1/stream", blob)
    assert response.status_code == 200
    wire = response.content
    lines = [line for line in wire.split(b"\n") if line]
    # Only the e2e_init and e2e events: no plaintext usage (the vllm copy-out) and no [DONE].
    event = re.compile(rb'data: \{"(e2e_init|e2e)":"[A-Za-z0-9+/]*={0,2}"\}')
    assert all(event.fullmatch(line) for line in lines)
    assert len(lines) == 1 + 1 + 3 + 1  # init, head, the three parts, end
    for leak in (b"usage", b"usage-secret-417", b"[DONE]", b"choices"):
        assert leak not in wire
    path, received = runtime.calls[0]
    assert path == "/endpoint_1" and received["text"] == "s"
    assert received["stream_options"] == {"include_usage": True, "continuous_usage_stats": True}
    assert _client_stream(secret, wire) == _stream_pieces({"text": "s"})
    # A cut stream (its sealed end dropped) is refused by the client.
    cut = b"\n".join(wire.split(b"\n")[:-3])
    with pytest.raises(crypto.E2EError, match="without its sealed end"):
        _client_stream(secret, cut)


@pytest.mark.asyncio
async def test_an_application_error_is_sealed_with_its_status(runtime):
    runtime.job(True)
    blob, secret = _seal(runtime.pubkey, {"text": "x"}, path="/v1/fail", now=None)
    response = await _post(runtime.app, "/v1/fail", blob)
    assert response.status_code == 422
    assert set(json.loads(base64.b64decode(response.content))) == {"e2e"}
    status, body = secret.open_answer(_relay_answer(response.content))
    assert status == 422 and json.loads(body)["detail"] == "the app refused"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "seal, presented, status, code",
    [
        ({}, "/v1/stream", 403, "e2e_v2_wrong_path"),
        ({}, "/v1/fail", 403, "e2e_v2_wrong_path"),
        ({"instance_id": "another-instance"}, "/v1/compress", 403, "e2e_v2_wrong_instance"),
        ({"endpoint_id": OTHER_ENDPOINT}, "/v1/compress", 403, "e2e_v2_wrong_endpoint"),
        ({"now": 1_700_000_000}, "/v1/compress", 400, "e2e_v2_stale"),
        ({"now": 4_000_000_000}, "/v1/compress", 400, "e2e_v2_from_the_future"),
    ],
)
async def test_a_misbound_request_never_reaches_the_application(
    runtime, seal, presented, status, code
):
    runtime.job(True)
    blob, _ = _seal(runtime.pubkey, {"text": "x"}, **{"now": None, **seal})
    response = await _post(runtime.app, presented, blob)
    assert (response.status_code, response.json()) == (status, {"detail": {"code": code}})
    assert runtime.calls == []


@pytest.mark.asyncio
async def test_a_replayed_v2_request_is_served_once(runtime):
    runtime.job(True)
    blob, _ = _seal(runtime.pubkey, {"text": "once"}, now=None)
    assert (await _post(runtime.app, "/v1/compress", blob)).status_code == 200
    replay = await _post(runtime.app, "/v1/compress", blob)
    assert (replay.status_code, replay.json()) == (409, {"detail": {"code": "e2e_v2_replayed"}})
    assert len(runtime.calls) == 1


@pytest.mark.asyncio
async def test_a_job_s_runtime_refuses_v1_and_an_unopened_e2e_request(runtime):
    runtime.job(True)
    response = await _post(runtime.app, "/v1/compress", _v1_blob(runtime.pubkey, {"text": "v1"}))
    assert (response.status_code, response.json()) == (
        400,
        {"detail": {"code": "e2e_v2_undecryptable"}},
    )
    # A method no route declares is refused before anything (the runtime's E2E path check); one
    # presented on an internal route path, which that check admits, is never served unopened.
    response = await _post(runtime.app, "/v1/compress", None, method="GET")
    assert (response.status_code, response.json()) == (
        403,
        {"detail": "Path not available via E2E"},
    )
    response = await _post(runtime.app, "/endpoint_0", None, method="GET")
    assert (response.status_code, response.json()) == (405, {"detail": {"code": "e2e_v2_required"}})
    # A v2 request presented on an internal route path is not on the route it binds.
    blob, _ = _seal(runtime.pubkey, {"text": "x"}, now=None)
    response = await _post(runtime.app, "/endpoint_0", blob)
    assert (response.status_code, response.json()) == (
        403,
        {"detail": {"code": "e2e_v2_wrong_path"}},
    )
    assert runtime.calls == []


@pytest.mark.asyncio
async def test_every_other_runtime_serves_v1_and_refuses_v2(runtime):
    """Main inference (not a job): v1 opens, the top-level ``usage`` is copied out beside the blob,
    the vllm stream carries its plaintext usage event, and a v2 blob does not open there."""
    from pqcrypto.kem.ml_kem_768 import generate_keypair

    runtime.job(False)
    pk, sk = generate_keypair()
    blob = _v1_blob(runtime.pubkey, {"text": "v1"}, pk)
    response = await _post(runtime.app, "/v1/compress", blob)
    assert response.status_code == 200
    envelope = json.loads(base64.b64decode(response.content))
    assert set(envelope) == {"e2e", "usage"} and envelope["usage"] == USAGE
    answer = json.loads(_v1_open_answer(sk, base64.b64decode(envelope["e2e"])))
    assert answer["received"] == {"text": "v1"}
    blob = _v1_blob(runtime.pubkey, {"text": "s", "stream": True}, pk)
    response = await _post(runtime.app, "/v1/stream", blob)
    events = [json.loads(line[5:]) for line in response.content.split(b"\n") if line]
    assert {"usage": USAGE} in events and "e2e_init" in events[0]
    v2, _ = _seal(runtime.pubkey, {"text": "v2"}, now=None)
    response = await _post(runtime.app, "/v1/compress", v2)
    assert response.status_code == 400 and response.json() == {"detail": "E2E decryption failed"}
    assert [path for path, _ in runtime.calls] == ["/endpoint_0", "/endpoint_1"]



# --- crash, headers, busy ---------------------------------------------------------------------------


def _stream_kinds(secret, wire: bytes):
    """The (kind, seq) of every sealed chunk of a v2 stream's wire."""
    key, out = None, []
    for line in wire.split(b"\n"):
        if not line.startswith(b"data:"):
            continue
        event = json.loads(line[5:].strip())
        if "e2e_init" in event:
            key = secret.stream_key(event["e2e_init"])
        else:
            kind, seq, _ = key.open_chunk(event["e2e"])
            out.append((kind, seq))
    return out


@pytest.mark.asyncio
async def test_a_stream_cut_by_an_application_error_gets_no_sealed_end(runtime):
    """An application that fails mid-stream never gets a sealed end, so the client
    refuses the stream instead of taking it as whole."""
    runtime.job(True)
    blob, secret = _seal(
        runtime.pubkey,
        {"text": "s", "stream": True, "crash": True},
        path="/v1/stream",
        stream=True,
        now=None,
    )
    response = await _post(runtime.app, "/v1/stream", blob, raise_app_exceptions=False)
    assert _stream_kinds(secret, response.content) == [
        (cpu_e2e.CHUNK_HEAD, 0),
        (cpu_e2e.CHUNK_DATA, 1),
    ]
    with pytest.raises(crypto.E2EError, match="without its sealed end"):
        _client_stream(secret, response.content)


@pytest.mark.asyncio
async def test_a_partial_answer_is_never_sealed(runtime):
    """An application that fails mid-answer gets no sealed answer: the runtime answers an
    unsealed error, which the client never takes as a success."""
    runtime.job(True)
    blob, _ = _seal(runtime.pubkey, {"partial": True}, now=None)
    response = await _post(runtime.app, "/v1/compress", blob, raise_app_exceptions=False)
    assert response.status_code == 500 and b"e2e" not in response.content


@pytest.mark.asyncio
async def test_a_v2_answer_carries_none_of_the_application_s_headers(runtime):
    """Only the runtime's own headers go beside a sealed answer or stream (v1 copies the
    application's)."""
    runtime.job(True)
    for path, body, stream in (
        ("/v1/compress", {"text": "x"}, False),
        ("/v1/compress", {"fail": True}, False),
        ("/v1/stream", {"text": "x", "stream": True}, True),
    ):
        blob, _ = _seal(runtime.pubkey, body, path=path, stream=stream, now=None)
        response = await _post(runtime.app, path, blob)
        names = {name.lower() for name in response.headers}
        assert not names & set(APP_HEADERS), (path, body)
        assert "app-secret-918" not in str(response.headers)
        assert {"x-chutes-conn-used", "x-chutes-conn-available"} <= names
    runtime.job(False)
    response = await _post(runtime.app, "/v1/compress", _v1_blob(runtime.pubkey, {"text": "v1"}))
    assert response.headers["x-app-secret"] == "app-secret-918"


@pytest.mark.asyncio
async def test_a_full_replay_cache_answers_busy_with_retry_after(runtime, monkeypatch):
    runtime.job(True)
    monkeypatch.setattr(endpoint_e2e, "REPLAY", endpoint_e2e.ReplayCache(max_entries=1))
    first, _ = _seal(runtime.pubkey, {"text": "1"}, now=None)
    assert (await _post(runtime.app, "/v1/compress", first)).status_code == 200
    second, _ = _seal(runtime.pubkey, {"text": "2"}, now=None)
    response = await _post(runtime.app, "/v1/compress", second)
    assert (response.status_code, response.json()) == (503, {"detail": {"code": "e2e_v2_busy"}})
    assert 1 <= int(response.headers["retry-after"]) <= 120
    assert len(runtime.calls) == 1


# --- the client against the real runtime -----------------------------------------------------------


def _relay_forms():
    """The relay's line filter and envelope parser: their exact behaviour for these forms."""
    line = re.compile(rb'^data: \{"(?:e2e_init|e2e)": ?"[A-Za-z0-9+/]*={0,2}"\}$')
    return {
        "UPSTREAM_ERROR_BODY_MAX": 64 * 1024,
        "_keep_stream_line": lambda raw: raw == b"" or line.fullmatch(raw) is not None,
        "_envelope_e2e": lambda document: json.loads(document)["e2e"].encode(),
    }


def _relayed(relay, response, stream_route):
    """What the validator's relay answers the client for the runtime's ``response`` (a
    stream's kept lines, a sealed answer, or a sealed error)."""
    status, wire = response.status_code, response.content
    if status == 200 and stream_route:
        kept = [line + b"\n" for line in wire.split(b"\n") if relay["_keep_stream_line"](line)]
        return FakeResponse(200, headers={"Content-Type": "text/event-stream"}, chunks=kept)
    if status == 200:
        blob = base64.b64decode(relay["_envelope_e2e"](base64.b64decode(wire)), validate=True)
        return FakeResponse(200, blob, headers={"Content-Type": "application/octet-stream"})
    body = wire if len(wire) <= relay["UPSTREAM_ERROR_BODY_MAX"] else b""
    try:
        blob = base64.b64decode(json.loads(base64.b64decode(body))["e2e"], validate=True)
    except Exception:  # noqa: BLE001 - as the relay: anything else is relayed as its JSON
        return FakeResponse(status, body, headers={"Content-Type": "application/json"})
    return FakeResponse(status, blob, headers={"Content-Type": "application/octet-stream"})


@pytest.fixture
def through_runtime(runtime, attest, monkeypatch, tmp_path):
    """``EndpointClient`` → the fake validator (nonces, the relay's forms) → the real runtime
    middleware and application above, serving as the verified instance."""
    pass_hardware(monkeypatch, attest)
    instance = Instance()
    runtime.serve_as(instance)
    relay = _relay_forms()
    streams = {"/v1/compress": False, "/v1/stream": True}

    def serve(presented_path, blob, app):
        before = len(runtime.calls)
        response = asyncio.run(_post(runtime.app, presented_path, blob, raise_app_exceptions=False))
        received = runtime.calls[-1][1] if len(runtime.calls) > before else None
        return _relayed(relay, response, streams[presented_path]), received

    instance.serve = serve
    validator = FakeValidator(attest, instance)
    value = endpoint_document(gcp_deployment(), mode="isolated")
    view = endpoint_view(value)
    ca = tmp_path / "ca.pem"
    ca.write_text("test CA\n")
    client = EndpointClient(
        endpoint_trust.VALIDATOR_ORIGINS["vms"],
        ENDPOINT_ID,
        KEY,
        endpoint_trust_object(value),
        ca_file=ca,
        session=validator.session(),
        view=lambda endpoint_id: view,
    )
    return client, validator


def test_the_client_calls_the_real_runtime(through_runtime, runtime):
    client, validator = through_runtime
    assert client.call("/v1/compress", {"text": "hi"}) == {
        "received": {"text": "hi"},
        "usage": USAGE,
    }
    chunks = list(client.call("/v1/stream", {"text": "s"}, stream=True))
    assert chunks == _stream_pieces({"text": "s"})
    with pytest.raises(EndpointHTTPError) as raised:
        client.call("/v1/compress", {"fail": True})
    assert (raised.value.status, raised.value.encrypted) == (422, True)
    assert raised.value.detail == {"detail": "the app refused"}
    stream = client.call("/v1/stream", {"text": "s", "crash": True}, stream=True)
    with pytest.raises(crypto.E2EError, match="without its sealed end"):
        list(stream)
    assert [path for path, _ in runtime.calls] == [
        "/endpoint_0",
        "/endpoint_1",
        "/endpoint_0",
        "/endpoint_1",
    ]


def test_the_real_runtime_runs_one_call_once(through_runtime, runtime):
    """Against the real runtime: the relay delivers, then presents a nonce
    refusal; the client's resend is refused as a replay and the application ran once."""
    client, validator = through_runtime
    real = validator._e2e
    attempts = []

    def deliver_then_refuse(headers, data):
        attempts.append(data)
        response = real(headers, data)
        if len(attempts) == 1:
            return FakeResponse(403, {"detail": {"code": "endpoint_nonce_invalid"}})
        return response

    validator._e2e = deliver_then_refuse
    with pytest.raises(EndpointHTTPError) as raised:
        client.call("/v1/compress", {"charge": 1})
    assert (raised.value.status, raised.value.code) == (409, "e2e_v2_replayed")
    assert runtime.calls == [("/endpoint_0", {"charge": 1})]
