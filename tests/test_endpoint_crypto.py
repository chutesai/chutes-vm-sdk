"""The endpoint client's E2E v2 envelope (``chutes.endpoint.crypto``) against the SDK's own instance
side (``chutes.entrypoint.cpu_e2e.CpuE2EHandle``'s v2 methods, what the ``/chutes`` runtime of a job
runs in the confidential VM): the request a caller seals opens in the handle with its binding, the
handle's answer and stream open here only for that request, a changed byte anywhere is refused,
and v1 and v2 never open each other's blobs."""

import base64
import gzip
import json

import pytest

pytest.importorskip("pqcrypto.kem.ml_kem_768")

from chutes.endpoint import crypto  # noqa: E402
from chutes.entrypoint import cpu_e2e  # noqa: E402
from chutes.entrypoint.cpu_e2e import CpuE2EHandle, MLKEM_CT_SIZE, NONCE_SIZE  # noqa: E402

BINDING = {
    "endpoint_id": "11111111-1111-4111-8111-111111111111",
    "instance_id": "instance-a",
    "path": "/v1/compress",
    "stream": False,
}


def _instance():
    handle = CpuE2EHandle()
    return handle, handle.e2e_init()


def _seal(pubkey, body, **changes):
    return crypto.encrypt_request(pubkey, body, **{**BINDING, **changes})


def _open_request(handle, blob):
    """The runtime's v2 request path, before its checks: open, gunzip, set the response key."""
    ctx = handle.e2e_new_ctx()
    plain = handle.e2e_decrypt_request_v2(ctx, blob)
    assert plain is not None
    envelope = json.loads(gzip.decompress(plain))
    pk = base64.b64decode(envelope[crypto.RESPONSE_PK_FIELD])
    assert len(pk) == crypto.E2E_PUBKEY_BYTES
    assert handle.e2e_set_client_pk(ctx, pk)
    return ctx, envelope


def _answer(handle, ctx, status, value):
    plain = cpu_e2e.encode_answer(status, json.dumps(value).encode())
    return handle.e2e_encrypt_response_v2(ctx, gzip.compress(plain))


def test_the_request_carries_its_binding_and_the_answer_its_status():
    handle, pubkey = _instance()
    body = {"text": "compress me", "rounds": 3, "unicode": "é中"}
    blob, secret = _seal(pubkey, body, now=1_800_000_000.5)
    ctx, envelope = _open_request(handle, blob)
    assert set(envelope) == cpu_e2e.REQUEST_FIELDS
    assert envelope["v"] == 2 and envelope["body"] == body
    assert {name: envelope[name] for name in BINDING} == BINDING
    assert envelope["ts"] == 1_800_000_000_500
    assert len(envelope["nonce"]) == 43
    assert ctx.request_digest == cpu_e2e.request_digest(blob)
    answer = {"compressed": "c0ffee", "usage": {"prompt_tokens": 1}}
    assert secret.open_answer(_answer(handle, ctx, 200, answer)) == (
        200,
        json.dumps(answer).encode(),
    )
    status, raw = secret.open_answer(_answer(handle, ctx, 422, {"detail": "no"}))
    assert status == 422 and json.loads(raw) == {"detail": "no"}


def test_each_request_has_its_own_nonce_and_response_key():
    handle, pubkey = _instance()
    first, _ = _seal(pubkey, {"a": 1})
    second, _ = _seal(pubkey, {"a": 1})
    ctx_a, one = _open_request(handle, first)
    ctx_b, two = _open_request(handle, second)
    assert one["body"] == two["body"] == {"a": 1}
    assert one["nonce"] != two["nonce"]
    assert ctx_a.client_pk != ctx_b.client_pk
    assert ctx_a.request_digest != ctx_b.request_digest


def test_an_answer_opens_only_for_its_own_request():
    """A swapped answer: another request's sealed answer (same caller, same instance) does not
    open, nor does an answer bound to another request blob under the same response key."""
    handle, pubkey = _instance()
    blob_a, secret_a = _seal(pubkey, {"a": 1})
    blob_b, secret_b = _seal(pubkey, {"b": 2})
    ctx_a, _ = _open_request(handle, blob_a)
    ctx_b, _ = _open_request(handle, blob_b)
    sealed_b = _answer(handle, ctx_b, 200, {"for": "b"})
    with pytest.raises(crypto.E2EError, match="this request"):
        secret_a.open_answer(sealed_b)
    # The right key, the wrong binding: an answer sealed to A's key but bound to B's blob.
    ctx_a.request_digest = cpu_e2e.request_digest(blob_b)
    with pytest.raises(crypto.E2EError):
        secret_a.open_answer(_answer(handle, ctx_a, 200, {"for": "a"}))
    assert secret_b.open_answer(sealed_b)[0] == 200


def test_stream_round_trip_with_its_head_numbers_and_end():
    handle, pubkey = _instance()
    blob, secret = _seal(pubkey, {"stream": True}, path="/v1/stream", stream=True)
    ctx, _ = _open_request(handle, blob)
    key = secret.stream_key(base64.b64encode(handle.e2e_stream_begin_v2(ctx)).decode())
    order = crypto.StreamReader(200)
    pieces = [b'data: {"x": 1}\n\n', b'data: {"x": 2}\n\n', b"data: [DONE]\n\n"]
    sealed = [(cpu_e2e.CHUNK_HEAD, cpu_e2e.status_header(200))]
    sealed += [(cpu_e2e.CHUNK_DATA, piece) for piece in pieces] + [(cpu_e2e.CHUNK_END, b"")]
    out = []
    for seq, (kind, payload) in enumerate(sealed):
        chunk = handle.e2e_stream_chunk_v2(ctx, kind, payload)
        opened = key.open_chunk(base64.b64encode(chunk).decode())
        assert opened == (kind, seq, payload)
        value = order.chunk(*opened)
        if value is not None:
            out.append(value)
    order.finish()
    assert out == pieces


def _stream(handle, pubkey, pieces, *, status=200):
    blob, secret = _seal(pubkey, {"stream": True}, path="/v1/stream", stream=True)
    ctx, _ = _open_request(handle, blob)
    key = secret.stream_key(base64.b64encode(handle.e2e_stream_begin_v2(ctx)).decode())
    sealed = [(cpu_e2e.CHUNK_HEAD, cpu_e2e.status_header(status))]
    sealed += [(cpu_e2e.CHUNK_DATA, piece) for piece in pieces] + [(cpu_e2e.CHUNK_END, b"")]
    chunks = [
        key.open_chunk(base64.b64encode(handle.e2e_stream_chunk_v2(ctx, *item)).decode())
        for item in sealed
    ]
    return chunks


def _read(chunks, presented=200):
    order = crypto.StreamReader(presented)
    out = [value for value in (order.chunk(*chunk) for chunk in chunks) if value is not None]
    order.finish()
    return out


@pytest.mark.parametrize(
    "change, match",
    [
        (lambda c: c[:2] + c[3:], "chunk 3 arrived where chunk 2 was due"),  # a data chunk dropped
        (lambda c: [c[0], c[2], c[1], *c[3:]], "chunk 2 arrived where chunk 1 was due"),  # reorder
        (lambda c: c[:-1], "without its sealed end"),  # cut before the end
        (lambda c: c[:2], "without its sealed end"),  # cut after one part
        (lambda c: c[1:], "chunk 1 arrived where chunk 0 was due"),  # the head dropped
        (lambda c: [*c[:2], c[1], *c[2:]], "chunk 1 arrived where chunk 2 was due"),  # repeated
        (lambda c: [*c, c[-1]], "after its sealed end"),  # more after the end
        (lambda c: [], "before its sealed head"),  # nothing
    ],
)
def test_a_dropped_reordered_repeated_or_cut_stream_is_refused(change, match):
    handle, pubkey = _instance()
    chunks = _stream(handle, pubkey, [b"one", b"two", b"three"])
    assert _read(chunks) == [b"one", b"two", b"three"]
    with pytest.raises(crypto.E2EError, match=match):
        _read(change(chunks))


def test_the_stream_s_sealed_status_must_be_the_presented_success():
    handle, pubkey = _instance()
    with pytest.raises(crypto.E2EError, match="presented HTTP 200; the instance sealed 201"):
        _read(_stream(handle, pubkey, [b"x"], status=201))
    assert _read(_stream(handle, pubkey, [b"x"], status=201), presented=201) == [b"x"]
    with pytest.raises(crypto.E2EError, match="not a success"):
        _read(_stream(handle, pubkey, [b"x"], status=500), presented=500)


def test_a_chunk_of_another_stream_does_not_open():
    handle, pubkey = _instance()
    blob_a, secret_a = _seal(pubkey, {"stream": True}, path="/v1/stream", stream=True)
    blob_b, _ = _seal(pubkey, {"stream": True}, path="/v1/stream", stream=True)
    ctx_a, _ = _open_request(handle, blob_a)
    ctx_b, _ = _open_request(handle, blob_b)
    init_a = handle.e2e_stream_begin_v2(ctx_a)
    key_a = secret_a.stream_key(base64.b64encode(init_a).decode())
    # B's stream under A's stream key, bound to B's request: refused.
    ctx_b.stream_key, ctx_b.seq = ctx_a.stream_key, 0
    chunk = handle.e2e_stream_chunk_v2(ctx_b, cpu_e2e.CHUNK_HEAD, cpu_e2e.status_header(200))
    with pytest.raises(crypto.E2EError, match="authentication failed"):
        key_a.open_chunk(base64.b64encode(chunk).decode())


def test_a_changed_byte_is_refused():
    handle, pubkey = _instance()
    blob, secret = _seal(pubkey, {"a": 1})
    ctx, _ = _open_request(handle, blob)
    sealed = bytearray(_answer(handle, ctx, 200, {"ok": True}))
    for index in (0, MLKEM_CT_SIZE + 1, MLKEM_CT_SIZE + NONCE_SIZE + 1, len(sealed) - 1):
        tampered = bytearray(sealed)
        tampered[index] ^= 1
        with pytest.raises(crypto.E2EError):
            secret.open_answer(bytes(tampered))
    with pytest.raises(crypto.E2EError):
        secret.open_answer(bytes(sealed[:40]))
    tampered = bytearray(blob)
    tampered[MLKEM_CT_SIZE + NONCE_SIZE + 3] ^= 1
    assert handle.e2e_decrypt_request_v2(handle.e2e_new_ctx(), bytes(tampered)) is None


def test_v1_and_v2_never_open_each_other():
    """The info strings and the AAD keep the versions apart: a v2 request does not open in the v1
    path (every runtime but a job's) and a v1 request does not open in the v2 path (a job's); a v1
    answer does not open for a v2 request."""
    handle, pubkey = _instance()
    blob_v2, secret = _seal(pubkey, {"a": 1})
    assert handle.e2e_decrypt_request(handle.e2e_new_ctx(), blob_v2) is None
    # A v1 request, as the end-to-end encryption proxy and the main inference paths build it.
    from pqcrypto.kem.ml_kem_768 import generate_keypair

    response_pk, _ = generate_keypair()
    server_pk = base64.b64decode(pubkey)
    mlkem_ct, shared = cpu_e2e.mlkem_encapsulate(server_pk)
    key = cpu_e2e._derive_key(shared, mlkem_ct, cpu_e2e.INFO_REQ)
    plain = gzip.compress(
        json.dumps({"a": 1, "e2e_response_pk": base64.b64encode(response_pk).decode()}).encode()
    )
    ciphertext, tag = cpu_e2e._chacha_seal(key, b"\x00" * 12, plain)
    blob_v1 = mlkem_ct + b"\x00" * 12 + ciphertext + tag
    assert handle.e2e_decrypt_request(handle.e2e_new_ctx(), blob_v1) is not None
    assert handle.e2e_decrypt_request_v2(handle.e2e_new_ctx(), blob_v1) is None
    # A v1 answer to the v2 request's response key does not open as v2.
    ctx, _ = _open_request(handle, blob_v2)
    v1_answer = handle.e2e_encrypt_response(ctx, gzip.compress(b'{"a": 1}'))
    with pytest.raises(crypto.E2EError):
        secret.open_answer(v1_answer)


def test_an_answer_without_its_sealed_status_is_refused():
    handle, pubkey = _instance()
    blob, secret = _seal(pubkey, {"a": 1})
    ctx, _ = _open_request(handle, blob)
    for plain in (b'{"a": 1}', b'{"v":1,"status":200}\n{}', b'{"v":2,"status":"200"}\n{}'):
        with pytest.raises(crypto.E2EError, match="no sealed status"):
            secret.open_answer(handle.e2e_encrypt_response_v2(ctx, gzip.compress(plain)))


def test_another_callers_secret_cannot_read_the_answer():
    handle, pubkey = _instance()
    blob, _ = _seal(pubkey, {"a": 1})
    _, other = _seal(pubkey, {"a": 1})
    ctx, _ = _open_request(handle, blob)
    with pytest.raises(crypto.E2EError):
        other.open_answer(_answer(handle, ctx, 200, {}))


@pytest.mark.parametrize(
    "key",
    [
        None,
        7,
        "not base64!",
        base64.b64encode(b"short").decode(),
        base64.b64encode(b"x" * 1185).decode(),
    ],
)
def test_an_invalid_instance_key_is_refused(key):
    with pytest.raises(crypto.E2EError):
        _seal(key, {"a": 1})


def test_the_body_must_be_an_object_and_the_binding_complete():
    _, pubkey = _instance()
    with pytest.raises(crypto.E2EError):
        _seal(pubkey, ["a"])
    with pytest.raises(crypto.E2EError):
        _seal(pubkey, {"nan": float("nan")})
    for changes in (
        {"endpoint_id": ""},
        {"instance_id": None},
        {"path": "v1/compress"},
        {"stream": "yes"},
    ):
        with pytest.raises(crypto.E2EError):
            _seal(pubkey, {"a": 1}, **changes)
    # The body is nested: a body key named like an envelope field is the application's.
    _seal(pubkey, {crypto.RESPONSE_PK_FIELD: "mine", "path": "/x"})


def test_a_gzip_bomb_is_refused(monkeypatch):
    handle, pubkey = _instance()
    blob, secret = _seal(pubkey, {"a": 1})
    ctx, _ = _open_request(handle, blob)
    monkeypatch.setattr(crypto, "MAX_PLAINTEXT_BYTES", 1024)
    bomb = handle.e2e_encrypt_response_v2(
        ctx, gzip.compress(cpu_e2e.encode_answer(200, b"0" * 4096))
    )
    with pytest.raises(crypto.E2EError, match="exceeds"):
        secret.open_answer(bomb)
    truncated = gzip.compress(cpu_e2e.encode_answer(200, b'{"a": 1}'))[:-6]
    with pytest.raises(crypto.E2EError):
        secret.open_answer(handle.e2e_encrypt_response_v2(ctx, truncated))
