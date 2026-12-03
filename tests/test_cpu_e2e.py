"""Wire-format round trips of the CPU-TEE e2e backend (chutes.entrypoint.cpu_e2e), as a client
against ``CpuE2EHandle``: requests, responses and the streaming framing.
"""

import base64
import gzip
import json
import os

import pytest

# Skip cleanly where the post-quantum KEM isn't installed (e.g. a minimal CI env).
pytest.importorskip("pqcrypto.kem.ml_kem_768")

from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305  # noqa: E402
from cryptography.hazmat.primitives.kdf.hkdf import HKDF  # noqa: E402
from pqcrypto.kem.ml_kem_768 import (  # noqa: E402
    decrypt as mlkem_decapsulate,
    encrypt as mlkem_encapsulate,
    generate_keypair,
)

from chutes.entrypoint.cpu_e2e import CpuE2EHandle, MLKEM_CT_SIZE, TAG_SIZE  # noqa: E402


def _derive_key(shared_secret: bytes, mlkem_ct: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=mlkem_ct[:16], info=info).derive(
        shared_secret
    )


def _client_build_request(server_pubkey_b64: str, payload: dict, response_pk: bytes) -> bytes:
    """A client's request blob: encapsulate to the server pubkey."""
    server_pk = base64.b64decode(server_pubkey_b64)
    mlkem_ct, shared_secret = mlkem_encapsulate(server_pk)
    key = _derive_key(shared_secret, mlkem_ct, b"e2e-req-v1")
    payload = {**payload, "e2e_response_pk": base64.b64encode(response_pk).decode()}
    compressed = gzip.compress(json.dumps(payload).encode())
    nonce = os.urandom(12)
    ct_tag = ChaCha20Poly1305(key).encrypt(nonce, compressed, None)
    return mlkem_ct + nonce + ct_tag[:-TAG_SIZE] + ct_tag[-TAG_SIZE:]


def _client_decrypt_response(blob: bytes, response_sk: bytes) -> dict:
    """A client's response decryption (info=e2e-resp-v1)."""
    mlkem_ct = blob[:MLKEM_CT_SIZE]
    nonce = blob[MLKEM_CT_SIZE : MLKEM_CT_SIZE + 12]
    ciphertext = blob[MLKEM_CT_SIZE + 12 : -TAG_SIZE]
    tag = blob[-TAG_SIZE:]
    shared_secret = mlkem_decapsulate(response_sk, mlkem_ct)
    key = _derive_key(shared_secret, mlkem_ct, b"e2e-resp-v1")
    plaintext = ChaCha20Poly1305(key).decrypt(nonce, ciphertext + tag, None)
    return json.loads(gzip.decompress(plaintext))


def test_request_response_roundtrip():
    handle = CpuE2EHandle()
    server_pubkey = handle.e2e_init()
    assert server_pubkey, "e2e_init must return a base64 public key"

    response_pk, response_sk = generate_keypair()
    blob = _client_build_request(server_pubkey, {"text": "hello world", "rounds": 3}, response_pk)

    # The request decrypt returns the still gzip-compressed plaintext; run.py's middleware gunzips.
    ctx = handle.e2e_new_ctx()
    decrypted = handle.e2e_decrypt_request(ctx, blob)
    assert decrypted is not None
    body = json.loads(gzip.decompress(decrypted))
    assert body["text"] == "hello world" and body["rounds"] == 3
    handle.e2e_set_client_pk(ctx, base64.b64decode(body["e2e_response_pk"]))

    # The response encrypt takes the gzip-compressed body (the middleware gzips first).
    resp = {"algorithm": "sha256", "digest": "abc123", "cpu_cores": 4}
    resp_blob = handle.e2e_encrypt_response(ctx, gzip.compress(json.dumps(resp).encode()))
    assert resp_blob is not None and len(resp_blob) >= MLKEM_CT_SIZE + 12 + TAG_SIZE
    assert _client_decrypt_response(resp_blob, response_sk) == resp
    handle.e2e_free_ctx(ctx)


def test_stream_roundtrip():
    handle = CpuE2EHandle()
    server_pubkey = handle.e2e_init()
    response_pk, response_sk = generate_keypair()
    blob = _client_build_request(server_pubkey, {"prompt": "hi", "stream": True}, response_pk)

    ctx = handle.e2e_new_ctx()
    body = json.loads(gzip.decompress(handle.e2e_decrypt_request(ctx, blob)))
    handle.e2e_set_client_pk(ctx, base64.b64decode(body["e2e_response_pk"]))

    # e2e_init event: ML-KEM ct -> client derives the stream key (info=e2e-stream-v1).
    mlkem_ct = handle.e2e_stream_begin(ctx)
    assert mlkem_ct is not None and len(mlkem_ct) == MLKEM_CT_SIZE
    shared_secret = mlkem_decapsulate(response_sk, mlkem_ct)
    stream_key = _derive_key(shared_secret, mlkem_ct, b"e2e-stream-v1")

    for text in (b"chunk-1", b"chunk-2", b"chunk-3"):
        enc = handle.e2e_stream_chunk(ctx, text)
        assert enc is not None
        nonce, ct, tag = enc[:12], enc[12:-TAG_SIZE], enc[-TAG_SIZE:]
        assert ChaCha20Poly1305(stream_key).decrypt(nonce, ct + tag, None) == text
    handle.e2e_stream_end(ctx)
    handle.e2e_free_ctx(ctx)


def test_tampered_request_rejected():
    handle = CpuE2EHandle()
    server_pubkey = handle.e2e_init()
    response_pk, _ = generate_keypair()
    blob = bytearray(_client_build_request(server_pubkey, {"x": 1}, response_pk))
    blob[-1] ^= 0xFF  # flip a Poly1305 tag byte -> AEAD must fail
    ctx = handle.e2e_new_ctx()
    assert handle.e2e_decrypt_request(ctx, bytes(blob)) is None


def test_response_requires_client_pk():
    handle = CpuE2EHandle()
    handle.e2e_init()
    ctx = handle.e2e_new_ctx()
    # No e2e_set_client_pk -> cannot encrypt a response.
    assert handle.e2e_encrypt_response(ctx, gzip.compress(b"{}")) is None
    assert handle.e2e_stream_begin(ctx) is None


def test_uninitialized_handle_returns_none():
    handle = CpuE2EHandle()
    assert handle.e2e_new_ctx() is None
