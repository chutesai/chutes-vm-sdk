"""The caller side of E2E v2 for vms endpoint calls (ML-KEM-768, HKDF-SHA256, ChaCha20-Poly1305).

The wire format is ``chutes.entrypoint.cpu_e2e``'s; v1 (chutes.ai inference) differs in its HKDF
info strings and AAD, so neither side opens the other's blobs. Inside the encryption v2 binds the
request (endpoint, instance, route path, stream flag, a fresh 32-byte nonce and ``ts`` in
milliseconds; the runtime refuses a reused nonce or a ``ts`` more than 2 minutes behind or 1 minute
ahead of its clock), the answer (status and body sealed together to the request's one-time key and
bound to the request blob's SHA-256; the presented status must equal the sealed one) and a stream
(chunks numbered from 0, the sealed head, and a sealed end). The relay can still refuse, delay or
drop a call, cut a stream, see the route, sizes, timing, status and caller, and send its own
requests. Confidentiality holds only for a key the caller verified first
(``chutes.endpoint.verify``).
"""

from __future__ import annotations

import base64
import binascii
import gzip
import json
import os
import secrets
import time
import zlib

from chutes.entrypoint.cpu_e2e import (
    AAD_REQUEST_V2,
    CHUNK_END,
    CHUNK_HEAD,
    INFO_REQ_V2,
    INFO_RESP_V2,
    INFO_STREAM_V2,
    MLKEM_CT_SIZE,
    NONCE_SIZE,
    TAG_SIZE,
    V2,
    _chacha_open,
    _chacha_seal,
    _derive_key,
    answer_aad,
    decode_answer,
    decode_chunk,
    generate_keypair,
    mlkem_decapsulate,
    mlkem_encapsulate,
    parse_status_header,
    request_digest,
    stream_aad,
)
from chutes.endpoint.errors import EndpointError

E2E_PUBKEY_BYTES = 1184  # ML-KEM-768 public key
RESPONSE_PK_FIELD = "e2e_response_pk"
# The largest decompressed plaintext this client accepts (a gzip bomb is refused, not inflated).
MAX_PLAINTEXT_BYTES = 256 * 1024 * 1024


class E2EError(EndpointError, ValueError):
    """A request that cannot be built, or an answer that does not decrypt or does not bind. An
    :class:`EndpointError` (every failure of an endpoint call is one) and a ``ValueError``."""


def decode_pubkey(value) -> bytes:
    """The instance's ML-KEM-768 public key from its standard-base64 text (1184 bytes)."""
    if not isinstance(value, str):
        raise E2EError("the instance's E2E key is not base64 text")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise E2EError("the instance's E2E key is not base64 text") from None
    if len(raw) != E2E_PUBKEY_BYTES:
        raise E2EError(f"the instance's E2E key is not a {E2E_PUBKEY_BYTES}-byte ML-KEM-768 key")
    return raw


def _gunzip(data: bytes) -> bytes:
    """gzip-decompressed ``data``, at most :data:`MAX_PLAINTEXT_BYTES`."""
    inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        plain = inflater.decompress(data, MAX_PLAINTEXT_BYTES + 1)
    except zlib.error:
        raise E2EError("the decrypted answer is not gzip") from None
    if len(plain) > MAX_PLAINTEXT_BYTES or inflater.unconsumed_tail:
        raise E2EError(f"the decrypted answer exceeds {MAX_PLAINTEXT_BYTES} bytes")
    if not inflater.eof:
        raise E2EError("the decrypted answer is a truncated gzip stream")
    return plain


class RequestSecret:
    """The caller's per-request state: the ephemeral ML-KEM-768 secret key the instance encrypts
    the answer to, and the request blob's digest the answer must be bound to. It never leaves
    this process and is used for one request only."""

    __slots__ = ("_sk", "_digest")

    def __init__(self, sk: bytes, digest: bytes):
        self._sk = sk
        self._digest = digest

    def open_answer(self, blob) -> tuple[int, bytes]:
        """``(status, body)`` of a sealed (non-streaming) answer: the status the instance sealed
        with the body. Raises :class:`E2EError` when it does not decrypt under this request's key
        and binding (another request's answer, a v1 answer, a changed byte)."""
        if (
            not isinstance(blob, (bytes, bytearray))
            or len(blob) < MLKEM_CT_SIZE + NONCE_SIZE + TAG_SIZE
        ):
            raise E2EError("the E2E answer is too short")
        blob = bytes(blob)
        mlkem_ct = blob[:MLKEM_CT_SIZE]
        nonce = blob[MLKEM_CT_SIZE : MLKEM_CT_SIZE + NONCE_SIZE]
        ciphertext = blob[MLKEM_CT_SIZE + NONCE_SIZE : -TAG_SIZE]
        tag = blob[-TAG_SIZE:]
        try:
            shared = mlkem_decapsulate(self._sk, mlkem_ct)
            key = _derive_key(shared, mlkem_ct, INFO_RESP_V2)
            compressed = _chacha_open(key, nonce, ciphertext, tag, answer_aad(self._digest))
        except Exception:  # noqa: BLE001 - any failure is the same refusal
            raise E2EError(
                "the E2E answer does not decrypt as this request's (authentication failed)"
            ) from None
        try:
            return decode_answer(_gunzip(compressed))
        except ValueError as exc:
            if isinstance(exc, E2EError):
                raise
            raise E2EError("the E2E answer carries no sealed status") from None

    def stream_key(self, mlkem_ct_b64) -> "StreamKey":
        """The stream key from the ``e2e_init`` event's ML-KEM ciphertext."""
        try:
            mlkem_ct = base64.b64decode(mlkem_ct_b64, validate=True)
        except (binascii.Error, ValueError, TypeError):
            raise E2EError("the stream's e2e_init is not base64") from None
        if len(mlkem_ct) != MLKEM_CT_SIZE:
            raise E2EError("the stream's e2e_init is not an ML-KEM-768 ciphertext")
        try:
            shared = mlkem_decapsulate(self._sk, mlkem_ct)
        except Exception:  # noqa: BLE001
            raise E2EError("the stream's e2e_init does not decapsulate") from None
        return StreamKey(_derive_key(shared, mlkem_ct, INFO_STREAM_V2), self._digest)


class StreamKey:
    """One v2 stream's ChaCha20-Poly1305 key and its request binding."""

    __slots__ = ("_key", "_aad")

    def __init__(self, key: bytes, digest: bytes):
        self._key = key
        self._aad = stream_aad(digest)

    def open_chunk(self, chunk_b64) -> tuple[int, int, bytes]:
        """``(kind, seq, payload)`` of one ``e2e`` event. Raises :class:`E2EError` when it does
        not decrypt under this stream's key and binding."""
        try:
            raw = base64.b64decode(chunk_b64, validate=True)
        except (binascii.Error, ValueError, TypeError):
            raise E2EError("a stream chunk is not base64") from None
        if len(raw) < NONCE_SIZE + TAG_SIZE:
            raise E2EError("a stream chunk is too short")
        try:
            plain = _chacha_open(
                self._key, raw[:NONCE_SIZE], raw[NONCE_SIZE:-TAG_SIZE], raw[-TAG_SIZE:], self._aad
            )
        except Exception:  # noqa: BLE001
            raise E2EError("a stream chunk does not decrypt (authentication failed)") from None
        try:
            return decode_chunk(plain)
        except ValueError:
            raise E2EError("a stream chunk is not a v2 chunk") from None


class StreamReader:
    """The order a v2 stream's chunks must come in: 0 the head (whose sealed status must be 2xx
    and the one the relay presented), then data, then exactly one end. :meth:`chunk` returns the
    payload of a data chunk and None otherwise; :meth:`finish` refuses a stream without its
    sealed end."""

    def __init__(self, presented_status: int):
        self.presented_status = presented_status
        self.expected = 0
        self.status = None
        self.ended = False

    def chunk(self, kind: int, seq: int, payload: bytes):
        if self.ended:
            raise E2EError("the stream continues after its sealed end")
        if seq != self.expected:
            raise E2EError(
                f"stream chunk {seq} arrived where chunk {self.expected} was due (a chunk was "
                "dropped, repeated or reordered)"
            )
        self.expected += 1
        if seq == 0:
            if kind != CHUNK_HEAD:
                raise E2EError("the stream does not begin with its sealed head")
            try:
                self.status = parse_status_header(payload)
            except ValueError:
                raise E2EError("the stream's sealed head carries no status") from None
            if self.status != self.presented_status:
                raise E2EError(
                    f"the relay presented HTTP {self.presented_status}; the instance sealed "
                    f"{self.status}"
                )
            if not 200 <= self.status < 300:
                raise E2EError(f"the stream's sealed status is {self.status}, not a success")
            return None
        if kind == CHUNK_HEAD:
            raise E2EError("the stream repeats its sealed head")
        if kind == CHUNK_END:
            if payload:
                raise E2EError("the stream's sealed end carries data")
            self.ended = True
            return None
        return payload

    def finish(self) -> None:
        if self.status is None:
            raise E2EError("the stream ended before its sealed head")
        if not self.ended:
            raise E2EError("the stream ended without its sealed end (it was cut short)")


def encrypt_request(
    e2e_pubkey_b64: str,
    body: dict,
    *,
    endpoint_id: str,
    instance_id: str,
    path: str,
    stream: bool,
    now: float | None = None,
) -> tuple[bytes, RequestSecret]:
    """``(blob, secret)``: ``body`` (a JSON object) in the v2 envelope that binds ``endpoint_id``,
    ``instance_id``, ``path``, ``stream``, a fresh nonce and this computer's clock, with a fresh
    ``e2e_response_pk``; gzip-compressed and sealed to the instance key ``e2e_pubkey_b64``.
    ``secret`` opens the answer. Call it only with a key that passed verification."""
    if not isinstance(body, dict):
        raise E2EError("an E2E request body is a JSON object")
    for name, value in (("endpoint_id", endpoint_id), ("instance_id", instance_id), ("path", path)):
        if not isinstance(value, str) or not value:
            raise E2EError(f"an E2E v2 request names its {name}")
    if not path.startswith("/") or type(stream) is not bool:
        raise E2EError("an E2E v2 request names a route path and whether it streams")
    server_pk = decode_pubkey(e2e_pubkey_b64)
    response_pk, response_sk = generate_keypair()
    envelope = {
        "v": V2,
        "endpoint_id": endpoint_id,
        "instance_id": instance_id,
        "path": path,
        "stream": stream,
        "nonce": secrets.token_urlsafe(32),
        "ts": int((time.time() if now is None else now) * 1000),
        RESPONSE_PK_FIELD: base64.b64encode(response_pk).decode("ascii"),
        "body": body,
    }
    try:
        text = json.dumps(envelope, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise E2EError(f"the request body is not JSON ({exc})") from None
    compressed = gzip.compress(text.encode("utf-8"))
    mlkem_ct, shared = mlkem_encapsulate(server_pk)
    key = _derive_key(shared, mlkem_ct, INFO_REQ_V2)
    nonce = os.urandom(NONCE_SIZE)
    ciphertext, tag = _chacha_seal(key, nonce, compressed, AAD_REQUEST_V2)
    blob = mlkem_ct + nonce + ciphertext + tag
    return blob, RequestSecret(response_sk, request_digest(blob))
