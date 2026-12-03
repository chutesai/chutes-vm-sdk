"""
CPU-TEE end-to-end encryption backend (ML-KEM-768 + HKDF-SHA256 + ChaCha20-Poly1305).

This module implements, in pure Python inside the TD, the end-to-end envelope of the Chutes e2ee
proxy and its clients: a payload encrypted to this instance's key is decrypted only inside the TD,
and the host and the relaying validator see ciphertext. A client proves the key is this
instance's with the runtime statement (below).

Wire format (byte-compatible with the Chutes e2ee proxy and its clients):

  request  blob:  mlkem_ct(1088) || nonce(12) || ciphertext || tag(16)
                  HKDF-SHA256(salt=mlkem_ct[:16], info=b"e2e-req-v1"); ChaCha20-Poly1305 (no AAD);
                  plaintext = gzip(JSON) carrying the client's base64 ``e2e_response_pk``.
  response blob:  same shape, ML-KEM encapsulated to the client's ``e2e_response_pk``,
                  info b"e2e-resp-v1".
  stream:         e2e_init carries mlkem_ct (encapsulated to the client pk, info b"e2e-stream-v1");
                  each chunk = nonce(12) || ciphertext || tag(16) under the derived stream key.

The ML-KEM-768 private key is generated inside the TD and never leaves process memory. The public
key is signed over ``f"{e2e_pubkey}:{config_id}"`` with the claim's container leaf; a client's
only proof of it is the agent-signed, quote-bound runtime statement (``keys.e2e_pubkey``),
compared with the listing before it encrypts. The TD memory-encryption boundary protects the key
at rest.

Compression is the caller's: the request methods return the still gzip-compressed plaintext, the
caller gzips a whole answer before it is sealed, and stream chunks are sealed as they are.

E2E v2 (vms.chutes.ai endpoint calls; ``chutes.entrypoint.endpoint_e2e`` decides where it is
required and checks the bindings). The same blob shapes and events, made cryptographically
distinct from v1 by their HKDF info strings and a ChaCha20-Poly1305 AAD, so a v2 blob never opens
as v1 or the reverse:

  request  blob:  mlkem_ct(1088) || nonce(12) || ciphertext || tag(16); info b"e2e-req-v2",
                  AAD b"chutes-e2e-v2 request"; plaintext = gzip(JSON object {v: 2, endpoint_id,
                  instance_id, path, stream, nonce, ts, e2e_response_pk, body}) (``REQUEST_FIELDS``).
  response blob:  the same shape, encapsulated to ``e2e_response_pk``, info b"e2e-resp-v2", AAD
                  b"chutes-e2e-v2 answer" || sha256(request blob); plaintext = gzip(header || body),
                  header = compact JSON ``{"v":2,"status":<HTTP status>}`` and one ``\\n``.
  stream:         e2e_init = mlkem_ct (info b"e2e-stream-v2"); each chunk = nonce(12) || ciphertext ||
                  tag(16), AAD b"chutes-e2e-v2 stream" || sha256(request blob); plaintext =
                  kind(1) || seq(8, big-endian) || payload. seq counts from 0: chunk 0 is the head
                  (kind 1, payload ``{"v":2,"status":<HTTP status>}``), then data (kind 2, the bytes
                  the application streamed), then exactly one end (kind 3, empty).
"""

import base64
import hashlib
import json
import os
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from loguru import logger
from pqcrypto.kem.ml_kem_768 import (
    decrypt as mlkem_decapsulate,
    encrypt as mlkem_encapsulate,
    generate_keypair,
)

MLKEM_CT_SIZE = 1088
NONCE_SIZE = 12
TAG_SIZE = 16

INFO_REQ = b"e2e-req-v1"
INFO_RESP = b"e2e-resp-v1"
INFO_STREAM = b"e2e-stream-v1"

# E2E v2 (module docstring).
V2 = 2
INFO_REQ_V2 = b"e2e-req-v2"
INFO_RESP_V2 = b"e2e-resp-v2"
INFO_STREAM_V2 = b"e2e-stream-v2"
AAD_REQUEST_V2 = b"chutes-e2e-v2 request"
AAD_ANSWER_V2 = b"chutes-e2e-v2 answer"
AAD_STREAM_V2 = b"chutes-e2e-v2 stream"
REQUEST_FIELDS = frozenset(
    {"v", "endpoint_id", "instance_id", "path", "stream", "nonce", "ts", "e2e_response_pk", "body"}
)
CHUNK_HEAD, CHUNK_DATA, CHUNK_END = 1, 2, 3
_CHUNK_PREFIX = struct.Struct(">BQ")
CHUNK_PREFIX_SIZE = _CHUNK_PREFIX.size


def _derive_key(shared_secret: bytes, mlkem_ct: bytes, info: bytes) -> bytes:
    """HKDF-SHA256 with salt = first 16 bytes of the ML-KEM ciphertext, 32-byte output."""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=mlkem_ct[:16], info=info).derive(
        shared_secret
    )


def _chacha_seal(
    key: bytes, nonce: bytes, plaintext: bytes, aad: bytes | None = None
) -> tuple[bytes, bytes]:
    """ChaCha20-Poly1305 seal (v1: empty AAD). Returns (ciphertext, detached 16-byte tag)."""
    ct_tag = ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)
    return ct_tag[:-TAG_SIZE], ct_tag[-TAG_SIZE:]


def _chacha_open(
    key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes | None = None
) -> bytes:
    """ChaCha20-Poly1305 open (v1: empty AAD)."""
    return ChaCha20Poly1305(key).decrypt(nonce, ciphertext + tag, aad)


def request_digest(blob: bytes) -> bytes:
    """v2: the SHA-256 of the request blob as sent, which binds its answer and stream chunks."""
    return hashlib.sha256(bytes(blob)).digest()


def answer_aad(digest: bytes) -> bytes:
    return AAD_ANSWER_V2 + digest


def stream_aad(digest: bytes) -> bytes:
    return AAD_STREAM_V2 + digest


def status_header(status: int) -> bytes:
    """v2: the sealed status header, ``{"v":2,"status":<status>}``."""
    return json.dumps({"v": V2, "status": int(status)}, separators=(",", ":")).encode()


def parse_status_header(raw: bytes) -> int:
    """The status of a v2 status header; ``ValueError`` for anything but exactly
    ``{"v": 2, "status": <100..599>}``."""
    value = json.loads(raw)
    if (
        not isinstance(value, dict)
        or set(value) != {"v", "status"}
        or value["v"] != V2
        or type(value["status"]) is not int
        or not 100 <= value["status"] <= 599
    ):
        raise ValueError("not a v2 status header")
    return value["status"]


def encode_answer(status: int, body: bytes) -> bytes:
    """v2: a non-stream answer's plaintext before gzip, the status header, ``\\n``, the body."""
    return status_header(status) + b"\n" + bytes(body)


def decode_answer(plain: bytes) -> tuple[int, bytes]:
    """``(status, body)`` of a v2 answer's (gunzipped) plaintext; ``ValueError`` otherwise."""
    end = plain.find(b"\n")
    if end < 0 or end > 64:
        raise ValueError("no v2 status header")
    return parse_status_header(plain[:end]), plain[end + 1 :]


def encode_chunk(kind: int, seq: int, payload: bytes) -> bytes:
    """v2: one stream chunk's plaintext, kind(1) || seq(8, big-endian) || payload."""
    if kind not in (CHUNK_HEAD, CHUNK_DATA, CHUNK_END):
        raise ValueError("unknown chunk kind")
    return _CHUNK_PREFIX.pack(kind, seq) + bytes(payload)


def decode_chunk(plain: bytes) -> tuple[int, int, bytes]:
    """``(kind, seq, payload)`` of a v2 chunk's plaintext; ``ValueError`` otherwise."""
    if len(plain) < CHUNK_PREFIX_SIZE:
        raise ValueError("a v2 chunk is shorter than its prefix")
    kind, seq = _CHUNK_PREFIX.unpack_from(plain)
    if kind not in (CHUNK_HEAD, CHUNK_DATA, CHUNK_END):
        raise ValueError("unknown chunk kind")
    return kind, seq, plain[CHUNK_PREFIX_SIZE:]


def sign_e2e_pubkey(e2e_pubkey: str, context: str) -> str | None:
    """Sign ``f"{e2e_pubkey}:{context}"`` (``context`` = the launch config id) for the claim with
    the container leaf's key (``CHUTES_TEE_TLS_KEY``, base64 PEM); returns a hex signature, or None
    when that key is unavailable.
    """
    key_b64 = os.environ.get("CHUTES_TEE_TLS_KEY")
    if not key_b64:
        logger.warning("CHUTES_TEE_TLS_KEY unset; cannot attestation-bind the CPU-TEE e2e pubkey")
        return None
    try:
        priv = load_pem_private_key(base64.b64decode(key_b64), password=None)
        data = f"{e2e_pubkey}:{context}".encode()
        if isinstance(priv, ed25519.Ed25519PrivateKey):
            sig = priv.sign(data)
        elif isinstance(priv, ec.EllipticCurvePrivateKey):
            sig = priv.sign(data, ec.ECDSA(hashes.SHA256()))
        else:  # RSA: the guest's attestation certificate key
            sig = priv.sign(data, padding.PKCS1v15(), hashes.SHA256())
        return sig.hex()
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"cpu e2e_pubkey signing failed: {exc}")
        return None


class CpuE2EContext:
    """Per-request E2E state: the client's response public key and, for streams, the stream key;
    for v2 also the request blob's digest and the next stream chunk's sequence number."""

    __slots__ = ("client_pk", "stream_key", "request_digest", "seq")

    def __init__(self) -> None:
        self.client_pk: bytes | None = None
        self.stream_key: bytes | None = None
        self.request_digest: bytes | None = None
        self.seq = 0


class CpuE2EHandle:
    """Pure-Python ML-KEM-768 e2e backend: the ``e2e_*`` methods run.py's middleware calls."""

    def __init__(self) -> None:
        self._pk: bytes | None = None
        self._sk: bytes | None = None

    @property
    def initialized(self) -> bool:
        return self._sk is not None

    def e2e_init(self) -> str | None:
        """Generate the in-TD ML-KEM-768 keypair. Returns the base64 public key (or None on failure)."""
        try:
            self._pk, self._sk = generate_keypair()
            return base64.b64encode(self._pk).decode()
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"cpu e2e_init failed: {exc}")
            self._pk = self._sk = None
            return None

    def e2e_new_ctx(self) -> "CpuE2EContext | None":
        return CpuE2EContext() if self.initialized else None

    def e2e_free_ctx(self, ctx) -> None:
        if isinstance(ctx, CpuE2EContext):
            ctx.client_pk = None
            ctx.stream_key = None
            ctx.request_digest = None

    def e2e_decrypt_request(self, ctx, raw_bytes: bytes) -> bytes | None:
        """Decrypt an e2e request blob. Returns the (still gzip-compressed) plaintext, or None."""
        if not self.initialized or not isinstance(ctx, CpuE2EContext):
            return None
        try:
            if len(raw_bytes) < MLKEM_CT_SIZE + NONCE_SIZE + TAG_SIZE:
                logger.warning("cpu e2e request blob too short")
                return None
            mlkem_ct = raw_bytes[:MLKEM_CT_SIZE]
            nonce = raw_bytes[MLKEM_CT_SIZE : MLKEM_CT_SIZE + NONCE_SIZE]
            ciphertext = raw_bytes[MLKEM_CT_SIZE + NONCE_SIZE : -TAG_SIZE]
            tag = raw_bytes[-TAG_SIZE:]
            shared_secret = mlkem_decapsulate(self._sk, mlkem_ct)
            key = _derive_key(shared_secret, mlkem_ct, INFO_REQ)
            return _chacha_open(key, nonce, ciphertext, tag)
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"cpu e2e_decrypt_request failed: {exc}")
            return None

    def e2e_set_client_pk(self, ctx, pk_bytes: bytes) -> bool:
        """Store the client's ML-KEM response public key for response/stream encryption."""
        if not isinstance(ctx, CpuE2EContext):
            return False
        ctx.client_pk = pk_bytes
        return True

    def e2e_encrypt_response(self, ctx, plaintext: bytes) -> bytes | None:
        """Encrypt an e2e response to the client's pk. Returns mlkem_ct||nonce||ct||tag, or None."""
        if not isinstance(ctx, CpuE2EContext) or not ctx.client_pk:
            return None
        try:
            mlkem_ct, shared_secret = mlkem_encapsulate(ctx.client_pk)
            key = _derive_key(shared_secret, mlkem_ct, INFO_RESP)
            nonce = os.urandom(NONCE_SIZE)
            ciphertext, tag = _chacha_seal(key, nonce, plaintext)
            return mlkem_ct + nonce + ciphertext + tag
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"cpu e2e_encrypt_response failed: {exc}")
            return None

    def e2e_stream_begin(self, ctx) -> bytes | None:
        """Begin an e2e stream: encapsulate to the client pk, derive the stream key, return mlkem_ct."""
        if not isinstance(ctx, CpuE2EContext) or not ctx.client_pk:
            return None
        try:
            mlkem_ct, shared_secret = mlkem_encapsulate(ctx.client_pk)
            ctx.stream_key = _derive_key(shared_secret, mlkem_ct, INFO_STREAM)
            return mlkem_ct
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"cpu e2e_stream_begin failed: {exc}")
            return None

    def e2e_stream_chunk(self, ctx, chunk_bytes: bytes) -> bytes | None:
        """Encrypt one stream chunk under the stream key. Returns nonce(12)||ct||tag(16), or None."""
        if not isinstance(ctx, CpuE2EContext) or not ctx.stream_key:
            return None
        try:
            nonce = os.urandom(NONCE_SIZE)
            ciphertext, tag = _chacha_seal(ctx.stream_key, nonce, chunk_bytes)
            return nonce + ciphertext + tag
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"cpu e2e_stream_chunk failed: {exc}")
            return None

    def e2e_stream_end(self, ctx) -> None:
        if isinstance(ctx, CpuE2EContext):
            ctx.stream_key = None

    # --- E2E v2 (module docstring) ---------------------------------------------------------------

    def e2e_decrypt_request_v2(self, ctx, raw_bytes: bytes) -> bytes | None:
        """Open a v2 request blob (info e2e-req-v2, the request AAD). Returns the still
        gzip-compressed plaintext and records the blob's digest in ``ctx``, or None: a v1 blob,
        a changed byte or another key never opens here."""
        if not self.initialized or not isinstance(ctx, CpuE2EContext):
            return None
        try:
            if len(raw_bytes) < MLKEM_CT_SIZE + NONCE_SIZE + TAG_SIZE:
                logger.warning("cpu e2e v2 request blob too short")
                return None
            mlkem_ct = raw_bytes[:MLKEM_CT_SIZE]
            nonce = raw_bytes[MLKEM_CT_SIZE : MLKEM_CT_SIZE + NONCE_SIZE]
            ciphertext = raw_bytes[MLKEM_CT_SIZE + NONCE_SIZE : -TAG_SIZE]
            tag = raw_bytes[-TAG_SIZE:]
            shared_secret = mlkem_decapsulate(self._sk, mlkem_ct)
            key = _derive_key(shared_secret, mlkem_ct, INFO_REQ_V2)
            plain = _chacha_open(key, nonce, ciphertext, tag, AAD_REQUEST_V2)
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"cpu e2e_decrypt_request_v2 failed: {type(exc).__name__}")
            return None
        ctx.request_digest = request_digest(raw_bytes)
        return plain

    def e2e_encrypt_response_v2(self, ctx, plaintext: bytes) -> bytes | None:
        """Seal a v2 answer (``plaintext`` = gzip(``encode_answer``)) to the client's response key,
        bound to the request's digest. Returns mlkem_ct||nonce||ct||tag, or None."""
        if not isinstance(ctx, CpuE2EContext) or not ctx.client_pk or not ctx.request_digest:
            return None
        try:
            mlkem_ct, shared_secret = mlkem_encapsulate(ctx.client_pk)
            key = _derive_key(shared_secret, mlkem_ct, INFO_RESP_V2)
            nonce = os.urandom(NONCE_SIZE)
            ciphertext, tag = _chacha_seal(key, nonce, plaintext, answer_aad(ctx.request_digest))
            return mlkem_ct + nonce + ciphertext + tag
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"cpu e2e_encrypt_response_v2 failed: {type(exc).__name__}")
            return None

    def e2e_stream_begin_v2(self, ctx) -> bytes | None:
        """Begin a v2 stream (info e2e-stream-v2; the next chunk is number 0). Returns mlkem_ct."""
        if not isinstance(ctx, CpuE2EContext) or not ctx.client_pk or not ctx.request_digest:
            return None
        try:
            mlkem_ct, shared_secret = mlkem_encapsulate(ctx.client_pk)
            ctx.stream_key = _derive_key(shared_secret, mlkem_ct, INFO_STREAM_V2)
            ctx.seq = 0
            return mlkem_ct
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"cpu e2e_stream_begin_v2 failed: {type(exc).__name__}")
            return None

    def e2e_stream_chunk_v2(self, ctx, kind: int, payload: bytes) -> bytes | None:
        """Seal the stream's next chunk (``kind``, the next sequence number, ``payload``) bound to
        the request's digest. Returns nonce(12)||ct||tag(16), or None."""
        if not isinstance(ctx, CpuE2EContext) or not ctx.stream_key or not ctx.request_digest:
            return None
        try:
            plain = encode_chunk(kind, ctx.seq, payload)
            nonce = os.urandom(NONCE_SIZE)
            ciphertext, tag = _chacha_seal(
                ctx.stream_key, nonce, plain, stream_aad(ctx.request_digest)
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"cpu e2e_stream_chunk_v2 failed: {type(exc).__name__}")
            return None
        ctx.seq += 1
        return nonce + ciphertext + tag


_cpu_e2e_handle: "CpuE2EHandle | None" = None


def get_cpu_e2e_handle() -> "CpuE2EHandle":
    """Module-level singleton CPU-TEE e2e handle (holds the in-TD ML-KEM-768 keypair)."""
    global _cpu_e2e_handle
    if _cpu_e2e_handle is None:
        _cpu_e2e_handle = CpuE2EHandle()
    return _cpu_e2e_handle
