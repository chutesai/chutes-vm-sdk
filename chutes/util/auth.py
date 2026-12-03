import heapq
import inspect
import threading
import time
import secrets
import hashlib
import orjson as json
from typing import Dict, Any
from pydantic import BaseModel
from bittensor_wallet import Keypair
from chutes.constants import (
    AUTHORIZATION_HEADER,
    USER_ID_HEADER,
    HOTKEY_HEADER,
    NONCE_HEADER,
    SIGNATURE_HEADER,
    SIG_VERSION_HEADER,
    SIG_VERSION_V2,
)
from chutes.config import get_config
from loguru import logger


def _serialize_payload(payload: Dict[str, Any] | str | None) -> tuple[Dict[str, str], str | None]:
    """Serialize a request payload to (extra_headers, payload_string) independent of any auth."""
    headers: Dict[str, str] = {}
    if payload is None:
        return headers, None
    if isinstance(payload, dict):
        headers["Content-Type"] = "application/json"

        def _default(obj):
            if inspect.isclass(obj) and issubclass(obj, BaseModel):
                return obj.model_json_schema()
            raise TypeError(f"Type is not JSON serializable: {type(obj).__name__}")

        return headers, json.dumps(payload, default=_default)
    return headers, payload


def get_signing_message(
    hotkey: str,
    nonce: str,
    payload_str: str | bytes | None,
    purpose: str | None = None,
    payload_hash: str | None = None,
) -> str:
    """Get the signing message for a given hotkey, nonce, and payload."""
    if payload_str:
        if isinstance(payload_str, str):
            payload_str = payload_str.encode()
        return f"{hotkey}:{nonce}:{hashlib.sha256(payload_str).hexdigest()}"
    elif purpose:
        return f"{hotkey}:{nonce}:{purpose}"
    elif payload_hash:
        return f"{hotkey}:{nonce}:{payload_hash}"
    else:
        raise ValueError("Either payload_str or purpose must be provided")


def generate_v2_nonce() -> str:
    """A v2 nonce: unix seconds (freshness window) + random suffix (per-request uniqueness)."""
    return f"{int(time.time())}.{secrets.token_hex(8)}"


def build_v2_message(
    signer: str, method: str, target: str, nonce: str, body_sha256: str | None
) -> str:
    """v2 signed message binding HTTP method + path."""
    return f"v2:{signer}:{method.upper()}:{target}:{nonce}:{body_sha256 or ''}"


def build_v3_instance_message(
    miner: str,
    validator: str,
    leaf_spki_sha256: str,
    method: str,
    target: str,
    nonce: str,
    body_sha256: str | None,
) -> str:
    """Instance-bound validator->instance message (``X-Chutes-Sig-Version: 3``).

    Byte-identical to the message the Chutes validator signs: ``target`` is
    the request-target as received on the wire (raw path plus ``?query``), ``leaf_spki_sha256``
    the SPKI digest of the served ``CHUTES_TEE_TLS_CERT`` (never taken from a header).
    """
    return (
        f"v3:{miner}:{validator}:{leaf_spki_sha256}:{method.upper()}:{target}:{nonce}:"
        f"{body_sha256 or ''}"
    )


def leaf_spki_sha256(cert_pem: bytes | str) -> str:
    """sha256 hex of the DER SubjectPublicKeyInfo of a PEM certificate."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    if isinstance(cert_pem, str):
        cert_pem = cert_pem.encode()
    certificate = x509.load_pem_x509_certificate(cert_pem)
    return hashlib.sha256(
        certificate.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    ).hexdigest()


class SingleUseNonceCache:
    """Process-wide single-use nonce registry for the v3 validator signature.

    One instance serves both listeners of the tenant process (the app and the log server), so a
    nonce captured on one cannot be replayed on the other. A consumed nonce stays until it could
    no longer pass the freshness window. At ``max_entries`` the entry that expires earliest is
    evicted (refusing when full would let the validator's own traffic deny service); pruning and
    eviction are expiry-ordered through a heap, since expiry is not monotonic in insertion order.
    """

    def __init__(self, leeway_seconds: int = 5, max_entries: int = 262144) -> None:
        self._used: Dict[str, float] = {}
        self._heap: list[tuple[float, str]] = []  # (expiry_ts, key), may hold stale entries
        self._leeway = leeway_seconds
        self._max_entries = max_entries
        self._lock = threading.Lock()
        self._last_capacity_warning = 0.0

    def __len__(self) -> int:
        with self._lock:
            return len(self._used)

    def clear(self) -> None:
        with self._lock:
            self._used.clear()
            self._heap.clear()

    def _pop_earliest(self) -> str | None:
        """Remove and return the live key with the earliest expiry (skipping stale heap rows)."""
        while self._heap:
            expiry_ts, key = heapq.heappop(self._heap)
            if self._used.get(key) == expiry_ts:
                del self._used[key]
                return key
        return None

    def _prune(self, now: float) -> None:
        while self._heap:
            expiry_ts, key = self._heap[0]
            if self._used.get(key) != expiry_ts:  # stale row (evicted or re-recorded): drop
                heapq.heappop(self._heap)
                continue
            if expiry_ts + self._leeway >= now:
                break  # the earliest-expiring live entry is still valid: so is every other
            heapq.heappop(self._heap)
            del self._used[key]

    def consume(self, key: str, expiry_ts: float) -> bool:
        """Record ``key`` as used until ``expiry_ts``. Returns False if it was already consumed."""
        now = time.time()
        with self._lock:
            self._prune(now)
            if key in self._used:
                return False
            if len(self._used) >= self._max_entries:
                self._pop_earliest()
                if now - self._last_capacity_warning >= 60:
                    self._last_capacity_warning = now
                    logger.warning("nonce cache at capacity; earliest-expiring entry evicted")
            self._used[key] = expiry_ts
            heapq.heappush(self._heap, (expiry_ts, key))
            return True


def sign_request(
    payload: Dict[str, Any] | str | None = None,
    purpose: str = None,
    method: str = None,
    path: str = None,
    api_key: str | None = None,
):
    """Generate a signed request.

    With ``method`` and ``path``, a v2 signature binding them with a single-use nonce
    (``X-Chutes-Sig-Version: 2``; ``purpose`` is dropped); otherwise v1. An explicit ``api_key`` is
    sent as a bearer token instead (a deployed chute has no hotkey seed); it is never read from
    CHUTES_API_KEY here, which would switch every other signer to bearer auth.
    """
    if api_key:
        headers, payload_string = _serialize_payload(payload)
        headers[AUTHORIZATION_HEADER] = f"Bearer {api_key}"
        return headers, payload_string

    config = get_config()
    use_v2 = path is not None
    nonce = generate_v2_nonce() if use_v2 else str(int(time.time()))
    headers = {
        USER_ID_HEADER: config.auth.user_id,
        HOTKEY_HEADER: config.auth.hotkey_ss58address,
        NONCE_HEADER: nonce,
    }
    extra_headers, payload_string = _serialize_payload(payload)
    headers.update(extra_headers)

    if use_v2:
        body_sha256 = (
            hashlib.sha256(
                payload_string.encode() if isinstance(payload_string, str) else payload_string
            ).hexdigest()
            if payload_string
            else None
        )
        resolved_method = (method or ("POST" if payload_string else "GET")).upper()
        signature_string = build_v2_message(
            config.auth.hotkey_ss58address, resolved_method, path, nonce, body_sha256
        )
        headers[SIG_VERSION_HEADER] = SIG_VERSION_V2
    elif payload is not None:
        signature_string = get_signing_message(
            config.auth.hotkey_ss58address,
            nonce,
            payload_str=payload_string,
            purpose=None,
        )
    else:
        signature_string = get_signing_message(
            config.auth.hotkey_ss58address, nonce, payload_str=None, purpose=purpose
        )
    logger.debug(f"Signing message: {signature_string}")
    keypair = Keypair.create_from_seed(config.auth.hotkey_seed)
    headers[SIGNATURE_HEADER] = keypair.sign(signature_string.encode()).hex()
    return headers, payload_string
