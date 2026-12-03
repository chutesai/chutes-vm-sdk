"""The runtime's side of E2E v2: where it is required, and what a v2 request must bind.

The wire format is ``chutes.entrypoint.cpu_e2e``'s; the caller's side is
``chutes.endpoint.crypto``. v2 is required in a job's runtime only (the launch's signed
``job_id``, never a request header; the runtime statement reports it as ``workload.kind``); every
other runtime uses v1.

:func:`open_request` checks, against its own state and the authenticated envelope only: the blob
opens as v2; the envelope is exactly :data:`cpu_e2e.REQUEST_FIELDS`; ``endpoint_id`` and
``instance_id`` are this launch's; ``path`` and ``stream`` name a route this runtime serves (and
the request goes to exactly that route); ``ts`` is inside the window and ``nonce`` is new
(:class:`ReplayCache`, consumed only after every other check).

The replay cache keeps a nonce until its request can no longer pass the window (at most 180 s)
and never evicts a live one: at :data:`REPLAY_CACHE_MAX` it refuses ``503 e2e_v2_busy`` with
``Retry-After``, so overload is denial only, never a replay. A restarted runtime has a new ML-KEM
key, so no earlier request opens there.
"""

from __future__ import annotations

import base64
import binascii
import heapq
import re
import threading
import time
import zlib
from dataclasses import dataclass
from typing import Optional

import orjson as json

from chutes.entrypoint import cpu_e2e

# The caller's clock may be this many seconds behind or ahead of this runtime's (callers are
# NTP-synced servers); see the module docstring for the relation to the cache size and the rate.
MAX_AGE_SECONDS = 120
MAX_FUTURE_SECONDS = 60
REPLAY_CACHE_MAX = 65536
MAX_REQUEST_PLAINTEXT = 64 * 1024 * 1024
# 32 random bytes, base64url without padding (``secrets.token_urlsafe(32)``).
NONCE = re.compile(r"[A-Za-z0-9_-]{43}")
MAX_PATH = 256
MAX_ID = 256
RESPONSE_PK_BYTES = 1184


class Refusal(Exception):
    """A v2 request the runtime refuses, before the application sees it (``retry_after``: the
    seconds after which a busy refusal may pass)."""

    def __init__(self, status: int, code: str, retry_after: Optional[int] = None):
        self.status, self.code, self.retry_after = status, code, retry_after
        super().__init__(f"{status} {code}")


@dataclass(frozen=True)
class Identity:
    """Whether this runtime requires v2, and the endpoint and instance it is."""

    required: bool = False
    endpoint_id: Optional[str] = None
    instance_id: Optional[str] = None


_identity = Identity()


def configure(token_data: dict, claim_answer: dict) -> Identity:
    """Set this runtime's E2E identity from its launch: v2 is required when the launch is a job
    (the signed token's ``job_id`` claim, or the claim answer's); the endpoint is the token's
    ``chute_id``, the instance the claim answer's ``instance_id``."""
    global _identity
    token_data = token_data if isinstance(token_data, dict) else {}
    claim_answer = claim_answer if isinstance(claim_answer, dict) else {}
    job = bool(token_data.get("job_id") or claim_answer.get("job_id"))
    endpoint_id = token_data.get("chute_id")
    instance_id = claim_answer.get("instance_id")
    _identity = Identity(
        required=job,
        endpoint_id=endpoint_id if isinstance(endpoint_id, str) and endpoint_id else None,
        instance_id=instance_id if isinstance(instance_id, str) and instance_id else None,
    )
    return _identity


def identity() -> Identity:
    return _identity


def required() -> bool:
    """True when every E2E request to this runtime must be v2 (a job's runtime)."""
    return _identity.required


def _now_ms() -> int:
    return int(time.time() * 1000)


class ReplayCache:
    """The admitted v2 nonces (module docstring): each until its ``ts`` leaves the window, at most
    ``max_entries`` live ones (then busy); a request not newer than a forgotten entry is refused
    as stale."""

    def __init__(
        self,
        max_entries: int = REPLAY_CACHE_MAX,
        max_age_ms: int = MAX_AGE_SECONDS * 1000,
        max_future_ms: int = MAX_FUTURE_SECONDS * 1000,
    ):
        self.max_entries = max_entries
        self.max_age_ms = max_age_ms
        self.max_future_ms = max_future_ms
        self._seen: dict[str, int] = {}
        self._heap: list[tuple[int, str]] = []
        self.floor = -1
        self._lock = threading.Lock()

    def __len__(self) -> int:
        return len(self._seen)

    def clear(self) -> None:
        with self._lock:
            self._seen.clear()
            self._heap.clear()
            self.floor = -1

    def _expire(self, now_ms: int) -> None:
        """Forget the entries that left the window (their ``ts`` is older than the past window):
        the floor rises only to such a ``ts``, never to a time a fresh request could carry."""
        while self._heap and self._heap[0][0] < now_ms - self.max_age_ms:
            ts, nonce = heapq.heappop(self._heap)
            del self._seen[nonce]
            self.floor = max(self.floor, ts)

    def _check(self, nonce: str, ts: int, now_ms: int) -> None:
        self._expire(now_ms)
        if ts < now_ms - self.max_age_ms or ts <= self.floor:
            raise Refusal(400, "e2e_v2_stale")
        if ts > now_ms + self.max_future_ms:
            raise Refusal(400, "e2e_v2_from_the_future")
        if nonce in self._seen:
            raise Refusal(409, "e2e_v2_replayed")

    def admit(self, nonce: str, ts: int, now_ms: int) -> None:
        """Admit ``nonce`` once, or raise :class:`Refusal`: stale, future, replayed, or busy
        (``503 e2e_v2_busy``) while ``max_entries`` live nonces are kept."""
        with self._lock:
            self._check(nonce, ts, now_ms)
            if len(self._seen) >= self.max_entries:
                # Every kept entry may still be replayed: none is evicted. Busy until the oldest
                # leaves the window.
                leaves = self._heap[0][0] + self.max_age_ms - now_ms
                limit = (self.max_age_ms + self.max_future_ms) // 1000
                raise Refusal(503, "e2e_v2_busy", min(max(1, -(-leaves // 1000)), limit))
            self._seen[nonce] = ts
            heapq.heappush(self._heap, (ts, nonce))


REPLAY = ReplayCache()


def _gunzip(data: bytes, limit: int = MAX_REQUEST_PLAINTEXT) -> bytes:
    inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        plain = inflater.decompress(data, limit + 1)
    except zlib.error:
        raise Refusal(400, "e2e_v2_malformed") from None
    if len(plain) > limit or inflater.unconsumed_tail or not inflater.eof or inflater.unused_data:
        raise Refusal(400, "e2e_v2_malformed")
    return plain


def _text(value, limit) -> bool:
    return isinstance(value, str) and 0 < len(value) <= limit and value.isprintable()


def parse_envelope(plain: bytes) -> dict:
    """The v2 envelope of a decrypted (gunzipped) request: exactly its fields, each of its type,
    or :class:`Refusal` ``e2e_v2_malformed``."""
    try:
        value = json.loads(plain)
    except json.JSONDecodeError:
        raise Refusal(400, "e2e_v2_malformed") from None
    if (
        not isinstance(value, dict)
        or set(value) != cpu_e2e.REQUEST_FIELDS
        or type(value["v"]) is not int
        or value["v"] != cpu_e2e.V2
        or not _text(value["endpoint_id"], MAX_ID)
        or not _text(value["instance_id"], MAX_ID)
        or not _text(value["path"], MAX_PATH)
        or not value["path"].startswith("/")
        or type(value["stream"]) is not bool
        or not isinstance(value["nonce"], str)
        or NONCE.fullmatch(value["nonce"]) is None
        or type(value["ts"]) is not int
        or not isinstance(value["e2e_response_pk"], str)
        or not isinstance(value["body"], dict)
    ):
        raise Refusal(400, "e2e_v2_malformed")
    try:
        response_pk = base64.b64decode(value["e2e_response_pk"], validate=True)
    except (binascii.Error, ValueError):
        raise Refusal(400, "e2e_v2_malformed") from None
    if len(response_pk) != RESPONSE_PK_BYTES:
        raise Refusal(400, "e2e_v2_malformed")
    value["e2e_response_pk"] = response_pk
    return value


@dataclass
class Opened:
    """An admitted v2 request: the body the application gets and the route it is served on."""

    body: dict
    path: str
    stream: bool
    internal_path: str


def check_binding(
    envelope: dict,
    *,
    presented_path: Optional[str],
    method: str,
    routes: dict,
    own: Optional[Identity] = None,
) -> str:
    """The internal route the envelope binds, after the identity and route checks (not the
    replay check). ``routes``: this runtime's E2E map ``(public path, method, stream) -> internal
    path``; ``presented_path``: the path the relay presented (refused unless it is the bound
    one)."""
    own = own or _identity
    if not own.endpoint_id or not own.instance_id:
        raise Refusal(503, "e2e_v2_identity_unknown")
    if envelope["endpoint_id"] != own.endpoint_id:
        raise Refusal(403, "e2e_v2_wrong_endpoint")
    if envelope["instance_id"] != own.instance_id:
        raise Refusal(403, "e2e_v2_wrong_instance")
    if method.upper() != "POST":
        raise Refusal(405, "e2e_v2_method")
    if presented_path != envelope["path"]:
        raise Refusal(403, "e2e_v2_wrong_path")
    internal = routes.get((envelope["path"], "POST", envelope["stream"]))
    if not internal:
        raise Refusal(404, "e2e_v2_route_not_served")
    if bool(envelope["body"].get("stream", False)) is not envelope["stream"]:
        raise Refusal(400, "e2e_v2_stream_mismatch")
    return internal


def open_request(
    handle,
    ctx,
    blob: bytes,
    *,
    presented_path: Optional[str],
    method: str,
    routes: dict,
    cache: Optional[ReplayCache] = None,
    now_ms: Optional[int] = None,
    own: Optional[Identity] = None,
) -> Opened:
    """Open, check and admit one v2 request (module docstring), or raise :class:`Refusal`. On
    success the client's response key is set in ``ctx``. ``cache``, ``now_ms`` and ``own``
    default to this process's replay cache, clock and identity."""
    plain = handle.e2e_decrypt_request_v2(ctx, blob)
    if not plain:
        raise Refusal(400, "e2e_v2_undecryptable")
    envelope = parse_envelope(_gunzip(plain))
    internal = check_binding(
        envelope, presented_path=presented_path, method=method, routes=routes, own=own
    )
    (cache if cache is not None else REPLAY).admit(
        envelope["nonce"], envelope["ts"], _now_ms() if now_ms is None else now_ms
    )
    if not handle.e2e_set_client_pk(ctx, envelope["e2e_response_pk"]):
        raise Refusal(500, "e2e_v2_context")
    return Opened(
        body=envelope["body"],
        path=envelope["path"],
        stream=envelope["stream"],
        internal_path=internal,
    )


def refusal_body(exc: Refusal) -> dict:
    """The plaintext refusal's JSON (the endpoint routes' ``{"detail": {"code": …}}`` shape)."""
    return {"detail": {"code": exc.code}}
