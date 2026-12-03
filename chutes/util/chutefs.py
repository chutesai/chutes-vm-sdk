"""ChuteFS SDK: peer-first model fetch (in-chute) and a confidential-volume client (user-side).

``fetch_model(repo_id, revision)``, called from a chute's on_startup before the HuggingFace pull,
has this host's attested storage TD ensure the repo with a one-use capability (the TD consumes the
capability) and streams the files from the TD's public model-file route into the local HF cache
over TLS pinned to the storage TD's validator-vouched attested certificate, verifying each file's
hash; on False the caller falls back to ``snapshot_download``. ``ChuteFSClient`` moves volume
bytes directly to attested storage TDs; the validator coordinates only metadata and key custody.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import ssl
import tempfile
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import AsyncIterator, Dict, List, Literal, Optional

import aiohttp
from loguru import logger
from yarl import URL

from chutes.config import get_config, get_generic_config
from chutes.exception import AuthenticationRequired, NotConfigured
from chutes.util.api import api_connector, api_session, api_ssl_context
from chutes.util.auth import sign_request
from chutes.util.hf import (
    CacheVerificationError,
    fetch_repo_manifest,
    verify_cache,
)
from chutes.util.cache_fs import (
    CacheRevisionLock,
    acquire_revision_lock_async,
    create_stage_repo,
    fsync_stage_repo,
    link_stage_file,
    open_stage_blob,
    publish_staged_revision,
    release_revision_lock_async,
    remove_stage_repo,
    run_blocking_cancellation_safe,
    write_ref_atomic,
)
from chutes.util.launch_context import (
    LaunchContextError,
    _get_launch_session_state,
    _parse_context,
    _validate_session_payload,
    get_launch_context,
)


class ChuteFSError(Exception):
    pass


class ChuteFSPutError(ChuteFSError):
    """A failed PUT whose logical request ID is safe to replay."""

    def __init__(self, message: str, *, request_id: str) -> None:
        super().__init__(message)
        self.request_id = request_id


class _PeerGrantRejected(ChuteFSError):
    """A storage peer rejected a grant that may belong to a retired session generation."""


class ChuteFSGenerationConflictError(ChuteFSError):
    """Every storage peer already holds different bytes for this upload generation.

    Not replayable: a same-request-id retry reaches the same generation. Start a new PUT.
    """


class _GenerationPlaintextConflict(ChuteFSError):
    """A storage peer holds this upload generation with a different plaintext (409)."""


_SHA256_HEX = frozenset("0123456789abcdef")


def _plaintext_conflict_code(text: str) -> bool:
    """Whether a storage peer's 409 body is the typed ``generation_plaintext_conflict``."""
    try:
        detail = json.loads(text).get("detail")
    except (ValueError, AttributeError):
        return False
    return isinstance(detail, dict) and detail.get("code") == "generation_plaintext_conflict"


def _is_sha256_hex(value) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in _SHA256_HEX for character in value)
    )


@dataclass(frozen=True)
class ModelFetchOutcome:
    """Where one model revision's bytes came from, or why ChuteFS could not serve them.

    ``served_by`` is ``chutefs`` (streamed and verified from an attested storage TD),
    ``local_cache`` (a complete content-verified snapshot already present) or ``unavailable``
    (``reason`` names the failure class, e.g. ``capability_denied:<status>`` or
    ``client_error:<ExceptionType>``). ``fetch_model`` returns this as a boolean.
    """

    served_by: Literal["chutefs", "local_cache", "unavailable"]
    reason: Optional[str] = None
    peer_server_id: Optional[str] = None
    request_id: Optional[str] = None
    capability_id: Optional[str] = None

    @property
    def fetched(self) -> bool:
        return self.served_by in {"chutefs", "local_cache"}


# --- TLS contexts ------------------------------------------------------------------------------


def _attested_client_ctx_for_peer(peer_pem: str) -> ssl.SSLContext:
    """Present this TD's attested cert + pin the peer's attested cert (in-chute peer connections)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cadata=peer_pem)
    cert_b64 = os.environ.get("CHUTES_TEE_TLS_CERT")
    key_b64 = os.environ.get("CHUTES_TEE_TLS_KEY")
    if cert_b64 and key_b64:
        shm = "/dev/shm" if os.path.isdir("/dev/shm") else None
        cert_path = key_path = None
        try:
            fd, cert_path = tempfile.mkstemp(dir=shm, suffix="_cert.pem")
            with os.fdopen(fd, "wb") as fh:
                fh.write(base64.b64decode(cert_b64))
            fd, key_path = tempfile.mkstemp(dir=shm, suffix="_key.pem")
            with os.fdopen(fd, "wb") as fh:
                fh.write(base64.b64decode(key_b64))
            ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
        finally:
            for p in (cert_path, key_path):
                if p and os.path.exists(p):
                    os.unlink(p)
    return ctx


def _single_certificate(pem) -> tuple:
    """An exact single-certificate pin for an API-supplied PEM.

    The text must hold exactly one certificate and nothing else (one ``-----BEGIN`` line, only
    whitespace around the block): every certificate in a PEM becomes a trust anchor, so an
    added certificate would let another server terminate the pinned connection. Returns that
    certificate's re-encoded PEM (the only trust anchor a context is built from) and the sha256
    of its DER SubjectPublicKeyInfo.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    refused = ChuteFSError("storage peer PEM must hold exactly one certificate")
    begin, end = "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----"
    if not isinstance(pem, str) or pem.count("-----BEGIN ") != 1 or pem.count("-----END ") != 1:
        raise refused
    start, stop = pem.find(begin), pem.find(end)
    if start < 0 or stop < start or pem[:start].strip() or pem[stop + len(end):].strip():
        raise refused
    try:
        certificates = x509.load_pem_x509_certificates(pem.encode("ascii"))
    except ValueError as exc:
        raise refused from exc
    if len(certificates) != 1:
        raise refused
    certificate = certificates[0]
    spki = certificate.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return (
        certificate.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        hashlib.sha256(spki).hexdigest(),
    )


def _server_pin_ctx(peer: Dict) -> ssl.SSLContext:
    """Pin a storage TD's attested cert (verify the server only), for a client outside a TD.

    ``peer["attested_cert"]`` must be exactly one certificate whose SPKI equals the peer
    entry's ``cert_pubkey_hash``; the context trusts only its re-encoded PEM. Anything else
    raises ``ChuteFSError`` before any request.
    """
    certificate_pem, spki = _single_certificate(peer.get("attested_cert"))
    if spki != peer.get("cert_pubkey_hash"):
        raise ChuteFSError("storage peer certificate differs from its validator pin")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cadata=certificate_pem)
    return ctx


# --- requester capabilities for custody volume reads ------------------------------------------

# The agent's read-only capability directory (a directory bind mount, so renewals stay visible).
CUSTODY_CAPABILITY_DIR = Path("/run/chutes/custody")
REQUESTER_CAPABILITY_MAX_BYTES = 8 * 1024 * 1024
REQUESTER_REQUEST_SCHEMA = "chutes.chutefs-requester-request"


def _requester_capability(policy_id) -> Dict:
    """The authority-signed ``object_get`` capability the agent wrote for ``policy_id``."""
    from chutes.util.custody_contracts import CustodySignedDocumentV1

    if not _is_sha256_hex(policy_id):
        raise ChuteFSError("Validator returned an invalid custody policy id.")
    refused = ChuteFSError("custody volume reads require a requester capability")
    path = CUSTODY_CAPABILITY_DIR / f"requester-capability.{policy_id}.json"
    try:
        with open(path, "rb") as fh:
            raw = fh.read(REQUESTER_CAPABILITY_MAX_BYTES + 1)
    except OSError as exc:
        raise refused from exc
    if len(raw) > REQUESTER_CAPABILITY_MAX_BYTES:
        raise refused
    try:
        document = json.loads(raw)
        CustodySignedDocumentV1.model_validate(document)
    except ValueError as exc:
        raise refused from exc
    return document


def _signed_requester(capability: Dict, *, peer: Dict, request: Dict) -> Dict:
    """The direct-path block (no relay): signed with the workload's delegated leaf for this
    storage TD's server id and the SPKI of the one certificate ``_server_pin_ctx`` pins (never
    the validator's string)."""
    from cryptography.hazmat.primitives import serialization

    from chutes.util.custody_contracts import CustodySignedDocumentV1
    from chutes.util.custody_crypto import sign_document, unsigned_document

    cert_b64 = os.environ.get("CHUTES_TEE_TLS_CERT")
    key_b64 = os.environ.get("CHUTES_TEE_TLS_KEY")
    if not (cert_b64 and key_b64):
        raise ChuteFSError(
            "custody volume reads require the attestation-bound workload certificate"
        )
    _, storage_spki = _single_certificate(peer.get("attested_cert"))
    try:
        certificate = base64.b64decode(cert_b64, validate=True).decode("ascii")
        key = serialization.load_pem_private_key(
            base64.b64decode(key_b64, validate=True), password=None
        )
        capability_id = unsigned_document(
            CustodySignedDocumentV1.model_validate(capability)
        )["capability_id"]
    except (ValueError, TypeError, KeyError) as exc:
        raise ChuteFSError("custody requester identity is unavailable") from exc
    document = {
        "schema": REQUESTER_REQUEST_SCHEMA,
        "version": 1,
        "server_id": peer["server_id"],
        "storage_cert_pubkey_hash": storage_spki,
        "volume_id": request["volume_id"],
        "object_id": request["object_id"],
        "generation": request["generation"],
        "grant_sha256": hashlib.sha256(request["grant"].encode("utf-8")).hexdigest(),
        "capability_id": capability_id,
        "ts": int(time.time()),
    }
    return {
        "capability": capability,
        "certificate": certificate,
        "request": sign_document(document, key).model_dump(mode="json"),
    }


def _object_get_body(peer: Dict, volume_id: str, located: Dict, grant: str) -> Dict:
    """The ``POST /storage/object/get`` body; a custody volume (the locate answer names a
    ``policy_id``) adds the ``requester`` block: on the relay path the capability only (the
    relay signs for the storage TD it pins), on the direct path the full signed block."""
    body = {
        "volume_id": volume_id,
        "object_id": located["object_id"],
        "generation": located["generation"],
        "grant": grant,
        "salt": located.get("salt"),
        **({"key_epoch": located["key_epoch"], "policy_id": located.get("policy_id")} if located.get("key_epoch") is not None else {}),
    }
    if body.get("policy_id") is None:
        return body
    from chutes.util.control_relay import socket_path

    capability = _requester_capability(body["policy_id"])
    if socket_path():
        body["requester"] = {"capability": capability}
    else:
        body["requester"] = _signed_requester(capability, peer=peer, request=body)
    return body


def _in_chute_validator_ctx() -> Optional[ssl.SSLContext]:
    """TD-native mTLS/pinning, or the configured CA or system WebPKI for callers outside a TD."""
    from chutes.entrypoint._shared import (
        cpu_tee_client_ssl_context,
        is_cpu_tee_env,
        is_td_native_env,
        pinned_validator_ssl_context,
    )

    cert_b64 = os.environ.get("CHUTES_TEE_TLS_CERT")
    key_b64 = os.environ.get("CHUTES_TEE_TLS_KEY")
    if (is_cpu_tee_env() or is_td_native_env()) and not (
        cert_b64 and key_b64 and os.environ.get("CHUTES_API_CA_B64")
    ):
        raise ChuteFSError(
            "TD-native validator access requires a measured pinned CA and the "
            "attestation-bound client certificate and key."
        )
    if cert_b64 or key_b64:
        if not (cert_b64 and key_b64 and os.environ.get("CHUTES_API_CA_B64")):
            raise ChuteFSError(
                "Attested validator access requires HTTPS, a measured pinned CA, "
                "and a complete client certificate and key."
            )
        context = cpu_tee_client_ssl_context()
        if context is None:
            raise ChuteFSError(
                "Attested validator TLS context is unavailable despite configured TEE identity."
            )
        return context
    # The configured CA or system WebPKI applies only to callers without an attested identity
    # (non-TEE, and GPU containers without one). A TD-native env follows the CPU rules above and
    # fails closed.
    if not (is_cpu_tee_env() or is_td_native_env()):
        return api_ssl_context()
    context = pinned_validator_ssl_context()
    if context is None:
        raise ChuteFSError(
            "TD-native validator access requires a measured pinned certificate or CA."
        )
    return context


def _require_secure_attested_validator_url(
    base: str,
    *,
    force_attested: bool = False,
) -> None:
    """Reject plaintext or incompletely pinned validator channels before any I/O."""
    from chutes.entrypoint._shared import is_cpu_tee_env, is_td_native_env

    cert_b64 = os.environ.get("CHUTES_TEE_TLS_CERT")
    key_b64 = os.environ.get("CHUTES_TEE_TLS_KEY")
    attested_client = bool(cert_b64 or key_b64)
    # TD-native envs are never exempt: they follow the exact CPU fail-closed rules.
    if not (
        force_attested or is_cpu_tee_env() or is_td_native_env() or attested_client
    ):
        return
    try:
        parsed = URL(base)
        scheme = parsed.scheme.lower()
        host = parsed.host
    except (TypeError, ValueError) as exc:
        raise ChuteFSError("Attested validator URL is invalid.") from exc
    if scheme != "https" or not host:
        raise ChuteFSError(
            "CPU-TEE and attested validator access requires an HTTPS URL."
        )
    if not (
        cert_b64 and key_b64 and os.environ.get("CHUTES_API_CA_B64")
    ):
        raise ChuteFSError(
            "CPU-TEE and attested validator access requires a measured pinned CA "
            "and the attestation-bound client certificate and key."
        )


def _in_chute_validator_connector() -> Optional[aiohttp.TCPConnector]:
    """A fresh connector pinning the validator identity inside a CPU-TEE chute, as
    ``fetch_model`` does (the host could otherwise MITM the call and substitute the peer
    ``attested_cert``s the client trusts). Off-TD it uses the configured private API CA, else
    WebPKI.
    """
    from chutes.util.control_relay import socket_path
    if socket_path():
        return None
    ctx = _in_chute_validator_ctx()
    return api_connector(ssl_context=ctx) if ctx is not None else None


# --- model distribution (in-chute) -------------------------------------------------------------


def _validator_base() -> str:
    from chutes.entrypoint._shared import is_tee_env

    configured = (os.environ.get("CHUTES_MANAGED_CONTROL_URL") or os.environ.get("CHUTES_API_URL") or "").strip()
    if is_tee_env() and not configured:
        raise CacheVerificationError(
            "CHUTES_API_URL is required for peer-first operation in a TEE.",
            reason="pinned_channel_unavailable",
        )
    base = (configured or get_generic_config().api_base_url).rstrip("/")
    try:
        _require_secure_attested_validator_url(base)
    except ChuteFSError as exc:
        raise CacheVerificationError(
            str(exc),
            reason="pinned_channel_unavailable",
        ) from exc
    return base


def _validator_connector() -> Optional[aiohttp.TCPConnector]:
    from chutes.util.control_relay import socket_path
    if socket_path():
        return None
    from chutes.entrypoint._shared import is_cpu_tee_env

    base = _validator_base()
    context = _in_chute_validator_ctx()
    if is_cpu_tee_env() and base.lower().startswith("https://") and context is None:
        raise CacheVerificationError(
            "Pinned validator TLS context is unavailable in a TEE.",
            reason="pinned_channel_unavailable",
        )
    return api_connector(ssl_context=context) if context is not None else None


class _NonJsonValidatorResponse(Exception):
    """A validator route answered 200 with a body that is not JSON (e.g. a front proxy page).

    Carries the typed outcome reason so the fetch reports it exactly instead of letting the
    aiohttp ``ContentTypeError`` reach the blanket handler.
    """

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


async def _validator_json(response: aiohttp.ClientResponse, reason: str):
    """``response.json()`` that never raises an aiohttp ``ClientResponseError`` subclass."""
    try:
        return await response.json()
    except (aiohttp.ContentTypeError, ValueError) as exc:
        raise _NonJsonValidatorResponse(reason) from exc


def _exception_detail(exc: BaseException) -> str:
    """A log-safe description of a swallowed exception.

    Never ``repr``: the repr of any aiohttp ``ClientResponseError`` (``ContentTypeError``
    included) embeds ``request_info.headers`` and therefore the ``Authorization: Bearer``
    launch JWT presented to the validator. ``str`` carries only status/message/url.
    """
    if isinstance(exc, aiohttp.ClientResponseError):
        return f"{exc.status} {exc.message} url={exc.request_info.real_url}"
    return str(exc)


async def _storage_peer(
    session: aiohttp.ClientSession,
    repo_id: str,
    revision: str,
) -> Optional[Dict]:
    """Prefer this enrolled host's storage TD; otherwise query holders of the immutable commit."""
    host_id = (os.environ.get("CHUTES_HOST_ID") or "").strip()
    if host_id:
        local_path = "/storage/peers/local"
        async with session.get(
            f"{_validator_base()}{local_path}", params={"host_id": host_id}
        ) as response:
            if response.status == 200:
                peers = (await _validator_json(response, "peer_discovery_non_json")).get(
                    "peers", []
                )
                if peers:
                    return peers[0]
            else:
                logger.warning(
                    f"ChuteFS peer discovery {local_path} returned HTTP {response.status}."
                )

    # Let the validator prefer the caller's current attested storage sibling, then existing remote
    # holders, then a healthy cold target. This preserves local-first routing without accepting a
    # forgeable host id from GPU containers.
    target_path = "/storage/peers/model-target"
    async with session.get(
        f"{_validator_base()}{target_path}",
        params={"repo_id": repo_id, "revision": revision},
    ) as response:
        if response.status != 200:
            logger.warning(
                f"ChuteFS target discovery {target_path} returned HTTP {response.status}."
            )
        else:
            peers = (await _validator_json(response, "peer_discovery_non_json")).get(
                "peers", []
            )
            if peers:
                return peers[0]

    # A transient target-selection failure still permits a remote current holder.
    model_path = "/storage/peers/model"
    async with session.get(
        f"{_validator_base()}{model_path}",
        params={"repo_id": repo_id, "revision": revision},
    ) as response:
        if response.status != 200:
            logger.warning(
                f"ChuteFS peer discovery {model_path} returned HTTP {response.status}."
            )
            return None
        peers = (await _validator_json(response, "peer_discovery_non_json")).get("peers", [])
        return peers[0] if peers else None


async def _peer_cert(session: aiohttp.ClientSession, server_id: str) -> Optional[str]:
    async with session.get(
        f"{_validator_base()}/storage/peers/cert/{server_id}"
    ) as resp:
        if resp.status != 200:
            return None
        return (await _validator_json(resp, "peer_cert_non_json")).get("attested_cert")


async def _issue_model_capability(
    session: aiohttp.ClientSession,
    target_server_id: str,
    request_id: str,
    repo_id: str,
    revision: str,
    requested_revision: str,
) -> tuple[Optional[Dict], Optional[int]]:
    """Issue one exact ensure capability; returns (issue JSON or None, HTTP status or None).

    The whole issue document (``capability``, ``capability_id``, ``expires_at``) is returned so
    the outcome can record the capability id; the status lets the caller name a denial exactly.
    """
    from chutes.entrypoint._shared import get_launch_token

    launch_token = get_launch_token()
    if not launch_token:
        return None, None
    async with session.post(
        f"{_validator_base()}/storage/model/capabilities",
        headers={"Authorization": f"Bearer {launch_token}"},
        json={
            "target_server_id": target_server_id,
            "request_id": request_id,
            "repo_id": repo_id,
            "revision": revision,
            "requested_revision": requested_revision,
        },
    ) as resp:
        if resp.status != 200:
            logger.warning(f"ChuteFS capability issuance returned HTTP {resp.status}.")
            return None, resp.status
        issued = await _validator_json(resp, "capability_non_json")
        if not isinstance(issued, dict) or not issued.get("capability"):
            return None, resp.status
        return issued, resp.status


async def _launch_model_access(
    session: aiohttp.ClientSession,
    request_id: str,
    repo_id: str,
    revision: str,
    requested_revision: str,
) -> tuple[Optional[Dict], Optional[int]]:
    """Use the verified launch JWT for a narrowly scoped non-CPU/GPU model target capability.

    Returns (payload or None, HTTP status or None) so a denial is reported with its status.
    """
    from chutes.entrypoint._shared import get_launch_token

    launch_token = get_launch_token()
    if not launch_token:
        return None, None
    async with session.post(
        f"{_validator_base()}/storage/model/access",
        headers={"Authorization": f"Bearer {launch_token}"},
        json={
            "request_id": request_id,
            "repo_id": repo_id,
            "revision": revision,
            "requested_revision": requested_revision,
        },
    ) as response:
        if response.status != 200:
            logger.warning(
                f"ChuteFS launch-bound model access returned HTTP {response.status}."
            )
            return None, response.status
        payload = await _validator_json(response, "launch_access_non_json")
        peer = payload.get("peer")
        if not isinstance(peer, dict) or not payload.get("capability"):
            return None, response.status
        return payload, response.status


def _safe_relative_path(value: str, field: str) -> Path:
    if (
        not value
        or "\x00" in value
        or "\\" in value
        or value.startswith("/")
        or any(segment in {"", ".", ".."} for segment in value.split("/"))
    ):
        raise ValueError(f"invalid {field}")
    return Path(*value.split("/"))


def _write_descriptor_all(descriptor: int, payload: bytes) -> None:
    view = memoryview(payload)
    offset = 0
    while offset < len(view):
        written = os.write(descriptor, view[offset:])
        if written <= 0:
            raise OSError("short cache blob write")
        offset += written


def _fsync_descriptor(descriptor: int) -> None:
    os.fsync(descriptor)


def _write_ref_atomic(
    repo_root: Path,
    revision: str,
    commit_hash: str,
    *,
    _cache_lock: Optional[CacheRevisionLock] = None,
) -> None:
    write_ref_atomic(
        repo_root,
        revision,
        commit_hash,
        cache_lock=_cache_lock,
    )


def _promote_staged_repo(
    stage_root: Path,
    repo_root: Path,
    *,
    commit_hash: str,
    requested_revision: str,
    _cache_lock: Optional[CacheRevisionLock] = None,
) -> None:
    """Publish one revision with no missing-target replacement window."""
    publish_staged_revision(
        stage_root,
        repo_root,
        commit_hash,
        requested_revision,
        cache_lock=_cache_lock,
    )


async def _promote_staged_repo_async(
    stage_root: Path,
    repo_root: Path,
    *,
    commit_hash: str,
    requested_revision: str,
    _cache_lock: CacheRevisionLock,
) -> None:
    """Publish and drain its worker before cancellation may trigger cleanup."""
    await run_blocking_cancellation_safe(
        _promote_staged_repo,
        stage_root,
        repo_root,
        commit_hash=commit_hash,
        requested_revision=requested_revision,
        _cache_lock=_cache_lock,
    )


async def fetch_model(
    repo_id: str,
    revision: str = "main",
    cache_dir: str = "/cache",
    manifest: Optional[Dict] = None,
    _cache_lock: Optional[CacheRevisionLock] = None,
) -> bool:
    """Fetch and publish one revision while owning its repo and revision locks.

    The boolean form of :func:`fetch_model_outcome`: True when the bytes came from
    ChuteFS or were already present and content-verified locally; False when the caller should
    fall back to the verified HuggingFace download.
    """
    outcome = await fetch_model_outcome(
        repo_id,
        revision,
        cache_dir=cache_dir,
        manifest=manifest,
        _cache_lock=_cache_lock,
    )
    return outcome.fetched


async def fetch_model_outcome(
    repo_id: str,
    revision: str = "main",
    cache_dir: str = "/cache",
    manifest: Optional[Dict] = None,
    _cache_lock: Optional[CacheRevisionLock] = None,
) -> ModelFetchOutcome:
    """Fetch and publish one revision, reporting exactly where its bytes came from."""
    revision = revision or "main"
    repo_parts = _safe_relative_path(repo_id, "repo_id").parts
    if len(repo_parts) != 2:
        raise ValueError("repo_id must be in namespace/name form")
    repo_info = manifest or await fetch_repo_manifest(repo_id, revision)
    commit_hash = str(repo_info.get("commit_hash") or "").strip().lower()
    requested_revision = str(repo_info.get("requested_revision") or revision).strip()
    if len(commit_hash) != 40 or any(
        character not in "0123456789abcdef" for character in commit_hash
    ):
        raise CacheVerificationError(
            "Peer-first manifest has no immutable commit.",
            reason="invalid_manifest",
            repo_id=repo_id,
            revision=revision,
        )
    repo_root = (
        Path(cache_dir)
        / "hub"
        / f"models--{repo_parts[0]}--{repo_parts[1]}"
    )
    cache_lock = _cache_lock
    own_lock = cache_lock is None
    if cache_lock is None:
        cache_lock = await acquire_revision_lock_async(
            repo_root,
            commit_hash,
            requested_revision,
        )
    else:
        await run_blocking_cancellation_safe(
            cache_lock.assert_matches,
            repo_root,
            commit_hash,
            requested_revision,
        )
    try:
        return await _fetch_model_outcome_locked(
            repo_id,
            revision,
            cache_dir=cache_dir,
            manifest=repo_info,
            _cache_lock=cache_lock,
        )
    finally:
        if own_lock:
            await release_revision_lock_async(cache_lock)


def _unavailable(reason: str, **fields) -> ModelFetchOutcome:
    return ModelFetchOutcome(served_by="unavailable", reason=reason, **fields)


async def _fetch_model_outcome_locked(
    repo_id: str,
    revision: str,
    *,
    cache_dir: str,
    manifest: Dict,
    _cache_lock: CacheRevisionLock,
) -> ModelFetchOutcome:
    """Inner peer fetch; the caller retains lock ownership through verification."""
    revision = revision or "main"
    if len(_safe_relative_path(repo_id, "repo_id").parts) != 2:
        raise ValueError("repo_id must be in namespace/name form")
    repo_info = manifest or await fetch_repo_manifest(repo_id, revision)
    commit_hash = str(repo_info.get("commit_hash") or "").strip().lower()
    requested_revision = str(repo_info.get("requested_revision") or revision).strip()
    if len(commit_hash) != 40 or any(
        character not in "0123456789abcdef" for character in commit_hash
    ):
        raise CacheVerificationError(
            "Peer-first manifest has no immutable commit.",
            reason="invalid_manifest",
            repo_id=repo_id,
            revision=revision,
        )

    # A complete, content-verified immutable snapshot needs no network work.
    try:
        await verify_cache(
            repo_id,
            commit_hash,
            cache_dir=cache_dir,
            full_hash_check=True,
            manifest=repo_info,
            _cache_lock=_cache_lock,
        )
        if requested_revision != commit_hash:
            repo_name = f"models--{repo_id.replace('/', '--')}"
            await run_blocking_cancellation_safe(
                _write_ref_atomic,
                Path(cache_dir) / "hub" / repo_name,
                requested_revision,
                commit_hash,
                _cache_lock=_cache_lock,
            )
        return ModelFetchOutcome(served_by="local_cache")
    except CacheVerificationError:
        pass

    from chutes.entrypoint._shared import has_attested_identity, is_td_native_env

    attested_identity = has_attested_identity()
    if is_td_native_env() and not attested_identity:
        # A TD-native env must use the attested lane, never the plain-HF lane below; raised
        # outside the fallback handler so it fails closed.
        raise CacheVerificationError(
            "TD-native model fetch requires the attestation-bound client identity "
            "(CHUTES_TEE_TLS_CERT/KEY); refusing the launch-token fallback lane.",
            reason="pinned_channel_unavailable",
            repo_id=repo_id,
            revision=commit_hash,
        )
    stage_root: Optional[Path] = None
    request_id = str(uuid.uuid4())
    peer_server_id: Optional[str] = None
    capability_id: Optional[str] = None
    try:
        # Built inside the handler: a TD-native misconfiguration surfaces as
        # client_error:ChuteFSError (detail logged); the HF fallback is refused only under
        # CHUTES_CHUTEFS_REQUIRE_PEER_FETCH.
        async with api_session(
            base_url=None, connector=_validator_connector()
        ) as vsession:
            if attested_identity:
                peer = await _storage_peer(vsession, repo_id, commit_hash)
                if not peer:
                    logger.info("ChuteFS: no eligible storage target was discovered.")
                    return _unavailable("no_storage_target", request_id=request_id)
                peer_server_id = peer.get("server_id")
                peer_pem = await _peer_cert(vsession, peer["server_id"])
                issued, issue_status = await _issue_model_capability(
                    vsession,
                    peer["server_id"],
                    request_id,
                    repo_id,
                    commit_hash,
                    requested_revision,
                )
                if not issued:
                    return _unavailable(
                        f"capability_denied:{issue_status}",
                        peer_server_id=peer_server_id,
                        request_id=request_id,
                    )
                capability = issued.get("capability")
                capability_id = issued.get("capability_id")
            else:
                access, access_status = await _launch_model_access(
                    vsession,
                    request_id,
                    repo_id,
                    commit_hash,
                    requested_revision,
                )
                if not access:
                    logger.info(
                        "ChuteFS: launch-bound peer-first authorization is unavailable; "
                        "using verified HuggingFace fallback."
                    )
                    return _unavailable(
                        f"launch_access_denied:{access_status}", request_id=request_id
                    )
                peer = access["peer"]
                peer_server_id = peer.get("server_id")
                peer_pem = peer.get("attested_cert")
                capability = access.get("capability")
                capability_id = access.get("capability_id")
            if not peer_pem or not capability:
                return _unavailable(
                    "peer_cert_unavailable",
                    peer_server_id=peer_server_id,
                    request_id=request_id,
                    capability_id=capability_id,
                )

        peer_ctx = _attested_client_ctx_for_peer(peer_pem)
        base = f"https://{peer['host']}:{peer['port']}"
        from chutes.util.control_relay import peer_session
        async with peer_session(peer, ssl_context=peer_ctx) as psession:
            # The target validates/consumes this one-use request binding over its own live mTLS
            # channel. A copied public serving certificate without its private key cannot mint it.
            async with psession.post(
                f"{base}/storage/model/ensure",
                json={
                    "repo_id": repo_id,
                    "revision": commit_hash,
                    "requested_revision": requested_revision,
                    "request_id": request_id,
                    "capability": capability,
                },
                timeout=aiohttp.ClientTimeout(total=7200),
            ) as resp:
                outcome_fields = {
                    "peer_server_id": peer_server_id,
                    "request_id": request_id,
                    "capability_id": capability_id,
                }
                if resp.status != 200:
                    logger.warning(
                        f"ChuteFS ensure failed (HTTP {resp.status}); falling back to HF."
                    )
                    return _unavailable(f"ensure_failed:{resp.status}", **outcome_fields)
                try:
                    ensured = await resp.json()
                except (aiohttp.ContentTypeError, ValueError):
                    logger.warning(
                        "ChuteFS ensure returned a non-JSON response; falling back to HF."
                    )
                    return _unavailable("ensure_non_json", **outcome_fields)
                if (
                    ensured.get("present") is not True
                    or ensured.get("repo_id") != repo_id
                    or ensured.get("revision") != commit_hash
                ):
                    logger.warning(
                        "ChuteFS ensure returned content identity different from the "
                        "fixed-origin manifest; falling back to HF."
                    )
                    return _unavailable("ensure_identity_mismatch", **outcome_fields)

            hub_root = Path(cache_dir) / "hub"
            repo_name = f"models--{repo_id.replace('/', '--')}"
            repo_root = hub_root / repo_name
            stage_root = hub_root / f".{repo_name}.stage-{uuid.uuid4().hex}"
            await run_blocking_cancellation_safe(
                create_stage_repo,
                stage_root,
                commit_hash,
            )
            downloaded_blobs = set()

            for item in repo_info["files"]:
                _safe_relative_path(item["path"], "manifest path")
                is_lfs = bool(item.get("is_lfs"))
                expected_hash = item.get("sha256") if is_lfs else item.get("blob_id")
                expected_size = item.get("size")
                expected_hash_length = 64 if is_lfs else 40
                if (
                    not isinstance(expected_hash, str)
                    or len(expected_hash) != expected_hash_length
                    or any(
                        character not in "0123456789abcdef"
                        for character in expected_hash
                    )
                    or type(expected_size) is not int
                    or expected_size < 0
                ):
                    raise CacheVerificationError(
                        f"Manifest lacks exact content identity for {item['path']}.",
                        reason="invalid_manifest",
                        repo_id=repo_id,
                        revision=commit_hash,
                    )

                if expected_hash not in downloaded_blobs:
                    hasher = (
                        hashlib.sha256()
                        if is_lfs
                        else hashlib.sha1(
                            usedforsecurity=False
                        )  # nosec B324 - Git blob object id
                    )
                    if not is_lfs:
                        hasher.update(f"blob {expected_size}\0".encode())
                    written = 0
                    async with psession.get(
                        f"{base}/storage/model/file",
                        params={
                            "repo_id": repo_id,
                            "revision": commit_hash,
                            "path": item["path"],
                        },
                        timeout=aiohttp.ClientTimeout(total=7200),
                    ) as file_response:
                        if file_response.status != 200:
                            raise RuntimeError(
                                f"peer returned HTTP {file_response.status} for {item['path']}"
                            )
                        descriptor = await run_blocking_cancellation_safe(
                            open_stage_blob,
                            stage_root,
                            expected_hash,
                            cancel_result_cleanup=os.close,
                        )
                        try:
                            async for chunk in file_response.content.iter_chunked(
                                1024 * 1024
                            ):
                                written += len(chunk)
                                if written > expected_size:
                                    raise ValueError(
                                        f"peer sent too many bytes for {item['path']}"
                                    )
                                await run_blocking_cancellation_safe(
                                    _write_descriptor_all,
                                    descriptor,
                                    chunk,
                                )
                                hasher.update(chunk)
                            await run_blocking_cancellation_safe(
                                _fsync_descriptor,
                                descriptor,
                            )
                        finally:
                            await run_blocking_cancellation_safe(
                                os.close,
                                descriptor,
                            )
                    if written != expected_size or hasher.hexdigest() != expected_hash:
                        raise CacheVerificationError(
                            f"Peer content failed verification for {item['path']}.",
                            reason="integrity_mismatch",
                            repo_id=repo_id,
                            revision=commit_hash,
                            mismatches=[item["path"]],
                        )
                    downloaded_blobs.add(expected_hash)

                await run_blocking_cancellation_safe(
                    link_stage_file,
                    stage_root,
                    commit_hash,
                    item["path"],
                    expected_hash,
                )

            await run_blocking_cancellation_safe(fsync_stage_repo, stage_root)
            await _promote_staged_repo_async(
                stage_root,
                repo_root,
                commit_hash=commit_hash,
                requested_revision=requested_revision,
                _cache_lock=_cache_lock,
            )
            await run_blocking_cancellation_safe(remove_stage_repo, stage_root)
            stage_root = None

        await verify_cache(
            repo_id,
            commit_hash,
            cache_dir=cache_dir,
            full_hash_check=True,
            manifest=repo_info,
            _cache_lock=_cache_lock,
        )
        logger.success(
            f"ChuteFS: fetched + verified {repo_id}@{commit_hash} from storage. "
            f"served_by=chutefs peer={peer_server_id} capability_id={capability_id}"
        )
        return ModelFetchOutcome(
            served_by="chutefs",
            peer_server_id=peer_server_id,
            request_id=request_id,
            capability_id=capability_id,
        )
    except CacheVerificationError as exc:
        logger.warning(
            f"ChuteFS fetched {repo_id}@{revision} but it failed verification ({exc}); HF fallback."
        )
        return _unavailable(
            f"verification_failed:{exc.reason}",
            peer_server_id=peer_server_id,
            request_id=request_id,
            capability_id=capability_id,
        )
    except _NonJsonValidatorResponse as exc:
        logger.warning(
            f"ChuteFS validator route answered without JSON for {repo_id}@{revision} "
            f"({exc.reason}); HF fallback."
        )
        return _unavailable(
            exc.reason,
            peer_server_id=peer_server_id,
            request_id=request_id,
            capability_id=capability_id,
        )
    except (
        Exception
    ) as exc:  # noqa: BLE001 - any ChuteFS failure must fall back to HF, never break boot
        # The outcome carries the exception type and a redacted detail is logged (never a repr,
        # which would embed the launch JWT request header).
        logger.warning(
            f"ChuteFS model fetch failed for {repo_id}@{revision} "
            f"({type(exc).__name__}: {_exception_detail(exc)}); HF fallback."
        )
        return _unavailable(
            f"client_error:{type(exc).__name__}",
            peer_server_id=peer_server_id,
            request_id=request_id,
            capability_id=capability_id,
        )
    finally:
        if stage_root is not None:
            try:
                await run_blocking_cancellation_safe(remove_stage_repo, stage_root)
            except (OSError, RuntimeError) as exc:
                logger.warning(
                    f"Could not remove failed ChuteFS stage safely: {exc}"
                )


# --- confidential-volume client (user-side) ----------------------------------------------------


INLINE_OBJECT_MAX_BYTES = 64 * 1024 * 1024
FILE_STREAM_CHUNK_MAX_BYTES = 8 * 1024 * 1024
_LAUNCH_ACCESS_RENEWAL_WINDOW = timedelta(seconds=60)
_LAUNCH_CLOCK_SKEW = timedelta(seconds=30)
_LAUNCH_ROTATION_TIMEOUT_SECONDS = 15
_LAUNCH_GRANT_ATTEMPTS = 2
_LAUNCH_STORAGE_PATHS = {
    "/storage/default-volume",
    "/storage/default-volume/session/exchange",
    "/storage/default-volume/session/refresh",
    "/storage/default-volume/objects/placement",
    "/storage/default-volume/objects/commit",
    "/storage/default-volume/objects/locate",
    "/storage/default-volume/objects/list",
    "/storage/default-volume/objects/delete",
    "/storage/default-volume/grant",
}


class ChuteFSClient:
    """Client for ChuteFS confidential volumes.

    Owner auth: an API key (``api_key`` or ``CHUTES_API_KEY``) as a bearer token, which a deployed
    chute uses (it has no hotkey seed), else the hotkey signature of ``~/.chutes/config.ini``.
    ``from_launch()`` instead uses only the verified, rotating session bound to the launch's
    default volume.
    """

    def __init__(
        self, api_base_url: Optional[str] = None, api_key: Optional[str] = None
    ):
        self._auth_mode = "owner"
        self._launch_state = None
        self._api_key = api_key or os.environ.get("CHUTES_API_KEY")
        if api_base_url:
            base = api_base_url
        else:
            # Env-first so a deployed chute (no config.ini) resolves the validator without raising
            # NotConfigured; fall back to config.ini's [api] base_url for off-chute user use.
            try:
                base = get_config().generic.api_base_url
            except (NotConfigured, AuthenticationRequired):
                base = get_generic_config().api_base_url
        self._base = base.rstrip("/")
        _require_secure_attested_validator_url(self._base)

    @classmethod
    def from_launch(cls) -> "ChuteFSClient":
        """Use the installed verified launch session, never the launch JWT or a user API key."""
        from chutes.entrypoint._shared import has_attested_identity

        context = get_launch_context()
        if context.trust_mode == "td_native" and not has_attested_identity():
            raise ChuteFSError(
                "Verified launch context requires td_native trust, but the attestation-bound "
                "client certificate and key (CHUTES_TEE_TLS_CERT/KEY) are not present."
            )
        base = (
            os.environ.get("CHUTES_MANAGED_CONTROL_URL")
            or os.environ.get("CHUTES_API_URL") or get_generic_config().api_base_url
        ).rstrip("/")
        client = cls.__new__(cls)
        client._auth_mode = "launch"
        client._api_key = None
        client._base = base
        _require_secure_attested_validator_url(
            client._base,
            # Every CPU TD and every per-workload GPU TD (capability gpu_per_workload_td_v1,
            # i.e. any version-2 context) is force-attested: no WebPKI fallback, fail closed.
            force_attested=(
                context.compute_type == "cpu"
                or context.capability == "gpu_per_workload_td_v1"
            ),
        )
        client._launch_state = _get_launch_session_state()
        if client._launch_state.context != context:
            raise LaunchContextError(
                "Installed launch context and storage session differ."
            )
        return client

    @staticmethod
    def _utc_now() -> datetime:
        return datetime.now(timezone.utc)

    @staticmethod
    def _session_deadline(value: str) -> datetime:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(
            timezone.utc
        )

    @staticmethod
    def _current_session_payload(state) -> Dict:
        return {
            "schema": "chutes.chutefs-launch-session",
            "version": 1,
            "access_token": state.access_token,
            "access_expires_at": state.access_expires_at,
            "refresh_token": state.refresh_token,
            "refresh_expires_at": state.refresh_expires_at,
            "reexchange_token": state.reexchange_token,
            "allowed_operations": list(state.allowed_operations),
            "generation": state.generation,
        }

    async def _request_session_rotation(self, kind: str, token: str) -> tuple[int, object]:
        state = self._launch_state
        if state is None:
            raise ChuteFSError("No verified launch storage session is installed.")
        if kind == "refresh":
            path = "/storage/default-volume/session/refresh"
            body = None
        elif kind == "reexchange":
            path = "/storage/default-volume/session/exchange"
            body = {"config_id": state.context.config_id}
        else:
            raise ChuteFSError("Unknown launch storage session rotation operation.")
        request_kwargs = {
            "headers": {"Authorization": f"Bearer {token}"},
            "timeout": aiohttp.ClientTimeout(
                total=_LAUNCH_ROTATION_TIMEOUT_SECONDS
            ),
        }
        if body is not None:
            request_kwargs["json"] = body
        try:
            async with api_session(
                base_url=self._base,
                connector=_in_chute_validator_connector(),
            ) as session:
                async with session.post(path, **request_kwargs) as response:
                    if response.status != 200:
                        await response.read()
                        return response.status, None
                    try:
                        return response.status, await response.json()
                    except (aiohttp.ContentTypeError, ValueError) as exc:
                        raise ChuteFSError(
                            f"Launch storage session {kind} returned invalid JSON."
                        ) from exc
        except (asyncio.TimeoutError, aiohttp.ClientError) as exc:
            raise ChuteFSError(
                f"Launch storage session {kind} did not return within the bounded request."
            ) from exc

    def _accept_rotated_session(self, payload: object, *, now: datetime) -> None:
        state = self._launch_state
        if state is None:
            raise ChuteFSError("No verified launch storage session is installed.")
        if not isinstance(payload, dict) or set(payload) != {
            "launch_context",
            "storage_session",
        }:
            raise ChuteFSError(
                "Launch storage session rotation returned an unexpected response."
            )
        try:
            context = _parse_context(payload["launch_context"])
            session_payload = payload["storage_session"]
            _validate_session_payload(session_payload)
        except (LaunchContextError, KeyError, TypeError) as exc:
            raise ChuteFSError(
                "Launch storage session rotation returned an invalid answer."
            ) from exc
        if context != state.context:
            raise ChuteFSError(
                "Launch storage session rotation returned a different launch identity."
            )
        if session_payload["generation"] == state.generation:
            if session_payload == self._current_session_payload(state):
                return
            raise ChuteFSError(
                "Launch storage session replay changed the current generation."
            )
        if session_payload["generation"] != state.generation + 1:
            raise ChuteFSError(
                "Launch storage session rotation did not return the direct successor."
            )
        for field in ("access_token", "refresh_token", "reexchange_token"):
            if session_payload[field] == getattr(state, field):
                raise ChuteFSError(
                    f"Launch storage session rotation reused {field}."
                )
        access_deadline = self._session_deadline(session_payload["access_expires_at"])
        refresh_deadline = self._session_deadline(
            session_payload["refresh_expires_at"]
        )
        if (
            access_deadline <= now - _LAUNCH_CLOCK_SKEW
            or refresh_deadline <= access_deadline
        ):
            raise ChuteFSError(
                "Launch storage session rotation returned unusable expirations."
            )
        state.replace_tokens(session_payload)

    async def _rotate_launch_session(
        self,
        attempted_access_token: str,
        *,
        force: bool,
    ) -> None:
        state = self._launch_state
        if state is None:
            raise ChuteFSError("No verified launch storage session is installed.")
        async with state.refresh_lock:
            if state.access_token != attempted_access_token:
                return
            now = self._utc_now()
            if (
                not force
                and self._session_deadline(state.access_expires_at)
                > now + _LAUNCH_ACCESS_RENEWAL_WINDOW
            ):
                return
            payload = None
            if (
                self._session_deadline(state.refresh_expires_at)
                > now + _LAUNCH_CLOCK_SKEW
            ):
                status_code, payload = await self._request_session_rotation(
                    "refresh", state.refresh_token
                )
                if status_code not in {200, 401, 403, 409}:
                    raise ChuteFSError(
                        "Launch storage session refresh failed "
                        f"with HTTP {status_code}."
                    )
                if status_code == 200:
                    self._accept_rotated_session(payload, now=now)
                    return
            status_code, payload = await self._request_session_rotation(
                "reexchange", state.reexchange_token
            )
            if status_code != 200:
                raise ChuteFSError(
                    "Launch storage session re-exchange failed "
                    f"with HTTP {status_code}."
                )
            self._accept_rotated_session(payload, now=now)

    async def _refresh_launch_session(self, attempted_access_token: str) -> None:
        await self._rotate_launch_session(
            attempted_access_token,
            force=True,
        )

    async def _ensure_launch_session_current(self) -> None:
        state = self._launch_state
        if state is None:
            raise ChuteFSError("No verified launch storage session is installed.")
        await self._rotate_launch_session(state.access_token, force=False)

    async def _launch_validator(
        self,
        method: str,
        request_url: URL,
        payload,
        *,
        retry_after_refresh: bool = True,
        **kwargs,
    ) -> Dict:
        state = self._launch_state
        if state is None:
            raise ChuteFSError("No verified launch storage session is installed.")
        if request_url.raw_path not in _LAUNCH_STORAGE_PATHS:
            raise ChuteFSError(
                "Launch authentication is restricted to the bound default-volume routes."
            )
        await self._ensure_launch_session_current()
        attempted_access_token = state.access_token
        request_kwargs = dict(kwargs)
        if payload is not None:
            request_kwargs["json"] = payload
        async with api_session(
            base_url=self._base,
            connector=_in_chute_validator_connector(),
        ) as session:
            async with session.request(
                method,
                request_url,
                headers={"Authorization": f"Bearer {attempted_access_token}"},
                **request_kwargs,
            ) as response:
                if response.status == 401 and retry_after_refresh:
                    await response.read()
                elif response.status >= 400:
                    raise ChuteFSError(
                        f"{method} {request_url.raw_path_qs} -> {response.status}: "
                        f"{await response.text()}"
                    )
                else:
                    return await response.json()
        await self._refresh_launch_session(attempted_access_token)
        return await self._launch_validator(
            method,
            request_url,
            payload,
            retry_after_refresh=False,
            **kwargs,
        )

    async def _validator(self, method: str, path: str, **kwargs) -> Dict:
        payload = kwargs.pop("json", None)
        params = kwargs.pop("params", None)
        request_url = URL(path)
        if params:
            request_url = request_url.extend_query(params)
        request_target = request_url.raw_path_qs
        if self._auth_mode == "launch":
            return await self._launch_validator(
                method,
                request_url,
                payload,
                **kwargs,
            )
        # v2 signature: bind the HTTP method + path so a captured read signature cannot be replayed
        # to a same-purpose destructive endpoint (e.g. GET /storage/volumes -> DELETE /volumes/{id}).
        # With an API key, sign_request emits bearer auth instead (no hotkey seed required).
        headers, payload_string = sign_request(
            payload=payload,
            method=method,
            path=request_target,
            api_key=self._api_key,
        )
        async with api_session(
            base_url=self._base,
            connector=_in_chute_validator_connector(),
        ) as session:
            async with session.request(
                method,
                request_url,
                data=payload_string,
                headers=headers,
                **kwargs,
            ) as resp:
                if resp.status >= 400:
                    raise ChuteFSError(
                        f"{method} {request_target} -> {resp.status}: {await resp.text()}"
                    )
                return await resp.json()

    def _volume_endpoint(self, volume_id: str, suffix: str) -> str:
        if self._auth_mode == "launch":
            state = self._launch_state
            if state is None or volume_id != state.context.default_volume_id:
                raise ChuteFSError(
                    "Launch client cannot address an arbitrary ChuteFS volume."
                )
            return f"/storage/default-volume{suffix}"
        return f"/storage/volumes/{volume_id}{suffix}"

    async def default_volume(self) -> "ChuteFSVolume":
        if self._auth_mode != "launch" or self._launch_state is None:
            raise ChuteFSError("default_volume() requires ChuteFSClient.from_launch().")
        discovered = await self._validator("GET", "/storage/default-volume")
        volume = discovered.get("volume") if isinstance(discovered, dict) else None
        if (
            not isinstance(volume, dict)
            or volume.get("volume_id") != self._launch_state.context.default_volume_id
        ):
            raise ChuteFSError("Validator returned a different default-volume binding.")
        return ChuteFSVolume(self, volume["volume_id"])

    # volumes
    async def create_volume(
        self, name: str, replication_factor: int = 3, *,
        mode: Literal["shared_model", "private"] = "shared_model",
        custody_policy_id: Optional[str] = None,
    ) -> Dict:
        """Allocate a volume using the account's existing disk allowance.

        A private volume requires an independently registered custody policy and
        starts pending until its owner deposits and activates the content key.
        """
        if mode not in ("shared_model", "private"):
            raise ChuteFSError("Unsupported ChuteFS volume mode.")
        if mode == "private" and not custody_policy_id:
            raise ChuteFSError("Private volumes require custody_policy_id.")
        body = {"name": name, "replication_factor": replication_factor}
        if mode != "shared_model":
            body["mode"] = mode
        if custody_policy_id is not None:
            if len(custody_policy_id) != 64 or any(c not in "0123456789abcdef" for c in custody_policy_id):
                raise ChuteFSError("custody_policy_id must be a lowercase SHA-256 digest.")
            body["custody_policy_id"] = custody_policy_id
        return await self._validator(
            "POST",
            "/storage/volumes",
            json=body,
        )

    async def get_volume(self, volume_id: str) -> Dict:
        """Get current volume mode, custody and quota metadata."""
        response = await self._validator("GET", self._volume_endpoint(volume_id, ""))
        volume = response.get("volume") if self._auth_mode == "launch" else response
        if not isinstance(volume, dict) or volume.get("volume_id") != volume_id:
            raise ChuteFSError("Validator returned a different volume identity.")
        return volume

    async def _require_shared_model_volume(self, volume_id: str) -> None:
        volume = await self.get_volume(volume_id)
        if volume.get("mode") != "shared_model":
            raise ChuteFSError(
                "Object put/get requires shared_model mode; private volumes "
                "must use their authenticated filesystem mount."
            )

    async def provision_filesystem(self, volume_id: str, policy: Dict) -> Dict:
        from chutes.util.private_mounts import MountPolicyV1
        value = MountPolicyV1.model_validate(policy)
        return await self._validator("POST", self._volume_endpoint(volume_id, "/filesystem/provision"), json={"policy": value.model_dump(mode="json")})

    async def filesystem_status(self, volume_id: str) -> Dict:
        return await self._validator("GET", self._volume_endpoint(volume_id, "/filesystem"))

    async def get_mount_policy(self, volume_id: str) -> Dict:
        return await self._validator("GET", self._volume_endpoint(volume_id, "/filesystem/policy"))

    async def set_mount_policy(self, volume_id: str, policy: Dict) -> Dict:
        from chutes.util.private_mounts import MountPolicyV1
        value = MountPolicyV1.model_validate(policy)
        return await self._validator("PUT", self._volume_endpoint(volume_id, "/filesystem/policy"), json={"policy": value.model_dump(mode="json")})

    async def reserve_metadata(
        self, volume_id: str, host_id: str, profile_id: str, state_request: Dict
    ) -> Dict:
        """Reserve using an owner-signed state_read request scoped to the filesystem."""
        from chutes.util.custody_contracts import SignedRequest
        proof = SignedRequest.model_validate(state_request)
        return await self._validator(
            "POST", self._volume_endpoint(volume_id, "/filesystem/reserve"),
            json={"host_id": host_id, "profile_id": profile_id,
                  "state_request": proof.model_dump(mode="json")},
        )

    async def fence_filesystem(self, volume_id: str) -> Dict:
        return await self._validator("POST", self._volume_endpoint(volume_id, "/filesystem/fence"), json={})

    async def retire_filesystem(self, volume_id: str) -> Dict:
        """Retire a fenced filesystem after all teardown custody is resolved."""
        return await self._validator("POST", self._volume_endpoint(volume_id, "/filesystem/retire"), json={})

    async def list_mounts(self, volume_id: str) -> List[Dict]:
        response = await self._validator("GET", self._volume_endpoint(volume_id, "/mounts"))
        return response["mounts"]

    async def list_volumes(self) -> List[Dict]:
        volumes: List[Dict] = []
        after: Optional[str] = None
        while True:
            params = {"limit": 100}
            if after:
                params["after"] = after
            response = await self._validator("GET", "/storage/volumes", params=params)
            page = response.get("volumes", [])
            volumes.extend(page)
            after = response.get("next_cursor")
            if not after or not page:
                return volumes

    async def delete_volume(self, volume_id: str) -> Dict:
        return await self._validator("DELETE", f"/storage/volumes/{volume_id}")

    async def _grant(
        self,
        volume_id: str,
        ops: List[str],
        *,
        object_id: Optional[str] = None,
        object_generation: Optional[str] = None,
    ) -> str:
        """Mint a grant scoped to exactly ``ops``.

        The owner grant authorizes only its direct primary operation. Replica transfers use separate
        one-use validator capabilities and never receive this credential.
        """
        if len(ops) != 1:
            raise ChuteFSError("ChuteFS grants authorize exactly one operation.")
        operation = ops[0]
        if operation == "list":
            if object_id is not None or object_generation is not None:
                raise ChuteFSError("ChuteFS list grants cannot carry object identity.")
        elif not object_id or not object_generation:
            raise ChuteFSError(
                "ChuteFS put/get grants require exact object_id and generation."
            )
        if self._auth_mode == "launch":
            if (
                self._launch_state is None
                or volume_id != self._launch_state.context.default_volume_id
            ):
                raise ChuteFSError(
                    "Launch client cannot grant access to an arbitrary volume."
                )
            path = "/storage/default-volume/grant"
            body = {"op": operation}
        else:
            path = "/storage/grant"
            body = {"volume_id": volume_id, "ops": ops}
        if object_id is not None:
            body["object_id"] = object_id
            body["generation"] = object_generation
        return (await self._validator("POST", path, json=body))["grant"]

    async def _grant_with_generation(
        self,
        volume_id: str,
        ops: List[str],
        *,
        object_id: Optional[str] = None,
        object_generation: Optional[str] = None,
    ) -> tuple[str, Optional[int]]:
        """Return a grant and the exact launch-session generation that minted it."""
        for _attempt in range(_LAUNCH_GRANT_ATTEMPTS):
            generation_before = (
                self._launch_state.generation
                if self._auth_mode == "launch" and self._launch_state is not None
                else None
            )
            grant = await self._grant(
                volume_id,
                ops,
                object_id=object_id,
                object_generation=object_generation,
            )
            generation_after = (
                self._launch_state.generation
                if self._auth_mode == "launch" and self._launch_state is not None
                else None
            )
            if generation_before == generation_after:
                return grant, generation_after
        raise ChuteFSError(
            "Launch storage session changed repeatedly while issuing a grant."
        )

    def _grant_generation_changed(self, generation: Optional[int]) -> bool:
        return (
            generation is not None
            and self._launch_state is not None
            and self._launch_state.generation != generation
        )

    async def _wait_for_local_grant_invalidation(
        self, generation: Optional[int]
    ) -> bool:
        """Join an in-flight local rotation before deciding a peer rejection is final."""
        state = self._launch_state
        if generation is None or state is None:
            return False
        if state.generation != generation:
            return True
        if state.refresh_lock.locked():
            async with state.refresh_lock:
                pass
        return state.generation != generation

    async def _run_with_current_grant(
        self,
        volume_id: str,
        operation: str,
        grant_state: tuple[str, Optional[int]],
        callback,
        *,
        object_id: str,
        object_generation: str,
    ):
        """Retry once only when local rotation proves the peer saw a retired grant."""
        grant, generation = grant_state
        for attempt in range(_LAUNCH_GRANT_ATTEMPTS):
            if self._grant_generation_changed(generation):
                grant, generation = await self._grant_with_generation(
                    volume_id,
                    [operation],
                    object_id=object_id,
                    object_generation=object_generation,
                )
            try:
                return await callback(grant), (grant, generation)
            except _PeerGrantRejected:
                generation_advanced = await self._wait_for_local_grant_invalidation(
                    generation
                )
                if (
                    attempt + 1 >= _LAUNCH_GRANT_ATTEMPTS
                    or not generation_advanced
                ):
                    raise
                grant, generation = await self._grant_with_generation(
                    volume_id,
                    [operation],
                    object_id=object_id,
                    object_generation=object_generation,
                )
        raise ChuteFSError("ChuteFS grant retry bound was exhausted.")

    # objects
    async def put(
        self,
        volume_id: str,
        key: str,
        data: bytes,
        *,
        request_id: Optional[str] = None,
    ) -> Dict:
        """Put an in-memory object. Larger objects must use put_file() to keep memory bounded."""
        if len(data) > INLINE_OBJECT_MAX_BYTES:
            raise ChuteFSError(
                f"inline put exceeds {INLINE_OBJECT_MAX_BYTES} bytes; use put_file()"
            )
        return await self._put_source(
            volume_id,
            key,
            len(data),
            lambda: data,
            request_id=request_id,
        )

    async def put_file(
        self,
        volume_id: str,
        key: str,
        source_path: str,
        chunk_size: int = 1024 * 1024,
        *,
        request_id: Optional[str] = None,
    ) -> Dict:
        """Stream a file to ChuteFS with a restartable source for primary failover."""
        if (
            type(chunk_size) is not int
            or chunk_size <= 0
            or chunk_size > FILE_STREAM_CHUNK_MAX_BYTES
        ):
            raise ChuteFSError(
                "ChuteFS put_file chunk_size must be an integer between 1 and "
                f"{FILE_STREAM_CHUNK_MAX_BYTES} bytes."
            )
        size_bytes = os.path.getsize(source_path)

        def body_factory() -> AsyncIterator[bytes]:
            async def iterate():
                with open(source_path, "rb") as file_handle:
                    while True:
                        chunk = await run_blocking_cancellation_safe(file_handle.read, chunk_size)
                        if not chunk:
                            break
                        yield chunk

            return iterate()

        return await self._put_source(
            volume_id,
            key,
            size_bytes,
            body_factory,
            request_id=request_id,
        )

    async def _put_source(
        self,
        volume_id: str,
        key: str,
        size_bytes: int,
        body_factory,
        *,
        request_id: Optional[str] = None,
    ) -> Dict:
        """Placement -> restartable streaming push -> atomic generation commit.

        A cancellation that can race durable placement keeps its normal ``CancelledError`` type and
        carries the generated replay identity in ``request_id``.
        """
        if request_id is None:
            request_id = str(uuid.uuid4())
        else:
            try:
                canonical_request_id = str(uuid.UUID(request_id))
            except (AttributeError, TypeError, ValueError) as exc:
                raise ChuteFSError("ChuteFS PUT request_id must be a UUID.") from exc
            if request_id.lower() != canonical_request_id:
                raise ChuteFSError("ChuteFS PUT request_id must use canonical UUID form.")
            request_id = canonical_request_id
        await self._require_shared_model_volume(volume_id)
        try:
            return await self._put_source_with_request_id(
                volume_id,
                key,
                size_bytes,
                body_factory,
                request_id=request_id,
            )
        except asyncio.CancelledError as exc:
            # Cancellation can arrive after the validator accepted placement but before its
            # response reached this task. Preserve normal asyncio cancellation semantics while
            # exposing the one replay identity that may already have durable server-side state.
            setattr(exc, "request_id", request_id)
            raise
        except (ChuteFSPutError, ChuteFSGenerationConflictError):
            raise
        except Exception as exc:
            raise ChuteFSPutError(
                f"ChuteFS PUT failed; retry with request_id={request_id}: {exc}",
                request_id=request_id,
            ) from exc

    async def _put_source_with_request_id(
        self,
        volume_id: str,
        key: str,
        size_bytes: int,
        body_factory,
        *,
        request_id: str,
    ) -> Dict:
        """Execute one logical PUT using an already-canonical replay identity."""
        placement = await self._validator(
            "POST",
            self._volume_endpoint(volume_id, "/objects/placement"),
            json={
                "request_id": request_id,
                "key": key,
                "size_bytes": size_bytes,
            },
        )
        object_id, object_generation = self._validated_grant_identity(placement)
        replicas = placement["replicas"]
        if not replicas:
            raise ChuteFSError("no storage peers available for placement")
        grant_state = await self._grant_with_generation(
            volume_id,
            ["put"],
            object_id=object_id,
            object_generation=object_generation,
        )
        result = None
        last_err: Optional[Exception] = None
        plaintext_conflicts = 0
        for candidate in replicas:
            try:
                async def push(grant):
                    return await self._push_to_primary(
                        volume_id,
                        object_id,
                        object_generation,
                        key,
                        body_factory,
                        grant,
                        candidate,
                    )

                result, grant_state = await self._run_with_current_grant(
                    volume_id,
                    "put",
                    grant_state,
                    push,
                    object_id=object_id,
                    object_generation=object_generation,
                )
                break
            except Exception as exc:  # noqa: BLE001 - try the next placement peer
                last_err = exc
                plaintext_conflicts += isinstance(exc, _GenerationPlaintextConflict)
                logger.warning(
                    f"ChuteFS put via {candidate.get('server_id')} failed: {exc}"
                )
        if result is None:
            if plaintext_conflicts == len(replicas):
                raise ChuteFSGenerationConflictError(
                    f"this upload generation already holds different bytes for {key}; "
                    "start a new PUT"
                )
            raise ChuteFSError(f"all placement peers failed for {key}: {last_err}")
        if result.get("object_id") != object_id:
            raise ChuteFSError("storage primary returned a different upload generation")
        if result.get("salt") != placement.get("salt"):
            raise ChuteFSError(
                "storage primary did not use the reserved upload-generation salt"
            )
        # Every sealing attempt of a generation is distinct, so the commit names the ciphertext
        # this primary stored as the canonical one.
        ciphertext_sha256 = result.get("sha256")
        if not _is_sha256_hex(ciphertext_sha256):
            raise ChuteFSError("storage primary returned an invalid ciphertext SHA-256")
        commit = await self._validator(
            "POST",
            self._volume_endpoint(volume_id, "/objects/commit"),
            json={
                "object_id": object_id,
                "key": key,
                "salt": result.get("salt"),
                "client_ciphertext_sha256": ciphertext_sha256,
            },
        )
        if (
            commit.get("object_id") != object_id
            or commit.get("generation") != object_generation
        ):
            raise ChuteFSError(
                "Validator committed a different object generation."
            )
        return {
            "request_id": request_id,
            "object_id": object_id,
            "generation": object_generation,
            "key": key,
            "size_bytes": commit.get("size_bytes"),
            "lifecycle_state": commit.get("lifecycle_state"),
            "expected_predecessor_id": placement.get("expected_predecessor_id"),
            "replicas_confirmed": commit.get("replicas_confirmed"),
            "replication_factor": commit.get("replication_factor"),
            "under_replicated": commit.get("under_replicated", False),
        }

    @staticmethod
    def _validated_grant_identity(document: Dict) -> tuple[str, str]:
        object_id = document.get("object_id")
        generation = document.get("generation")
        if (
            not isinstance(object_id, str)
            or not object_id
            or len(object_id) > 128
            or not isinstance(generation, str)
            or not generation
            or len(generation) > 128
        ):
            raise ChuteFSError(
                "Validator returned an invalid object grant identity."
            )
        return object_id, generation

    @staticmethod
    def _validated_located_integrity(located: Dict) -> tuple[int, str]:
        """Every readable format-4 object carries its tracker salt and plaintext hash.

        Checked before any peer request: a located answer without the salt or without the
        plaintext hash is refused, so every GET is plaintext-verified.
        """
        size_bytes = located.get("size_bytes")
        if type(size_bytes) is not int or size_bytes < 0:
            raise ChuteFSError("Validator returned an invalid tracker object size.")
        salt = located.get("salt")
        if not isinstance(salt, str) or not salt:
            raise ChuteFSError("ChuteFS object is missing its required tracker salt.")
        plaintext_sha256 = located.get("plaintext_sha256")
        if plaintext_sha256 is None:
            raise ChuteFSError(
                "ChuteFS object is missing its required plaintext SHA-256."
            )
        if not _is_sha256_hex(plaintext_sha256):
            raise ChuteFSError("Validator returned an invalid plaintext SHA-256.")
        return size_bytes, plaintext_sha256

    async def _push_to_primary(
        self,
        volume_id,
        object_id,
        object_generation,
        key,
        body_factory,
        grant,
        primary,
    ) -> Dict:
        ctx = _server_pin_ctx(primary)
        base = f"https://{primary['host']}:{primary['port']}"
        # The primary derives the replica set from the validator, so the client names no peers
        # and sends no secondary certificates.
        headers = {
            "X-ChuteFS-Grant": grant,
            "X-ChuteFS-Volume": volume_id,
            "X-ChuteFS-Object": object_id,
            "X-ChuteFS-Generation": object_generation,
        }
        from chutes.util.control_relay import peer_session
        async with peer_session(primary, ssl_context=ctx) as session:
            async with session.post(
                f"{base}/storage/object/put",
                data=body_factory(),
                headers=headers,
                timeout=aiohttp.ClientTimeout(total=3600),
            ) as resp:
                if resp.status in {401, 403}:
                    await resp.read()
                    raise _PeerGrantRejected(
                        f"put grant rejected ({resp.status})"
                    )
                if resp.status != 200:
                    text = await resp.text()
                    if resp.status == 409 and _plaintext_conflict_code(text):
                        raise _GenerationPlaintextConflict(
                            f"put refused (409): {primary.get('server_id')} already holds "
                            "different bytes for this upload generation"
                        )
                    raise ChuteFSError(f"put failed ({resp.status}): {text}")
                return await resp.json()

    async def _read_peer_object(
        self,
        peer: Dict,
        volume_id: str,
        located: Dict,
        grant: str,
        key: str,
        expected_size: int,
        expected_plaintext_sha256: Optional[str],
    ) -> bytes:
        ctx = _server_pin_ctx(peer)
        body = _object_get_body(peer, volume_id, located, grant)
        base = f"https://{peer['host']}:{peer['port']}"
        from chutes.util.control_relay import peer_session
        async with peer_session(peer, ssl_context=ctx) as session:
            async with session.post(
                f"{base}/storage/object/get",
                json=body,
                timeout=aiohttp.ClientTimeout(total=3600),
            ) as resp:
                if resp.status in {401, 403}:
                    await resp.read()
                    raise _PeerGrantRejected(
                        f"get grant rejected ({resp.status})"
                    )
                if resp.status != 200:
                    raise ChuteFSError(f"get failed ({resp.status})")
                hasher = hashlib.sha256()
                buf = bytearray()
                received = 0
                async for chunk in resp.content.iter_chunked(1024 * 1024):
                    received += len(chunk)
                    if received > expected_size:
                        raise ChuteFSError(
                            f"storage peer exceeded tracker size for {key}"
                        )
                    buf.extend(chunk)
                    hasher.update(chunk)
        if received != expected_size:
            raise ChuteFSError(
                f"storage peer size mismatch for {key}: "
                f"expected {expected_size}, received {received}"
            )
        if (
            expected_plaintext_sha256
            and hasher.hexdigest() != expected_plaintext_sha256
        ):
            raise ChuteFSError(
                f"plaintext hash mismatch for {key} from {peer['server_id']}"
            )
        return bytes(buf)

    async def get(self, volume_id: str, key: str) -> bytes:
        await self._require_shared_model_volume(volume_id)
        located = await self._validator(
            "POST",
            self._volume_endpoint(volume_id, "/objects/locate"),
            json={"key": key},
        )
        object_id, object_generation = self._validated_grant_identity(located)
        expected_size, expected_plaintext_sha256 = self._validated_located_integrity(
            located
        )
        if expected_size > INLINE_OBJECT_MAX_BYTES:
            raise ChuteFSError(
                f"inline get exceeds {INLINE_OBJECT_MAX_BYTES} bytes; use get_to_file()"
            )
        peers = located.get("peers", [])
        if not peers:
            raise ChuteFSError("no replicas available for this object")
        grant_state = await self._grant_with_generation(
            volume_id,
            ["get"],
            object_id=object_id,
            object_generation=object_generation,
        )
        last_err: Optional[Exception] = None
        for peer in peers:
            try:
                async def read(grant):
                    return await self._read_peer_object(
                        peer,
                        volume_id,
                        located,
                        grant,
                        key,
                        expected_size,
                        expected_plaintext_sha256,
                    )

                result, grant_state = await self._run_with_current_grant(
                    volume_id,
                    "get",
                    grant_state,
                    read,
                    object_id=object_id,
                    object_generation=object_generation,
                )
                return result
            except Exception as exc:  # noqa: BLE001 - try the next replica
                last_err = exc
        raise ChuteFSError(f"all replicas failed for {key}: {last_err}")

    async def _read_peer_object_to_file(
        self,
        peer: Dict,
        volume_id: str,
        located: Dict,
        grant: str,
        key: str,
        expected_size: int,
        expected_plaintext_sha256: Optional[str],
        tmp: str,
    ) -> None:
        ctx = _server_pin_ctx(peer)
        body = _object_get_body(peer, volume_id, located, grant)
        base = f"https://{peer['host']}:{peer['port']}"
        hasher = hashlib.sha256()
        received = 0
        from chutes.util.control_relay import peer_session
        async with peer_session(peer, ssl_context=ctx) as session:
            async with session.post(
                f"{base}/storage/object/get",
                json=body,
                timeout=aiohttp.ClientTimeout(total=3600),
            ) as resp:
                if resp.status in {401, 403}:
                    await resp.read()
                    raise _PeerGrantRejected(
                        f"get grant rejected ({resp.status})"
                    )
                if resp.status != 200:
                    raise ChuteFSError(f"get failed ({resp.status})")
                with open(tmp, "wb") as fh:
                    async for chunk in resp.content.iter_chunked(1024 * 1024):
                        received += len(chunk)
                        if received > expected_size:
                            raise ChuteFSError(
                                f"storage peer exceeded tracker size for {key}"
                            )
                        fh.write(chunk)
                        hasher.update(chunk)
                    fh.flush()
                    os.fsync(fh.fileno())
        if received != expected_size:
            raise ChuteFSError(
                f"storage peer size mismatch for {key}: "
                f"expected {expected_size}, received {received}"
            )
        if (
            expected_plaintext_sha256
            and hasher.hexdigest() != expected_plaintext_sha256
        ):
            raise ChuteFSError(
                f"plaintext hash mismatch for {key} from {peer['server_id']}"
            )

    async def get_to_file(self, volume_id: str, key: str, dest_path: str) -> str:
        """Stream an object to a file with exact tracker size and hash verification."""
        await self._require_shared_model_volume(volume_id)
        located = await self._validator(
            "POST",
            self._volume_endpoint(volume_id, "/objects/locate"),
            json={"key": key},
        )
        object_id, object_generation = self._validated_grant_identity(located)
        expected_size, expected_plaintext_sha256 = self._validated_located_integrity(
            located
        )
        peers = located.get("peers", [])
        if not peers:
            raise ChuteFSError("no replicas available for this object")
        grant_state = await self._grant_with_generation(
            volume_id,
            ["get"],
            object_id=object_id,
            object_generation=object_generation,
        )
        last_err: Optional[Exception] = None
        for peer in peers:
            tmp = f"{dest_path}.{uuid.uuid4().hex}.part"
            try:
                async def read(grant):
                    return await self._read_peer_object_to_file(
                        peer,
                        volume_id,
                        located,
                        grant,
                        key,
                        expected_size,
                        expected_plaintext_sha256,
                        tmp,
                    )

                _, grant_state = await self._run_with_current_grant(
                    volume_id,
                    "get",
                    grant_state,
                    read,
                    object_id=object_id,
                    object_generation=object_generation,
                )
                os.replace(tmp, dest_path)
                directory_fd = os.open(
                    os.path.dirname(os.path.abspath(dest_path)) or ".",
                    os.O_RDONLY,
                )
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
                return dest_path
            except Exception as exc:  # noqa: BLE001 - try the next replica
                last_err = exc
            finally:
                if os.path.exists(tmp):
                    try:
                        os.unlink(tmp)
                    except OSError:
                        pass
        raise ChuteFSError(f"all replicas failed for {key}: {last_err}")

    async def list(self, volume_id: str, prefix: Optional[str] = None) -> List[Dict]:
        # Follow the tracker's keyset cursor (next_cursor) so a volume with more than one page of
        # objects is listed in full.
        objects: List[Dict] = []
        after: Optional[str] = None
        while True:
            body: Dict = {}
            if prefix:
                body["prefix"] = prefix
            if after:
                body["after"] = after
            resp = await self._validator(
                "POST",
                self._volume_endpoint(volume_id, "/objects/list"),
                json=body,
            )
            page = resp.get("objects", [])
            objects.extend(page)
            after = resp.get("next_cursor")
            if not after or not page:
                return objects

    async def delete(self, volume_id: str, key: str) -> Dict:
        # Physical erasure is durable tracker work claimed by each exact holder incarnation. A
        # repeated delete receives the same successful absence/tombstone outcome.
        return await self._validator(
            "POST",
            self._volume_endpoint(volume_id, "/objects/delete"),
            json={"key": key},
        )


@dataclass(frozen=True, slots=True)
class ChuteFSVolume:
    """Immutable handle to the verified launch's one bound default volume."""

    _client: ChuteFSClient
    _volume_id: str

    @property
    def volume_id(self) -> str:
        return self._volume_id

    async def put(
        self,
        key: str,
        data: bytes,
        *,
        request_id: Optional[str] = None,
    ) -> Dict:
        kwargs = {} if request_id is None else {"request_id": request_id}
        return await self._client.put(self._volume_id, key, data, **kwargs)

    async def put_file(
        self,
        key: str,
        source_path: str,
        chunk_size: int = 1024 * 1024,
        *,
        request_id: Optional[str] = None,
    ) -> Dict:
        kwargs = {} if request_id is None else {"request_id": request_id}
        return await self._client.put_file(
            self._volume_id,
            key,
            source_path,
            chunk_size=chunk_size,
            **kwargs,
        )

    async def get(self, key: str) -> bytes:
        return await self._client.get(self._volume_id, key)

    async def get_to_file(self, key: str, dest_path: str) -> str:
        return await self._client.get_to_file(self._volume_id, key, dest_path)

    async def file(self, key: str, dest_path: str) -> str:
        return await self.get_to_file(key, dest_path)

    async def list(self, prefix: Optional[str] = None) -> List[Dict]:
        return await self._client.list(self._volume_id, prefix=prefix)

    async def delete(self, key: str) -> Dict:
        return await self._client.delete(self._volume_id, key)
