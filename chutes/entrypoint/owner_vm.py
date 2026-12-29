"""The owner-VM client: the release check (:class:`Releaser`) and the stage-0 protocol.

``Releaser.decide(observation, state, session)`` is the one place for every release check and
returns a :class:`Decision`; ``OwnerVmClient`` (``chutes vm connect`` and ``chutes vm unlock``)
observes the guest, asks it and executes the decision. The event log is replayed first and the
replay substituted into the signed manifest before chutes-attest's ``verify_instance`` fetches its
own quote, so replay = quote.

Messages are canonical JSON (``owner_vm_state.canonical``) signed with the owner claim key
(OCK, Ed25519) over ``<schema>\\n`` ‖ canonical(body − signature); ``claim_sha256`` and
``result_sha256`` are sha256 of the canonical document (the claim with its signature).
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import copy
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import ssl
import struct
import subprocess  # nosec B404 - the user's own ssh client with fixed argv
import sys
import tempfile
import threading
import time
from concurrent.futures import Future, TimeoutError as NoAnswerYet
from dataclasses import dataclass, field
from typing import Callable, Optional
from uuid import UUID

from chutes.entrypoint import owner_vm_firmware as fw
from chutes.entrypoint import owner_vm_image as img
from chutes.entrypoint import owner_vm_release as rel
from chutes.entrypoint import owner_vm_state as st
from chutes.entrypoint import owner_vm_tdx as tdx
from chutes.entrypoint import owner_vm_volumes as vol
from chutes.entrypoint import tunnel_keeper
from chutes.entrypoint.owner_vm_state import PREFIX, b64, canonical, sha256_hex, unb64

CLAIM_SCHEMA = PREFIX + "claim"
KEYS_SCHEMA = PREFIX + "keys"
RESULT_SCHEMA = PREFIX + "claim-result"
COMMIT_SCHEMA = PREFIX + "commit"
RESCUE_COMMIT_SCHEMA = PREFIX + "rescue-commit"
EVENT_LOG_SCHEMA = PREFIX + "event-log"
STATUS_SCHEMA = PREFIX + "status"
OWNERSHIP_EVENT = PREFIX + "ownership-event"
HANDOVER_EVENT = PREFIX + "handover"
RESCUE_EVENT = PREFIX + "rescue"
SNP_HOST_DATA_LABEL = PREFIX + "snp-host-data"
CONNECTION_SCHEMA = PREFIX + "connection"
VM_SCHEMA = PREFIX + "vm"
TRUST_ANSWER_SCHEMA = PREFIX + "trust-answer"
TRUST_RECORD_SCHEMA = PREFIX + "trust-record"
TRUST_SAVED_SCHEMA = PREFIX + "trust-saved"

MAX_LOG_BYTES = 64 * 1024
MAX_EVENTS = 16
MAX_GUEST_DOCUMENT = 256 * 1024
REGISTER_RETRIES = 3
MAX_STEPS = 24
WAIT_INTERVAL_SECONDS = 5
WAIT_LIMIT_SECONDS = 4 * 3600
STILL_SECONDS = 60  # while the boot stage works, a sign of life this often
FIRST_ANSWER_SECONDS = 3  # for the site's words before the first wait; a later answer is heard during it
WATCH_INTERVAL_SECONDS = 15
WG_IFACE = "chutesovm0"
OVERLAY_SERVER_IP = "10.66.0.1"
STAGES = ("locked", "claimed", "ready_for_commit", "rescue", "refused", "handing_over")
# Discovery states in which stage 0 may answer (the website names the platform state).
LIVE_STATES = ("waiting_for_unlock", "awaiting_owner", "running", "rescue", "starting", "ready")
# Refusals --watch keeps polling through (nothing to judge yet); every other one stops it.
TRANSIENT = frozenset(
    {"stage0_unreachable", "vm_not_running", "broker_unavailable", "verifier_unavailable", "verifier_no_answer",
     "claim_token_expired", "owner_vm_rate_limited", "tdx_host_registry_unavailable", "launch_unconfirmed"}
)
# The website's rate limit: one call waits out a short Retry-After itself (at most
# BROKER_WAIT_SECONDS in all); a longer one is a transient refusal ``--watch`` waits through with
# a bounded backoff (at most WATCH_BACKOFF_MAX_SECONDS between passes).
RATE_LIMITED = "owner_vm_rate_limited"
# The API's per-minute image signing limit, on a first claim's image read (owner_vm_image's).
IMAGE_SIGNING_LIMITED = "vm_image_signing_rate_limited"
BROKER_WAIT_SECONDS = 60
WATCH_BACKOFF_MAX_SECONDS = 600
_CODE = re.compile(r"[a-z0-9_]{1,64}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_TOKEN = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
REGISTERS = {
    "rtmr3": ("rtmr3", "sha384", "rtmr3"),  # binding -> (register, algorithm, failing check name)
    "vtpm-pcr15": ("pcr15", "sha256", "pcr15"),
}


class OwnerVmRefusal(ValueError):
    """A refusal with its fixed code; printed ``Owner VM refused (<code>): <text>``, exit 2.
    No key is ever sent after a refusal."""

    def __init__(self, code: str, text: str = ""):
        self.code, self.text = code, text or code
        super().__init__(f"Owner VM refused ({code}): {self.text}")


class VmNotRunning(OwnerVmRefusal):
    """``vm_not_running``; ``state``: what the website says the VM is."""

    def __init__(self, state: str, note: str = ""):
        self.state = state
        super().__init__("vm_not_running", f"the VM is {state}{note}")


class UnlockedAgain(Exception):
    """The VM had restarted since the unlock this client knew of; ``outcome`` is its new unlock."""

    def __init__(self, outcome):
        self.outcome = outcome
        super().__init__("the VM restarted and was unlocked again")


class BrokerRateLimited(OwnerVmRefusal):
    """The website's rate limit (``owner_vm_rate_limited``): transient; ``retry_after``
    is the answer's Retry-After seconds (or None)."""

    def __init__(self, retry_after=None):
        self.retry_after = retry_after
        wait = f"; it asks to wait {retry_after} s" if retry_after is not None else ""
        super().__init__(RATE_LIMITED, f"the website limits this credential's calls{wait}")


# The platform's refusal of a boot-update cancel once its boot-disk swap has begun (the platform
# starts it about 10 s after an approval, also while the VM is stopped), as the website relays it.
BOOT_UPDATE_IN_PROGRESS = "operator_cloud_owner_vm_boot_update_in_progress"


class BrokerRefused(OwnerVmRefusal):
    """A refusal by the website, printed as ``broker_refused`` with the website's fixed text; it
    keeps the HTTP ``status`` and the pattern-checked ``X-Compute-Problem`` code (``problem``, or
    None) for a caller that acts on one."""

    def __init__(self, refusal):
        self.status, self.problem = refusal.status, refusal.code
        super().__init__("broker_refused", str(refusal))


def watch_delay(refusal, streak: int) -> float:
    """The pause before the next ``--watch`` pass after a transient ``refusal`` (the ``streak``th
    in a row): the website's Retry-After when it names one, else an exponential backoff from
    WATCH_INTERVAL_SECONDS for rate limits; always within [WATCH_INTERVAL_SECONDS,
    WATCH_BACKOFF_MAX_SECONDS]."""
    if getattr(refusal, "code", None) != RATE_LIMITED:
        return WATCH_INTERVAL_SECONDS
    retry_after = getattr(refusal, "retry_after", None)
    wanted = retry_after if retry_after is not None else WATCH_INTERVAL_SECONDS * 2 ** min(streak, 6)
    return max(WATCH_INTERVAL_SECONDS, min(wanted, WATCH_BACKOFF_MAX_SECONDS))


class Stage0Unreachable(OwnerVmRefusal):
    """``stage0_unreachable``. ``unsent``: the request certainly never left this computer (its
    connection or TLS handshake failed, so no byte of it was sent)."""

    def __init__(self, text: str, *, unsent: bool = False):
        self.unsent = unsent
        super().__init__("stage0_unreachable", text)


# Stage 0 not answering after the keys were released leaves the outcome unknown: the client resumes
# that pending claim at most RESUME_ATTEMPTS more times; a resume never claims or sends keys.
RESUME_ATTEMPTS = 3
RESUME_DELAY_SECONDS = 15
CLAIM_REF_KEYS = ("claim_sha256", "boot_id", "launch_generation", "stage0_spki_sha256")
# The decisions that continue a claim whose keys were released.
RELEASED_ACTIONS = ("wait", "fetch_result", "persist_result", "commit", "rescue_commit")
# Stage 0's progress phase from its claim until it accepts a keys request (it then reports
# "keys received").
STAGE0_WAITING_FOR_KEYS = "waiting for keys"
# After the last resume: the outcome is still unknown (a re-run resumes the same claim) or, when
# the keys request never left, stage 0 has not answered since.
RESUME_LAST = (
    "The outcome of the unlock is still unknown: run the command again; it resumes the same claim "
    "and never sends your keys twice."
)
RESUME_UNSENT_LAST = (
    "Your keys never reached stage 0 (the keys request's connection failed before anything was "
    "sent), and stage 0 has not answered since. Nothing was released, and your keys are never sent "
    "twice: Stop the VM and Start it (vms vm stop {vm_id}, vms vm start {vm_id}), then unlock "
    "it again."
)
# A resume that finds another unlock of the VM running on this computer (its lock is free during
# the waits by design) stops; it has not learnt the outcome.
RESUME_LOCKED = (
    "another unlock of this VM is running here, so the resume stopped: the outcome of your unlock is "
    "still unknown. When the other one ends, run the command again; it resumes the same claim and "
    "never sends your keys twice."
)


def claim_ref(pending) -> Optional[dict]:
    """What a resume is pinned to: the pending claim's hash, boot, launch and attested TLS key."""
    return None if pending is None else {key: pending.get(key) for key in CLAIM_REF_KEYS}


@dataclass(frozen=True)
class Resume:
    """What a resumed session continues: the pending claim (a ``claim_ref``) whose keys this client
    released, and ``keys_unsent``: that keys request certainly never left this computer."""

    claim: dict
    keys_unsent: bool = False


class KeysOutcomeUnknown(Stage0Unreachable):
    """``stage0_unreachable`` after this session released the keys of the pending claim ``claim``
    (a ``claim_ref``): the outcome is unknown, and only that claim may be resumed.
    ``keys_unsent``: the keys request itself never left (its connection failed before any byte was
    sent), so stage 0 cannot hold the keys."""

    def __init__(self, text: str, claim: dict, *, keys_unsent: bool = False):
        self.claim, self.keys_unsent = claim, keys_unsent
        super().__init__(text)


class ResumeEnded(Stage0Unreachable):
    """A resume found something other than the claim it resumes; it stops with nothing sent."""


def keys_not_delivered_text(vm_id: str) -> str:
    """The refusal of a resumed session that finds stage 0 still waiting for keys whose request
    never left this computer: nothing was released, and keys are never sent twice."""
    return (
        "your keys did not reach stage 0: the connection failed before any byte of the keys request "
        "was sent, and stage 0 still waits for keys. Nothing was released, and your keys are never "
        f"sent twice, so this boot cannot be unlocked. Stop the VM and Start it (vms vm stop "
        f"{vm_id}, vms vm start {vm_id}), then unlock it again (vms vm connect {vm_id})."
    )


# --- keys and messages ---------------------------------------------------------------------------


def _ed25519():
    from cryptography.hazmat.primitives.asymmetric import ed25519

    return ed25519


def _serialization():
    from cryptography.hazmat.primitives import serialization

    return serialization


def claim_private_key(state):
    return _ed25519().Ed25519PrivateKey.from_private_bytes(
        unb64(state["keys"]["claim_key"], "keys.claim_key", 32)
    )


def spki_der(public_key) -> bytes:
    serialization = _serialization()
    return public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def claim_key_spki_sha256(state) -> str:
    return sha256_hex(spki_der(claim_private_key(state).public_key()))


def signing_bytes(message: dict) -> bytes:
    body = {key: value for key, value in message.items() if key != "signature"}
    return message["schema"].encode("ascii") + b"\n" + canonical(body)


def sign(message: dict, private_key) -> dict:
    signed = dict(message)
    signed.pop("signature", None)
    signed["signature"] = b64(private_key.sign(signing_bytes(signed)))
    return signed


def verify_signature(message: dict, public_key) -> bool:
    from cryptography.exceptions import InvalidSignature

    try:
        public_key.verify(unb64(message["signature"], "signature", 64), signing_bytes(message))
    except (InvalidSignature, ValueError, KeyError):
        return False
    return True


def message_sha256(message: dict) -> str:
    return sha256_hex(canonical(message))


def wireguard_public_key(private_b64: str) -> str:
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    serialization = _serialization()
    key = X25519PrivateKey.from_private_bytes(unb64(private_b64, "wireguard key", 32))
    return b64(
        key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )


def new_wireguard_private_key() -> str:
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    serialization = _serialization()
    return b64(
        X25519PrivateKey.generate().private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
    )


IMAGE_SOURCE_DIGEST_KEYS = ("ciphertext_sha256", "plaintext_sha256", "plaintext_bytes", "header_sha256")


def image_source_sha256(source: dict) -> str:
    """``source_sha256`` of an image source, which binds the image's integrity to the claim:
    sha256 of canonical ``{type: image, ciphertext_sha256, plaintext_sha256, plaintext_bytes,
    header_sha256}``. The URL and the image key are not part of it."""
    return sha256_hex(canonical({"type": "image", **{key: source[key] for key in IMAGE_SOURCE_DIGEST_KEYS}}))


def claim_source_sha256(state, mode) -> Optional[str]:
    """The claim's ``source_sha256``: the owner's image source on a first claim from an image, else
    null (the seed, an unlock, a recovery). Stage 0 puts it in the ownership event, before any
    key, and refuses a keys message whose source does not hash to it (``image_source_mismatch``)."""
    source = state["source"]
    if mode != "first_claim" or source["type"] != "image":
        return None
    return image_source_sha256(source)


def build_claim(state, *, mode, rescue, resume_first_claim, stage0_spki_sha256, expected_header_sha256):
    key = claim_private_key(state)
    message = {
        "schema": CLAIM_SCHEMA,
        "vm_id": state["vm_id"],
        "mode": mode,
        "rescue": rescue,
        "resume_first_claim": resume_first_claim,
        "nonce": secrets.token_hex(32),
        "stage0_spki_sha256": stage0_spki_sha256,
        "expected_header_sha256": expected_header_sha256,
        "source_sha256": claim_source_sha256(state, mode),
        "claim_key_set": list(state["keys"]["claim_key_set"]),
        "claim_key": b64(spki_der(key.public_key())),
    }
    return sign(message, key)


def build_keys(state, *, boot_id, claim_sha256, source, volumes=None):
    """The keys message: v1, or with ``volumes`` (a release with data volumes) v2, whose
    entries carry each volume's key, distinct from the OS key and from each other."""
    message = {
        "schema": KEYS_SCHEMA if volumes is None else vol.KEYS_V2_SCHEMA,
        "vm_id": state["vm_id"],
        "boot_id": boot_id,
        "claim_sha256": claim_sha256,
        "generation_floor": state["volume"]["generation_floor"],
        "source": source,
        "volume_key": state["keys"]["volume_key"],
        "authorized_keys": {"root": list(state["ssh"]["authorized_keys"]["root"])},
        "wireguard_peers": [wireguard_public_key(state["keys"]["wireguard_private_key"])],
    }
    if volumes is not None:
        keys = [state["keys"]["volume_key"], *(item["volume_key"] for item in volumes)]
        if len(set(keys)) != len(keys):
            raise OwnerVmRefusal("volume_key_reused", "a volume key equals the OS key or another volume's key")
        message["volumes"] = sorted(volumes, key=lambda item: item["volume_id"])
    return sign(message, claim_private_key(state))


def build_commit(state, result_sha256, *, rescue):
    message = {"schema": RESCUE_COMMIT_SCHEMA if rescue else COMMIT_SCHEMA, "result_sha256": result_sha256}
    return sign(message, claim_private_key(state))


# --- the event log, its replay, HOST_DATA --------------------------------------------------------


@dataclass(frozen=True)
class Event:
    label: str
    body: dict
    digest: str


def event_digest(label: str, body_bytes: bytes, algorithm: str) -> str:
    return hashlib.new(algorithm, label.encode("ascii") + b"\0" + body_bytes).hexdigest()


def replay(baseline: str, events, algorithm: str) -> str:
    """The register after extending ``baseline`` with each event digest in order (TDX RTMR /
    TPM PCR extend: H(old ‖ digest)); upper-case hex."""
    value = bytes.fromhex(baseline)
    for event in events:
        value = hashlib.new(algorithm, value + bytes.fromhex(event.digest)).digest()
    return value.hex().upper()


def parse_event_log(raw: bytes, *, register: str, algorithm: str, baseline: str) -> list:
    """``GET /owner-vm/v1/event-log``, bounded in the style of chutes-attest ``rtmr_replay``: at
    most 64 KiB and 16 events; the register, algorithm and baseline must be the release's (the
    client's baseline is the signed catalog's, never the log's); each body is canonical JSON whose
    labelled digest equals the event's ``digest``. Any violation is ``event_log_invalid``."""
    size = {"sha384": 48, "sha256": 32}[algorithm]

    def invalid(text):
        return OwnerVmRefusal("event_log_invalid", text)

    if len(raw) > MAX_LOG_BYTES:
        raise invalid(f"the event log exceeds {MAX_LOG_BYTES} bytes")
    try:
        document = st.parse_json(raw)
    except (ValueError, UnicodeDecodeError):
        raise invalid("the event log is not JSON") from None
    if not isinstance(document, dict) or set(document) != {
        "schema",
        "register",
        "algorithm",
        "baseline",
        "events",
    }:
        raise invalid("the event log does not carry exactly its keys")
    if document["schema"] != EVENT_LOG_SCHEMA:
        raise invalid(f"the event log's schema is not {EVENT_LOG_SCHEMA}")
    if document["register"] != register or document["algorithm"] != algorithm:
        raise invalid(f"the event log is not for {register}/{algorithm}")
    if not isinstance(document["baseline"], str) or document["baseline"].lower() != baseline.lower():
        raise invalid("the event log's baseline is not the release's")
    events = document["events"]
    if not isinstance(events, list) or len(events) > MAX_EVENTS:
        raise invalid(f"the event log lists more than {MAX_EVENTS} events")
    result = []
    for index, item in enumerate(events):
        if not isinstance(item, dict) or set(item) != {"label", "digest", "body_b64"}:
            raise invalid(f"event {index} does not carry exactly label, digest and body_b64")
        label, digest = item["label"], item["digest"]
        if not isinstance(label, str) or not label.isascii() or not 1 <= len(label) <= 128:
            raise invalid(f"event {index} has no valid label")
        if not isinstance(digest, str) or not re.fullmatch(f"[0-9a-f]{{{2 * size}}}", digest):
            raise invalid(f"event {index}'s digest is not {size} bytes of lowercase hex")
        try:
            body_bytes = unb64(item["body_b64"], f"event {index} body")
            body = st.parse_json(body_bytes)
        except (ValueError, UnicodeDecodeError):
            raise invalid(f"event {index}'s body is not base64 JSON") from None
        if not isinstance(body, dict) or canonical(body) != body_bytes:
            raise invalid(f"event {index}'s body is not a canonical JSON object")
        if event_digest(label, body_bytes, algorithm) != digest:
            raise invalid(f"event {index}'s digest is not H(label\\0 ‖ body)")
        result.append(Event(label=label, body=body, digest=digest))
    return result


def snp_host_data(claim_key_set_sha256: str, vm_id: str, launch_generation: int) -> str:
    """Bare-metal SEV-SNP HOST_DATA: sha256(``chutes-owner-vm/v1/snp-host-data\\0`` ‖ H(set) (32 bytes)
    ‖ vm_id (16 bytes) ‖ u64be(launch generation)), upper-case hex as chutes-attest reports it."""
    return (
        hashlib.sha256(
            SNP_HOST_DATA_LABEL.encode("ascii")
            + b"\0"
            + bytes.fromhex(claim_key_set_sha256)
            + UUID(vm_id).bytes
            + struct.pack(">Q", launch_generation)
        )
        .hexdigest()
        .upper()
    )


def substituted_manifest(entry: rel.Stage0Entry, *, register_value=None, snp_measurement=None,
                         tdx_values=None) -> dict:
    """The signed manifest with the release check's substitutions: RTMR3 or
    PCR15 = the replay; GCP SEV-SNP MEASUREMENT = the endorsed value; GCP TDX (``tdx_values``)
    MRTD = the endorsed value, RTMR0 = the signed template at that build's CFV, and
    ``td_identity.mr_owner`` = the SHA-384 of Google's PZID payload for this instance."""
    document = copy.deepcopy(entry.manifest)
    binding = entry.block["ownership_binding"]
    if binding == "rtmr3":
        document["measurements"]["rtmr3"] = register_value
        if tdx_values is not None:
            measurements = document["measurements"]
            measurements["mrtd"], measurements["rtmr0"] = tdx_values["mrtd"], tdx_values["rtmr0"]
            if tdx_values.get("rtmr0_alternatives"):
                # Exact values, one per signed ACPI-variant template at the admitted build's CFV
                # (chutes-attest accepts RTMR0 = rtmr0 or one of them).
                measurements["rtmr0_alternatives"] = list(tdx_values["rtmr0_alternatives"])
            measurements["td_identity"] = {**(measurements.get("td_identity") or {}),
                                           "mr_owner": tdx_values["mr_owner"]}
    elif binding == "vtpm-pcr15":
        document["snp"]["vtpm_pcrs"]["15"] = register_value
        document["snp"]["measurement"] = snp_measurement
    return document


# An owner VM on a GCP TDX ACPI-variant host needs a chutes-attest whose manifest reads
# ``measurements.rtmr0_alternatives``. Its version string does not show this, so the client detects
# the field; the program client bundle pins a build that has it.
def required_chutes_attest() -> str:
    """What to install when the verifier cannot read ``measurements.rtmr0_alternatives``."""
    from chutes.entrypoint.confidential import (
        CHUTES_ATTEST_INSTALL,
        CHUTES_ATTEST_VERSION,
    )

    return (
        f"the program client the website serves, or chutes-attest {CHUTES_ATTEST_VERSION} "
        f"(it reads measurements.rtmr0_alternatives) with: {CHUTES_ATTEST_INSTALL}"
    )


def verifier_reads_rtmr0_alternatives() -> bool:
    """Whether the installed chutes-attest checks ``measurements.rtmr0_alternatives`` (an older one
    drops the key and accepts only ``rtmr0``: it fails closed on an ACPI-variant host)."""
    try:
        from chutes_attest.manifest import ExpectedMeasurements
    except Exception:  # noqa: BLE001 - no verifier: nothing reads them
        return False
    return "rtmr0_alternatives" in getattr(ExpectedMeasurements, "model_fields", {})


def manifest_object(document: dict):
    from chutes_attest.manifest import MeasurementManifest

    from chutes.entrypoint.confidential import (
        _SNP_TEE_TYPES,
        _version_text,
        snp_attest_floor,
        snp_attest_floor_problem,
    )

    # AMD Turin and Siena: an SEV-SNP pin needing SNP policy module 2 or 3 under an older
    # chutes-attest is the verifier's limit, not the entry's (chutes-attest 0.3.0 cannot load a
    # Turin pin; 0.4.0 has no Siena root and refuses a manifest served under module 3).
    if str(document.get("tee_type") or "").strip().lower() in _SNP_TEE_TYPES:
        snp = document.get("snp")
        problem = snp_attest_floor_problem(snp) if isinstance(snp, dict) else None
        if problem is not None:
            floor = _version_text(snp_attest_floor(snp)[1])
            raise OwnerVmRefusal(
                "verifier_unsupported", f"{problem}: install chutes-attest {floor} or later"
            )
    try:
        return MeasurementManifest.model_validate(document)
    except ValueError as exc:
        raise OwnerVmRefusal("stage0_entry_invalid", f"the manifest does not load: {exc}") from None


# --- the website (platform) ----------------------------------------------------------------------

_ENDPOINT_KEYS = frozenset({"host", "attest_port", "owner_port", "wg_port"})
_CONNECTION_KEYS = frozenset(
    {
        "schema",
        "vm_id",
        "owner_id",
        "backend",
        "tee_type",
        "state",
        "selector",
        "endpoint",
        "claim_token",
        "bare_metal",
        "gcp",
        "trust_catalog",
    }
)


# Optional discovery fields: first_claim_completed (true once the platform records the first
# claim) and volumes (present only when the VM has attachments).
_CONNECTION_OPTIONAL = frozenset({"first_claim_completed", "volumes"})


def validate_connection(answer, state) -> dict:
    """``chutes-owner-vm/v1/connection``: the website's discovery of one owner VM. Everything in it
    is untrusted except as a locator: the evidence decides. ``first_claim_completed`` only makes the
    client more careful (``volume_blank_after_claim``); ``volumes`` is checked strictly
    (``owner_vm_volumes.validate_connection_volumes``) and only locates data volumes."""

    def bad(text):
        return OwnerVmRefusal("discovery_invalid", f"the website's discovery is not valid: {text}")

    if (
        not isinstance(answer, dict)
        or not _CONNECTION_KEYS <= set(answer)
        or set(answer) - _CONNECTION_KEYS - _CONNECTION_OPTIONAL
    ):
        raise bad("its keys differ")
    if "first_claim_completed" in answer and type(answer["first_claim_completed"]) is not bool:
        raise bad("first_claim_completed is not a boolean")
    if "volumes" in answer:
        try:
            vol.validate_connection_volumes(answer["volumes"], state["backend"])
        except ValueError as exc:
            raise bad(str(exc)) from None
    if answer["schema"] != CONNECTION_SCHEMA:
        raise bad(f"schema is not {CONNECTION_SCHEMA}")
    if answer["vm_id"] != state["vm_id"] or answer["owner_id"] != state["owner"]:
        raise bad("it names another VM or owner")
    if answer["backend"] != state["backend"] or answer["tee_type"] != state["tee_type"]:
        raise bad("it names another backend or TEE")
    if not isinstance(answer["state"], str) or not _CODE.fullmatch(answer["state"]):
        raise bad("state is not a state name")
    selector = answer["selector"]
    if not isinstance(selector, dict) or selector.get("runtime") != "vm":
        raise bad("selector is not a runtime: vm selector")
    endpoint = answer["endpoint"]
    if endpoint is not None:
        if not isinstance(endpoint, dict) or set(endpoint) != _ENDPOINT_KEYS:
            raise bad("endpoint does not carry exactly host and the three ports")
        if not isinstance(endpoint["host"], str) or not 1 <= len(endpoint["host"]) <= 253 or any(
            c in endpoint["host"] for c in "/@?# \n"
        ):
            raise bad("endpoint.host is not a host name")
        for port in ("attest_port", "owner_port", "wg_port"):
            if type(endpoint[port]) is not int or not 1 <= endpoint[port] <= 65535:
                raise bad(f"endpoint.{port} is not a port")
    token = answer["claim_token"]
    if token is not None and (not isinstance(token, str) or len(token) > 8192 or not _TOKEN.fullmatch(token)):
        raise bad("claim_token is not a compact JWS")
    if state["backend"] == "bare-metal":
        bm = answer["bare_metal"]
        if (
            not isinstance(bm, dict)
            or set(bm) != {"launch_generation", "sealed", "stage0_spki_sha256"}
            or (bm["launch_generation"] is not None and (type(bm["launch_generation"]) is not int or bm["launch_generation"] < 1))
            or type(bm["sealed"]) is not bool
            or (bm["stage0_spki_sha256"] is not None and not _HEX64.fullmatch(str(bm["stage0_spki_sha256"])))
        ):
            raise bad("bare_metal must name launch_generation, sealed and stage0_spki_sha256")
        if answer["gcp"] is not None:
            raise bad("a bare-metal VM has no gcp block")
    else:
        gcp = answer["gcp"]
        if (
            not isinstance(gcp, dict)
            or set(gcp) != {"project_id", "zone", "instance_id"}
            or not isinstance(gcp["project_id"], str)
            or not isinstance(gcp["zone"], str)
            or (gcp["instance_id"] is not None and (type(gcp["instance_id"]) is not int or gcp["instance_id"] < 1))
        ):
            raise bad("gcp must name project_id, zone and instance_id")
        if answer["bare_metal"] is not None:
            raise bad("a GCP VM has no bare_metal block")
    return answer


class BrokerPlatform:
    """Platform actions and discovery through the paired website session (``--profile``):
    ``POST /api/compute/cli/owner-vm`` with ``{"op", "vm_id", ...}``; a first claim's image read
    is the website's ``owner-vm/images/read-grant`` for this VM (an owner VM is always the
    website's, so no Chutes API credential is needed)."""

    def __init__(self, profile: str, *, sleep: Callable = time.sleep):
        self.profile = profile
        self.sleep = sleep

    def _rate_limited(self, call):
        """``call()``, waiting out the website's short rate limits (Retry-After, at most
        BROKER_WAIT_SECONDS in all); a longer one raises :class:`BrokerRateLimited`."""
        from chutes.entrypoint import website_auth as auth

        waited = 0
        while True:
            try:
                return call()
            except auth.BrokerRefusal as exc:
                if exc.code != RATE_LIMITED:
                    raise
                wait = exc.retry_after if exc.retry_after is not None else 5
                if waited + wait > BROKER_WAIT_SECONDS:
                    raise BrokerRateLimited(exc.retry_after) from None
                self.sleep(max(wait, 1))
                waited += max(wait, 1)

    def _call(self, op, vm_id, **body):
        from chutes.entrypoint import website_auth as auth
        import requests

        try:
            return self._rate_limited(
                lambda: auth.owner_vm_request(self.profile, op, {"vm_id": vm_id, **body})
            )
        except requests.RequestException:
            raise OwnerVmRefusal("broker_unavailable", "the website did not answer") from None
        except OwnerVmRefusal:
            raise
        except auth.BrokerRefusal as exc:
            raise BrokerRefused(exc) from None
        except ValueError as exc:
            raise OwnerVmRefusal("broker_refused", str(exc)) from None

    def connection(self, state) -> dict:
        return validate_connection(self._call("connection", state["vm_id"]), state)

    def volume(self, state, volume_id: str) -> dict:
        """The website's view of one data volume (tombstones included), for the not-attached
        warning and the deletion mark; never evidence."""
        from chutes.entrypoint import owner_vm_volume_broker as broker

        try:
            return broker.get(state["profile"], volume_id)
        except ValueError as exc:  # a VolumeRefusal, or the pairing's own (an ended session)
            raise OwnerVmRefusal(getattr(exc, "code", "broker_refused"), str(exc)) from None

    def act(self, state, op, **body) -> dict:
        answer = self._call(op, state["vm_id"], **body)
        if not isinstance(answer, dict) or answer.get("schema") != VM_SCHEMA or answer.get(
            "vm_id"
        ) != state["vm_id"] or not isinstance(answer.get("state"), str):
            raise OwnerVmRefusal("broker_refused", f"the website's answer to {op} is not valid")
        return answer

    def image(self, state, image_id: str) -> dict:
        """The website's read grant of this VM's reviewed image (``chutes-owner-vm/v1/
        image-read-grant``), checked: this VM, this ready image, an ``https://`` URL. The website's
        and the API's image-signing rate limits are waited out within one
        ``RATE_LIMIT_WAIT_SECONDS`` budget, as an import's (``owner_vm_image._again``); a spent
        budget ends the read with that limit's refusal."""
        from chutes.entrypoint import website_auth as auth
        import requests

        body = {"vm_id": state["vm_id"], "image_id": image_id}
        limited = 0
        while True:
            try:
                answer = auth.owner_vm_image_request(self.profile, "read-grant", body)
                break
            except requests.RequestException:
                raise OwnerVmRefusal("broker_unavailable", "the website did not answer") from None
            except auth.BrokerRefusal as exc:
                if exc.code == RATE_LIMITED:
                    wanted = exc.retry_after if exc.retry_after is not None else 5
                    wait = max(wanted, 1)
                    if wanted > BROKER_WAIT_SECONDS or limited + wait > img.RATE_LIMIT_WAIT_SECONDS:
                        raise BrokerRateLimited(exc.retry_after) from None
                elif exc.code == IMAGE_SIGNING_LIMITED:
                    wait = img.rate_limit_wait(exc.code, exc.retry_after)
                    if limited + wait > img.RATE_LIMIT_WAIT_SECONDS:
                        raise OwnerVmRefusal("image_unavailable", str(exc)) from None
                else:
                    raise OwnerVmRefusal("image_unavailable", str(exc)) from None
                limited += wait
                self.sleep(wait)
        try:
            return img.validate_grant(answer, state["vm_id"], image_id)
        except img.ImageRefusal as exc:
            raise OwnerVmRefusal(exc.code, exc.text) from None


# --- stage 0 over the network --------------------------------------------------------------------


def _unverified_context() -> ssl.SSLContext:
    """The pre-verification reads only (the event log, the firmware pre-read): their content is
    checked against the quote afterwards; trust comes from the evidence, not this channel."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


class Stage0Refused(OwnerVmRefusal):
    pass


class Stage0Client:
    """The stage-0 routes: 8443 public (event log, status, quotes, ``/vm/identity``) and
    8444 owner routes with the claim token (``Authorization: Bearer``). Every post-verification
    request uses the context pinned to the attested TLS key."""

    def __init__(self, host, attest_port, owner_port, token, timeout=30.0):
        self.host, self.attest_port, self.owner_port = host, attest_port, owner_port
        self.token, self.timeout = token, timeout
        # ``() -> token or None``: a newer claim token of the website for the same launch.
        self.renew: Optional[Callable] = None

    def _request(self, method, port, path, *, context, body=None, auth=False, limit=MAX_GUEST_DOCUMENT):
        import httpx

        headers = {"Authorization": f"Bearer {self.token}"} if auth and self.token else {}
        if body is not None:
            headers["Content-Type"] = "application/json"
        try:
            with httpx.Client(
                verify=context, timeout=self.timeout, follow_redirects=False, trust_env=False
            ) as client:
                with client.stream(
                    method, f"https://{self.host}:{port}{path}", headers=headers,
                    content=canonical(body) if body is not None else None,
                ) as response:
                    raw = bytearray()
                    for chunk in response.iter_bytes():
                        raw.extend(chunk)
                        if len(raw) > limit:
                            raise OwnerVmRefusal("stage0_answer_invalid", f"{path} exceeds {limit} bytes")
                    status = response.status_code
        except httpx.HTTPError as exc:
            # A fresh connection per request: a connect or TLS handshake failure (ConnectError,
            # ConnectTimeout) means no byte of this request was sent.
            raise Stage0Unreachable(
                f"{path}: {type(exc).__name__}",
                unsent=isinstance(exc, (httpx.ConnectError, httpx.ConnectTimeout)),
            ) from None
        if not 200 <= status < 300:
            code = None
            with contextlib.suppress(ValueError, UnicodeDecodeError):
                value = st.parse_json(bytes(raw))
                if isinstance(value, dict) and isinstance(value.get("refusal"), str) and _CODE.fullmatch(value["refusal"]):
                    code = value["refusal"]
            if code is not None:
                raise Stage0Refused(code, f"stage 0 refused {path}")
            raise Stage0Unreachable(f"{path}: HTTP {status}")
        return bytes(raw)

    def _json(self, method, *args, **kwargs):
        try:
            raw = self._request(method, *args, **kwargs)
        except Stage0Refused as exc:
            # A claim token admits for ten minutes, and preparing a large new disk takes longer. A read
            # is repeated once with a newer one; a claim, the keys and a commit are sent once only.
            read = method == "GET" and exc.code == "claim_token_invalid" and self.renew is not None
            token = self.renew() if read else None
            if token is None or token == self.token:
                raise
            self.token = token
            raw = self._request(method, *args, **kwargs)
        try:
            value = st.parse_json(raw)
        except (ValueError, UnicodeDecodeError):
            raise OwnerVmRefusal("stage0_answer_invalid", "a stage-0 answer is not JSON") from None
        return value, raw

    def event_log(self) -> bytes:
        return self._request("GET", self.attest_port, "/owner-vm/v1/event-log",
                             context=_unverified_context(), limit=MAX_LOG_BYTES)

    def _quote(self, context, nonce) -> bytes:
        import base64

        raw = self._request("GET", self.attest_port, f"/tdx/quote?nonce={nonce}", context=context)
        try:
            return base64.b64decode(st.parse_json(raw), validate=True)
        except (ValueError, TypeError):
            raise OwnerVmRefusal("stage0_answer_invalid", "the TD quote is not base64") from None

    def tdx_quote_unverified(self) -> bytes:
        """The GCP TDX firmware pre-read: its MRTD selects the endorsed build; the verifier
        then checks the TD against the values chosen."""
        return self._quote(_unverified_context(), secrets.token_hex(32))

    def tdx_quote(self, context, nonce) -> bytes:
        """A second TD quote over the channel pinned to the attested key (the Google host check)."""
        return self._quote(context, nonce)

    def snp_report_unverified(self) -> bytes:
        import base64

        raw = self._request("GET", self.attest_port, f"/snp/report?nonce={secrets.token_hex(32)}",
                            context=_unverified_context())
        try:
            return base64.b64decode(st.parse_json(raw), validate=True)
        except (ValueError, TypeError):
            raise OwnerVmRefusal("stage0_answer_invalid", "the SEV-SNP report is not base64") from None

    def status(self, context) -> dict:
        value, _ = self._json("GET", self.attest_port, "/owner-vm/v1/status", context=context)
        return validate_status(value)

    def identity(self, context) -> dict:
        value, _ = self._json("GET", self.attest_port, "/vm/identity", context=context, auth=True)
        if not isinstance(value, dict):
            raise OwnerVmRefusal("instance_identity_mismatch", "the VM identity is not a JSON object")
        return value

    def volume(self, context) -> dict:
        value, _ = self._json("GET", self.owner_port, "/owner-vm/v1/volume", context=context, auth=True)
        if not isinstance(value, dict) or value.get("state") not in ("blank", "luks2"):
            raise OwnerVmRefusal("stage0_answer_invalid", "the volume answer names no state")
        return value

    def volumes(self, context) -> tuple[dict, list]:
        """``GET /owner-vm/v2/volumes`` (data volumes): the OS volume's v1 answer and each
        data disk's state and header pins, read over the pinned channel before the claim."""
        try:
            value, _ = self._json("GET", self.owner_port, vol.DISCOVERY_PATH, context=context, auth=True)
        except Stage0Refused as exc:
            if exc.code != "volume_data_too_many":
                raise
            raise OwnerVmRefusal(
                exc.code,
                "stage 0 sees more data disks than this release takes: Stop the VM, detach the extra volume, then "
                "Start it and unlock",
            ) from None
        try:
            return vol.validate_discovery(value)
        except ValueError as exc:
            raise OwnerVmRefusal("stage0_answer_invalid", str(exc)) from None

    def claim(self, context, message) -> dict:
        value, _ = self._json("POST", self.owner_port, "/owner-vm/v1/claim", context=context, body=message, auth=True)
        return value

    def keys(self, context, message) -> dict:
        value, _ = self._json("POST", self.owner_port, "/owner-vm/v1/keys", context=context, body=message, auth=True)
        return value

    def progress(self, context) -> dict:
        value, _ = self._json("GET", self.owner_port, "/owner-vm/v1/progress", context=context, auth=True)
        return value if isinstance(value, dict) else {}

    def result(self, context) -> tuple[dict, str]:
        value, _ = self._json("GET", self.owner_port, "/owner-vm/v1/result", context=context, auth=True)
        if not isinstance(value, dict):
            raise OwnerVmRefusal("result_invalid", "the result is not a JSON object")
        return value, message_sha256(value)

    def commit(self, context, message, *, rescue) -> dict:
        path = "/owner-vm/v1/rescue-commit" if rescue else "/owner-vm/v1/commit"
        value, _ = self._json("POST", self.owner_port, path, context=context, body=message, auth=True)
        return value

    def ssh_unlock(self, context, message) -> dict:
        """Unlock over SSH (``owner_vm_ssh_unlock``): ``POST /owner-vm/v1/ssh-unlock``."""
        value, _ = self._json("POST", self.owner_port, "/owner-vm/v1/ssh-unlock", context=context,
                              body=message, auth=True)
        return value


def validate_status(value) -> dict:
    if (
        not isinstance(value, dict)
        or value.get("stage") not in STAGES
        or not isinstance(value.get("boot_id"), str)
        or not 1 <= len(value["boot_id"]) <= 128
        or not value["boot_id"].isprintable()
    ):
        raise OwnerVmRefusal("stage0_answer_invalid", "the stage-0 status is not valid")
    generation = value.get("launch_generation")
    if generation is not None and (type(generation) is not int or generation < 1):
        raise OwnerVmRefusal("stage0_answer_invalid", "the stage-0 launch generation is not valid")
    refusal = value.get("refusal")
    if refusal is not None and (not isinstance(refusal, str) or not _CODE.fullmatch(refusal)):
        raise OwnerVmRefusal("stage0_answer_invalid", "the stage-0 refusal is not a code")
    return value


# --- verification ----------------------------------------------------------------------------------


@dataclass
class Evidence:
    passed: bool
    failed: tuple
    spki_sha256: Optional[str]
    cert_pem: Optional[str]
    host_data: Optional[str]
    gcp_identity: Optional[dict]
    tee_label: str
    rows: tuple = ()
    # The verified TD quote's identity registers (lower-case hex; TDX only): MRTD, RTMR0-2, XFAM
    # and the three owner-defined registers.
    td_quote: Optional[dict] = None
    # The placement stated with the VM's GPU evidence, once NVIDIA verified every GPU.
    gpu_placement: Optional[dict] = None


TD_QUOTE_FIELDS = ("mrtd", "rtmr0", "rtmr1", "rtmr2", "xfam", "mr_config_id", "mr_owner", "mr_owner_config")
# RTMR3 is kept beside them but compared only by the host check of the same observation: the
# cached host observation predates the claim, so comparing it at each decision would refuse every
# step after the claim.


def evidence_of(result) -> Evidence:
    checks = list(getattr(result, "checks", None) or [])
    failed = tuple(sorted(c.name for c in checks if getattr(c, "passed", None) is not True))
    report = getattr(result, "snp_report", None)
    tee = (getattr(result, "tee_type", "tdx") or "tdx").lower()
    quote = getattr(result, "quote", None)
    td_quote = None
    if quote is not None:
        td_quote = {name: str(getattr(quote, name, "") or "").lower() for name in (*TD_QUOTE_FIELDS, "rtmr3")}
    return Evidence(
        passed=getattr(result, "passed", False) is True and not failed,
        failed=failed,
        spki_sha256=getattr(result, "pinned_cert_pubkey_sha256", None),
        cert_pem=getattr(result, "pinned_cert_pem", None),
        host_data=(getattr(report, "host_data", None) or None),
        gcp_identity=getattr(result, "gcp_instance_identity", None),
        tee_label="AMD SEV-SNP" if tee in ("sev-snp", "snp", "amd-snp") else "Intel TDX",
        rows=tuple((c.name, getattr(c, "passed", False), getattr(c, "detail", "")) for c in checks),
        td_quote=td_quote,
        gpu_placement=getattr(result, "gpu_placement_binding", None),
    )


def chutes_attest_verify(host, port, manifest, *, expected_gcp_identity, timeout, owner_token=None):
    """chutes-attest ``verify_instance``, unchanged, on the in-memory manifest object (the
    file-based ``_verify_or_exit`` is not used), with the SDK's AMD KDS reuse. For a manifest with
    GPUs it also reads the GPUs' evidence, with ``owner_token``, once the machine itself verified."""
    from chutes.entrypoint import amd_kds
    from chutes.entrypoint import confidential as c

    verify_instance = c._require_verifier()[0]
    gpus = {}
    if getattr(manifest, "gpu", None) is not None:
        problem = c.gpu_verifier_problem()
        if problem is not None:
            raise OwnerVmRefusal("verifier_unsupported", problem)
        if c._owner_token_problem(owner_token) is not None:
            raise OwnerVmRefusal("claim_token_expired", "the website's access to this VM has expired: "
                                 "run the command again")
        gpus, timeout = {"owner_token": owner_token}, max(timeout, c.GPU_EVIDENCE_SECONDS)
    with amd_kds.reuse():
        return asyncio.run(
            verify_instance(
                host=host,
                port=port,
                manifest=manifest,
                timeout=timeout,
                expected_gcp_identity=expected_gcp_identity,
                **gpus,
            )
        )


GPU_ROW = "nvidia_evidence"  # chutes-attest's check of the GPUs


def gpu_refusal_text(evidence: Evidence) -> str:
    """Why the GPUs of a VM whose machine verified did not: what to do, then the check's own words."""
    detail = next((row[2] for row in evidence.rows if row[0] == GPU_ROW), "")
    return ("this VM's GPUs could not be verified, so no key was sent to it and its disk stays locked. Stop the VM, "
            "start it again and unlock it. If this happens again, send us this detail: "
            + (str(detail)[:300] or "no answer about the GPUs"))


def pinned_context(cert_pem: str):
    from chutes_attest.verifier import pinned_ssl_context

    return pinned_ssl_context(cert_pem)


# --- the release check -----------------------------------------------------------------------------


@dataclass
class Session:
    """The in-memory session: only the session that sent the claim sends keys."""

    claim_sha256: Optional[str] = None
    keys_sent: bool = False
    # The pending claim whose keys this session sent, or whose released keys it continued (wait,
    # result, commit): stage 0 not answering from here on leaves the outcome unknown.
    released: Optional[str] = None
    # This session's keys request never left this computer (Stage0Unreachable.unsent).
    keys_unsent: bool = False


@dataclass
class Observation:
    connection: dict
    entry: rel.Stage0Entry
    evidence: Evidence
    log: Optional[list]
    status: dict
    identity: Optional[dict]
    volume: Optional[dict]
    rescue_requested: bool
    # The fresh signed catalog's status of this release (owner_vm_release.catalog_status; None
    # without a verified fresh catalog). Every caller must supply it.
    catalog_status: Optional[str]
    result: Optional[dict] = None
    result_sha256: Optional[str] = None
    context: object = None  # the TLS context pinned to the attested key
    # The owner's explicit consent to initialise a blank disk again (``--accept-reinitialise``).
    accept_reinitialise: bool = False
    # GCP TDX: the second quote of this TD (offline Intel chain, PPID) and Google's host registry.
    tdx_host: Optional[tdx.HostObservation] = None
    # Data volumes (a release with the feature): stage 0's data disks (``GET /owner-vm/v2/volumes``).
    data_volumes: Optional[list] = None
    # GCP TDX: ``{"release", "profile"}`` of a fresh signed entry of this release that the owner has
    # not approved, whose templates accept the pre-read RTMR0 the approved entry does not.
    unapproved_rtmr0: Optional[dict] = None


@dataclass(frozen=True)
class Decision:
    action: str
    code: Optional[str] = None
    text: str = ""
    mode: Optional[str] = None
    rescue: bool = False
    resume_first_claim: bool = False
    expected_header_sha256: Optional[str] = None
    reinitialise: bool = False


def refuse(code, text=""):
    return Decision("refuse", code=code, text=text or code)


# Stage 0's refusals of a session over its data volumes (before any key is used), with the same
# remedy the website names for them.
VOLUME_SESSION_REFUSALS = ("volume_data_absent", "volume_data_blank", "volume_data_initialised",
                           "volume_data_header_mismatch", "volume_data_luks_policy")


def volume_session_refusal_text(vm_id: str) -> str:
    return (
        "stage 0 refused this boot: a data volume was not as your client expected, so the boot stage used no key. "
        f"This boot stays refused. To try again, Stop the VM, then Start it and unlock (vms vm stop {vm_id}, vms "
        f"vm start {vm_id}); to start without the volume, run vms vm unlock {vm_id} --without-volumes, or detach it "
        "while the VM is stopped."
    )


# Why the platform stopped a VM (the sentences the website shows), read from a VM answer's
# optional ``stop_cause``/``stop_detail`` when the website sends them.
START_DETAILS = {
    "owner_vm_volume_index_reseat": "Stopped to re-seat the data volume. Start the VM again.",
    "provider_instance_disk_mismatch": (
        "Stopped: the machine's disks did not match what Chutes attached. Start it again; if it stops again, detach "
        "its data volume."
    ),
    "owner_vm_volume_operation_pending": (
        "Stopped: a data volume attach or detach was still in progress. Start it again once it ends."
    ),
    "provider_disk_identity_mismatch": (
        "Stopped: the disk under the data volume's name at Google Cloud is not the volume's own. Detach the "
        "volume, then Start the VM."
    ),
}
STOP_CAUSES = {
    "owner": "Stopped by you.",
    "guest_poweroff": "Stopped from inside (poweroff).",
    "restart_loop": "Stopped after more than 5 restarts in an hour.",
    "host_unavailable": "Stopped: its host was unavailable for over 24 hours.",
    "google_restart_timeout": "Stopped by Google Cloud: the machine did not restart within 15 minutes.",
    "provider_stop": "Stopped by Google Cloud.",
    "provider_instance_missing": "Stopped: Google Cloud no longer reports the machine.",
    "stage0_unreachable": "Stopped: the boot stage did not answer within 30 minutes of the start.",
    "start_failed": "Stopped: Start did not complete. Start it again.",
    "time_limit": "Stopped: its run reached the end time. Start it again for a new run.",
}
# Why a VM with GPUs ended without its owner's Stop: the website's ``failure_code``.
GPU_FAILURES = {
    "vm_gpu_no_capacity": "No GPU of this size came free within an hour, so the VM did not start. Start it later.",
    "vm_gpu_unlock_timeout": (
        "Nobody unlocked the VM within an hour, so it was stopped. The time it waited is charged. Start it again and "
        "unlock it within the hour."
    ),
    "vm_gpu_not_offered": "VMs of this size are not open to your account, so it did not start.",
    "vm_gpu_release_changed": "The system of its machine was changed, so the VM was stopped. Start it again.",
    "vm_gpu_launch_failed": "Its machine could not start the VM. Start it again.",
    **dict.fromkeys(
        ("vm_gpu_single_rented", "vm_gpu_board_rented", "vm_gpu_board_restarts", "vm_gpu_freeing"),
        "Another rental took the server at the same moment, so the VM did not start. Start it later.",
    ),
    "vm_gpu_size_closed": "The VM did not start. The machine with its disk wasn't rented in this size.",
    **dict.fromkeys(
        ("gpu_place_required", "gpu_place_unknown", "vm_gpu_place_changed"),
        "The VM did not start, because the offer for its GPUs changed while it waited. Look at the price, then start it again.",
    ),
}
_STOP_DETAIL = re.compile(r"[A-Za-z0-9_]{1,64}(?::[A-Za-z0-9_]{1,128})?")


def stop_line(answer) -> Optional[str]:
    """The sentence for a stopped VM's ``stop_cause`` (and, for ``start_failed``, its
    ``stop_detail`` code) or for its ``failure_code``, or None when the answer names
    neither. Codes only, never free text."""
    if not isinstance(answer, dict) or answer.get("state") not in ("stopped", "failed"):
        return None
    failure = answer.get("failure_code")
    if isinstance(failure, str) and failure in GPU_FAILURES:
        return GPU_FAILURES[failure]
    if answer["state"] != "stopped":
        return None
    cause, detail = answer.get("stop_cause"), answer.get("stop_detail")
    if not isinstance(cause, str) or not _CODE.fullmatch(cause):
        return f"Stopped: the VM failed ({failure})." if isinstance(failure, str) and _CODE.fullmatch(failure) else None
    if cause == "start_failed" and isinstance(detail, str) and _STOP_DETAIL.fullmatch(detail):
        return START_DETAILS.get(detail, f"Stopped: Start did not complete ({detail}). Start it again.")
    return STOP_CAUSES.get(cause, f"Stopped ({cause}).")


def fs_repair_text(vm_id: str) -> str:
    """The remedy for ``owner_fs_needs_repair`` (stage 0's check of the OS filesystem before the
    handover): a new boot, a rescue unlock, e2fsck from the rescue shell, a normal unlock."""
    return (
        "stage 0 refused this boot: your OS's filesystem needs a repair, and this boot stays refused. "
        f"Stop the VM and Start it (vms vm stop {vm_id}, vms vm start {vm_id}), then unlock it "
        f"into rescue: vms vm unlock {vm_id} --rescue. In the rescue shell (vms vm connect "
        f"{vm_id}) run e2fsck -y /dev/mapper/owner-root, then reboot; then unlock it normally "
        f"(vms vm connect {vm_id})."
    )


RESULT_KEYS = frozenset(
    {
        "schema",
        "vm_id",
        "boot_id",
        "stage0_release",
        "generation_read",
        "generation_written",
        "luks_uuid",
        "header_sha256",
        "header_bytes",
        "ssh_host_keys",
        "wireguard",
        "image_plaintext_sha256",
        "rescue_host_key",
        "fs_check",
        "fs_counters_ok",
    }
)
# A ``recover`` result adds what the client re-pins from: ``generation_record`` = the generation
# record stage 0 read under the key, before it wrote generation_written (``{vm_id, generation,
# stage0_release, written_at, ext4_kbytes_written, jbd2_sequence}``), ``launch_generation`` = this
# launch (bare metal; null on GCP).
RECOVER_RESULT_KEYS = frozenset({"generation_record", "launch_generation"})
GENERATION_RECORD_KEYS = frozenset(
    {"vm_id", "generation", "stage0_release", "written_at", "ext4_kbytes_written", "jbd2_sequence"}
)


def recovered_generation(record) -> Optional[int]:
    """The generation of a valid reported record document, else None."""
    if (
        not isinstance(record, dict)
        or set(record) != GENERATION_RECORD_KEYS
        or not isinstance(record["stage0_release"], str)
        or any(type(record[key]) is not int or record[key] < 0
               for key in ("generation", "written_at", "ext4_kbytes_written", "jbd2_sequence"))
    ):
        return None
    return record["generation"]


# A TDX VM with a data volume on a host whose RTMR0 the release does not sign.
TDX_VOLUME_REMEDY = (
    ". With a data volume attached this VM's host must serve the signed data-volume layout; Stop and "
    "Start the VM to move it to another host, or detach the volume (--without-volumes does not help: "
    "the attached volume still counts)"
)
# RTMR0 measures UEFI BootOrder, which Google Cloud keeps from one boot to the next, so a volume
# attached to a VM created without one, and a VM created with one booted after its detach, each
# measure a layout of their own; a release that signs no value for it is refused on every host.
TDX_ATTACHED_LATER_REMEDY = (
    ". If the volume was attached after the VM was created, this release signs no measurement for that "
    "layout and Stop and Start does not change it: create the VM with the volume attached, or detach the "
    "volume. Otherwise this VM's host must serve the signed data-volume layout; Stop and Start the VM to "
    "move it to another host, or detach the volume (--without-volumes does not help: the attached volume "
    "still counts)"
)
# With no volume, a host whose ACPI tables the release does not sign refuses as well (Stop and
# Start moves the VM), and a VM created with a volume boots without it only on the hosts of the
# signed detached layout, or nowhere when the release signs none.
TDX_HOST_REMEDY = (
    ". This VM's host may not serve a layout the release signs: Stop and Start the VM to move it to another host"
)
TDX_DETACHED_REMEDY = (
    ". If this VM was created with a data volume that has since been detached, this release signs no "
    "measurement for that layout: attach a data volume to it again, then Stop and Start it. Otherwise this "
    "VM's host may not serve a layout the release signs: Stop and Start the VM to move it to another host"
)
TDX_DETACHED_HOSTS_REMEDY = (
    TDX_HOST_REMEDY + ". A VM created with a data volume boots without it only on hosts of the signed "
    "detached layout ({profiles}): Stop and Start it again until it lands on one, or attach a data volume to it "
    "again"
)
# The signed catalog re-signed this VM's release with values that accept its measured boot (a
# layout added), but this computer holds only the owner's approval of the older entry.
TDX_UNAPPROVED_REMEDY = (
    ". The signed catalog now has another entry of release {release} that accepts this VM's measured boot "
    "({profile}), which you have not approved: stop the VM, approve it with vms vm boot-update {vm_id}, "
    "then start it and connect again"
)


def tdx_rtmr0_remedy(block, count: int) -> str:
    """The layout remedy a GCP TDX ``rtmr0`` refusal names. With ``count`` volumes listed: the
    host remedy when the release signs that count's attached-later value, else the attached-later
    one first. With none: Stop and Start, and on a release that takes volumes what a VM
    created with one needs (the detached layout's hosts, or a volume again when none is signed)."""
    by_count = rel.rtmr0_templates_by_count(block)
    if count:
        signed = by_count.get(count, [])[1:]
        if any(item["profile_id"].endswith(rel.ATTACHED_SUFFIX) for item in signed):
            return TDX_VOLUME_REMEDY
        return TDX_ATTACHED_LATER_REMEDY
    if not rel.has_data_volumes(block):
        return TDX_HOST_REMEDY
    detached = [item["profile_id"] for item in by_count[0] if rel.detached_variant_of(item["profile_id"])]
    if not detached:
        return TDX_DETACHED_REMEDY
    return TDX_DETACHED_HOSTS_REMEDY.format(profiles=", ".join(detached))


_FOREIGN_MR_OWNER = (
    "the TD's MR_OWNER (Google's instance identity) is not the SHA-384 of the PZID of this VM's "
    "project, zone and instance: another instance answers"
)


def gcp_tdx(state) -> bool:
    return state["backend"] == "gcp" and state["tee_type"] == "tdx"


def expected_mr_owner(connection, entry) -> Optional[str]:
    """The MR_OWNER Google sets for the discovered instance under the signed project number: the
    SHA-384 of its PZID payload (lower hex). The discovery is checked against the state and the signed block before it is used."""
    gcp = connection["gcp"]
    try:
        return tdx.pzid_mr_owner(entry.block["gcp"]["project_number"], gcp["zone"], gcp["instance_id"])
    except (ValueError, KeyError, TypeError):
        return None


class Releaser:
    """The one release check. ``decide`` is pure: it reads the observation, the state
    and the session and returns a :class:`Decision`; it never sends anything."""

    def decide(self, obs: Observation, state: dict, session: Session) -> Decision:
        for check in (self._evidence, self._identity, self._status):
            decision = check(obs, state)
            if decision is not None:
                return decision
        if obs.entry.block["ownership_binding"] == "snp-host-data":
            return self._decide_snp(obs, state, session)
        return self._decide_register(obs, state, session)

    # -- evidence, release, identity --

    def _evidence(self, obs, state):
        entry = obs.entry
        if entry.block["backend"] != state["backend"] or entry.selector["tee_type"] != state["tee_type"]:
            return refuse("stage0_not_approved", "the stage-0 entry is for another backend or TEE")
        if not any(entry.release == approval["entry"]["owner_vm"]["release"] and entry.values in approval["variants"]
                   for approval in state["stage0"]["approved"] + (
                       [state["stage0"]["next_boot"]] if state["stage0"]["next_boot"] else [])):
            return refuse("stage0_not_approved", f"release {entry.release} with these values is not approved")
        # Revoked, inactive or any status this check does not know refuses; no fresh catalog
        # (None) or a release it no longer lists only warns.
        if obs.catalog_status not in (None, "active", "unlisted"):
            return refuse(
                "stage0_revoked",
                f"the signed catalog marks stage-0 release {entry.release} {obs.catalog_status}: "
                "run vms vm boot-update while the VM is stopped",
            )
        if not obs.evidence.passed:
            if gcp_tdx(state) and "td_identity" in obs.evidence.failed:
                quoted = (obs.evidence.td_quote or {}).get("mr_owner")
                if quoted is not None and quoted != expected_mr_owner(obs.connection, entry):
                    return refuse("instance_identity_mismatch", _FOREIGN_MR_OWNER)
            if obs.evidence.failed == (GPU_ROW,):
                return refuse("evidence_failed", gpu_refusal_text(obs.evidence))
            text = "verification failed: " + ", ".join(obs.evidence.failed)
            if gcp_tdx(state) and "rtmr0" in obs.evidence.failed:
                if obs.unapproved_rtmr0 is not None:
                    text += TDX_UNAPPROVED_REMEDY.format(vm_id=state["vm_id"], **obs.unapproved_rtmr0)
                else:
                    text += tdx_rtmr0_remedy(entry.block, len(vol.listed(obs.connection)))
            return refuse("evidence_failed", text)
        if not obs.evidence.spki_sha256 or not _HEX64.fullmatch(obs.evidence.spki_sha256):
            return refuse("evidence_failed", "the verified TLS key is missing")
        if entry.gpu is not None and obs.evidence.gpu_placement is None:
            return refuse("evidence_failed", gpu_refusal_text(obs.evidence))
        return None

    def _identity(self, obs, state):
        evidence, connection = obs.evidence, obs.connection
        if state["backend"] == "bare-metal":
            bm = connection["bare_metal"]
            if bm["stage0_spki_sha256"] is not None and bm["stage0_spki_sha256"] != evidence.spki_sha256:
                return refuse("instance_identity_mismatch",
                              "the attested TLS key is not the one registered for this VM")
            identity = obs.identity or {}
            if identity.get("vm_id") != state["vm_id"] or identity.get("owner_user_id") != state["owner"]:
                return refuse("instance_identity_mismatch", "the attested VM is not this VM of this owner")
            generation = identity.get("launch_generation")
            if type(generation) is not int or generation < 1:
                return refuse("instance_identity_mismatch", "the attested VM names no launch generation")
            if bm["launch_generation"] is not None and generation != bm["launch_generation"]:
                return refuse("instance_identity_mismatch", "the attested launch is not the discovered one")
            if obs.entry.gpu is None and identity.get("compute_type") == "gpu":
                return refuse("evidence_failed",
                              "this VM says that it has GPUs, but its signed release names none, so your client "
                              "cannot check them. No key was sent to it and its disk stays locked")
            if obs.entry.gpu is not None:
                placement = evidence.gpu_placement
                if (placement.get("vm_id"), placement.get("launch_generation")) != (state["vm_id"], generation):
                    return refuse("instance_identity_mismatch",
                                  "the GPU evidence is not for this VM and this launch")
            if obs.entry.block["ownership_binding"] == "snp-host-data":
                if bm["launch_generation"] is None:
                    # The sealed-launch cross-check needs the platform to name this launch.
                    return refuse("launch_unconfirmed",
                                  "the platform names no launch for this VM, so the sealed-launch check "
                                  "cannot run; try again when the VM shows its launch")
                if obs.status.get("launch_generation") != generation:
                    return refuse("instance_identity_mismatch", "stage 0 reports another launch generation")
                expected = snp_host_data(
                    st.key_set_sha256(state), state["vm_id"], generation
                )
                if (evidence.host_data or "").upper() != expected:
                    return refuse("host_data_mismatch",
                                  "the SEV-SNP HOST_DATA does not bind your claim keys, VM and launch")
            return None
        gcp, block = connection["gcp"], obs.entry.block["gcp"]
        if (
            gcp["project_id"] != block["project_id"]
            or block["project_id"] != state["instance"]["project_id"]
            or gcp["zone"] not in block["zones"]
            or gcp["zone"] != state["instance"]["zone"]
            or gcp["instance_id"] is None
            or (state["instance"]["instance_id"] is not None
                and gcp["instance_id"] != state["instance"]["instance_id"])
        ):
            return refuse("instance_identity_mismatch",
                          "the discovered instance is not in the release's project and zones or is not this VM's")
        if state["tee_type"] == "tdx":
            return self._tdx_identity(obs, state)
        named = evidence.gcp_identity or {}
        if (
            named.get("project_id") != block["project_id"]
            or named.get("zone") not in block["zones"]
            or named.get("project_id") != gcp["project_id"]
            or named.get("zone") != gcp["zone"]
            or named.get("instance_id") != gcp["instance_id"]
            or (state["instance"]["instance_id"] is not None
                and named.get("instance_id") != state["instance"]["instance_id"])
            or named.get("zone") != state["instance"]["zone"]
        ):
            return refuse("instance_identity_mismatch",
                          "the Google-signed instance identity is not this VM's project, zone and instance")
        return None

    def _tdx_identity(self, obs, state):
        """GCP TDX: the Intel-signed quote's MR_OWNER is the SHA-384 of Google's PZID payload for
        this VM's project number (signed release), zone and instance (pinned at the first claim),
        MR_CONFIG_ID and MR_OWNER_CONFIG are zero, and the TD runs on a host Google's registry names
        under a zone of this zone's region (the PPID of a second quote of the same TD)."""
        quote = obs.evidence.td_quote or {}
        if quote.get("mr_owner") != expected_mr_owner(obs.connection, obs.entry):
            return refuse("instance_identity_mismatch", _FOREIGN_MR_OWNER)
        if quote.get("mr_config_id") != tdx.ZERO_MR or quote.get("mr_owner_config") != tdx.ZERO_MR:
            return refuse("instance_identity_mismatch", "the TD's MR_CONFIG_ID or MR_OWNER_CONFIG is not zero")
        host = obs.tdx_host
        if host is None:
            return refuse("tdx_quote_invalid", "the TD's host was not checked")
        if host.problem is not None:
            return refuse(*host.problem)
        if any(host.body.get(name) != quote.get(name) for name in TD_QUOTE_FIELDS):
            return refuse("tdx_quote_invalid", "the second quote does not come from the verified TD")
        region = tdx.zone_region(state["instance"]["zone"])
        if region is None:
            return refuse("instance_identity_mismatch",
                          f"this VM's zone {state['instance']['zone']} is not a GCE zone name (<region>-<letter>)")
        if tdx.zone_region(host.zone) != region:
            return refuse("tdx_host_region_mismatch",
                          f"Google's host registry places this TD's host (PPID {host.ppid}) in {host.zone}, "
                          f"not in this VM's region {region} (zone {state['instance']['zone']})")
        return None

    def _status(self, obs, state):
        if obs.status["stage"] == "refused":
            code = obs.status.get("refusal") or "stage0_refused"
            pending = state["pending_claim"]
            if code == "key_rejected" and pending is not None and pending["mode"] == "recover":
                # The same code as for an unlock; in a recovery it means:
                return refuse(code, "recovery failed: your volume key does not open this disk, so it "
                              "is not this VM's volume (lost or swapped); nothing was pinned")
            if code == "owner_fs_needs_repair":
                return refuse(code, fs_repair_text(state["vm_id"]))
            if code in VOLUME_SESSION_REFUSALS:
                return refuse(code, volume_session_refusal_text(state["vm_id"]))
            return refuse(code, "stage 0 refused this boot")
        return None

    # -- the register backends (RTMR3 / PCR15) --

    def classify(self, obs, state) -> str:
        """``empty``, ``own``, ``own_handover``, ``own_rescue``, ``foreign``, ``source_mismatch``
        or ``not_exact``."""
        log, pending = obs.log, state["pending_claim"]
        if not log:
            return "empty"
        first = log[0]
        if first.label != OWNERSHIP_EVENT:
            return "not_exact"
        if pending is None or first.body.get("claim_sha256") != pending["claim_sha256"]:
            return "foreign"
        expected = {
            "vm_id": state["vm_id"],
            "stage0_release": obs.entry.release,
            "claim_key_set_sha256": st.claim_key_set_sha256(state["keys"]["claim_key_set"]),
            "claim_key_spki_sha256": claim_key_spki_sha256(state),
            "boot_id": obs.status["boot_id"],
            "stage0_spki_sha256": obs.evidence.spki_sha256,
            "claim_sha256": pending["claim_sha256"],
            "source_sha256": claim_source_sha256(state, pending["mode"]),
        }
        if pending["boot_id"] != obs.status["boot_id"] or pending["stage0_spki_sha256"] != obs.evidence.spki_sha256:
            return "not_exact"
        if first.body != expected:
            others = {key: value for key, value in first.body.items() if key != "source_sha256"}
            if "source_sha256" in first.body and others == {
                key: value for key, value in expected.items() if key != "source_sha256"
            }:
                return "source_mismatch"
            return "not_exact"
        if len(log) == 1:
            return "own"
        if len(log) == 2 and pending["result_sha256"] is not None:
            tail = {"vm_id": state["vm_id"], "boot_id": pending["boot_id"],
                    "result_sha256": pending["result_sha256"]}
            if log[1].label == HANDOVER_EVENT and log[1].body == tail and not pending["rescue"]:
                return "own_handover"
            if log[1].label == RESCUE_EVENT and log[1].body == tail and pending["rescue"]:
                return "own_rescue"
        return "not_exact"

    def _decide_register(self, obs, state, session):
        kind = self.classify(obs, state)
        if kind == "empty":
            if obs.status["stage"] != "locked":
                return refuse("ownership_event_not_exact", "stage 0 is not locked but its log is empty")
            return self._claim(obs, state)
        if kind == "foreign":
            return refuse("ownership_event_foreign", "another claim owns this boot")
        if kind == "not_exact":
            return refuse("ownership_event_not_exact", "the event log is not exactly your own claim")
        if kind == "source_mismatch":
            return refuse("image_source_mismatch",
                          "the ownership event binds another first-claim source than your image's digests")
        if kind in ("own_handover", "own_rescue"):
            # Our own completion: never a fetch, keys or a commit from here.
            return Decision("connect", rescue=kind == "own_rescue")
        return self._after_claim(obs, state, session)

    # -- bare-metal SEV-SNP (HOST_DATA, claim once per launch, one copy unlocks) --

    def _decide_snp(self, obs, state, session):
        generation = obs.status["launch_generation"]
        pending = state["pending_claim"]
        sealed = obs.connection["bare_metal"]["sealed"]
        own = (
            pending is not None
            and pending["launch_generation"] == generation
            and pending["boot_id"] == obs.status["boot_id"]
            and pending["stage0_spki_sha256"] == obs.evidence.spki_sha256
        )
        if not own:
            if not state["instance"]["snp_releaser"]:
                # A read-only copy never claims, and the boot tunnel (the WireGuard server key of
                # this boot) is only in the result of the copy that unlocks the VM.
                return refuse("snp_single_releaser",
                              "this state copy is read-only on bare-metal SEV-SNP: it never claims, and "
                              "it holds no tunnel for this boot; connect from the copy that unlocks this VM")
            if generation <= state["instance"]["last_claimed_launch_generation"]:
                return refuse("launch_already_claimed",
                              f"launch {generation} was already claimed once; restart the VM")
            if sealed:
                return refuse("launch_already_handed_over", f"launch {generation} is sealed")
            if obs.status["stage"] != "locked":
                return refuse("launch_already_claimed", f"launch {generation} is claimed by someone else")
            return self._claim(obs, state)
        if sealed:
            # Only our OCK signs a commit: sealed with our persisted result is our own completion
            # (a lost commit response included); sealed without it is not ours.
            if pending["result_sha256"] is None:
                return refuse("launch_already_handed_over", f"launch {generation} is sealed")
            return Decision("connect", rescue=pending["rescue"])
        if obs.status["stage"] == "locked":
            return refuse("launch_already_claimed",
                          f"your claim of launch {generation} did not reach stage 0; restart the VM")
        return self._after_claim(obs, state, session)

    # -- shared steps --

    def _claim(self, obs, state):
        rescue = obs.rescue_requested
        volume, answer = state["volume"], obs.volume
        if answer is None:
            return refuse("stage0_answer_invalid", "the volume was not read")
        if volume["state"] == "initialised":
            if answer["state"] == "blank":
                return refuse("volume_blank", "the owner volume is blank: not your disk")
            if answer.get("header_sha256") != volume["header_sha256"]:
                return refuse("header_mismatch", "the owner volume's LUKS header is not your pinned one")
            return Decision("claim", mode="unlock", rescue=rescue,
                            expected_header_sha256=volume["header_sha256"])
        observed = answer.get("header_sha256")
        if volume["state"] == "unknown" and answer["state"] == "luks2":
            # Restored without pins. Only proof of ownership opens it: the header the attested
            # stage 0 reports must open with this VM's volume key (``recover``).
            if not isinstance(observed, str) or not _HEX64.fullmatch(observed):
                return refuse("stage0_answer_invalid", "the volume answer names no header digest")
            return Decision("claim", mode="recover", rescue=rescue, expected_header_sha256=observed)
        if rescue:
            return refuse("rescue_needs_initialised_volume", "rescue needs an unlocked-before volume")
        if state["backup"]["verified_at"] is None:
            return refuse("key_backup_required",
                          "make and verify a key backup first: vms vm key-backup <vm> --out <file>")
        source = state["source"]
        if source["type"] == "image" and source["plaintext_bytes"] > img.volume_capacity(volume["size_gb"]):
            return refuse("image_too_large", "the image is larger than the owner volume")
        if answer["state"] == "blank":
            completed = obs.connection.get("first_claim_completed")
            # A blank disk where the platform records a completed first claim (or, for a restored
            # state, may have: not known) is never silently initialised again.
            if completed is True or (completed is None and volume["state"] == "unknown"):
                if not obs.accept_reinitialise:
                    return refuse(
                        "volume_blank_after_claim",
                        "the VM's disk is blank, but its first unlock "
                        + ("completed" if completed else "may have completed after your backup")
                        + ": a lost or swapped disk. Initialising it again replaces whatever the "
                        "VM held; only if you accept that, run again with --accept-reinitialise",
                    )
                return Decision("claim", mode="first_claim", reinitialise=True)
            return Decision("claim", mode="first_claim")
        if volume["state"] == "first_claim_started":
            return Decision("claim", mode="first_claim", resume_first_claim=True)
        return refuse("volume_initialised", "the owner volume is already initialised but not by you")

    def _after_claim(self, obs, state, session):
        """The claim of this boot is ours (exact log, or the SNP launch). Keys only from
        the claiming session; recovery re-reads the result and commits, never resends keys and
        never overwrites a saved result."""
        pending = state["pending_claim"]
        if obs.result is not None:
            return self._judge_result(obs, state)
        if pending["result_sha256"] is not None:
            return Decision("fetch_result")
        same = session.claim_sha256 == pending["claim_sha256"]
        stage = obs.status["stage"]
        if same and not session.keys_sent:
            if stage != "claimed":
                return refuse("ownership_event_not_exact", "stage 0 is not waiting for keys")
            return Decision("send_keys")
        if not same and not pending["keys_sent"]:
            return refuse("claim_session_lost",
                          "this boot was claimed by a session that ended before sending keys; "
                          "restart the VM to unlock it")
        if stage == "claimed":
            return Decision("wait")
        if stage == "ready_for_commit":
            return Decision("fetch_result")
        return refuse("ownership_event_not_exact", f"stage 0 is in stage {stage}")

    def _judge_result(self, obs, state):
        pending = state["pending_claim"]
        if pending["result_sha256"] is not None:
            # A saved result (checked before it was saved) is never overwritten: a re-read must
            # be the same document, then the commit is (re)sent.
            if obs.result_sha256 != pending["result_sha256"]:
                return refuse("result_mismatch", "the re-read result differs from the one you saved")
            return Decision("rescue_commit" if pending["rescue"] else "commit", rescue=pending["rescue"])
        problem = result_problem(obs.result, state, obs)
        if problem is not None:
            return refuse(*problem)
        return Decision("persist_result")


def _ssh_ed25519(value) -> bool:
    return isinstance(value, str) and st.SSH_LINE.fullmatch(value) is not None


def result_problem(result, state, obs) -> Optional[tuple]:
    """The result's shape and its checks against this VM, the boot, the pins and the floor, before
    anything is persisted: ``(code, text)`` or None."""
    pending = state["pending_claim"]
    recover = pending["mode"] == "recover"
    keys = RESULT_KEYS | RECOVER_RESULT_KEYS if recover else RESULT_KEYS
    # Keys v2 (a release with data volumes) answer a v2 result: the v1 keys plus ``volumes``.
    v2 = rel.has_data_volumes(obs.entry.block)
    schema = vol.RESULT_V2_SCHEMA if v2 else RESULT_SCHEMA
    if v2:
        keys = keys | {"volumes"}
    if not isinstance(result, dict) or set(result) != keys or result["schema"] != schema:
        return ("result_invalid", f"the result does not carry exactly the {schema} keys"
                + (" of a recovery" if recover else ""))
    if result["vm_id"] != state["vm_id"] or result["boot_id"] != pending["boot_id"]:
        return ("result_invalid", "the result names another VM or boot")
    if result["stage0_release"] != obs.entry.release:
        return ("result_invalid", "the result names another stage-0 release")
    read, written = result["generation_read"], result["generation_written"]
    if type(read) is not int or type(written) is not int or read < 0:
        return ("result_invalid", "the result's generations are not integers")
    if written != read + 1:
        return ("result_generation_invalid", f"generation_written {written} is not generation_read {read} + 1")
    floor = state["volume"]["generation_floor"]
    if read < floor:
        return ("generation_stale", f"generation {read} is below your floor {floor}")
    first = pending["mode"] == "first_claim"
    if first and read not in (0, 1):
        return ("result_invalid", "a first claim reads no earlier generation")
    if not first and read < 1:
        return ("result_invalid", "an unlock reads an existing generation")
    if recover:
        if result["header_sha256"] != pending["expected_header_sha256"]:
            return ("header_mismatch", "the recovered volume's header is not the one stage 0 reported")
        record = recovered_generation(result["generation_record"])
        if record is None:
            return ("result_invalid", "a recovery result names the volume's generation record")
        if result["generation_record"]["vm_id"] != state["vm_id"]:
            return ("volume_foreign", "the recovered volume's record names another VM")
        if record < floor:
            return ("generation_stale", f"the volume's record {record} is below your backup's floor {floor}")
        if record != read:
            return ("result_invalid", "the reported record is not the generation stage 0 read")
        launch = result["launch_generation"]
        if state["backend"] == "bare-metal":
            if type(launch) is not int or launch != pending["launch_generation"]:
                return ("result_invalid", "the recovery result names another launch")
        elif launch is not None:
            return ("result_invalid", "a GCP recovery result names no launch generation")
    for name, kind in (("luks_uuid", str), ("header_sha256", str), ("header_bytes", int)):
        if type(result[name]) is not kind:
            return ("result_invalid", f"the result's {name} is not valid")
    if not _HEX64.fullmatch(result["header_sha256"]) or result["header_bytes"] < 1:
        return ("result_invalid", "the result's header pins are not valid")
    if pending["mode"] == "unlock":
        volume = state["volume"]
        if (result["luks_uuid"], result["header_sha256"], result["header_bytes"]) != (
            volume["luks_uuid"], volume["header_sha256"], volume["header_bytes"]
        ):
            return ("header_mismatch", "the result's LUKS header is not your pinned one")
    keys = result["ssh_host_keys"]
    if not isinstance(keys, list) or not 1 <= len(keys) <= 8 or not any(_ssh_ed25519(k) for k in keys):
        return ("result_invalid", "the result names no ssh-ed25519 host key")
    wireguard = result["wireguard"]
    ours = wireguard_public_key(state["keys"]["wireguard_private_key"])
    try:
        if not isinstance(wireguard, dict) or set(wireguard) != {
            "server_public_key", "listen_port", "overlay_server_ip", "peers"
        }:
            raise ValueError("keys")
        unb64(wireguard["server_public_key"], "server key", 32)
        if type(wireguard["listen_port"]) is not int or not 1 <= wireguard["listen_port"] <= 65535:
            raise ValueError("port")
        if wireguard["overlay_server_ip"] != OVERLAY_SERVER_IP:
            raise ValueError("overlay ip")
        peers = [p for p in wireguard["peers"] if isinstance(p, dict) and p.get("public_key") == ours]
        if len(peers) != 1 or not re.fullmatch(r"10\.66\.0\.\d{1,3}/32", str(peers[0].get("address"))):
            raise ValueError("peer")
    except (ValueError, TypeError):
        return ("result_invalid", "the result's WireGuard block is not valid or omits your peer")
    source = state["source"]
    expected_image = source["plaintext_sha256"] if first and source["type"] == "image" else None
    if result["image_plaintext_sha256"] != expected_image:
        return ("image_digest_mismatch", "the result's image digest is not your image's")
    rescue = pending["rescue"]
    if rescue:
        if not _ssh_ed25519(result["rescue_host_key"]):
            return ("result_invalid", "a rescue result names its rescue host key")
        if result["fs_check"] not in ("clean", "needs_repair") or type(result["fs_counters_ok"]) is not bool:
            return ("result_invalid", "a rescue result reports fs_check and fs_counters_ok")
    elif result["rescue_host_key"] is not None or result["fs_check"] is not None or result["fs_counters_ok"] is not True:
        return ("result_invalid", "a normal result has no rescue fields and passed the counter check")
    if v2:
        # Data volumes: against the decisions persisted before the claim, never the volume files.
        return vol.result_problem(result["volumes"], pending.get("volumes") or [], rescue=rescue)
    return None


# --- state helpers ---------------------------------------------------------------------------------


def new_state(*, vm_id, owner, profile, origin, backend, tee_type, trust_file_sha256, entry,
              os_volume_gb, ssh_public_key, source, zone=None, access=None) -> dict:
    """The state trust save creates: fresh keys (never sent to Chutes; no escrow), the
    approved release, the review's SSH key, the source."""
    claim_key = _ed25519().Ed25519PrivateKey.generate()
    serialization = _serialization()
    raw = claim_key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    if backend == "bare-metal":
        instance = {"last_claimed_launch_generation": 0, "snp_releaser": True}
    else:
        instance = {"project_id": entry.block["gcp"]["project_id"], "zone": zone, "instance_id": None}
    state = {
        "schema": st.STATE_SCHEMA,
        "revision": 1,
        "vm_id": vm_id,
        "owner": owner,
        "profile": profile,
        "origin": origin,
        "backend": backend,
        "tee_type": tee_type,
        "trust_file_sha256": trust_file_sha256,
        "instance": instance,
        "keys": {
            "claim_key": b64(raw),
            "claim_key_set": [sha256_hex(spki_der(claim_key.public_key()))],
            "volume_key": b64(secrets.token_bytes(32)),
            "wireguard_private_key": new_wireguard_private_key(),
        },
        "volume": {
            "state": "blank",
            "size_gb": os_volume_gb,
            "luks_uuid": None,
            "header_sha256": None,
            "header_bytes": None,
            "generation_floor": 0,
        },
        "stage0": {"approved": [rel.approval_for(entry)], "next_boot": None},
        "pending_claim": None,
        "ssh": {"host_key": None, "rescue_host_key": None, "authorized_keys": {"root": [ssh_public_key]}},
        "wireguard": {"peers": []},
        "boot": None,
        "backup": {"exported_at": None, "verified_at": None, "file_sha256": None,
                   "header_sha256": None, "generation_floor": None, "launch_generation": None},
        "source": source,
    }
    if access is not None:
        # Unlock over SSH (Easy connect): the VM is bound to its access document's hash; its claim
        # keys stay unused.
        state["access"] = copy.deepcopy(access)
    return state


@contextlib.contextmanager
def session_lock(vm_id: str):
    """One unlock session per VM on this computer (a concurrent one refuses at once)."""
    directory = st.ensure_dir()
    path = directory / f"{vm_id}.session.lock"
    descriptor = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise OwnerVmRefusal("unlock_in_progress", "another unlock of this VM is running here") from None
        yield
    finally:
        os.close(descriptor)


# --- the client: connect / unlock [--watch] [--rescue] ------------------------------------------


@dataclass
class Outcome:
    kind: str  # unlocked | rescue | already_unlocked | rescue_running | tunnel
    state: dict
    connection: dict
    lines: list = field(default_factory=list)


# The guided first unlock's note after a backup made to replace one taken before the first unlock
# (or before a recovery re-pinned the disk).
GUIDED_SUPERSEDED = (
    "Backups made before this first unlock still restore your keys, but without the disk's pins: keep "
    "the newest ones."
)


def check_backup_dir(directory) -> Path:
    """``--backup-dir``: an existing directory (not a symlink), outside this client's own state (the
    owner-VM and volume states, the CLI profiles and trust files under ``~/.chutes``): a backup kept
    beside the keys it protects restores nothing when this computer is lost."""
    path = Path(directory)
    if path.is_symlink() or not path.is_dir():
        raise OwnerVmRefusal("backup_dir_invalid", f"--backup-dir {directory} is not an existing directory")
    resolved = path.resolve()
    own = {st.state_dir(), Path.home() / ".chutes"}
    for root in own:
        try:
            root = root.resolve()
        except OSError:
            continue
        if resolved == root or root in resolved.parents:
            raise OwnerVmRefusal(
                "backup_dir_invalid",
                f"--backup-dir {directory} is inside this client's own state ({root}): choose a directory "
                "you keep elsewhere, e.g. on removable media",
            )
    return resolved


class GuidedBackups:
    """``chutes vm connect|unlock --backup-dir DIR``: the backups the unlock's checks ask for
    (``key_backup_required``, ``key_backup_stale``) are made in the same run, at the points where
    they would refuse. One passphrase, asked once, for every file; each file is new in DIR, written
    create-only and verified by decrypting it, and a failure stops the run there."""

    def __init__(self, directory, ask_passphrase: Callable[[], str], *, echo: Callable = print,
                 now: Callable = time.time):
        self.directory = check_backup_dir(directory)
        self._ask = ask_passphrase
        self._passphrase: Optional[str] = None
        self.echo, self.now = echo, now
        self.written: list = []  # (kind, path, sha256)

    def passphrase(self) -> str:
        if self._passphrase is None:
            self._passphrase = vol.check_passphrase(self._ask())
        return self._passphrase

    def _path(self, stem: str, suffix: str) -> Path:
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(self.now()))
        for number in range(1, 100):
            path = self.directory / f"{stem}-{stamp}{'' if number == 1 else f'-{number}'}{suffix}"
            if not os.path.lexists(path):
                return path
        raise OwnerVmRefusal("backup_dir_invalid", f"--backup-dir {self.directory} has no free file name")

    def vm(self, vm_id: str) -> dict:
        """A new verified VM key backup; the state it recorded."""
        passphrase = self.passphrase()
        path = self._path(vm_id, ".vm-backup")
        state = key_backup(vm_id, path, passphrase, now=self.now)
        digest = state["backup"]["file_sha256"]
        self.written.append(("vm", path, digest))
        self.echo(f"Key backup written and verified: {path} (sha256 {digest}). Keep it offline; Chutes cannot "
                  "recover it.")
        return state

    def keyring(self, profile: str):
        """A new verified keyring backup of ``profile``'s VM-volume keys; the older files it lets you
        destroy are listed."""
        passphrase = self.passphrase()
        path = self._path(f"{profile}-keyring", ".json")
        outcome = vol.key_backup(profile, path, passphrase, now=self.now)
        self.written.append(("keyring", path, outcome.file_sha256))
        self.echo(f"Keyring backup written and verified: {path} (sha256 {outcome.file_sha256}), "
                  f"{len(outcome.volume_ids)} volume key(s). Keep it offline; Chutes cannot recover it.")
        for line in vol.destroy_lines(outcome.destroy):
            self.echo(line)
        return outcome


def _beside(question: Callable) -> Future:
    """Ask ``question`` in a thread of its own, which holds up neither the caller nor the program's end. Its answer, None when
    it fails."""
    answer = Future()

    def ask():
        try:
            answer.set_result(question())
        except Exception:  # noqa: BLE001 - it only goes into a sentence
            answer.set_result(None)

    threading.Thread(target=ask, daemon=True).start()
    return answer


class OwnerVmClient:
    def __init__(
        self,
        vm_id: str,
        *,
        platform=None,
        stage0_factory: Optional[Callable] = None,
        verify: Optional[Callable] = None,
        releaser: Optional[Releaser] = None,
        echo: Callable = print,
        sleep: Callable = time.sleep,
        monotonic: Callable = time.monotonic,
        now: Callable = time.time,
        endorsement_fetch: Optional[Callable] = None,
        firmware_root_der: Optional[bytes] = None,
        registry_fetch: Optional[Callable] = None,
        intel_root_der: Optional[bytes] = None,
        timeout: float = 30.0,
        resume_attempts: int = RESUME_ATTEMPTS,
        volumes: Optional[vol.Options] = None,
        confirm: Optional[Callable] = None,
        backups: Optional[GuidedBackups] = None,
        first_unlock: Optional[Callable] = None,
        beside: Callable = _beside,
    ):
        self.vm_id = vm_id
        # ``() ->`` the VM as the site shows it (``first_unlock``), or None. Asked only while a first unlock runs, and
        # beside it: the boot stage's answer never waits for the site's.
        self.first_unlock, self._beside = first_unlock or (lambda: None), beside
        self._told_first, self._charge, self._asked = False, None, None
        # Data volumes: the owner's flags, and ``confirm(prompt) -> bool`` for an
        # interactive binding confirmation (None: refuse, e.g. ``--watch`` or no terminal).
        self.volumes = volumes or vol.Options()
        self.confirm = confirm
        # ``--backup-dir``: the backups the checks ask for are made where they would refuse (None:
        # they refuse). Each kind at most once per run (once per profile for keyrings).
        self.backups = backups
        self._guided_vm = False
        self._guided_keyrings: set = set()
        self._warned = set()
        self._stopped = None
        # The fresh catalog's unapproved entries of the resolved release (``discover``).
        self._unapproved = []
        self.resume_attempts = resume_attempts
        self.platform = platform
        self.stage0_factory = stage0_factory or (
            lambda conn: Stage0Client(
                conn["endpoint"]["host"], conn["endpoint"]["attest_port"],
                conn["endpoint"]["owner_port"], conn["claim_token"], timeout,
            )
        )
        self.verify = verify or (
            lambda conn, manifest, gcp: chutes_attest_verify(
                conn["endpoint"]["host"], conn["endpoint"]["attest_port"], manifest,
                expected_gcp_identity=gcp, timeout=timeout, owner_token=conn["claim_token"],
            )
        )
        self.releaser = releaser or Releaser()
        self.echo, self.sleep, self.monotonic, self.now = echo, sleep, monotonic, now
        self.endorsement_fetch = endorsement_fetch
        self.firmware_root_der = firmware_root_der
        # GCP TDX: Google's host registry GET (``(status, body)``) and the Intel SGX root (test
        # seams; the defaults are the anonymous GCS read and chutes-attest's pinned root).
        self.registry_fetch = registry_fetch
        self.intel_root_der = intel_root_der
        self._hosts = {}  # attested TLS key -> its passed host observation (this session)
        self._gpus = {}  # attested TLS key -> the placement of its verified GPUs (this session)
        self.timeout = timeout

    # -- discovery and release --

    def _platform(self, state):
        if self.platform is None:
            self.platform = BrokerPlatform(state["profile"])
        return self.platform

    def discover(self, state):
        """Discovery, the stage-0 resolution and the fresh catalog's status of its release (the
        release check refuses a revoked one; the client only warns for the others)."""
        connection = self._platform(state).connection(state)
        fresh = rel.fresh_entries(connection["trust_catalog"], profile=state["profile"])
        resolution = rel.resolve(state, connection["selector"], fresh)
        self._unapproved = rel.unapproved_variants(state, connection["selector"], fresh, resolution.entry.release)
        status = rel.catalog_status(resolution.entry.release, fresh)
        for warning in rel.revocation_warnings(resolution.entry.release, status):
            self.echo(f"Warning: {warning}")
        return connection, resolution, status

    def _new_claim_token(self, state, connection) -> Optional[str]:
        """A newer claim token for the launch that ``connection`` names, or None when the website does
        not answer or names another launch or address. The guest's channel stays pinned to the key
        that this session verified."""

        def launch(value):
            return value["endpoint"], (value["bare_metal"] or {}).get("launch_generation"), value["gcp"]

        try:
            newer = self._platform(state).connection(state)
        except OwnerVmRefusal:
            return None
        if newer["claim_token"] is None or launch(newer) != launch(connection):
            return None
        connection["claim_token"] = newer["claim_token"]
        return newer["claim_token"]

    def _gcp_expected(self, state, connection, entry):
        """The discovery's instance in the signed project and zones and this VM's (else
        ``instance_identity_mismatch`` before any read of the guest); the expected identity for
        chutes-attest's GCP SEV-SNP vTPM step, None on GCP TDX (no such step: the identity is the
        SHA-384 of the PZID payload in MR_OWNER)."""
        gcp, block = connection["gcp"], entry.block["gcp"]
        if (
            gcp["project_id"] != block["project_id"]
            or block["project_id"] != state["instance"]["project_id"]
            or gcp["zone"] not in block["zones"]
            or gcp["zone"] != state["instance"]["zone"]
            or gcp["instance_id"] is None
            or (state["instance"]["instance_id"] is not None and gcp["instance_id"] != state["instance"]["instance_id"])
        ):
            raise OwnerVmRefusal(
                "instance_identity_mismatch",
                "the discovered instance is not in the release's project and zones or is not this VM's",
            )
        if state["tee_type"] == "tdx":
            return None
        return {
            "expected_project_id": gcp["project_id"],
            "expected_zone": gcp["zone"],
            "expected_instance_id": gcp["instance_id"],
        }

    def _firmware(self, guest, connection, entry):
        """GCP SEV-SNP: pre-read the unverified report, then the owner's firmware index (refreshed once
        on an unknown MEASUREMENT), then the floor. The value goes into the manifest; the
        verifier then checks the report against it."""
        import datetime as dt

        from chutes_attest.snp_quote import parse_snp_report

        try:
            measurement = parse_snp_report(guest.snp_report_unverified()).measurement.lower()
        except OwnerVmRefusal:
            raise
        except Exception:  # noqa: BLE001 - any malformed pre-read: no verdict
            raise OwnerVmRefusal("stage0_answer_invalid", "the SEV-SNP report pre-read is not a report") from None
        now = dt.datetime.fromtimestamp(self.now(), dt.timezone.utc)
        vcpus = connection["selector"]["vcpus"]
        root = self.firmware_root_der
        index = fw.load_index(now=now, trusted_root_der=root)
        try:
            admission = fw.check_measurement(index, measurement, vcpus, entry.block["gcp"], now=now)
        except fw.FirmwareRefusal as exc:
            if exc.code not in ("firmware_unendorsed", "firmware_index_invalid"):
                raise
            self.echo("Unknown Google firmware MEASUREMENT: refreshing your firmware index …")
            index, _ = fw.refresh([measurement], now=now, fetch=self.endorsement_fetch,
                                  trusted_root_der=root, refetch_stored=False)
            admission = fw.check_measurement(index, measurement, vcpus, entry.block["gcp"], now=now)
        self.echo(admission.display())
        return measurement.upper()

    def _tdx_firmware(self, guest, connection, entry):
        """GCP TDX: pre-read the unverified TD quote; its MRTD must be in the owner's
        firmware index for this RAM size (refreshed once when unknown: the endorsement and Google's
        binary of that build), above the signed floor; RTMR0 = the signed template at that build's
        CFV. With MR_OWNER = the SHA-384 of Google's PZID payload for the discovered instance, these
        go into the manifest; the verifier then checks the Intel-signed quote against them."""
        import datetime as dt

        try:
            quote = tdx.parse_quote(guest.tdx_quote_unverified())
        except tdx.TdxHostRefusal:
            raise OwnerVmRefusal("stage0_answer_invalid", "the TD quote pre-read is not a TDX quote") from None
        mrtd, observed_rtmr0 = quote.body["mrtd"], quote.body["rtmr0"]
        now = dt.datetime.fromtimestamp(self.now(), dt.timezone.utc)
        memory_mib = entry.selector["memory_mib"]
        ram_gib = memory_mib // 1024 if memory_mib % 1024 == 0 else None
        block = entry.block["gcp"]
        root = self.firmware_root_der
        index = fw.load_index(now=now, trusted_root_der=root)
        try:
            admissions = fw.check_mrtd(index, mrtd, ram_gib, block, now=now)
        except fw.FirmwareRefusal as exc:
            if exc.code not in ("firmware_unendorsed", "firmware_index_invalid"):
                raise
            self.echo("Unknown Google firmware MRTD: refreshing your firmware index …")
            index, _ = fw.refresh(mrtds=[mrtd], now=now, fetch=self.endorsement_fetch,
                                  trusted_root_der=root, refetch_stored=False)
            admissions = fw.check_mrtd(index, mrtd, ram_gib, block, now=now)
        selection = self._tdx_topology(admissions, connection, entry, observed_rtmr0)
        self.echo(selection.admission.display())
        count = len(vol.listed(connection))
        # The count's templates: [the template, *its signed alternatives] (ACPI variants and the
        # detached layout at 0; the attached-later layout at n >= 1).
        templates = rel.rtmr0_templates_by_count(entry.block)[count]
        # No approved value matches, but a re-signed entry of this release that the owner has not
        # approved would (the refusal then names boot-update, not a layout remedy).
        unapproved = None
        if selection.matched is None:
            for candidate in self._unapproved:
                signed = rel.rtmr0_templates_by_count(candidate.block).get(count) or []
                found = fw.select_rtmr0(admissions, signed, observed_rtmr0) if signed else None
                if found is not None and found.matched is not None:
                    unapproved = {"release": candidate.release, "profile": signed[found.matched]["profile_id"]}
                    break
        if selection.matched:
            variant = templates[selection.matched]["profile_id"]
            if not verifier_reads_rtmr0_alternatives():
                raise OwnerVmRefusal(
                    "verifier_unsupported",
                    f"this VM's measured boot is {variant}, which the signed release accepts as an alternative, "
                    f"but the installed chutes-attest cannot check RTMR0 alternatives: install "
                    f"{required_chutes_attest()}",
                )
        if count:
            plural = "s" if count > 1 else ""
            if selection.matched is not None:
                profile = templates[selection.matched]["profile_id"]
                self.echo(f"RTMR0: {count} data volume{plural} attached ({profile}, a signed value of the release)")
            else:
                profiles = " or ".join(item["profile_id"] for item in templates)
                self.echo(f"RTMR0: {count} data volume{plural} expected ({profiles})")
        elif selection.matched:
            if rel.detached_variant_of(variant):
                self.echo(f"RTMR0: {variant}, a VM created with a data volume booted after its detach (a signed "
                          "alternative of the release)")
            else:
                self.echo(f"RTMR0: Google host ACPI variant {variant} (a signed alternative of the release)")
        mr_owner = expected_mr_owner(connection, entry)
        if mr_owner is None:
            raise OwnerVmRefusal("instance_identity_mismatch", "the discovery names no GCE instance for the PZID")
        return {"mrtd": mrtd.upper(), "rtmr0": selection.values[0].upper(),
                "rtmr0_alternatives": [value.upper() for value in selection.values[1:]],
                "mr_owner": mr_owner.upper(), "unapproved_rtmr0": unapproved}

    def _tdx_topology(self, admissions, connection, entry, observed_rtmr0):
        """n = the connection's attached-volume count. Every signed template of every count (0 …
        max_per_vm), each count's alternatives included (the attached-later and detached layouts),
        is evaluated at the endorsed CFV: the host's RTMR0 matching n's template
        or one of its alternatives proceeds; matching another count is ``volume_topology_mismatch``;
        a count the release signs no RTMR0 for is ``volume_release_unsupported``; matching nothing
        proceeds to the verifier's own refusal (with the layout remedies, ``tdx_rtmr0_remedy``)."""
        count = len(vol.listed(connection))
        by_count = rel.rtmr0_templates_by_count(entry.block)
        selections = {n: fw.select_rtmr0(admissions, templates, observed_rtmr0) for n, templates in by_count.items()}
        matched = sorted(n for n, item in selections.items() if item.matched is not None)
        if count in matched:
            return selections[count]
        if matched:
            seen = matched[0]
            raise OwnerVmRefusal(
                "volume_topology_mismatch",
                f"the platform lists {count} data volume{'s' if count != 1 else ''} on this VM, but its measured boot "
                f"(RTMR0) is that of {seen} attached data volume{'s' if seen != 1 else ''}: the disks attached are not "
                "the ones listed; no key was sent",
            )
        if count not in by_count:
            raise OwnerVmRefusal(
                "volume_release_unsupported",
                f"the platform lists {count} data volume{'s' if count != 1 else ''} on this VM, but its stage-0 release "
                f"{entry.release} signs no Intel TDX measurement for that disk layout: detach the volume, or approve a "
                "release that takes data volumes (vms vm boot-update while the VM is stopped)",
            )
        return selections[count]

    def _tdx_host(self, guest, context, evidence):
        """The Google host check of an attested GCP TDX VM, once per attested TLS key. The second
        quote's RTMR3 must equal the one verified in this observation (nothing this client does
        lies between the two reads), so a later boot stage of the same TD (the owner OS after the
        handover, or a rescue shell) cannot answer it; only a passed check is cached."""
        import datetime as dt

        cached = self._hosts.get(evidence.spki_sha256)
        if cached is not None:
            return cached
        nonce = secrets.token_hex(32)
        raw = guest.tdx_quote(context, nonce)
        observation = tdx.observe_host(
            raw, nonce=nonce, spki_sha256=evidence.spki_sha256,
            now=dt.datetime.fromtimestamp(self.now(), dt.timezone.utc),
            expected_rtmr3=(evidence.td_quote or {}).get("rtmr3"),
            root_der=self.intel_root_der, fetch=self.registry_fetch,
        )
        if observation.problem is None:
            self._hosts[evidence.spki_sha256] = observation
        return observation

    # -- one observation --

    def _observe(self, state, connection, entry, guest, snp_measurement, rescue, gcp_identity,
                 catalog_status=None, accept_reinitialise=False, tdx_values=None):
        binding = entry.block["ownership_binding"]
        register = REGISTERS.get(binding)
        events = None
        for attempt in range(REGISTER_RETRIES + 1):
            value = None
            if register is not None:
                baseline = entry.block["register_baseline"] if binding == "rtmr3" else "0" * 64
                events = parse_event_log(guest.event_log(), register=register[0],
                                         algorithm=register[1], baseline=baseline)
                value = replay(baseline, events, register[1])
            manifest = manifest_object(
                substituted_manifest(entry, register_value=value, snp_measurement=snp_measurement,
                                     tdx_values=tdx_values)
            )
            evidence = self._evidence(connection, manifest, gcp_identity)
            if register is not None and evidence.failed == (register[2],):
                if attempt < REGISTER_RETRIES:
                    continue  # the register moved between the log read and the quote
                raise OwnerVmRefusal("event_log_mismatch",
                                     "the event log does not replay to the quoted register")
            break
        if not evidence.passed:
            # The release check refuses on the evidence before it reads anything else.
            return Observation(connection, entry, evidence, events, {"stage": "refused", "boot_id": "-"},
                               None, None, rescue, catalog_status,
                               unapproved_rtmr0=(tdx_values or {}).get("unapproved_rtmr0"))
        context = pinned_context(evidence.cert_pem)
        host = self._tdx_host(guest, context, evidence) if gcp_tdx(state) else None
        status = guest.status(context)
        identity = guest.identity(context) if state["backend"] == "bare-metal" else None
        volume = data = None
        if status["stage"] == "locked" and not events:
            if rel.has_data_volumes(entry.block):
                # The OS volume and every data disk, over the pinned channel, before the claim.
                volume, data = guest.volumes(context)
            else:
                volume = guest.volume(context)
        return Observation(connection, entry, evidence, events, status, identity, volume, rescue,
                           catalog_status, context=context, accept_reinitialise=accept_reinitialise,
                           tdx_host=host, data_volumes=data)

    def _verify_once(self, connection, manifest, gcp_identity):
        import httpx

        from chutes.entrypoint.confidential import _verifier_unavailable_class

        unavailable = _verifier_unavailable_class()
        try:
            return self.verify(connection, manifest, gcp_identity)
        except (OSError, httpx.HTTPError) as exc:
            raise Stage0Unreachable(f"the verifier could not reach stage 0 ({type(exc).__name__})") from None
        except Exception as exc:  # noqa: BLE001 - only the verifier's no-verdict class is mapped
            if unavailable is not None and isinstance(exc, unavailable):
                gpus = getattr(manifest, "gpu", None) is not None
                raise OwnerVmRefusal("verifier_no_answer" if gpus else "verifier_unavailable",
                                     f"no verdict: {exc}") from None
            raise

    def _verify_with_retry(self, connection, manifest, gcp_identity):
        """One verification; a GCP SEV-SNP vTPM quote 404/503, or GPU evidence that stage 0 is still
        collecting, is retried every 10 s within 120 s."""
        from chutes.entrypoint.confidential import gpu_evidence_retryable
        from chutes.entrypoint.website_auth import vtpm_quote_retryable

        deadline = self.monotonic() + 120
        while True:
            result = self._verify_once(connection, manifest, gcp_identity)
            if vtpm_quote_retryable(result):
                what = "vTPM quote"
            elif gpu_evidence_retryable(result):
                what = "GPU evidence"
            else:
                return result
            if self.monotonic() + 10 >= deadline:
                return result
            self.echo(f"The guest's {what} is not available yet; verifying again in 10 s.")
            self.sleep(10)

    def _evidence(self, connection, manifest, gcp_identity) -> Evidence:
        """The VM's evidence. NVIDIA verifies its GPUs once in a session for each attested TLS key,
        which exists only in the memory of this one boot; the steps after that verify the machine."""
        if getattr(manifest, "gpu", None) is None:
            return evidence_of(self._verify_with_retry(connection, manifest, gcp_identity))
        if self._gpus:
            machine = manifest.model_copy(update={"gpu": None})
            evidence = evidence_of(self._verify_with_retry(connection, machine, gcp_identity))
            evidence.gpu_placement = self._gpus.get(evidence.spki_sha256)
            if not evidence.passed or evidence.gpu_placement is not None:
                return evidence
        self.echo("Verifying the VM's GPUs with NVIDIA …")
        evidence = evidence_of(self._verify_with_retry(connection, manifest, gcp_identity))
        if evidence.passed and evidence.gpu_placement is not None:
            self._gpus[evidence.spki_sha256] = evidence.gpu_placement
        return evidence

    # -- the session --

    def run(self, *, rescue: bool = False, accept_reinitialise: bool = False) -> Outcome:
        """One unlock (or reconnect). When stage 0 stops answering after this client released the
        keys (``KeysOutcomeUnknown``), the client resumes that pending claim, at most
        ``resume_attempts`` times; a resumed session only waits, reads the result, commits or
        recognises its own completion, and stops (``ResumeEnded``) at anything else. Keys that never
        left refuse (``keys_not_delivered``) when stage 0 still waits for them."""
        from chutes.entrypoint.website_auth import _inert

        resume, tries = None, 0
        while True:
            try:
                return self._run(rescue, accept_reinitialise, resume)
            except OwnerVmRefusal as exc:
                first = resume is None
                if isinstance(exc, ResumeEnded):
                    raise
                if first and not isinstance(exc, KeysOutcomeUnknown):
                    raise
                if not first and exc.code == "unlock_in_progress":
                    raise OwnerVmRefusal(exc.code, RESUME_LOCKED) from None
                if not first and exc.code not in TRANSIENT:
                    raise
                unsent = exc.keys_unsent if first else resume.keys_unsent
                if tries >= self.resume_attempts:
                    if not first:
                        self.echo(RESUME_UNSENT_LAST.format(vm_id=self.vm_id) if unsent else RESUME_LAST)
                    raise
                resume = resume or Resume(exc.claim, exc.keys_unsent)
                tries += 1
                claim = resume.claim
                where = (f"launch {claim['launch_generation']}" if claim["launch_generation"] is not None
                         else f"boot {claim['boot_id']}")
                if first and unsent:
                    lead = "your keys request did not reach stage 0"
                    state = "its connection failed before anything was sent"
                else:
                    lead = ("stage 0 did not answer after your keys were sent" if first
                            else "the resume did not complete")
                    state = "the keys never left this computer" if unsent else "the outcome is unknown"
                # The refusal's text can carry verifier or third-party text: printed inert.
                self.echo(f"{lead} ({exc.code}: {_inert(exc.text)}): {state}. Resuming your claim of "
                          f"{where} in {RESUME_DELAY_SECONDS} s ({tries} of {self.resume_attempts}); your keys "
                          "are never sent again.")
                self.sleep(RESUME_DELAY_SECONDS)

    def look_again(self) -> None:
        """The SSH server of a boot that was unlocked before does not answer: when the VM has restarted
        since (a reboot from inside) and waits for its unlock, unlock it, with every check of
        :meth:`run`, and raise :class:`UnlockedAgain`. Returns while there is nothing to do but wait; a
        VM that is stopped, or a refusal that waiting does not change, is raised."""
        try:
            outcome = self.run()
        except OwnerVmRefusal as exc:
            # Another command of this computer may be looking or unlocking right now.
            if exc.code not in TRANSIENT | {"unlock_in_progress"} or getattr(exc, "state", None) == "stopped":
                raise
            return
        if outcome.kind in ("unlocked", "rescue"):
            raise UnlockedAgain(outcome)

    def _run(self, rescue, accept_reinitialise, resume) -> Outcome:
        state = st.load(self.vm_id)
        if state.get("access") is not None:
            raise OwnerVmRefusal(
                "ssh_unlock_vm",
                "this VM is unlocked over SSH with Easy connect: connect with ssh as the VM's page on the website shows",
            )
        if rel.reconcile(state) is not None:
            # A first unlock under the pending release already produced a result here.
            state = st.update(self.vm_id, lambda value: value.update(stage0=rel.reconcile(value) or value["stage0"]))
            self.echo("The approval of your previous boot stage was dropped: this VM unlocked under the new one.")
        connection, resolution, catalog_status = self.discover(state)
        entry = resolution.entry
        if connection["state"] not in LIVE_STATES or connection["endpoint"] is None:
            raise VmNotRunning(connection["state"], self._stop_note(state, connection))
        if connection["claim_token"] is None:
            raise OwnerVmRefusal("vm_not_running", "the website names no claim token yet")
        self._volume_gates(state, connection, entry, resume)
        gcp_identity = self._gcp_expected(state, connection, entry) if state["backend"] == "gcp" else None
        guest = self.stage0_factory(connection)
        guest.renew = lambda: self._new_claim_token(state, connection)
        with session_lock(self.vm_id):
            try:
                snp_measurement = (
                    self._firmware(guest, connection, entry)
                    if state["backend"] == "gcp" and state["tee_type"] == "sev-snp"
                    else None
                )
                tdx_values = self._tdx_firmware(guest, connection, entry) if gcp_tdx(state) else None
                return self._session(state, connection, resolution, guest, snp_measurement, rescue,
                                     gcp_identity, catalog_status, accept_reinitialise, tdx_values, resume)
            except Stage0Unreachable as exc:
                try:
                    state = st.load(self.vm_id)
                except st.StateError:
                    raise exc from None  # the state is gone (removed meanwhile): keep the refusal
                if self._unlocked_boot(state, connection):
                    kind = "rescue_running" if state["boot"]["rescue"] else "already_unlocked"
                    return Outcome(kind, state, connection, ["stage 0 is gone: your OS (or rescue) runs"])
                raise

    def _stop_note(self, state, connection) -> str:
        """While the connection reads ``stopped``, why (one ``status`` read per stop, so
        ``--watch`` does not read it every pass); empty when the website names no cause."""
        if connection["state"] != "stopped":
            self._stopped = None
            return ""
        if self._stopped is None:
            try:
                self._stopped = stop_line(self._platform(state).act(state, "status")) or ""
            except OwnerVmRefusal:
                self._stopped = ""
        return f" ({self._stopped})" if self._stopped else ""

    def _warn_once(self, key, text):
        if key not in self._warned:
            self._warned.add(key)
            self.echo(f"Warning: {text}")

    def _volume_gates(self, state, connection, entry, resume):
        """Data volumes before the session: a pending attachment operation refuses; a volume bound
        to this VM that the platform does not list is named, and one the Chutes API reads deleted
        is marked, its key kept. The stale-keyring check runs at the claim (``_volume_entries``)."""
        items = vol.listed(connection)
        pending = vol.pending_operation(connection)
        if pending is not None:
            raise OwnerVmRefusal(
                "volume_operation_pending",
                f"volume {pending['name']} ({pending['volume_id']}) is {pending['phase']} on the platform: wait "
                "until it reads attached, or detach it while the VM is stopped, then unlock again",
            )
        feature = rel.has_data_volumes(entry.block)
        if feature and len(items) > rel.max_data_volumes(entry.block):
            raise OwnerVmRefusal("discovery_invalid", "the website lists more data volumes than the release takes")
        if items and not feature and not gcp_tdx(state):
            self._warn_once("closed", f"stage-0 release {entry.release} does not take data volumes: the attached "
                            "volumes stay closed (approve a release that takes them with vms vm boot-update)")
        names = {item["volume_id"] for item in items}
        for flag, ids in (("--accept-volume", self.volumes.accept), ("--accept-volume-counters",
                          self.volumes.accept_counters), ("--accept-reinitialise-volume",
                          self.volumes.accept_reinitialise)):
            for volume_id in sorted(ids - names):
                self._warn_once((flag, volume_id), f"{flag} {volume_id}: that volume is not attached to this VM")
        for volume in vol.bound_not_listed(self.vm_id, connection):
            volume_id = volume["volume_id"]
            if ("unlisted", volume_id) in self._warned or ("deleted", volume_id) in self._warned:
                continue  # reported once per client (``--watch`` passes): one GET, not one per pass
            try:
                view = self._platform(state).volume(state, volume_id)
            except OwnerVmRefusal as exc:
                view, note = None, f" (the website did not describe it: {exc.code})"
            if view is not None and view["state"] == "deleted":
                if volume["platform_deleted_at"] is None:
                    vol.mark_platform_deleted(volume_id, None, now=self.now())
                self._warn_once(("deleted", volume_id),
                                f"the platform reports volume {volume['name']} ({volume_id}) deleted. Its key stays on "
                                "this computer until you confirm: vms vm volume list --prune")
                continue
            if view is not None:
                from chutes.entrypoint import owner_vm_volume_broker as broker
                from chutes.entrypoint.website_auth import _inert

                # The platform's message: its fixed text and code, never free text; printed inert.
                text = broker.message_text(view["message"])
                note = f" (the platform: {view['state']}" + (f", {_inert(text)}" if text else "") + ")"
            self._warn_once(("unlisted", volume_id),
                            f"volume {volume['name']}, bound to this VM at {volume['binding']['mount_path']}, is not "
                            f"attached{note}")

    def _unlocked_boot(self, state, connection) -> bool:
        """Stage 0 does not answer: is this the boot this client unlocked? (Bare metal: the
        sealed launch it committed; GCP: the instance the platform reports unlocked.)"""
        boot, pending = state["boot"], state["pending_claim"]
        if boot is None or pending is None or not pending["committed"] or pending["result_sha256"] != boot["result_sha256"]:
            return False
        if state["backend"] == "bare-metal":
            bm = connection["bare_metal"]
            return bm["sealed"] and bm["launch_generation"] == boot["launch_generation"]
        return connection["state"] in ("running", "rescue")

    def _session(self, state, connection, resolution, guest, snp_measurement, rescue, gcp_identity,
                 catalog_status=None, accept_reinitialise=False, tdx_values=None, resume=None):
        session = Session()
        try:
            return self._steps(session, connection, resolution, guest, snp_measurement, rescue,
                               gcp_identity, catalog_status, accept_reinitialise, tdx_values, resume)
        except Stage0Unreachable as exc:
            pending = self._released_claim(session, exc)
            if pending is None:
                raise
            raise KeysOutcomeUnknown(exc.text, claim_ref(pending), keys_unsent=session.keys_unsent) from None

    def _released_claim(self, session, exc) -> Optional[dict]:
        """The pending claim whose keys ``session`` released, when ``exc`` leaves its outcome
        unknown; else None. The cheap checks come first; a state that cannot be read then (for
        example removed meanwhile) keeps the original refusal."""
        if session.released is None or isinstance(exc, ResumeEnded):
            return None
        try:
            pending = st.load(self.vm_id)["pending_claim"]
        except st.StateError:
            return None
        if pending is None or pending["claim_sha256"] != session.released:
            return None
        return pending

    def _steps(self, session, connection, resolution, guest, snp_measurement, rescue, gcp_identity,
               catalog_status, accept_reinitialise, tdx_values, resume):
        entry = resolution.entry
        lines = []
        for _ in range(MAX_STEPS):
            state = st.load(self.vm_id)
            if resume is not None and claim_ref(state["pending_claim"]) != resume.claim:
                raise ResumeEnded("the pending claim on this computer changed while resuming (another "
                                  "unlock ran here): nothing more was sent")
            obs = self._observe(state, connection, entry, guest, snp_measurement, rescue, gcp_identity,
                                catalog_status, accept_reinitialise, tdx_values)
            if obs.log is not None:
                self.echo(f"event log: {_log_text(obs.log, state)}")
            for _inner in range(5):
                decision = self.releaser.decide(obs, state, session)
                action = decision.action
                if action == "refuse" and self._guided_vm_backup(decision):
                    # --backup-dir: the first claim's key backup, written and verified; decide again.
                    state = st.load(self.vm_id)
                    continue
                if action == "refuse":
                    raise OwnerVmRefusal(decision.code, decision.text)
                if resume is not None and action in ("claim", "send_keys"):
                    launch = obs.status.get("launch_generation")
                    raise ResumeEnded(
                        f"stage 0 now answers for boot {obs.status['boot_id']}"
                        + (f" (launch {launch})" if launch is not None else "")
                        + ", not the boot that received your keys: nothing more was sent; run the "
                        "command again to unlock it"
                    )
                if action in RELEASED_ACTIONS and state["pending_claim"]["keys_sent"]:
                    session.released = state["pending_claim"]["claim_sha256"]
                if not lines:
                    # The transcript rows, once the first decision accepted the evidence.
                    lines = _transcript(obs, state, resolution)
                    for line in lines:
                        self.echo(line)
                if action == "connect":
                    kind = "rescue_running" if decision.rescue else "already_unlocked"
                    return Outcome(kind, st.load(self.vm_id), connection, lines)
                if action == "claim":
                    entries = self._volume_entries(state, obs, decision)
                    self._claim(state, obs, decision, session, guest, entries)
                    break
                if action == "send_keys":
                    self._send_keys(state, obs, session, guest)
                    break
                if action == "wait":
                    unsent = resume is not None and resume.keys_unsent
                    if not unsent:
                        self._say_first_unlock(state)
                    self._wait(guest, obs.context, keys_unsent=unsent)
                    break
                if action == "fetch_result":
                    obs.result, obs.result_sha256 = guest.result(obs.context)
                    continue
                if action == "persist_result":
                    state = self._persist_result(state, obs, connection, resolution)
                    continue
                if action in ("commit", "rescue_commit"):
                    self._commit(state, obs, guest, decision.rescue, resolution, connection)
                    kind = "rescue" if decision.rescue else "unlocked"
                    return Outcome(kind, st.load(self.vm_id), connection, lines)
                raise OwnerVmRefusal("releaser_invalid", f"unknown decision {action}")
            else:
                raise OwnerVmRefusal("releaser_invalid", "the release check did not settle")
        raise OwnerVmRefusal("releaser_invalid", "too many steps")

    def _guided_vm_backup(self, decision) -> bool:
        """The release check refused a first claim for want of a verified key backup
        (``key_backup_required``): with ``--backup-dir`` write and verify it now (once). Before any
        key is sent: the claim is decided again only after it."""
        if self.backups is None or self._guided_vm or decision.code != "key_backup_required":
            return False
        self._guided_vm = True
        self.backups.vm(self.vm_id)
        return True

    def _guided_keyring(self, profile: str) -> bool:
        """A data volume's key in no verified keyring, or a keyring not current: with
        ``--backup-dir`` write and verify a new keyring of ``profile`` now (once per profile)."""
        if self.backups is None or profile in self._guided_keyrings:
            return False
        self._guided_keyrings.add(profile)
        self.backups.keyring(profile)
        return True

    def _volume_entries(self, state, obs, decision):
        """The data-volume decisions of this claim, or None for keys v1 (a release without the
        feature). Each listed volume is first bound: one this client
        has never seen, one bound to another VM (or none) or at another path, or one the platform
        reported deleted, needs the owner's confirmation (a prompt, or ``--accept-volume``;
        refused without either). Only then is its mode decided."""
        if not rel.has_data_volumes(obs.entry.block):
            return None
        if obs.data_volumes is None:
            raise OwnerVmRefusal("stage0_answer_invalid", "stage 0's data volumes were not read")
        items = vol.listed(obs.connection)
        try:
            if self.volumes.without:
                if {item["device_name"] for item in obs.data_volumes} != {item["device_name"] for item in items}:
                    raise vol.VolumeRefusal("volume_discovery_mismatch", "the data disks the attested stage 0 sees "
                                            "are not the volumes the platform lists for this VM")
                if items:
                    self.echo(f"--without-volumes: {len(items)} attached data volume(s) stay closed; no volume key is sent")
                return []
            for _ in range(len(items) + 2):
                try:
                    plan = vol.plan(vm_id=self.vm_id, items=items, disks=obs.data_volumes,
                                    volumes={item["volume_id"]: vol.load_optional(item["volume_id"]) for item in items},
                                    os_key=state["keys"]["volume_key"], rescue=decision.rescue, options=self.volumes,
                                    owner=state["owner"], profile=state["profile"])
                except vol.VolumeRefusal as exc:
                    # A first use whose key is in no verified keyring: the keyring backup, then plan again.
                    if exc.code == "key_backup_required" and self._guided_keyring(state["profile"]):
                        continue
                    raise
                for warning in plan.warnings:
                    self._warn_once(("plan", warning), warning)
                if not plan.needs:
                    # Once the bindings settled: before the claim, an ``open`` volume, initialised,
                    # whose keyring backup is not current refuses, also one confirmed in this
                    # session. A resume or a commit to finish claims nothing and passes.
                    stale = vol.stale_entries(plan.entries)
                    if stale and self._guided_keyring(state["profile"]):
                        continue
                    if stale:
                        raise OwnerVmRefusal("key_backup_stale", vol.stale_text(stale, after_unlock=False))
                    return plan.entries
                for need in plan.needs:
                    volume_id = need.item["volume_id"]
                    if volume_id not in self.volumes.accept:
                        if self.confirm is None:
                            raise vol.need_refusal(need, self.vm_id)
                        if not self.confirm(vol.need_prompt(need, self.vm_id)):
                            raise vol.VolumeRefusal(need.code, f"you did not confirm {vol.describe(need.item, need.state)} "
                                                    f"for this VM: nothing was sent. {vol.WITHOUT_TEXT}")
                    bound = vol.confirm_need(need, vm_state=state, vm_id=self.vm_id, now=self.now())
                    self.echo(f"volume {bound['name']}: bound to this VM at {need.item['mount_path']}")
        except vol.VolumeRefusal as exc:
            # A refusal that stops the whole unlock (rescue too) names the way past it, except a
            # discovery mismatch, which --without-volumes does not pass either.
            text = exc.text
            if exc.code != "volume_discovery_mismatch" and vol.WITHOUT_TEXT not in text:
                text = f"{text}. {vol.WITHOUT_TEXT}"
            raise OwnerVmRefusal(exc.code, text) from None
        raise OwnerVmRefusal("releaser_invalid", "the data volumes did not settle")

    def _claim(self, state, obs, decision, session, guest, entries=None):
        identity = obs.identity or {}
        generation = obs.status.get("launch_generation") if state["backend"] == "bare-metal" else None
        if generation is None and state["backend"] == "bare-metal":
            generation = identity.get("launch_generation")
        message = build_claim(
            state,
            mode=decision.mode,
            rescue=decision.rescue,
            resume_first_claim=decision.resume_first_claim,
            stage0_spki_sha256=obs.evidence.spki_sha256,
            expected_header_sha256=decision.expected_header_sha256,
        )
        claim_sha256 = message_sha256(message)
        snp = obs.entry.block["ownership_binding"] == "snp-host-data"
        if entries:
            # A first-use volume becomes first_use_started before the claim.
            vol.claim_updates(entries, now=self.now())

        def persist(value):
            # Persisted BEFORE the claim (on bare-metal SNP the launch too).
            value["pending_claim"] = {
                "boot_id": obs.status["boot_id"],
                "claim_sha256": claim_sha256,
                "stage0_spki_sha256": obs.evidence.spki_sha256,
                "mode": decision.mode,
                "rescue": decision.rescue,
                "launch_generation": generation,
                "sent_at": self.now(),
                "keys_sent": False,
                "result_sha256": None,
                "committed": False,
                "expected_header_sha256": decision.expected_header_sha256,
                "stage0_release": obs.entry.release,
            }
            if entries:
                # The per-volume decisions, persisted before the claim; a resumed session
                # checks the result against these, never against the volume files.
                value["pending_claim"]["volumes"] = [
                    entry.pending() for entry in sorted(entries, key=lambda item: item.volume_id)
                ]
            if snp:
                value["instance"]["last_claimed_launch_generation"] = generation
            if decision.reinitialise:
                # The owner accepted replacing a lost disk: rollback protection restarts.
                value["volume"].update(state="blank", generation_floor=0)

        st.update(self.vm_id, persist)
        session.claim_sha256, session.keys_sent = claim_sha256, False
        what = {
            "first_claim": "first claim" + (" (initialising the disk again)" if decision.reinitialise else ""),
            "recover": "recovery claim (proof of ownership: your volume key must open this disk)",
        }.get(decision.mode, "rescue claim" if decision.rescue else "unlock claim")
        self.echo(f"{what}: claiming boot {obs.status['boot_id']} …")
        # The answer carries nothing the client trusts: the next verification shows the claim.
        guest.claim(obs.context, message)

    def _source(self, state, pending):
        if pending["mode"] != "first_claim":
            return None
        source = state["source"]
        if source["type"] == "seed":
            return {"type": "seed"}
        record = self._platform(state).image(state, source["image_id"])
        try:
            img.check_api_record(source, record)
        except img.ImageRefusal as exc:
            raise OwnerVmRefusal(exc.code, exc.text) from None
        url = record.get("download_url")
        if not isinstance(url, str) or not url.startswith("https://"):
            raise OwnerVmRefusal("image_unavailable", "the image store names no download URL")
        return {
            "type": "image",
            "url": url,
            "ciphertext_sha256": source["ciphertext_sha256"],
            "plaintext_sha256": source["plaintext_sha256"],
            "plaintext_bytes": source["plaintext_bytes"],
            "header_sha256": source["header_sha256"],
            "image_key": source["image_key"],
        }

    def _send_keys(self, state, obs, session, guest):
        pending = state["pending_claim"]
        source = self._source(state, pending)
        claimed = claim_source_sha256(state, pending["mode"])
        sent = image_source_sha256(source) if source is not None and source["type"] == "image" else None
        if sent != claimed:
            raise OwnerVmRefusal("image_source_mismatch", "the keys' source is not the one this claim bound")
        volumes = None
        if rel.has_data_volumes(obs.entry.block):
            # Keys v2 only to a release with the feature, from the persisted decisions.
            try:
                volumes = vol.keys_entries(pending.get("volumes") or [])
            except vol.VolumeRefusal as exc:
                raise OwnerVmRefusal(exc.code, exc.text) from None
        message = build_keys(state, boot_id=pending["boot_id"], claim_sha256=pending["claim_sha256"], source=source,
                             volumes=volumes)

        def persist(value):
            value["pending_claim"]["keys_sent"] = True
            if value["pending_claim"]["mode"] == "first_claim":
                value["volume"]["state"] = "first_claim_started"

        st.update(self.vm_id, persist)
        session.keys_sent = True
        session.released = pending["claim_sha256"]
        self.echo("keys sent to the attested stage 0; waiting for its result …")
        try:
            guest.keys(obs.context, message)
        except Stage0Unreachable as exc:
            session.keys_unsent = exc.unsent
            raise

    def _say_first_unlock(self, state):
        """Once: that the first unlock writes the whole new disk, how long the site says that takes, and whether it is
        charged."""
        from chutes.entrypoint import first_unlock

        pending = state["pending_claim"]
        if self._told_first or pending is None or pending["mode"] != "first_claim" or not pending["keys_sent"]:
            return
        self._told_first, record, self._asked = True, None, self._beside(self.first_unlock)
        with contextlib.suppress(NoAnswerYet):
            record, self._asked = self._asked.result(timeout=FIRST_ANSWER_SECONDS), None
        self._charge = first_unlock.charge(record)
        self.echo(first_unlock.sentence(record, state["volume"]["size_gb"], image=state["source"]["type"] == "image"))

    def _hear_charge(self):
        """The site's answer to the last question, once it is there: said when it differs from what was said. The free time
        may end earlier than the site first said, for the account's other VMs."""
        from chutes.entrypoint import first_unlock

        if self._asked is None or not self._asked.done():
            return
        said, self._asked = first_unlock.charge(self._asked.result()), None
        if said is not None and said != self._charge:
            ended = said == first_unlock.CHARGED and self._charge is not None
            self._charge = said
            self.echo("You are charged from now on." if ended else said)

    def _wait(self, guest, context, *, keys_unsent=False):
        """Poll while stage 0 works on the keys (stage ``claimed``), at most WAIT_LIMIT_SECONDS, with a
        line for each new step and once a minute.
        ``keys_unsent`` (a resumed session whose keys request never left this computer): stage 0
        still waiting for keys refuses at once (``keys_not_delivered``); it can never get them."""
        began = self.monotonic()
        deadline, still = began + WAIT_LIMIT_SECONDS, began + STILL_SECONDS
        shown = None
        while self.monotonic() < deadline:
            status = guest.status(context)
            if status["stage"] != "claimed":
                return
            self._hear_charge()
            progress = guest.progress(context)
            text = progress.get("phase") if isinstance(progress, dict) else None
            if keys_unsent and text == STAGE0_WAITING_FOR_KEYS:
                raise OwnerVmRefusal("keys_not_delivered", keys_not_delivered_text(self.vm_id))
            if isinstance(text, str) and text != shown and text.isprintable() and len(text) < 128:
                self.echo(f"stage 0: {text}")
                shown = text
            if self.monotonic() >= still:
                minutes = int((self.monotonic() - began) // 60)
                self.echo(f"stage 0: {shown or 'still at work'}, {minutes} minute{'s' if minutes > 1 else ''} so far")
                if self._told_first and self._asked is None:
                    self._asked = self._beside(self.first_unlock)
                still += STILL_SECONDS
            self.sleep(WAIT_INTERVAL_SECONDS)
        raise OwnerVmRefusal("stage0_timeout", "stage 0 did not finish within 4 hours")

    def _persist_result(self, state, obs, connection, resolution):
        result, digest = obs.result, obs.result_sha256
        pending = state["pending_claim"]
        host_key = next(k for k in result["ssh_host_keys"] if _ssh_ed25519(k))
        ours = wireguard_public_key(state["keys"]["wireguard_private_key"])
        peer = next(p for p in result["wireguard"]["peers"] if isinstance(p, dict) and p.get("public_key") == ours)

        def persist(value):
            # The floor, the pins and the boot tunnel together.
            value["pending_claim"]["result_sha256"] = digest
            floor = result["generation_written"]
            if pending["mode"] == "recover":
                # Re-pinned from what stage 0 reported; the floor never below the backup's or
                # the record found (the volume now holds generation_written).
                floor = max(value["volume"]["generation_floor"], result["generation_record"]["generation"], floor)
                if value["backend"] == "bare-metal":
                    value["instance"]["last_claimed_launch_generation"] = max(
                        value["instance"]["last_claimed_launch_generation"], result["launch_generation"]
                    )
            value["volume"].update(
                state="initialised",
                luks_uuid=result["luks_uuid"],
                header_sha256=result["header_sha256"],
                header_bytes=result["header_bytes"],
                generation_floor=floor,
            )
            value["ssh"]["host_key"] = " ".join(host_key.split()[:2])
            value["ssh"]["rescue_host_key"] = (
                " ".join(result["rescue_host_key"].split()[:2]) if pending["rescue"] else None
            )
            value["wireguard"]["peers"] = [ours]
            value["boot"] = {
                "boot_id": pending["boot_id"],
                "launch_generation": pending["launch_generation"],
                "rescue": pending["rescue"],
                "server_public_key": result["wireguard"]["server_public_key"],
                "listen_port": result["wireguard"]["listen_port"],
                "overlay_server_ip": result["wireguard"]["overlay_server_ip"],
                "client_address": peer["address"],
                "result_sha256": digest,
            }
            if value["backend"] == "gcp" and value["instance"]["instance_id"] is None:
                value["instance"]["instance_id"] = connection["gcp"]["instance_id"]
            if resolution.next_boot:
                # The result names the booted release (checked): its first unlock drops
                # the old approval now, whatever happens to the commit's answer.
                value["stage0"] = rel.promote(value["stage0"], resolution.entry.release)

        state = st.update(self.vm_id, persist)
        self.echo(
            f"result: generation {result['generation_read']} -> {result['generation_written']} "
            f"(floor saved), header {result['header_sha256'][:16]}…"
            + (f", fs_check {result['fs_check']}" if pending["rescue"] else "")
            + (" (recovered: your volume is pinned again)" if pending["mode"] == "recover" else "")
        )
        return state

    def _commit(self, state, obs, guest, rescue, resolution, connection):
        volumes = state["pending_claim"].get("volumes")
        if volumes:
            # Each volume file at the result's values before the commit (on a
            # resume a file still at its pre-session values is brought there; any other refuses).
            try:
                vol.persist_results(volumes, obs.result["volumes"])
            except vol.VolumeRefusal as exc:
                raise OwnerVmRefusal(exc.code, exc.text) from None
        message = build_commit(state, state["pending_claim"]["result_sha256"], rescue=rescue)

        def sent(value):
            # Recorded before sending: the commit is idempotent and carries no secret, so a lost
            # response is recognised later as this client's own completion.
            value["pending_claim"]["committed"] = True

        st.update(self.vm_id, sent)
        guest.commit(obs.context, message, rescue=rescue)
        if volumes:
            # The session's volume decisions are done with.
            def done(value):
                value["pending_claim"].pop("volumes", None)

            st.update(self.vm_id, done)
        if state["backend"] == "gcp":
            try:
                self._platform(state).act(state, "report", stage="rescue" if rescue else "unlocked")
            except OwnerVmRefusal as exc:
                self.echo(f"Warning: the website did not record the unlock ({exc.code}).")
        self.echo("rescue commit sent: a root shell in stage 0 starts" if rescue
                  else "commit sent: stage 0 hands over to your OS")
        if isinstance(obs.result, dict) and obs.result.get("volumes"):
            # The mounts, and each other volume's reason and remedy, under this client's own names
            # (the platform's only for a volume this computer does not hold).
            names = {item["volume_id"]: item["name"] for item in vol.listed(connection)}
            for got in obs.result["volumes"]:
                known = vol.load_optional(got["volume_id"])
                if known is not None:
                    names[got["volume_id"]] = known["name"]
            for line in vol.outcome_lines(obs.result["volumes"], names, rescue=rescue):
                self.echo(line)


def _transcript(obs, state, resolution) -> list:
    entry = obs.entry
    lines = [
        f"tee: {obs.evidence.tee_label} verified (hardware vendor chain, bound to this channel)",
        f"stage0 {entry.release} (approved"
        + (", rebound platform variant" if resolution.rebound else "")
        + (", pending boot update" if resolution.next_boot else "")
        + ")",
    ]
    if entry.gpu is not None:
        count, names = entry.gpu["count"], " or ".join(entry.gpu["identifiers"]).upper()
        lines.append(f"gpus: NVIDIA verified {count} GPU{'s' if count > 1 else ''} on fresh evidence, bound to this "
                     f"channel (the signed release is for {names})")
    if state["backend"] == "bare-metal":
        generation = (obs.identity or {}).get("launch_generation")
        binding = ", HOST_DATA bound" if entry.block["ownership_binding"] == "snp-host-data" else ""
        lines.append(f"identity: VM {state['vm_id']} launch {generation} (validator-signed claims{binding})")
    elif state["tee_type"] == "tdx":
        gcp, host = obs.connection["gcp"], obs.tdx_host
        lines.append(
            f"identity: GCP {gcp['project_id']}/{gcp['zone']}/{gcp['instance_id']} "
            "(Google-set identity: MR_OWNER = SHA-384 of the PZID of project, zone, instance)"
        )
        if host is not None and host.problem is None:
            lines.append(f"host: Google TDX host {host.ppid} in {host.zone} (Google's host registry, "
                         f"registered {host.registered_at})")
    else:
        named = obs.evidence.gcp_identity or {}
        lines.append(
            f"identity: GCP {named.get('project_id')}/{named.get('zone')}/{named.get('instance_id')} "
            "(Google-signed vTPM key)"
        )
    return lines


def _log_text(events, state) -> str:
    names = []
    pending = state["pending_claim"]
    for event in events:
        if event.label == OWNERSHIP_EVENT:
            own = pending is not None and event.body.get("claim_sha256") == pending["claim_sha256"]
            names.append("own" if own else "foreign")
        elif event.label in (HANDOVER_EVENT, RESCUE_EVENT):
            names.append(event.label.rsplit("/", 1)[1])
        else:
            names.append("other")
    return "[" + ", ".join(names) + "]"


# --- WireGuard and SSH -----------------------------------------------------------------------------


def tunnel_config(state, connection) -> str:
    from chutes.entrypoint import vms_tunnel

    boot = state["boot"]
    endpoint = connection["endpoint"]
    return (
        "[Interface]\n"
        f"PrivateKey = {state['keys']['wireguard_private_key']}\n"
        f"Address = {boot['client_address']}\n"
        f"MTU = {vms_tunnel.MTU}\n\n"
        "[Peer]\n"
        f"PublicKey = {boot['server_public_key']}\n"
        f"Endpoint = {endpoint['host']}:{endpoint['wg_port']}\n"
        f"AllowedIPs = {boot['overlay_server_ip']}/32\n"
        "PersistentKeepalive = 25\n"
    )


def userspace_tunnel_paths(vm_id: str, directory: Optional[Path] = None) -> tuple:
    """The VM's files of the tunnel in user space, in the tunnel directory: its ``vms-tunnel``
    file and the pinned known_hosts (each VM its own, so several connect at once)."""
    directory = directory if directory is not None else wireguard_config_path().parent
    return directory / f"ovm-{vm_id}.tunnel.json", directory / f"ovm-{vm_id}.known_hosts"


def _tunnel_network(client: str, server: str) -> str:
    """The smallest IPv4 network holding both tunnel addresses (``vms-tunnel`` routes it to the
    VM and requires this side's address inside it)."""
    import ipaddress

    first, second = int(ipaddress.IPv4Address(client)), int(ipaddress.IPv4Address(server))
    prefix = 32
    while prefix > 0 and (first >> (32 - prefix)) != (second >> (32 - prefix)):
        prefix -= 1
    return str(ipaddress.IPv4Network((first, prefix), strict=False))


def userspace_tunnel(state, connection) -> Path:
    """The VM's tunnel in user space (``vms-tunnel``, no root, no interface): its file (mode 0600)
    from this boot's peer, which stage 0 reported and the unlock checked, and the pinned
    known_hosts beside it. Nothing comes up until ssh runs ``vms-tunnel`` with the file."""
    from chutes.entrypoint import vms_tunnel
    from chutes.entrypoint.confidential import _wg_conf_dir

    boot, endpoint = state["boot"], connection["endpoint"]
    client = boot["client_address"].split("/", 1)[0]
    server = boot["overlay_server_ip"]
    key = state["ssh"]["rescue_host_key"] if boot["rescue"] else state["ssh"]["host_key"]
    if not key:
        raise OwnerVmRefusal("host_key_missing", "no pinned host key for this boot")
    tunnel_file, known_hosts = userspace_tunnel_paths(state["vm_id"], _wg_conf_dir())
    vms_tunnel.write_private(tunnel_file, vms_tunnel.config_text({
        "private_key": state["keys"]["wireguard_private_key"],
        "server_pubkey": boot["server_public_key"],
        "endpoint_host": endpoint["host"],
        "endpoint_port": endpoint["wg_port"],
        "overlay_client_ip": client,
        "overlay_cidr": _tunnel_network(client, server),
    }))
    vms_tunnel.write_private(known_hosts, f"{server} {key}\n")
    return tunnel_file


def interface_refused(exc) -> OwnerVmRefusal:
    return OwnerVmRefusal("tunnel_failed", f"{exc}. Without --wg-quick, vms vm connect needs neither root nor an interface")


def tunnel_up(state, connection, *, use_sudo=True) -> Path:
    """One owner VM connected per client machine (every VM is 10.66.0.1)."""
    from chutes.entrypoint.confidential import _wg_conf_dir, interface_start

    path = _wg_conf_dir() / f"{WG_IFACE}.conf"
    try:
        interface_start(path, tunnel_config(state, connection), use_sudo)
    except RuntimeError as exc:
        raise interface_refused(exc) from None
    return path


SSH_PORT = 22
LOCKED_OUT = (
    "the VM's SSH server doesn't let this computer in for a while, because several logins failed or were not finished "
    "(OpenSSH's PerSourcePenalties: mostly under a minute, at most 10). Nothing was run. Wait a minute, then connect again: "
    "vms vm connect {vm_id}. Each try with a wrong key makes it longer"
)
# ssh ended an established session itself (its exit 255), e.g. a restart, or no answer for a minute.
_BROKEN_LOG = re.compile(r"closed by remote host|roken pipe|not responding|reset by peer|closed by UNKNOWN")
BROKEN = (
    "The connection to the VM ended. What it ran may go on or not: look before you run it again. "
    "Connect again: vms vm connect {vm_id}"
)
SSH_ATTEMPTS = 12
SSH_RETRY_SECONDS = 10


def key_words(line) -> tuple:
    """``(type, base64)`` of a public key line; empty strings where it has none."""
    words = str(line).split()
    return (words[0], words[1]) if len(words) > 1 else ("", "")


def fingerprint(line) -> str:
    """``SHA256:...`` of a public key line, as ssh and ``ssh-keygen -l`` print it."""
    try:
        raw = base64.b64decode(key_words(line)[1], validate=True)
    except ValueError:
        return "unknown"
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii").rstrip("=")


def identity_note(vm_id: str) -> Path:
    """Where this computer keeps the path of the private key that was named at the order."""
    return st.state_dir() / f"{vm_id}.ssh-identity"


def private_key_of(public) -> Optional[Path]:
    """The private key beside a public key file (``NAME`` beside ``NAME.pub``), or None."""
    path = Path(public).expanduser()
    if path.suffix != ".pub":
        return None
    private = path.with_suffix("")
    return private.absolute() if private.is_file() else None


def public_of(private) -> tuple:
    """``(type, base64)`` of a private key file in OpenSSH's format, whose public half is not encrypted; empty
    strings for another file. The private half is not read."""
    lines = Path(private).read_text().strip().splitlines()
    if len(lines) < 3 or lines[0] != "-----BEGIN OPENSSH PRIVATE KEY-----":
        return ("", "")
    raw, at = base64.b64decode("".join(lines[1:-1])), len(b"openssh-key-v1\0")
    fields = []
    for index in range(4):  # the cipher, its key derivation and options, then (after a count) the public key
        at += 4 if index == 3 else 0
        length = struct.unpack(">I", raw[at:at + 4])[0]
        fields.append(raw[at + 4:at + 4 + length])
        at += 4 + length
    public = fields[3]
    kind = public[4:4 + struct.unpack(">I", public[:4])[0]].decode("ascii")
    return kind, base64.b64encode(public).decode("ascii")


# ssh's own file names, which may lack their public half beside them.
USUAL_KEYS = ("id_ed25519", "id_ecdsa", "id_rsa", "id_ed25519_sk", "id_ecdsa_sk")


def find_identity(state) -> Optional[Path]:
    """The private key of root's login on this computer: the one named at the order, else the one in ``~/.ssh``
    whose public half the VM has. Only public halves are read and compared, on this computer."""
    note = identity_note(state["vm_id"])
    with contextlib.suppress(OSError, ValueError):
        noted = Path(note.read_text().strip())
        if noted.is_absolute() and noted.is_file():
            return noted
    wanted = {key_words(line) for line in state["ssh"]["authorized_keys"]["root"]}
    with contextlib.suppress(OSError):
        for path in sorted((Path.home() / ".ssh").glob("*.pub")):
            with contextlib.suppress(OSError, ValueError):
                if path.stat().st_size <= 16384 and key_words(path.read_text()) in wanted:
                    found = private_key_of(path)
                    if found is not None:
                        return found
    for name in USUAL_KEYS:
        with contextlib.suppress(OSError, ValueError, IndexError, struct.error):
            path = Path.home() / ".ssh" / name
            if path.stat().st_size <= 16384 and public_of(path) in wanted:
                return path
    return None


def expected_key_files(state, directory: Path) -> list:
    """The VM's own public keys as files: with one of them as its identity, ssh uses the matching private key of
    its agent, and offers the VM no other key of this computer."""
    from chutes.entrypoint import vms_tunnel

    files = []
    for index, line in enumerate(state["ssh"]["authorized_keys"]["root"]):
        path = Path(directory) / f"ovm-{state['vm_id']}.{index}.pub"
        vms_tunnel.write_private(path, " ".join(key_words(line)) + "\n")
        files.append(str(path))
    return files


def login_log(text: str) -> tuple:
    """What ssh's log (``-v -E``) says: ``(lines for people, keys it offered, whether the login worked)``; a key as
    ``(its file or name, its fingerprint, whether ssh's agent has it)``."""
    lines, offered, authenticated = [], [], False
    for line in text.splitlines():
        found = _OFFERED.match(line)
        if found:
            offered.append((found["path"], found["sha256"], "agent" in found["how"].split()))
        elif line.startswith(("Authenticated to ", "debug1: Authentication succeeded", "debug1: Entering interactive session")):
            authenticated = True
        elif line.strip() and not line.startswith(_SSH_LOG_ONLY):
            lines.append(line)
    return lines, list(dict.fromkeys(offered)), authenticated


_OFFERED = re.compile(r"debug1: Offering public key: (?P<path>.*) \S+ (?P<sha256>SHA256:\S+)(?P<how>.*)$")
_ACCEPTED = re.compile(r"debug1: Server accepts key: (?P<path>.*) \S+ SHA256:\S+", re.M)
_SSH_LOG_ONLY = ("debug1:", "OpenSSH_", "Transferred: ", "Bytes per second: ")


def accepted_key(log: str, expected) -> Optional[str]:
    """The private key of this computer that the VM took but ssh could not use; not one of ``expected``, the VM's own
    public keys, whose private halves are simply not here."""
    return next((found["path"] for found in _ACCEPTED.finditer(log) if found["path"] not in expected), None)


def key_refused_text(state, offered, *, accepted: Optional[str] = None) -> str:
    """The VM refused every key ssh offered: which one it expects, which were tried, and what to do."""
    from chutes.entrypoint.website_auth import _inert

    def shown(path):
        home = str(Path.home())
        return _inert("~" + path[len(home):] if path.startswith(home + "/") else path)

    expected = []
    for line in state["ssh"]["authorized_keys"]["root"]:
        comment = " ".join(str(line).split()[2:])
        expected.append(fingerprint(line) + (f" ({_inert(comment)})" if comment else ""))
    tried = [f"{shown(path)} ({sha256})" for path, sha256 in offered]
    one = len(expected) == 1
    if accepted is not None:
        return (
            f"the VM takes your SSH key {shown(accepted)}, but ssh could not use it: it needs its passphrase. Type it when ssh "
            f"asks for it on a terminal, or give it to your ssh agent first (ssh-add {shown(accepted)}). Then: vms vm connect {state['vm_id']}"
        )
    return (
        f"the VM runs, but it refused your SSH key. It takes the key{'' if one else 's'} {', '.join(expected)}, "
        f"which {'was' if one else 'were'} chosen when the VM was ordered. Tried: "
        f"{', '.join(tried) if tried else 'none, neither ~/.ssh nor your ssh agent has it'}. Name the private key that "
        f"belongs to it: vms vm connect {state['vm_id']} --identity KEY_FILE (ssh-keygen -lf KEY_FILE prints a "
        "file's fingerprint)"
    )


def ssh_argv(state, known_hosts: str, command=None, identity=None, proxy=None, log=None) -> list:
    """ssh as root to the VM, pinned to ``known_hosts``; with ``proxy`` (the ``vms-tunnel``
    ProxyCommand) through the tunnel in user space, never through a shared connection of the
    user's ssh configuration (every VM's overlay address is the same)."""
    from chutes.entrypoint.vms_tunnel import path_option

    argv = [
        "ssh", "-o", "HostKeyAlgorithms=ssh-ed25519", "-o", path_option("UserKnownHostsFile", known_hosts),
        "-o", "StrictHostKeyChecking=yes", "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", "ConnectTimeout=15", "-p", str(SSH_PORT),
        # A connection that has died ends after a minute instead of hanging without a word.
        "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=4",
    ]
    if log:
        argv += ["-v", "-E", str(log)]
    if proxy:
        argv += ["-o", f"ProxyCommand={proxy}", "-o", "ControlMaster=no", "-o", "ControlPath=none"]
    if identity:
        argv += ["-o", "IdentitiesOnly=yes"]
        for path in [identity] if isinstance(identity, str) else identity:
            argv += ["-i", path]
    argv.append(f"root@{state['boot']['overlay_server_ip']}")
    if command:
        argv.append(command)
    return argv


# --- one tunnel at a time -------------------------------------------------------------------------
#
# The VM knows one WireGuard key of this computer, and answers whoever used it last: a second tunnel takes the
# way back from the first, and the VM ends the first one's session with what runs in it. So the commands of this
# computer share one connection (owner_vm_shared), and where they can't, a second one is refused.

# A tunnel whose ssh has just ended still says goodbye (tunnel_keeper).
GOODBYE_SECONDS = 7


def processes() -> list:
    """``(process id, its parent's, command line)`` of what runs on this computer; empty when the list can't be read."""
    found = []
    with contextlib.suppress(OSError):
        for entry in os.scandir("/proc"):
            if entry.name.isdigit():
                with contextlib.suppress(OSError, ValueError, IndexError):
                    text = Path(entry.path, "cmdline").read_bytes().decode(errors="replace").replace("\0", " ").strip()
                    parent = Path(entry.path, "stat").read_text(errors="replace").rpartition(")")[2].split()[1]
                    found.append((int(entry.name), int(parent), text))
    if not found:  # no /proc: macOS
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            said = subprocess.run(  # nosec B603 B607 - fixed argv
                ["ps", "-ww", "-axo", "pid=,ppid=,args="], capture_output=True, text=True, timeout=15, check=False
            ).stdout
            for line in said.splitlines():
                pid, parent, command = (line.split(None, 2) + ["", "", ""])[:3]
                if pid.isdigit() and parent.isdigit():
                    found.append((int(pid), int(parent), command.strip()))
    return found


def commands() -> list:
    """``(process id, command line)`` of :func:`processes`."""
    return [(pid, text) for pid, _, text in processes()]


def program_of(text: str) -> str:
    """The name of the program that a command line starts."""
    return os.path.basename(text.split(" ", 1)[0])


def vm_tunnels(vm_id: str) -> list:
    """The process ids of the ``vms-tunnel`` programs on this computer that run to this very VM, by the name of
    their tunnel file (every VM has the same address)."""
    pattern = re.compile(rf"(\S.*/)?vms-tunnel (.* )?proxy .*/ovm-{re.escape(vm_id)}\.tunnel\.json( |$)")
    return sorted(pid for pid, text in commands() if pattern.match(text) and "tunnel_keeper.py" not in text)


@dataclass(frozen=True)
class Holder:
    """The process that has a lock of the VM, or runs a tunnel to it."""

    pid: str
    what: str = ""
    computer: str = ""  # another computer's name, when this home folder is shared and the process runs there
    sure: bool = False  # it wrote itself that it runs on this computer

    def __str__(self):
        return f"process {self.pid}" + (f" on {self.computer}" if self.computer else "")


def _read_holder(descriptor) -> Holder:
    said = before = None
    while said is None or said != before:  # its predecessor's number stands there until it has written its own
        if said is not None:
            time.sleep(0.05)
        before, said = said, os.pread(descriptor, 400, 0).decode(errors="replace").strip()
    pid, what, at, name = (said.split(" ", 3) + [""] * 4)[:4]
    here = at == tunnel_keeper.this_computer()[0]
    return Holder(pid if pid.isdigit() else "unknown", what, (name or "another computer") if at and not here else "", here)


def lock_holder(vm_id: str, name: str) -> Optional[Holder]:
    """The process that holds the VM's lock ``name`` (``tunnel``, ``connect``) now; else None."""
    descriptor = None
    try:
        descriptor = os.open(st.state_dir() / f"{vm_id}.{name}.lock", os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return _read_holder(descriptor)
    except OSError:
        pass
    finally:
        if descriptor is not None:
            os.close(descriptor)
    return None


def other_tunnel(vm_id: str, seconds: float) -> Optional[Holder]:
    """The process of a tunnel to the VM on this computer that is still there after at most ``seconds``: a running
    ``vms-tunnel``, or what holds the tunnel's lock."""
    deadline = time.monotonic() + seconds
    while True:
        found = next((Holder(str(pid)) for pid in vm_tunnels(vm_id)), None) or lock_holder(vm_id, "tunnel")
        if found is None or time.monotonic() > deadline:
            return found
        time.sleep(0.2)


def connection_open(vm_id: str, holder) -> OwnerVmRefusal:
    text = CONNECTION_ELSEWHERE if holder.computer else CONNECTION_OPEN
    return OwnerVmRefusal("vm_connection_open", text.format(vm_id=vm_id, who=holder))


def refuse_beside_another(vm_id: str) -> None:
    """``vm_connection_open`` while another tunnel to the VM is there."""
    holder = other_tunnel(vm_id, GOODBYE_SECONDS)
    if holder is not None:
        raise connection_open(vm_id, holder)


def interface_up(state) -> bool:
    """Whether the tunnel interface of ``--wg-quick`` is up to this VM; it stays after its command. As far as this can be seen
    without root: by its name, by the VM's key in the tunnel file, and by that file's address on the interface. A VPN of
    the user's own with this name has another address, and doesn't count. Nor does what can't be seen."""
    from chutes.entrypoint.confidential import _wg_conf_values, interface_addresses

    found = interface_addresses(WG_IFACE)
    with contextlib.suppress(OSError, ValueError, RuntimeError):
        file = _wg_conf_values(wireguard_config_path()) if found else {}
        return bool(found) and file["address"] in found and file["private_key"] == state["keys"]["wireguard_private_key"]
    return False


def refuse_beside_interface(state) -> None:
    """``vm_connection_open`` while the VM's tunnel interface is up: it says something to the VM every 25 seconds, and
    would take the VM's answers away from a tunnel in user space each time."""
    if interface_up(state):
        holder = lock_holder(state["vm_id"], "connect")
        used = holder is not None and holder.what == "open" and not holder.computer
        raise OwnerVmRefusal("vm_connection_open", INTERFACE_UP.format(
            vm_id=state["vm_id"], interface=WG_IFACE,
            again="then connect again with --take-over, because a session still runs over it" if used else "then connect again"))


@contextlib.contextmanager
def connection_lock(vm_id: str, what: str):
    """The VM's lock on this computer, for ``what`` this command does: ``making`` the connection, or holding it
    ``open`` itself. Yields None when it is ours, else the :class:`Holder` that has it. It ends with its command,
    however that ends. A file system without locks holds nobody up."""
    descriptor, holder = None, None
    try:
        with contextlib.suppress(OSError):
            path, mine = st.ensure_dir() / f"{vm_id}.connect.lock", tunnel_keeper.mark(what)
            descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                os.truncate(descriptor, 0)
                os.pwrite(descriptor, mine, 0)
            except BlockingIOError:
                holder = _read_holder(descriptor)
        yield holder
    finally:
        if descriptor is not None:
            os.close(descriptor)


@contextlib.contextmanager
def only_connection(vm_id: str):
    """Hold a connection of this command's own (``--wg-quick``, or no place for a shared one);
    ``vm_connection_open`` while another command has the VM, or another tunnel to it runs."""
    with connection_lock(vm_id, "open") as holder:
        if holder:
            raise connection_open(vm_id, holder)
        refuse_beside_another(vm_id)
        yield


def take_over(state, *, interface=False, use_sudo=True) -> None:
    """End this computer's other connections to the VM, on its owner's word (``--take-over``): the shared one, and the
    processes that hold the VM's locks or run a tunnel to it, with their ssh. Each by its number, and only when the
    number is surely that process's. What can't be ended from here is refused before anything is ended: another
    computer's connection, and the tunnel interface, which takes root. With ``interface`` the caller replaces it: then
    everything that its start needs is there first, the password included."""
    import signal

    from chutes.entrypoint import owner_vm_shared

    vm_id, locks = state["vm_id"], ("connect", "tunnel")
    for holder in filter(None, (lock_holder(vm_id, name) for name in locks)):
        if holder.computer:
            raise connection_open(vm_id, holder)
    if interface:
        from chutes.entrypoint.confidential import wgquick_look

        try:
            wgquick_look(wireguard_config_path(), use_sudo)
        except RuntimeError as exc:
            raise interface_refused(exc) from None
    else:
        refuse_beside_interface(state)
    owner_vm_shared.end(state)
    other_tunnel(vm_id, GOODBYE_SECONDS)
    ends, listed = set(vm_tunnels(vm_id)), processes()
    for name in locks:
        holder = lock_holder(vm_id, name)
        if holder is None or not holder.pid.isdigit() or holder.computer:
            continue
        pid = int(holder.pid)
        if holder.sure or any(number == pid and f"{vm_id}.{name}.lock" in text for number, _, text in listed):
            ends.update({pid}, (number for number, parent, text in listed if parent == pid and program_of(text) == "ssh"))
    for pid in ends:
        for name in (signal.SIGTERM, signal.SIGCONT):  # a suspended one ends only when it goes on
            with contextlib.suppress(OSError):
                os.kill(pid, name)
    deadline = time.monotonic() + GOODBYE_SECONDS
    while (lock_holder(vm_id, "connect") or other_tunnel(vm_id, 0)) and time.monotonic() < deadline:
        time.sleep(0.2)


def tunnel_proxy(state, tunnel) -> str:
    """The ProxyCommand of a way to the VM: its tunnel, which holds the VM's tunnel lock on this computer and says
    goodbye when ssh ends it (tunnel_keeper)."""
    from chutes.entrypoint import vms_tunnel

    lock = st.ensure_dir() / f"{state['vm_id']}.tunnel.lock"
    keeper = [sys.executable, "-I", str(Path(__file__).with_name("tunnel_keeper.py")), "--lock", str(lock)]
    return shlex.join(keeper).replace("%", "%%") + " " + vms_tunnel.proxy_command(
        vms_tunnel.helper_path(), Path(tunnel), state["boot"]["overlay_server_ip"], SSH_PORT
    )


def explain_refused_login(state, said: str, expected) -> None:
    """Raise what ssh's log of a start without a login says for certain: a lockout, a refused key, another host key, or
    a mistake in ssh's own configuration. Return when nothing answered, which a later try may change."""
    if "Not allowed at this time" in said:
        raise OwnerVmRefusal("ssh_locked_out", LOCKED_OUT.format(vm_id=state["vm_id"]))
    lines, offered, _ = login_log(said)
    mistake = next((line for line in lines if "onfiguration option" in line), None)
    if mistake is not None:
        raise OwnerVmRefusal("ssh_config_invalid", f"ssh doesn't start with your configuration: {mistake.strip()}. Nothing was run")
    if any("Permission denied" in line for line in lines):
        # The VM's own public keys, given to ssh to look for in its agent, are no keys of this computer.
        here = [(path, sha256) for path, sha256, agent in offered if agent or path not in expected]
        raise OwnerVmRefusal("ssh_key_refused", key_refused_text(state, here, accepted=accepted_key(said, expected)))
    if any("Host key verification failed" in line for line in lines):
        raise OwnerVmRefusal("host_key_mismatch", "the SSH server is not the one that the boot stage reported")


# ssh's words for a start that ended before a login. Without them, also with an empty log, a command may have run.
_NO_LOGIN = re.compile(
    r"Not allowed at this time|Permission denied|Host key verification failed|onfiguration option|kex_exchange_identification"
    r"|onnection (closed|reset|refused|timed out|to \S+ port \d+ timed out)|No route to host|unreachable|Could not resolve"
)


def never_signed_in(said: str) -> bool:
    """Whether ssh's log says for certain that no login happened, so that nothing was run."""
    return not login_log(said)[2] and _NO_LOGIN.search(said) is not None


def unreachable(host: str, attempts: int, said: str) -> OwnerVmRefusal:
    lines = login_log(said)[0]
    last = f" (ssh: {lines[-1].strip()})" if lines else ""
    return OwnerVmRefusal("ssh_unreachable", f"no SSH server answered at {host}:{SSH_PORT} after {attempts} tries{last}; nothing was run on the VM")


CONNECTION_OPEN = (
    "this computer already has a connection to this VM that can't be shared ({who}): a shell of a version before "
    "0.7.1-vms.16, one with --wg-quick, one that is suspended, or one whose files in /tmp were removed. A second one would "
    "end what runs in it, so nothing was done. Close it first: exit in its shell, or fg if it is suspended. To end it from "
    "here and connect: vms vm connect {vm_id} --take-over"
)
CONNECTION_ELSEWHERE = (
    "another computer that shares this home folder has a connection to this VM ({who}). Both use the same key, and a second "
    "connection would end what runs in the first, so nothing was done. Connect from there, or close its shells there: the "
    "connection ends 10 minutes after the last one. It can't be ended from here"
)
INTERFACE_UP = (
    "this computer's tunnel interface {interface} to this VM is up: vms vm connect --wg-quick made it, and it stays after its "
    "command. A second connection beside it would lose the VM's answers to it, so nothing was done. To end the interface: "
    "vms connect --iface {interface} --down ({again}). To connect over it: vms vm connect {vm_id} --wg-quick"
)


def ssh_run(state, command=None, identity=None, *, run=None, sleep=None, notice=None, attempts=SSH_ATTEMPTS,
            tunnel=None, look_again=None) -> int:
    """SSH as root to 10.66.0.1 with the pinned host key (the rescue host key in rescue); with
    ``tunnel`` (the VM's ``vms-tunnel`` file, :func:`userspace_tunnel`) through the tunnel in
    user space, else over the tunnel interface. This is a connection of the command's own
    (:func:`only_connection`); the shared one is ``owner_vm_shared``.

    Only the wait for the VM's sshd is retried, up to ``attempts`` tries ``SSH_RETRY_SECONDS`` apart (``notice`` is
    told once): a try whose login never happened has run nothing. From the login on, ssh's exit status is returned
    (255 also ends a dropped session, so the command never runs twice). No login at all is ``ssh_unreachable``, a
    refused key ``ssh_key_refused``, a lockout ``ssh_locked_out``. ``look_again`` is called after each try without an
    answer, and may raise to end the wait (:meth:`OwnerVmClient.look_again`)."""
    sleep = sleep or time.sleep
    boot = state["boot"]
    key = state["ssh"]["rescue_host_key"] if boot["rescue"] else state["ssh"]["host_key"]
    if not key:
        raise OwnerVmRefusal("host_key_missing", "no pinned host key for this boot")
    if run is None:
        from chutes.entrypoint import vms_tunnel

        vms_tunnel.ssh_path()  # says how to install ssh when there is none
        run = subprocess.run
    host = boot["overlay_server_ip"]
    proxy, options = None, {}
    if tunnel is not None:
        proxy = tunnel_proxy(state, tunnel)
        # ssh runs the ProxyCommand with $SHELL; a POSIX shell reads its quoting.
        options = {"env": {**os.environ, "SHELL": "/bin/sh"}}
    with tempfile.TemporaryDirectory(prefix="chutes_owner_vm_") as folder:  # mode 0700
        known_hosts, log = Path(folder, "known_hosts"), Path(folder, "log")
        known_hosts.write_text(f"{host} {key}\n")
        expected = [] if identity else expected_key_files(state, Path(folder))
        for attempt in range(attempts):
            log.write_text("")
            code = run(ssh_argv(state, str(known_hosts), command, identity or expected, proxy=proxy, log=log), check=False, **options).returncode
            said = log.read_text(errors="replace")
            lines, _, _ = login_log(said)
            if code != 255 or not never_signed_in(said):
                break
            explain_refused_login(state, said, expected)
            if attempt + 1 == attempts:
                raise unreachable(host, attempts, said)
            if attempt == 0 and notice is not None:
                notice(f"Waiting for the VM's SSH server at {host}:{SSH_PORT}…")
            if look_again is not None:
                look_again()
            sleep(SSH_RETRY_SECONDS)
    if notice is not None:
        for line in lines:
            notice(line)
        if code == 255 and _BROKEN_LOG.search("\n".join(lines)):
            notice(BROKEN.format(vm_id=state["vm_id"]))
    return code


# --- delete: forget the VM on this computer -------------------------------------------------------


def wireguard_config_path() -> Path:
    """The owner-VM tunnel's wg-quick file (``confidential._wg_conf_dir``), not created here."""
    return Path.home() / ".config" / "chutes" / "wg" / f"{WG_IFACE}.conf"


def _config_private_key(path: Path) -> Optional[str]:
    try:
        raw = st.read_private(path, 64 * 1024, "state_unreadable")
    except st.StateError:
        return None
    for line in raw.decode(errors="replace").splitlines():
        key, separator, value = line.partition("=")
        if separator and key.strip() == "PrivateKey":
            return value.strip()
    return None


def forget(state: dict) -> list:
    """Remove every file this computer holds for the VM: its WireGuard config (only
    when it is this VM's: one owner VM connects per computer through the interface; while that is up,
    the file stays as the proof whose it is, and ``--down`` removes it, :func:`forget_tunnel_file`), its
    user-space tunnel file and known_hosts, the owner state (overwritten,
    fsynced, unlinked), its lock files and leftover temp files, and its trust file. Image records
    stay (an image may serve other VMs; ``chutes vm image delete`` removes one). Returns the
    removed paths."""
    from chutes.entrypoint import owner_trust

    removed = []
    config = wireguard_config_path()
    if os.path.lexists(config) and _config_private_key(config) == state["keys"]["wireguard_private_key"] and not interface_up(state):
        st.shred(config)
        removed.append(config)
    vm_id = state["vm_id"]
    from chutes.entrypoint import owner_vm_shared

    owner_vm_shared.end(state)
    # The tunnel in user space: this VM's own files.
    for path in userspace_tunnel_paths(vm_id):
        if os.path.lexists(path):
            st.shred(path)
            removed.append(path)
    path = st.state_path(vm_id)
    st.delete(vm_id)
    removed.append(path)
    directory = st.state_dir()
    for name in (f"{vm_id}.session.lock", f"{vm_id}.connect.lock", f"{vm_id}.tunnel.lock", identity_note(vm_id).name):
        with contextlib.suppress(FileNotFoundError):
            os.unlink(directory / name)
            removed.append(directory / name)
    for entry in os.scandir(directory):
        if entry.name.startswith(f".{vm_id}.json.") and entry.name.endswith(".tmp"):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(entry.path)
                removed.append(Path(entry.path))
    trust = owner_trust.trust_dir() / f"{vm_id}.json"
    if os.path.lexists(trust):
        os.unlink(trust)
        removed.append(trust)
    return removed


def forget_tunnel_file() -> None:
    """Once the tunnel interface has ended: remove its file when it belongs to no VM of this computer any more. One whose state
    can't be read may be it, and then the file stays."""
    config = wireguard_config_path()
    key = _config_private_key(config)
    if key is None:
        return
    for path in st.state_dir().glob("*.json"):
        try:
            if st.load(path.stem)["keys"]["wireguard_private_key"] == key:
                return
        except st.StateError:
            return
    st.shred(config)


def backup_reminder(state: dict) -> str:
    """What the owner must do about the exported key backup (crypto-erasure)."""
    backup = state["backup"]
    if backup["verified_at"] is None:
        return "No key backup was recorded for this VM on this computer."
    from datetime import datetime, timezone

    when = backup["exported_at"] or backup["verified_at"]
    stamp = datetime.fromtimestamp(when, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    named = f" (sha256 {backup['file_sha256']})" if backup["file_sha256"] else ""
    return (
        f"Your key backup from {stamp}{named} still holds this VM's keys: destroy every copy of it. "
        "The disk's data becomes unreadable once no copy of the key remains."
    )


def backup_stale_text(vm_id: str, *, after_unlock: bool) -> str:
    lead = "Your VM is unlocked, but your" if after_unlock else "Your"
    return (
        f"{lead} key backup was taken before the VM's first unlock (or before it was recovered), so "
        "it cannot restore access to the disk. Make a new one now: vms vm key-backup "
        f"{vm_id} --out <file>, then connect again. (vms vm key-backup {vm_id} --status shows it.)"
    )


# --- backup and restore ----------------------------------------------------------------------------


def key_backup(vm_id: str, out: Path, passphrase: str, *, now=time.time) -> dict:
    """Write the backup create-only (0600), read it back and decrypt it once, then record
    ``backup.verified_at``. A first claim refuses ``key_backup_required`` until then."""
    state = st.load(vm_id)
    data = st.encrypt_backup(state, passphrase)
    descriptor = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    with open(out, "rb") as stream:
        raw = stream.read(st.MAX_BACKUP_BYTES + 1)
    content = st.decrypt_backup(raw, passphrase)
    if content != st.backup_content(state):
        raise st.StateError("backup_invalid", "The written backup does not read back as this state.")
    exported = now()

    def persist(value):
        if value["volume"] != state["volume"] or value["keys"] != state["keys"]:
            raise st.StateError("backup_invalid", "The state changed while the backup was written; run it again.")
        value["backup"] = st.backup_record(content, file_sha256=sha256_hex(raw), exported_at=exported,
                                           verified_at=now())

    return st.update(vm_id, persist)


def key_restore(backup: Path, passphrase: str, *, platform=None, echo=print, read_only=False,
                check=None) -> dict:
    """Restore a key backup: never lowers the floor; ``last_claimed_launch_generation =
    max(state, backup, API current)`` (bare metal needs the API's current launch); the restored
    copy becomes the one copy that unlocks a bare-metal SEV-SNP VM, or with ``read_only`` a
    read-only copy (the way an owner makes another copy read-only). ``check(content)`` runs on
    the decrypted backup before any request or write (for example, the command's ``--profile``
    against the backup's)."""
    with open(backup, "rb") as stream:
        raw = stream.read(st.MAX_BACKUP_BYTES + 1)
    if len(raw) > st.MAX_BACKUP_BYTES:
        raise st.StateError("backup_invalid", "The key backup exceeds its size bound.")
    content = st.decrypt_backup(raw, passphrase)
    if check is not None:
        check(content)
    vm_id = content["vm_id"]
    existing = st.load(vm_id) if st.exists(vm_id) else None
    api_generation = None
    if content["backend"] == "bare-metal":
        probe = existing or {
            "vm_id": vm_id, "owner": content["owner"], "backend": content["backend"],
            "tee_type": content["tee_type"], "profile": content["profile"],
        }
        platform = platform or BrokerPlatform(content["profile"])
        connection = platform.connection(probe)
        api_generation = connection["bare_metal"]["launch_generation"] or 0
    merged = st.restore_merge(existing, content, api_generation, releaser=not read_only,
                              file_sha256=sha256_hex(raw))
    if existing is None:
        st.create(merged)
        echo("Restored the owner VM state from the backup. Rollback protection restarts from the "
             f"backup's floor (generation {merged['volume']['generation_floor']}).")
    else:
        st.update(vm_id, lambda value: {**merged, "revision": value["revision"]})
        echo(f"Merged the backup into this computer's state (floor {merged['volume']['generation_floor']}).")
    if merged["volume"]["state"] == "unknown":
        echo(
            "This backup was taken before the VM's first unlock completed, so it holds no volume pins. "
            "If the VM's disk is initialised, the next unlock proves ownership: your volume key must "
            "open it in the attested boot stage, which then pins it again. A blank disk is refused when "
            "the first unlock may have completed (volume_blank_after_claim)."
        )
    snp = merged["backend"] == "bare-metal" and merged["tee_type"] == "sev-snp"
    if snp and read_only:
        echo("This copy is read-only on bare-metal SEV-SNP: it never claims a launch.")
    elif snp:
        echo(
            "This copy is now the only one that unlocks this VM: make any other copy read-only (vms vm "
            "key-restore --read-only there). The VM must restart before it can be unlocked (launch "
            f"generation {merged['instance']['last_claimed_launch_generation']} is treated as claimed)."
        )
    return st.load(vm_id)


# --- trust save (called by owner_trust for an owner-VM review) --------------------------------------

TRUST_RECORD_KEYS = frozenset(
    {
        "schema",
        "review_id",
        "vm_id",
        "reviewed_at",
        "expires_at",
        "owner",
        "backend",
        "tee_type",
        "selector",
        "release",
        "os_volume_gb",
        "source",
        "ssh_public_key",
        "zone",
    }
)
# Unlock over SSH: the record of a VM reviewed with it also names its access (the document the website
# confirms the VM with); any other review's record has exactly the keys above.
# ``gpu`` (``owner_vm_release.validate_ordered_gpus``): the ordered GPUs of a VM with GPUs.
TRUST_RECORD_OPTIONAL = frozenset({"access", "gpu"})


def validate_trust_record(value) -> dict:
    """``chutes-owner-vm/v1/trust-record``: the website's sealed record of an owner-VM review."""
    if not isinstance(value, dict) or set(value) - TRUST_RECORD_OPTIONAL != TRUST_RECORD_KEYS:
        raise ValueError("the owner-VM trust record does not carry exactly its keys")
    if "access" in value:
        st.validate_access(value["access"], "record.access")
        document = value["access"]["document"]
        if document["ssh_authorized_keys"] != [" ".join(str(value["ssh_public_key"]).split()[:2])]:
            raise ValueError("record.access names another SSH key than the record")
        if value["source"] != {"type": "seed"}:
            raise ValueError("unlock over SSH starts from the seed")
    if value["schema"] != TRUST_RECORD_SCHEMA:
        raise ValueError(f"the trust record's schema is not {TRUST_RECORD_SCHEMA}")
    for name in ("review_id", "vm_id", "owner"):
        if st.canonical_uuid(value[name]) != value[name]:
            raise ValueError(f"record.{name} must be a lowercase UUID")
    for name in ("reviewed_at", "expires_at"):
        if type(value[name]) not in (int, float) or value[name] < 0:
            raise ValueError(f"record.{name} must be a time")
    if value["backend"] not in st.BACKENDS or value["tee_type"] not in st.TEE_TYPES:
        raise ValueError("record.backend and tee_type must be known values")
    selector = value["selector"]
    if (
        not isinstance(selector, dict)
        or set(selector) != {"runtime", "tee_type", "artifact_id", "vcpus", "memory_mib"}
        or selector["runtime"] != "vm"
        or selector["tee_type"] != value["tee_type"]
    ):
        raise ValueError("record.selector must be this TEE's runtime: vm selector")
    if not isinstance(value["release"], str) or not value["release"]:
        raise ValueError("record.release must name the stage-0 release")
    if "gpu" in value:
        rel.validate_ordered_gpus(value["gpu"])
    most = rel.os_volume_max_gb(value.get("gpu"))
    if type(value["os_volume_gb"]) is not int or not 20 <= value["os_volume_gb"] <= most:
        raise ValueError(f"record.os_volume_gb must be 20 to {most}")
    source = value["source"]
    if source == {"type": "seed"}:
        pass
    elif (
        not isinstance(source, dict)
        or set(source) != {"type", "image_id"}
        or source["type"] != "image"
        or st.canonical_uuid(source["image_id"]) != source["image_id"]
    ):
        raise ValueError("record.source must be the seed or one image id")
    line = value["ssh_public_key"]
    if not isinstance(line, str) or not 1 <= len(line) <= 16384 or "\n" in line or not line.isprintable():
        raise ValueError("record.ssh_public_key must be one OpenSSH public key line")
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives.serialization import load_ssh_public_key

    try:
        load_ssh_public_key(" ".join(line.split()[:2]).encode("ascii"))
    except (ValueError, UnicodeError, UnsupportedAlgorithm):
        raise ValueError("record.ssh_public_key is not a supported OpenSSH public key") from None
    zone = value["zone"]
    if value["backend"] == "gcp":
        if not isinstance(zone, str) or not zone:
            raise ValueError("a GCP record names its zone")
    elif zone is not None:
        raise ValueError("a bare-metal record names no zone")
    return value


def state_source(record, entry) -> dict:
    if record["source"]["type"] == "seed":
        return {"type": "seed", "os": entry.block["seed"]["os"]}
    source = img.source_for(record["source"]["image_id"])
    if source["plaintext_bytes"] > img.volume_capacity(record["os_volume_gb"]):
        raise OwnerVmRefusal("image_too_large", "the image is larger than the reviewed OS volume")
    return source


def dumps(value) -> str:
    return json.dumps(value, indent=2, sort_keys=True)
