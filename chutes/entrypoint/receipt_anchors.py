"""The release-receipt anchors built into this client, and the in-process verifier of a
receipt's provenance-key-signed records.

The anchors (``vms-receipt-anchors.json``, ``chutes.receipt-anchors.v1``) are the owner-held
trust roots of a vms.chutes.ai bare-metal job's release receipt, from this client's install only:
``chutes trust save`` copies them into a bare-metal trust file and Connect reads only that copy.
:func:`verify` runs chutes-attest's ``verify_receipt`` unmodified, with its ``cosign verify-blob``
call answered in-process (:class:`_BlobVerifier`, P-256 under the anchors' provenance key only).
A ``chain`` receipt's transparency is checked from log index 1 at save; the file keeps the
verified checkpoint, never the rows.
"""

from __future__ import annotations

import base64
import binascii
from collections import Counter
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import threading

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

SCHEMA = "chutes.receipt-anchors.v1"
# Each network's anchors file, beside this module (package data).
ANCHORS_FILES = {
    "vms": "vms-receipt-anchors.json",
}
# The only network whose anchors may carry waivers (validate_anchors). No built-in profile is on
# it, so no built-in profile accepts a waiver.
DEV_ENVIRONMENT = "development"
# A website profile's network: vms.chutes.ai is its own validator's network, whose anchors carry
# no waiver and which accepts no runtime development flag.
PROFILE_NETWORKS = {"vms": "vms"}


def network(profile: str) -> str | None:
    """The network whose anchors and runtime-flag allowance ``profile`` uses."""
    return PROFILE_NETWORKS.get(profile)
MAX_ANCHORS_BYTES = 64 * 1024
MAX_PEM = 16384

ANCHORS_KEYS = frozenset(
    {
        "schema",
        "environment",
        "receipt_public_keys",
        "provenance_public_key",
        "l0_publisher_registry",
        "policy",
    }
)
# The key material verify() reads from any anchors block (the file, a trust file's, a context's).
KEY_ANCHOR_KEYS = ("receipt_public_keys", "provenance_public_key", "l0_publisher_registry")
RECEIPT_KEY_KEYS = frozenset({"key_id", "pem"})
PROVENANCE_KEY_KEYS = frozenset({"spki_sha256", "pem_sha256", "pem"})
L0_REGISTRY_KEYS = frozenset({"schema", "version", "keys"})
L0_KEY_KEYS = frozenset({"enabled", "epoch", "key_id", "not_after", "not_before", "public_key"})
L0_REGISTRY_SCHEMA = "chutes.l0-publisher-keys"
POLICY_FLAGS = (
    "require_transparency",
    "require_hardware_qualified",
    "require_reproduced",
    "require_active_release",
    "allow_dev_identity",
)
POLICY_KEYS = frozenset({*POLICY_FLAGS, "accepted_advisory_ids", "min_image_version"})

# chutes-attest 0.3.0's receipt checks (receipt.RECEIPT_CHECKS); INPROCESS_CHECK is this client's
# ninth.
RECEIPT_CHECKS = (
    "receipt_digest",
    "receipt_provenance_signature",
    "receipt_reproduction_signature",
    "receipt_qualification_signature",
    "receipt_l0_signature",
    "receipt_envelope_signature",
    "receipt_transparency",
    "receipt_posture",
)
INPROCESS_CHECK = "receipt_provenance_inprocess"

# The validator's receipt log (the validator API's GET /releases/receipts/log; chutes-attest's
# ``transparency_entries`` rows) and chutes-attest's checkpoint shape; its bound on the rows.
LOG_ROW_KEYS = frozenset(
    {
        "log_index",
        "receipt_id",
        "entry_sha256",
        "previous_entry_sha256",
        "checkpoint_signature",
        "key_id",
    }
)
CHECKPOINT_KEYS = frozenset({"log_index", "entry_sha256", "checkpoint_signature", "key_id"})
MAX_LOG_ROWS = 10000
MAX_CHECKPOINT_SIGNATURE = 512

# chutes-attest 0.3.0's _signed_record invocation, and its bounds.
VERIFY_BLOB_KWARGS = {"check": False, "capture_output": True, "timeout": 30}
MAX_SIGNATURE_BYTES = 16384
MAX_PAYLOAD_BYTES = 512 * 1024
SENTINEL_NAME = "in-process-verify-blob"

_HEX64 = re.compile(r"[0-9a-f]{64}")
_ADVISORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_CHECK_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}")
# One substitution of chutes_attest.receipt.subprocess at a time.
_SUBSTITUTION = threading.Lock()


class ReceiptAnchorsError(ValueError):
    """A receipt refused under the anchors: the failing check's name and its detail."""

    def __init__(self, check: str, detail: str):
        self.check, self.detail = check, detail
        super().__init__(f"{check}: {detail}")

    @property
    def text(self) -> str:
        return str(self)


# --- the anchors -----------------------------------------------------------------------------


def _closed(value, keys, name: str) -> dict:
    if not isinstance(value, dict):
        raise ValueError(f"{name} must be a JSON object")
    if set(value) != set(keys):
        raise ValueError(f"{name} must carry exactly the keys {', '.join(sorted(keys))}")
    return value


def _text(value, name: str, limit: int = 128) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= limit or not value.isprintable():
        raise ValueError(f"{name} must be a printable string of 1 to {limit} characters")
    return value


def _hex64(value, name: str) -> str:
    if not isinstance(value, str) or _HEX64.fullmatch(value) is None:
        raise ValueError(f"{name} must be 64 lowercase hexadecimal characters")
    return value


def _pem_text(value, name: str) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= MAX_PEM or not value.isascii():
        raise ValueError(f"{name} must be ASCII PEM text of at most {MAX_PEM} characters")
    return value


def validate_policy(value, name: str = "policy") -> dict:
    """The closed policy block: five booleans, ``accepted_advisory_ids`` (distinct advisory ids;
    unused on SEV-SNP, whose hardware rows read no advisory switch) and ``min_image_version``
    (null or text). Raises ``ValueError``."""
    _closed(value, POLICY_KEYS, name)
    for flag in POLICY_FLAGS:
        if type(value[flag]) is not bool:
            raise ValueError(f"{name}.{flag} must be true or false")
    advisories = value["accepted_advisory_ids"]
    if (
        not isinstance(advisories, list)
        or len(advisories) > 64
        or len(set(map(str, advisories))) != len(advisories)
        or any(not isinstance(item, str) or _ADVISORY.fullmatch(item) is None for item in advisories)
    ):
        raise ValueError(f"{name}.accepted_advisory_ids must be distinct advisory ids")
    if value["min_image_version"] is not None:
        _text(value["min_image_version"], f"{name}.min_image_version")
    return value


def validate_key_anchors(value, name: str = "anchors") -> dict:
    """The structure of the key material of an anchors block (closed key sets and types; no key
    is parsed here: :func:`verify` checks the keys themselves, so a well-formed but wrong key
    fails the receipt, not the shape). ``value`` may carry other keys (its caller's block)."""
    if not isinstance(value, dict):
        raise ValueError(f"{name} must be a JSON object")
    keys = value.get("receipt_public_keys")
    if not isinstance(keys, list) or not 1 <= len(keys) <= 4:
        raise ValueError(f"{name}.receipt_public_keys must be a list of 1 to 4 keys")
    for index, key in enumerate(keys):
        label = f"{name}.receipt_public_keys[{index}]"
        _closed(key, RECEIPT_KEY_KEYS, label)
        _hex64(key["key_id"], f"{label}.key_id")
        _pem_text(key["pem"], f"{label}.pem")
    if len({key["key_id"] for key in keys}) != len(keys):
        raise ValueError(f"{name}.receipt_public_keys must name distinct key ids")
    provenance = _closed(
        value.get("provenance_public_key"), PROVENANCE_KEY_KEYS, f"{name}.provenance_public_key"
    )
    _hex64(provenance["spki_sha256"], f"{name}.provenance_public_key.spki_sha256")
    _hex64(provenance["pem_sha256"], f"{name}.provenance_public_key.pem_sha256")
    _pem_text(provenance["pem"], f"{name}.provenance_public_key.pem")
    registry = _closed(
        value.get("l0_publisher_registry"), L0_REGISTRY_KEYS, f"{name}.l0_publisher_registry"
    )
    if registry["schema"] != L0_REGISTRY_SCHEMA or type(registry["version"]) is not int or (
        registry["version"] != 1
    ):
        raise ValueError(
            f"{name}.l0_publisher_registry must be {L0_REGISTRY_SCHEMA} version 1"
        )
    entries = registry["keys"]
    if not isinstance(entries, list) or not 1 <= len(entries) <= 16:
        raise ValueError(f"{name}.l0_publisher_registry.keys must be a list of 1 to 16 keys")
    for index, entry in enumerate(entries):
        label = f"{name}.l0_publisher_registry.keys[{index}]"
        _closed(entry, L0_KEY_KEYS, label)
        if type(entry["enabled"]) is not bool or type(entry["epoch"]) is not int:
            raise ValueError(f"{label}: enabled must be a boolean and epoch an integer")
        for field in ("key_id", "not_after", "not_before"):
            _text(entry[field], f"{label}.{field}")
        _text(entry["public_key"], f"{label}.public_key", 256)
    return value


def _spki_sha256(key) -> str:
    return hashlib.sha256(
        key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    ).hexdigest()


def _load_public(pem: str):
    try:
        return serialization.load_pem_public_key(pem.encode("ascii"))
    except (ValueError, TypeError, UnsupportedAlgorithm):
        return None


def _p256(key) -> bool:
    return isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1)


def key_problems(value) -> list:
    """The key material's own checks (after :func:`validate_key_anchors`): each receipt key an
    Ed25519 public key whose ``key_id`` is the sha256 of its DER SubjectPublicKeyInfo; the
    provenance key an ECDSA P-256 public key (the only kind the in-process verifier accepts)
    whose ``pem_sha256`` and ``spki_sha256`` are its PEM's and its SPKI's. Returns the problems
    (empty: none)."""
    problems = []
    for index, entry in enumerate(value["receipt_public_keys"]):
        key = _load_public(entry["pem"])
        if not isinstance(key, ed25519.Ed25519PublicKey):
            problems.append(f"receipt_public_keys[{index}] is not an Ed25519 public key")
        elif _spki_sha256(key) != entry["key_id"]:
            problems.append(f"receipt_public_keys[{index}].key_id is not its key's SPKI sha256")
    provenance = value["provenance_public_key"]
    key = _load_public(provenance["pem"])
    if not _p256(key):
        problems.append("provenance_public_key is not an ECDSA P-256 public key")
    else:
        if hashlib.sha256(provenance["pem"].encode("ascii")).hexdigest() != provenance["pem_sha256"]:
            problems.append("provenance_public_key.pem_sha256 is not its PEM's sha256")
        if _spki_sha256(key) != provenance["spki_sha256"]:
            problems.append("provenance_public_key.spki_sha256 is not its key's SPKI sha256")
    return problems


def validate_anchors(value, environment: str) -> dict:
    """An anchors file (``chutes.receipt-anchors.v1``): closed keys, ``environment`` equal to the
    profile, well-formed key material whose keys check (:func:`key_problems`), and a closed
    policy; a policy with a waiver or ``allow_dev_identity`` only under :data:`DEV_ENVIRONMENT`.
    Raises ``ValueError``."""
    _closed(value, ANCHORS_KEYS, "the receipt anchors")
    if value["schema"] != SCHEMA:
        raise ValueError(f"the receipt anchors' schema is not {SCHEMA}")
    if value["environment"] != environment:
        raise ValueError(f"the receipt anchors are for {value['environment']!r}, not {environment}")
    validate_key_anchors(value, "anchors")
    problems = key_problems(value)
    if problems:
        raise ValueError("the receipt anchors' keys do not check: " + "; ".join(problems))
    policy = validate_policy(value["policy"], "anchors.policy")
    waived = (
        not policy["require_transparency"]
        or not policy["require_hardware_qualified"]
        or not policy["require_reproduced"]
        or policy["allow_dev_identity"]
    )
    if waived and environment != DEV_ENVIRONMENT:
        raise ValueError(f"the {environment} receipt anchors' policy may not carry waivers")
    return value


class Anchors:
    """A loaded anchors file: its path, raw bytes, sha256 and validated document."""

    __slots__ = ("path", "raw", "sha256", "value")

    def __init__(self, path: Path, raw: bytes, value: dict):
        self.path, self.raw, self.value = path, raw, value
        self.sha256 = hashlib.sha256(raw).hexdigest()


def anchors_path(profile: str) -> Path:
    """The anchors file this client installed for ``profile`` (package data beside this module)."""
    name = ANCHORS_FILES.get(network(profile))
    if name is None:
        raise ValueError(f"This client has no release-receipt anchors for profile {profile!r}.")
    return Path(__file__).with_name(name)


def load_anchors(profile: str) -> Anchors:
    """The profile's anchors file, read (at most 64 KiB) and validated (:func:`validate_anchors`).
    Raises ``ValueError`` or ``OSError``."""
    path = anchors_path(profile)
    with path.open("rb") as stream:
        raw = stream.read(MAX_ANCHORS_BYTES + 1)
    if len(raw) > MAX_ANCHORS_BYTES:
        raise ValueError(f"the receipt anchors file {path} exceeds {MAX_ANCHORS_BYTES} bytes")

    def constant(name):
        raise ValueError(f"{name} is not JSON")

    try:
        value = json.loads(raw, parse_constant=constant)
    except (ValueError, UnicodeDecodeError):
        raise ValueError(f"the receipt anchors file {path} is not JSON") from None
    return Anchors(path, raw, validate_anchors(value, network(profile)))


def policy_for(profile: str) -> dict:
    """The verification policy of ``profile`` (a copy of its anchors file's policy)."""
    return copy.deepcopy(load_anchors(profile).value["policy"])


# --- the signed records --------------------------------------------------------------------


def receipt_digest(document) -> str:
    """``receipt_id`` = sha256 of chutes-attest's canonical document bytes (``receipt.py``
    ``canonical_bytes``: sorted compact ASCII JSON and a trailing newline)."""
    return hashlib.sha256(
        (
            json.dumps(
                document, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
            )
            + "\n"
        ).encode("ascii")
    ).hexdigest()


def signed_record_digests(document) -> list:
    """The digests of a receipt document's provenance-key-signed records, each once: every
    provenance entry's ``payload_sha256``, reproduction record's ``record_sha256`` and
    qualification bundle's ``bundle_sha256`` (the digests chutes-attest binds to each record's
    exact payload)."""
    reproduction = document.get("reproduction") or {}
    qualification = document.get("qualification") or {}
    return (
        [entry.get("payload_sha256") for entry in document.get("provenance") or []]
        + [entry.get("record_sha256") for entry in reproduction.get("records") or []]
        + [entry.get("bundle_sha256") for entry in qualification.get("bundles") or []]
    )


def verified_provenance(receipt, role: str, verified: dict):
    """The ``role`` provenance document of ``receipt``, parsed from exactly the payload the
    in-process verifier verified (its sha256 is in ``verified["verified_payload_sha256"]``), or
    None (no such record, or one the verifier did not verify)."""
    document = receipt.get("document") if isinstance(receipt, dict) else None
    digests = set((verified or {}).get("verified_payload_sha256") or ())
    for entry in (document or {}).get("provenance") or []:
        if not isinstance(entry, dict) or entry.get("role") != role:
            continue
        payload = entry.get("payload")
        if not isinstance(payload, str):
            return None
        try:
            raw = payload.encode("ascii")
        except UnicodeEncodeError:
            return None
        if hashlib.sha256(raw).hexdigest() not in digests:
            return None
        try:
            value = json.loads(raw)
        except ValueError:
            return None
        return value if isinstance(value, dict) else None
    return None


# --- the receipt log (module docstring, "Transparency") --------------------------------------


def own_checkpoint(receipt):
    """The receipt's own inclusion checkpoint in chutes-attest's checkpoint shape
    (:data:`CHECKPOINT_KEYS`; ``key_id`` is the entry's ``log_id``), or None unless its
    transparency block is mode ``chain`` with exactly one entry. Projection only: chutes-attest
    verifies the entry (its signature under the receipt key, its digest)."""
    transparency = receipt.get("transparency") if isinstance(receipt, dict) else None
    if not isinstance(transparency, dict) or transparency.get("mode") != "chain":
        return None
    entries = transparency.get("entries")
    if not isinstance(entries, list) or len(entries) != 1 or not isinstance(entries[0], dict):
        return None
    entry = entries[0]
    return {
        "log_index": entry.get("log_index"),
        "entry_sha256": entry.get("entry_sha256"),
        "checkpoint_signature": entry.get("checkpoint_signature"),
        "key_id": entry.get("log_id"),
    }


def check_log_rows(receipt, rows) -> list:
    """Check a pool answer's receipt log rows (untrusted website input) before chutes-attest walks
    them: exactly the rows from index 1 through the receipt's own, in order, each closed
    (:data:`LOG_ROW_KEYS`), linked by ``previous_entry_sha256`` (null at index 1), with
    ``entry_sha256 = sha256((previous or "") || receipt_id)``, the last the receipt's inclusion
    entry. Returns a copy; raises :class:`ReceiptAnchorsError` (``receipt_transparency``)."""

    def refuse(detail):
        raise ReceiptAnchorsError("receipt_transparency", detail)

    own = own_checkpoint(receipt)
    if own is None:
        refuse("log rows were given for a receipt that has no transparency log entry")
    count = own["log_index"]
    if type(count) is not int or not 1 <= count <= MAX_LOG_ROWS:
        refuse(f"the receipt's log index is not an integer from 1 to {MAX_LOG_ROWS}")
    if not isinstance(rows, list) or len(rows) != count:
        refuse(
            f"the log rows are not the {count} rows from log index 1 through the receipt's own "
            f"(got {len(rows) if isinstance(rows, list) else 'no list'}): truncated or extended"
        )
    previous = None
    for index, row in enumerate(rows, 1):
        if not isinstance(row, dict) or set(row) != LOG_ROW_KEYS:
            refuse(f"log row {index} does not carry exactly {', '.join(sorted(LOG_ROW_KEYS))}")
        if type(row["log_index"]) is not int or row["log_index"] != index:
            refuse(f"log row {index} does not name log index {index}: out of order")
        for field in ("receipt_id", "entry_sha256", "key_id"):
            if not isinstance(row[field], str) or _HEX64.fullmatch(row[field]) is None:
                refuse(f"log row {index}'s {field} is not 64 lowercase hexadecimal characters")
        signature = row["checkpoint_signature"]
        if not isinstance(signature, str) or not 1 <= len(signature) <= MAX_CHECKPOINT_SIGNATURE:
            refuse(f"log row {index}'s checkpoint_signature is not a signature")
        if not _same(row["previous_entry_sha256"], previous):
            refuse(f"log row {index} does not link to the row before it (a fork)")
        digest = hashlib.sha256(((previous or "") + row["receipt_id"]).encode("ascii")).hexdigest()
        if row["entry_sha256"] != digest:
            refuse(f"log row {index}'s entry_sha256 is not sha256(previous || receipt_id)")
        previous = digest
    last = rows[-1]
    if (
        last["receipt_id"] != receipt.get("receipt_id")
        or last["entry_sha256"] != own["entry_sha256"]
        or last["checkpoint_signature"] != own["checkpoint_signature"]
        or last["key_id"] != own["key_id"]
    ):
        refuse("the last log row is not the receipt's own inclusion checkpoint")
    return copy.deepcopy(rows)


def validate_saved_checkpoint(value, receipt, name: str = "transparency_checkpoint"):
    """A trust file's (or a check context's) ``transparency_checkpoint``: null, or exactly the
    saved receipt's own inclusion checkpoint (:func:`own_checkpoint`, closed
    :data:`CHECKPOINT_KEYS`), the state ``chutes trust save`` verified from log index 1. Raises
    ``ValueError``."""
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) != CHECKPOINT_KEYS:
        raise ValueError(
            f"{name} must be null or carry exactly the keys {', '.join(sorted(CHECKPOINT_KEYS))}"
        )
    own = own_checkpoint(receipt)
    if own is None or not all(_same(value[key], own[key]) for key in CHECKPOINT_KEYS):
        raise ValueError(f"{name} is not the saved receipt's own inclusion checkpoint")
    return value


# --- the policy's receipt requirements ---------------------------------------------------------


def unmet_requirements(document, policy) -> list:
    """The policy's receipt requirements ``document`` does not meet, in chutes-attest's
    ``select_receipt`` terms (which Connect applies in ``receipt_binding``): with
    ``require_hardware_qualified``, qualification status ``hardware-qualified``; with
    ``require_reproduced``, reproduction ``matched`` true. ``verify`` checks only that these
    claims are consistent with their signed records, so ``chutes trust save`` applies this too.
    Returns the unmet requirements' names (empty: none); a requirement the policy waives is met."""
    qualification = document.get("qualification") if isinstance(document, dict) else None
    reproduction = document.get("reproduction") if isinstance(document, dict) else None
    unmet = []
    if policy["require_hardware_qualified"] and (
        not isinstance(qualification, dict) or qualification.get("status") != "hardware-qualified"
    ):
        unmet.append("hardware qualification")
    if policy["require_reproduced"] and (
        not isinstance(reproduction, dict) or reproduction.get("matched") is not True
    ):
        unmet.append("independent reproduction")
    return unmet


# --- the in-process verifier -----------------------------------------------------------------


def _same(left, right) -> bool:
    return type(left) is type(right) and left == right


class _BlobVerifier:
    """Stands in for ``chutes_attest.receipt``'s module name ``subprocess`` during one
    :func:`verify` call. ``run`` answers chutes-attest 0.3.0's exact ``verify-blob`` invocation
    whose argv[0] is ``sentinel`` in-process, under ``kprov_pem`` only; any other call goes to the
    real ``subprocess.run`` unchanged, and every other attribute is the real module's
    (``TimeoutExpired`` and ``CompletedProcess`` included). Each verification is logged as
    ``(sha256(payload) or None, verified, reason)``."""

    TimeoutExpired = subprocess.TimeoutExpired
    CompletedProcess = subprocess.CompletedProcess

    def __init__(self, sentinel, kprov_path, kprov_pem):
        self.sentinel = str(sentinel)
        self.kprov_path = str(kprov_path)
        self.kprov_pem = kprov_pem.encode("ascii") if isinstance(kprov_pem, str) else bytes(kprov_pem)
        self.log = []

    def __getattr__(self, name):
        return getattr(subprocess, name)

    def run(self, args, **kwargs):
        try:
            first = args[0]
        except (TypeError, IndexError, KeyError):
            first = None
        if not (isinstance(first, str) and first == self.sentinel):
            return subprocess.run(args, **kwargs)
        return self._verify_blob(args, kwargs)

    def _done(self, args, code, digest, reason):
        self.log.append((digest, code == 0, reason))
        return subprocess.CompletedProcess(
            args, code, stdout=b"", stderr=(reason or "").encode("utf-8")
        )

    @staticmethod
    def _read(path, limit, what):
        with open(path, "rb") as stream:
            data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError(f"the {what} file exceeds {limit} bytes")
        return data

    def _invocation_ok(self, args, kwargs) -> bool:
        return (
            type(args) is list
            and len(args) == 8
            and all(type(item) is str for item in args)
            and args[:4] == [self.sentinel, "verify-blob", "--key", self.kprov_path]
            and args[4] == "--signature"
            and args[6] == "--insecure-ignore-tlog"
            and set(kwargs) == set(VERIFY_BLOB_KWARGS)
            and all(_same(kwargs[name], value) for name, value in VERIFY_BLOB_KWARGS.items())
        )

    def _verify_blob(self, args, kwargs):
        if not self._invocation_ok(args, kwargs):
            return self._done(
                args, 2, None, "the invocation differs from chutes-attest 0.3.0's verify-blob call"
            )
        key_path, signature_path, payload_path = args[3], args[5], args[7]
        digest = None
        try:
            key_bytes = self._read(key_path, MAX_PEM, "key")
            payload = self._read(payload_path, MAX_PAYLOAD_BYTES, "payload")
            digest = hashlib.sha256(payload).hexdigest()
            if key_bytes != self.kprov_pem:
                raise ValueError("the key file is not the provenance key of your anchors")
            try:
                key = serialization.load_pem_public_key(key_bytes)
            except (ValueError, TypeError, UnsupportedAlgorithm):
                key = None
            if not _p256(key):
                raise ValueError("the provenance key is not an ECDSA P-256 public key")
            signature = self._read(signature_path, MAX_SIGNATURE_BYTES, "signature")
            try:
                text = signature.decode("ascii")
                der = base64.b64decode(text, validate=True)
            except (UnicodeDecodeError, binascii.Error, ValueError):
                raise ValueError("the signature is not canonical standard base64") from None
            if base64.b64encode(der).decode("ascii") != text:
                raise ValueError("the signature is not canonical standard base64")
            try:
                canonical = encode_dss_signature(*decode_dss_signature(der)) == der
            except (ValueError, TypeError):
                canonical = False
            if not canonical:
                raise ValueError("the signature is not a DER-encoded ECDSA signature")
            try:
                key.verify(der, payload, ec.ECDSA(hashes.SHA256()))
            except InvalidSignature:
                raise ValueError(
                    "the signature does not verify under the provenance key (ECDSA P-256, SHA-256)"
                ) from None
        except (OSError, ValueError) as exc:
            reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else str(exc)
            return self._done(args, 1, digest, reason)
        return self._done(args, 0, digest, "")


def _write_private(directory: str, name: str, data: bytes) -> str:
    path = os.path.join(directory, name)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(data)
    return path


def _library_refusal(exc, log) -> ReceiptAnchorsError:
    """chutes-attest's refusal (``"<check>: <detail>"``), with "offline cosign" read as the
    in-process provenance verifier, plus the verifier's own last refusal reason."""
    text = str(exc).strip() or type(exc).__name__
    check, _, detail = text.partition(": ")
    if _CHECK_NAME.fullmatch(check) is None or not detail:
        check, detail = "receipt", text
    detail = detail.replace("offline cosign verifier", "the in-process provenance verifier").replace(
        "offline cosign", "the in-process provenance verifier"
    )
    reasons = [reason for _, verified, reason in log if not verified and reason]
    if reasons:
        detail += f" ({reasons[-1]})"
    return ReceiptAnchorsError(check, detail)


def _receipt_key(anchors, receipt) -> dict:
    """The anchors' receipt key the envelope names (by key id), else the first: chutes-attest then
    refuses it as an untrusted signer."""
    signature = (
        receipt.get("receipt_signature")
        if isinstance(receipt, dict)
        else getattr(receipt, "receipt_signature", None)
    )
    named = signature.get("key_id") if isinstance(signature, dict) else None
    keys = anchors["receipt_public_keys"]
    return next((key for key in keys if key["key_id"] == named), keys[0])


def verify(
    receipt, anchors, policy, *, transparency_entries=None, transparency_checkpoint=None
) -> dict:
    """Verify ``receipt`` with chutes-attest's ``verify_receipt`` under ``anchors``' key material
    and ``policy``, the provenance-key-signed records verified in-process; the transparency
    arguments are passed on only when given. Returns ``{"checks", "verified_payload_sha256",
    "checkpoint"}``; every refusal raises :class:`ReceiptAnchorsError`.
    """
    try:
        validate_key_anchors(anchors, "anchors")
        validate_policy(policy, "policy")
    except ValueError as exc:
        raise ReceiptAnchorsError("receipt_anchors", str(exc)) from None
    problems = key_problems(anchors)
    if problems:
        raise ReceiptAnchorsError("receipt_anchors", "; ".join(problems))
    chain = {}
    if transparency_entries is not None:
        chain["transparency_entries"] = check_log_rows(receipt, transparency_entries)
    if transparency_checkpoint is not None:
        try:
            validate_saved_checkpoint(transparency_checkpoint, receipt)
        except ValueError as exc:
            raise ReceiptAnchorsError("receipt_transparency", str(exc)) from None
        chain["transparency_checkpoint"] = copy.deepcopy(transparency_checkpoint)
    from chutes_attest import receipt as attest_receipt

    kprov_pem = anchors["provenance_public_key"]["pem"]
    receipt_key = _receipt_key(anchors, receipt)
    directory = tempfile.mkdtemp(prefix="chutes-receipt-anchors-")
    try:
        os.chmod(directory, 0o700)
        receipt_path = _write_private(directory, "receipt-public.pem", receipt_key["pem"].encode("ascii"))
        kprov_path = _write_private(directory, "provenance-public.pem", kprov_pem.encode("ascii"))
        registry_path = _write_private(
            directory,
            "l0-publisher-keys.json",
            json.dumps(anchors["l0_publisher_registry"], sort_keys=True).encode("ascii"),
        )
        # Never created: without the substitution the library cannot run it.
        sentinel = os.path.join(directory, SENTINEL_NAME)
        verifier = _BlobVerifier(sentinel, kprov_path, kprov_pem)
        with _SUBSTITUTION:
            if attest_receipt.subprocess is not subprocess:
                raise ReceiptAnchorsError(
                    INPROCESS_CHECK,
                    "chutes-attest's receipt module does not use the standard subprocess module; "
                    "refusing before verification",
                )
            attest_receipt.subprocess = verifier
            try:
                result = attest_receipt.verify_receipt(
                    receipt,
                    provenance_pubkey=kprov_path,
                    receipt_pubkey=receipt_path,
                    l0_publisher_registry=registry_path,
                    cosign_binary=sentinel,
                    require_transparency=policy["require_transparency"],
                    **chain,
                )
            except attest_receipt.ReceiptVerificationError as exc:
                raise _library_refusal(exc, verifier.log) from None
            finally:
                attest_receipt.subprocess = subprocess
    finally:
        shutil.rmtree(directory, ignore_errors=True)
    states = dict(result.get("checks") or {}) if isinstance(result, dict) else {}
    if (
        not isinstance(result, dict)
        or result.get("passed") is not True
        or set(states) != set(RECEIPT_CHECKS)
        or any(
            state != "passed" and not (name == "receipt_transparency" and state == "skipped")
            for name, state in states.items()
        )
    ):
        raise ReceiptAnchorsError("receipt", "chutes-attest returned no passing receipt result")
    document = (
        receipt.get("document") if isinstance(receipt, dict) else getattr(receipt, "document", None)
    )
    expected = Counter(signed_record_digests(document if isinstance(document, dict) else {}))
    seen = Counter(digest for digest, verified, _ in verifier.log if verified)
    refused = [reason for _, verified, reason in verifier.log if not verified]
    if refused or seen != expected:
        raise ReceiptAnchorsError(
            INPROCESS_CHECK,
            f"the in-process provenance verifier verified {sum(seen.values())} record(s) "
            f"({len(refused)} refused), not the document's {sum(expected.values())} signed "
            "record(s) each once",
        )
    states[INPROCESS_CHECK] = "passed"
    checkpoint = result.get("checkpoint")
    return {
        "checks": states,
        "verified_payload_sha256": [digest for digest, verified, _ in verifier.log if verified],
        "checkpoint": copy.deepcopy(checkpoint) if isinstance(checkpoint, dict) else None,
    }
