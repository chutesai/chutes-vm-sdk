"""Owner-held expectations: the trust file ``chutes.owner-trust.v2``, written create-only at review
by `chutes trust save` after checking the review's trust record against the signed catalog;
Connect checks against it.

Every file has the ten top-level keys of :data:`TOP_KEYS`; ``mode`` (:data:`MODE`,
:data:`BARE_METAL_MODE` or :data:`OWNER_VM_MODE`) fixes the key sets and types of the other
blocks, and any other mode is refused (``trust_file_mode_unsupported``).
"""

from __future__ import annotations

import base64
import binascii
import copy
import errno
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import stat
import time
from typing import Optional
from uuid import UUID, uuid5

import typer

from chutes.entrypoint import receipt_anchors

SCHEMA = "chutes.owner-trust.v2"
MODE = "gcp-manifest-statement"
# A bare-metal job, checked against its release receipt.
BARE_METAL_MODE = "bare-metal-receipt-statement"
# An owner-administered VM's stage-0 trust file.
OWNER_VM_MODE = "owner-vm-stage0"
# The modes this client reads (a test narrows it to MODE to show how a reader refuses another mode).
MODES = (MODE, BARE_METAL_MODE, OWNER_VM_MODE)
V1_SCHEMA = "chutes.connection-trust.v1"
RECORD_SCHEMA = "chutes.gcp-deploy-trust-record.v1"
TRUST_ANSWER_SCHEMA = "chutes.gcp-deploy-trust-answer.v1"
TRUST_SAVED_SCHEMA = "chutes.gcp-deploy-trust-saved.v1"
PINS_SCHEMA = "chutes.owner-trust-pins.v1"

MAX_FILE_BYTES = 256 * 1024
# The classifier's bound: a v1 file keeps its own 2 MiB limit (website_auth._bounded).
MAX_CLASSIFY_BYTES = 2 * 1024 * 1024
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_KEY_PEM = 16384
# trust save removes its own temp files for a job id older than this before writing.
STALE_TEMP_SECONDS = 600

TOP_KEYS = frozenset(
    {
        "schema",
        "mode",
        "saved",
        "review",
        "owner",
        "workload",
        "platform",
        "instance_policy",
        "manifest",
        "anchors",
    }
)
SAVED_KEYS = frozenset({"at", "client", "profile", "origin"})
REVIEW_KEYS = frozenset(
    {"review_id", "job_id", "reviewed_at", "artifact_digest", "offer_id", "policy_sha256"}
)
WORKLOAD_KEYS = frozenset(
    {"source", "chute_id", "chute_version", "image_id", "container_manifest_digest", "code_sha256"}
)
# Container rental: an optional workload key of the trust records and the file, copied into the
# pins; present only as ``true`` (root inside the container), absent for a locked-down job.
CONTAINER_ROOT = "container_root"
ROOT_ACCESS = "Access: root inside the container (user namespace)"
# Encrypted container images: the other optional workload key, ``{scheme, config_digest,
# recipient_spki_sha256}``; absent for a plain image.
IMAGE_ENCRYPTION = "image_encryption"
IMAGE_ENCRYPTION_KEYS = frozenset({"scheme", "config_digest", "recipient_spki_sha256"})
IMAGE_SCHEME = "ocicrypt-jwe/v1"
IMAGE_LINE = (
    "Image: encrypted ({scheme}) · config digest {config_digest} · image key sha256 "
    "{recipient_spki_sha256} (released only by your client, to a machine it verified)"
)
PLATFORM_KEYS = frozenset(
    {"provider", "tee_type", "deployment_model", "release_id", "image_sha256", "measurement_name"}
)
INSTANCE_POLICY_KEYS = frozenset({"provider", "tee_type", "zone", "provider_identity_assurance"})
MANIFEST_KEYS = frozenset(
    {"selector", "manifest_b64", "manifest_signature", "manifest_key_pem", "catalog"}
)
SELECTOR_KEYS = frozenset({"runtime", "tee_type", "image", "image_version"})
CATALOG_KEYS = frozenset({"payload_sha256", "issued_at", "expires_at", "publisher_key_sha256"})
# The website's trust record (chutes.gcp-deploy-trust-record.v1). Its offer block has exactly six
# keys and no tee_type: the TEE type is carried once, in platform.tee_type.
RECORD_KEYS = frozenset(
    {
        "schema",
        "review_id",
        "job_id",
        "reviewed_at",
        "expires_at",
        "artifact_digest",
        "owner",
        "offer",
        "workload",
        "platform",
    }
)
RECORD_OFFER_KEYS = frozenset(
    {"id", "policy_sha256", "zone", "provider_identity_assurance", "image", "image_version"}
)
TRUST_ANSWER_KEYS = frozenset({"schema", "review_id", "record", "trust_catalog"})
# Chutes-managed volumes: the website may add the reviewed volume ``{volume_id, name, custody}``
# for a ``key-vault-volumes/v1`` client; it only lets ``chutes trust save`` offer an approval.
TRUST_ANSWER_VOLUME = "volume"
TRUST_ANSWER_VOLUME_KEYS = frozenset({"volume_id", "name", "custody"})
PINS_KEYS = frozenset(
    {
        "schema",
        "trust_file_sha256",
        "review_id",
        "job_id",
        "owner",
        "chute_id",
        "chute_version",
        "container_manifest_digest",
        "code_sha256",
        "platform",
        "instance_policy",
        "manifest_sha256",
    }
)
# The bare-metal mode's blocks, the website's bare-metal record and answer, and the pins.
POOL_RECORD_SCHEMA = "chutes.pool-job-trust-record.v1"
POOL_ANSWER_SCHEMA = "chutes.pool-job-trust-answer.v1"
# A bare-metal review's save is confirmed with the Google Cloud job's confirmation schema (a
# pool-specific name is read the same way).
POOL_SAVED_SCHEMAS = (TRUST_SAVED_SCHEMA, "chutes.pool-job-trust-saved.v1")
BM_PINS_SCHEMA = "chutes.owner-trust-pins.bare-metal.v1"
BM_REVIEW_KEYS = frozenset({"review_id", "job_id", "reviewed_at", "artifact_digest"})
BM_PLATFORM_KEYS = frozenset(
    {"provider", "tee_type", "deployment_model", "release_id", "image_sha256", "measurement_names"}
)
BM_MANIFEST_KEYS = frozenset({"entries", "catalog"})
BM_ENTRY_KEYS = frozenset({"selector", "manifest_b64", "manifest_signature", "manifest_key_pem"})
BM_ANCHORS_KEYS = frozenset(
    {
        "source",
        "receipt_public_keys",
        "provenance_public_key",
        "l0_publisher_registry",
        "transparency_checkpoint",
        "policy",
        "receipt_ids",
        "receipts",
    }
)
ANCHORS_SOURCE_KEYS = frozenset({"anchors_sha256"})
RECEIPT_KEYS = frozenset({"receipt_id", "document", "created_at", "receipt_signature", "transparency"})
POOL_RECORD_KEYS = frozenset(
    {
        "schema",
        "review_id",
        "job_id",
        "reviewed_at",
        "expires_at",
        "artifact_digest",
        "owner",
        "workload",
        "platform",
        "receipt_ids",
    }
)
POOL_PLATFORM_KEYS = frozenset(
    {"provider", "tee_type", "deployment_model", "release_id", "image_sha256"}
)
POOL_ANSWER_KEYS = frozenset({"schema", "review_id", "record", "trust_catalog", "receipts"})
# The answer's one optional key: the receipt log rows from index 1 through the receipt's own (the
# pool asset's, chain mode), checked and passed to chutes-attest at save, never kept in the file.
POOL_ANSWER_LOG = "transparency_log"
BM_PINS_KEYS = frozenset(
    {
        "schema",
        "trust_file_sha256",
        "review_id",
        "job_id",
        "owner",
        "chute_id",
        "chute_version",
        "container_manifest_digest",
        "code_sha256",
        "platform",
        "manifest_sha256",
    }
)
MAX_BM_ENTRIES = 8
# Owner-VM mode blocks (owner-vm-stage0).
OVM_REVIEW_KEYS = frozenset({"review_id", "vm_id", "reviewed_at"})
OVM_WORKLOAD_KEYS = frozenset({"kind", "vcpus", "memory_mib", "os_volume_gb", "source"})
OVM_GPU = "gpu"  # and the ordered GPUs of a VM that has them
OVM_PLATFORM_KEYS = frozenset({"provider", "tee_type", "release", "ownership_binding"})
OVM_POLICY_KEYS = frozenset({"provider", "tee_type", "project_id", "zones", "zone"})
OVM_MANIFEST_KEYS = frozenset({"selector", "entry", "catalog"})
# The signed SNP fields a kept catalog entry must share with the receipt's chute pin.
SNP_PIN_FIELDS = (
    "measurement",
    "policy",
    "processor_model",
    "min_tcb",
    "expected_vmpl",
    "id_key_digest",
)
TEE_TYPES = ("sev-snp", "tdx")
# A bare-metal TDX pin's registers (the catalog manifest's ``measurements``) and the receipt pin's
# fields they equal (chutes-attest's ``measurement_manifest``: RTMR3 is the runtime value).
TDX_PIN_FIELDS = (
    ("mrtd", "mrtd"),
    ("rtmr0", "rtmr0"),
    ("rtmr1", "rtmr1"),
    ("rtmr2", "rtmr2"),
    ("rtmr3", "runtime_rtmr3"),
)
ASSURANCES = ("google-ak", "unassured")
SOURCES = ("definition", "created")
TEE_LABELS = {"sev-snp": "AMD SEV-SNP", "tdx": "Intel TDX"}

_HEX64 = re.compile(r"[0-9a-f]{64}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_TEMP = re.compile(r"\.(?P<job>[0-9a-f-]{36})\.[0-9a-f]{16}\.tmp")

EXISTING_INVALID = (
    "A trust file for this job exists and is not valid: {path}. It is not overwritten. Do not "
    "deploy this review; review the configuration again."
)
EXISTING_OTHER_PROFILE = (
    "A trust file for this job exists, {problem}: {path}. It is neither confirmed to this website "
    "nor overwritten. Do not deploy this review; review the configuration again."
)
DO_NOT_DEPLOY = "Do not deploy this review; review the configuration again."
NOT_RECORDED = (
    "The trust file is saved, but the website has not recorded it. Do not deploy yet: run the "
    "same command again."
)
CLOSED_REVIEW = (
    "This review is closed. If it was deployed, the file is valid for job {job_id}; if it "
    "expired, review the configuration again."
)
SAVE_CLAIM = (
    "These values come from Chutes at this review. Your client refuses a later change to the "
    "base image, confidential-computing type, job, image digest, code hash, account or zone (the "
    "offer name and policy hash are recorded, not compared); later catalog publications do not "
    "replace them. Connect with: chutes connect --job {job_id}{profile_flag} --trust-file {path}"
)


def _flag(profile: str) -> str:
    """`` --profile NAME`` in a printed command, or "" for the installation's default website."""
    from chutes.entrypoint import website_auth as auth

    return auth.profile_flag(profile)


trust_app = typer.Typer(
    no_args_is_help=True,
    help="Save and show the trust file of a container, VM or endpoint review.",
)


class TrustFileRefusal(ValueError):
    """A local trust-file refusal with its code: printed ``Trust file refused (<code>): <text>``,
    exit 2, before any key push."""

    def __init__(self, code: str, text: str):
        self.code, self.text = code, text
        super().__init__(f"Trust file refused ({code}): {text}")


# --- names ---------------------------------------------------------------------------------------


def canonical_uuid(value) -> Optional[str]:
    """``str(UUID(value))`` (lowercase, hyphenated) for any spelling ``uuid.UUID`` parses (upper
    case, no hyphens, braces, a ``urn:uuid:`` prefix), else None."""
    if not isinstance(value, str):
        return None
    try:
        return str(UUID(value))
    except (ValueError, AttributeError, TypeError):
        return None


def job_id_for(owner, review_id) -> str:
    """A Google Cloud job's id: its launch key is its review id, and the Chutes API names a keyed
    job ``uuid5(owner, idempotency_key)``; the review id enters in its canonical spelling."""
    review = canonical_uuid(review_id)
    if review is None:
        raise ValueError("A review id is a UUID.")
    return str(uuid5(UUID(owner), review))


def trust_dir() -> Path:
    """``$CHUTES_TRUST_DIR``, else ``~/.chutes/trust``."""
    configured = os.environ.get("CHUTES_TRUST_DIR")
    return Path(configured) if configured else Path.home() / ".chutes" / "trust"


def local_file(job) -> Optional[Path]:
    """The trust file this computer holds for ``job`` (any spelling ``uuid.UUID`` parses is
    canonicalized first), or None. Any directory entry counts (``os.path.lexists``: a symlink or
    a non-file too); a value that is not a UUID names no saved file."""
    canonical = canonical_uuid(job)
    if canonical is None:
        return None
    path = trust_dir() / f"{canonical}.json"
    return path if os.path.lexists(path) else None


def profile_problem(trust, profile: str, origin: str) -> Optional[str]:
    """None when the v2 file was saved under ``profile`` with ``origin`` (that profile's website),
    else what differs. A file's manifest key and anchors come from the website it was saved
    from, so it is used only there."""
    saved = trust.value["saved"]
    if saved["profile"] == profile and saved["origin"] == origin:
        return None
    return (
        f"saved under --profile {saved['profile']} ({saved['origin']}), not --profile {profile} "
        f"({origin})"
    )


# --- validation ----------------------------------------------------------------------------------


def _invalid(text: str) -> TrustFileRefusal:
    return TrustFileRefusal("trust_file_invalid", text)


def _closed(value, keys, name: str) -> dict:
    if not isinstance(value, dict):
        raise ValueError(f"{name} must be a JSON object")
    if set(value) != set(keys):
        raise ValueError(f"{name} must carry exactly the keys {', '.join(sorted(keys))}")
    return value


def _text(value, name: str) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= 128 or not value.isprintable():
        raise ValueError(f"{name} must be a printable string of 1 to 128 characters")
    return value


def _hex64(value, name: str) -> str:
    if not isinstance(value, str) or _HEX64.fullmatch(value) is None:
        raise ValueError(f"{name} must be 64 lowercase hexadecimal characters")
    return value


def _digest(value, name: str) -> str:
    if not isinstance(value, str) or _DIGEST.fullmatch(value) is None:
        raise ValueError(f"{name} must be sha256: and 64 lowercase hexadecimal characters")
    return value


def _number(value, name: str):
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise ValueError(f"{name} must be a non-negative number")
    return value


def _one_of(value, allowed, name: str) -> str:
    if value not in allowed:
        raise ValueError(f"{name} must be one of {', '.join(allowed)}")
    return value


def _uuid_text(value, name: str) -> str:
    if canonical_uuid(value) != value:
        raise ValueError(f"{name} must be a lowercase hyphenated UUID")
    return value


def _image_encryption(value, name: str) -> dict:
    """A workload's ``image_encryption``: exactly its three keys, the scheme, a digest and a
    64-hex recipient key digest."""
    _closed(value, IMAGE_ENCRYPTION_KEYS, name)
    _one_of(value["scheme"], (IMAGE_SCHEME,), f"{name}.scheme")
    _digest(value["config_digest"], f"{name}.config_digest")
    _hex64(value["recipient_spki_sha256"], f"{name}.recipient_spki_sha256")
    return value


def _workload(value, name: str) -> dict:
    optional = {
        key for key in (CONTAINER_ROOT, IMAGE_ENCRYPTION) if isinstance(value, dict) and key in value
    }
    _closed(value, WORKLOAD_KEYS | optional, name)
    if CONTAINER_ROOT in optional and value[CONTAINER_ROOT] is not True:
        raise ValueError(f"{name}.{CONTAINER_ROOT} is present only as true")
    if IMAGE_ENCRYPTION in optional:
        _image_encryption(value[IMAGE_ENCRYPTION], f"{name}.{IMAGE_ENCRYPTION}")
    source = _one_of(value["source"], SOURCES, f"{name}.source")
    if source == "created":
        if value["chute_id"] is not None or value["chute_version"] is not None:
            raise ValueError(
                f"{name}.chute_id and chute_version are null exactly when the source is created"
            )
    else:
        _text(value["chute_id"], f"{name}.chute_id")
        _text(value["chute_version"], f"{name}.chute_version")
    _text(value["image_id"], f"{name}.image_id")
    _digest(value["container_manifest_digest"], f"{name}.container_manifest_digest")
    _hex64(value["code_sha256"], f"{name}.code_sha256")
    return value


def _platform(value, name: str) -> dict:
    _closed(value, PLATFORM_KEYS, name)
    _one_of(value["provider"], ("gcp",), f"{name}.provider")
    _one_of(value["tee_type"], TEE_TYPES, f"{name}.tee_type")
    _one_of(value["deployment_model"], ("model-a",), f"{name}.deployment_model")
    _text(value["release_id"], f"{name}.release_id")
    _hex64(value["image_sha256"], f"{name}.image_sha256")
    _text(value["measurement_name"], f"{name}.measurement_name")
    return value


def _decode_b64(value, name: str, limit: int) -> bytes:
    if not isinstance(value, str) or len(value) > limit * 2:
        raise ValueError(f"{name} must be standard base64 text")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError(f"{name} must be standard base64 text") from None
    if len(raw) > limit:
        raise ValueError(f"{name} exceeds {limit} bytes")
    return raw


def _saved(value) -> dict:
    """The ``saved`` block of every mode. ``profile`` and ``origin`` name the website profile the
    file was saved under and its origin (written by ``chutes trust save``); Connect uses the file
    only under them (:func:`profile_problem`). A file without
    them is refused, never read as any profile's."""
    if isinstance(value, dict) and not {"profile", "origin"} <= set(value):
        raise ValueError(
            "saved names no website profile and origin, so this client cannot tell which website "
            "it was saved from; review the configuration again and save its trust file with "
            "chutes trust save --profile <profile> --review <review id>"
        )
    saved = _closed(value, SAVED_KEYS, "saved")
    _number(saved["at"], "saved.at")
    for name in ("client", "profile", "origin"):
        _text(saved[name], f"saved.{name}")
    return saved


def _validate_manifest_mode(value) -> None:
    """The closed key sets and types of mode ``gcp-manifest-statement`` (every block except
    ``schema`` and ``mode``, which the caller read first)."""
    _saved(value["saved"])
    owner = _text(value["owner"], "owner")
    if canonical_uuid(owner) is None:
        raise ValueError("owner must be the Chutes user id (a UUID)")
    review = _closed(value["review"], REVIEW_KEYS, "review")
    _uuid_text(review["review_id"], "review.review_id")
    _uuid_text(review["job_id"], "review.job_id")
    _number(review["reviewed_at"], "review.reviewed_at")
    _hex64(review["artifact_digest"], "review.artifact_digest")
    _text(review["offer_id"], "review.offer_id")
    _hex64(review["policy_sha256"], "review.policy_sha256")
    _workload(value["workload"], "workload")
    _platform(value["platform"], "platform")
    validate_instance_policy(value["instance_policy"])
    validate_gcp_manifest(value["manifest"])
    if value["anchors"] is not None:
        raise ValueError("anchors must be null in mode gcp-manifest-statement")
    if review["job_id"] != job_id_for(owner, review["review_id"]):
        raise ValueError("review.job_id is not uuid5(owner, review_id)")


def validate_instance_policy(value) -> dict:
    """A Google Cloud job's instance policy (provider, TEE, zone and assurance), closed and
    typed."""
    policy = _closed(value, INSTANCE_POLICY_KEYS, "instance_policy")
    _one_of(policy["provider"], ("gcp",), "instance_policy.provider")
    _one_of(policy["tee_type"], TEE_TYPES, "instance_policy.tee_type")
    _text(policy["zone"], "instance_policy.zone")
    _one_of(
        policy["provider_identity_assurance"], ASSURANCES, "instance_policy.provider_identity_assurance"
    )
    return policy


def validate_gcp_manifest(value) -> dict:
    """A Google Cloud trust file's ``manifest`` block (the selector, the signed manifest, its
    signature and key, the catalog metadata), closed and typed; no signature is checked here."""
    manifest = _closed(value, MANIFEST_KEYS, "manifest")
    selector = _closed(manifest["selector"], SELECTOR_KEYS, "manifest.selector")
    _one_of(selector["runtime"], ("job",), "manifest.selector.runtime")
    _one_of(selector["tee_type"], TEE_TYPES, "manifest.selector.tee_type")
    _text(selector["image"], "manifest.selector.image")
    _text(selector["image_version"], "manifest.selector.image_version")
    _decode_b64(manifest["manifest_b64"], "manifest.manifest_b64", MAX_MANIFEST_BYTES)
    _decode_b64(manifest["manifest_signature"], "manifest.manifest_signature", 16384)
    key = manifest["manifest_key_pem"]
    if not isinstance(key, str) or not 1 <= len(key) <= MAX_KEY_PEM:
        raise ValueError("manifest.manifest_key_pem must be PEM text")
    catalog = _closed(manifest["catalog"], CATALOG_KEYS, "manifest.catalog")
    _hex64(catalog["payload_sha256"], "manifest.catalog.payload_sha256")
    _number(catalog["issued_at"], "manifest.catalog.issued_at")
    _number(catalog["expires_at"], "manifest.catalog.expires_at")
    _hex64(catalog["publisher_key_sha256"], "manifest.catalog.publisher_key_sha256")
    return manifest


def _bare_metal_platform(value, name: str) -> dict:
    """A bare-metal file's platform: the bare-metal pool's release (SEV-SNP or TDX) and its image,
    and the measured profiles the file's manifests name (1 to 8 distinct names)."""
    _closed(value, BM_PLATFORM_KEYS, name)
    _one_of(value["provider"], ("bare-metal",), f"{name}.provider")
    _one_of(value["tee_type"], TEE_TYPES, f"{name}.tee_type")
    _one_of(value["deployment_model"], ("model-b",), f"{name}.deployment_model")
    _text(value["release_id"], f"{name}.release_id")
    _hex64(value["image_sha256"], f"{name}.image_sha256")
    names = value["measurement_names"]
    if not isinstance(names, list) or not 1 <= len(names) <= MAX_BM_ENTRIES:
        raise ValueError(f"{name}.measurement_names must list 1 to {MAX_BM_ENTRIES} names")
    for index, item in enumerate(names):
        _text(item, f"{name}.measurement_names[{index}]")
    if len(set(names)) != len(names):
        raise ValueError(f"{name}.measurement_names must be distinct")
    return value


def _manifest_document(raw: bytes, name: str) -> dict:
    try:
        document = _parse(raw)
    except (ValueError, UnicodeDecodeError):
        raise ValueError(f"{name} is not a JSON manifest") from None
    if not isinstance(document, dict):
        raise ValueError(f"{name} is not a JSON manifest")
    return document


def validate_receipts(receipt_ids, receipts, name: str, *, content_address: bool) -> list:
    """A file's (or a check context's) saved receipts: exactly one, closed
    (``ReleaseReceipt``'s five keys), ``receipt_ids`` equal to their ids; with
    ``content_address`` each id must be ``sha256(canonical(document))``. Raises ``ValueError``."""
    if not isinstance(receipt_ids, list) or len(receipt_ids) != 1:
        raise ValueError(f"{name}.receipt_ids must name exactly one receipt")
    for index, receipt_id in enumerate(receipt_ids):
        _hex64(receipt_id, f"{name}.receipt_ids[{index}]")
    if not isinstance(receipts, list) or len(receipts) != 1:
        raise ValueError(f"{name}.receipts must carry exactly one receipt")
    for index, receipt in enumerate(receipts):
        label = f"{name}.receipts[{index}]"
        _closed(receipt, RECEIPT_KEYS, label)
        _hex64(receipt["receipt_id"], f"{label}.receipt_id")
        _text(receipt["created_at"], f"{label}.created_at")
        for block in ("document", "receipt_signature", "transparency"):
            if not isinstance(receipt[block], dict):
                raise ValueError(f"{label}.{block} must be a JSON object")
        if content_address:
            try:
                digest = receipt_anchors.receipt_digest(receipt["document"])
            except (TypeError, ValueError):
                digest = None
            if digest != receipt["receipt_id"]:
                raise ValueError(f"{label}.receipt_id is not sha256(canonical(document))")
    if receipt_ids != [receipt["receipt_id"] for receipt in receipts]:
        raise ValueError(f"{name}.receipt_ids are not its receipts' ids")
    return receipts


def _validate_bare_metal_mode(value) -> None:
    """The closed key sets and types of mode ``bare-metal-receipt-statement`` (structural only:
    no key is used and no signature is checked here)."""
    _saved(value["saved"])
    owner = _text(value["owner"], "owner")
    if canonical_uuid(owner) is None:
        raise ValueError("owner must be the Chutes user id (a UUID)")
    review = _closed(value["review"], BM_REVIEW_KEYS, "review")
    _uuid_text(review["review_id"], "review.review_id")
    _uuid_text(review["job_id"], "review.job_id")
    _number(review["reviewed_at"], "review.reviewed_at")
    _hex64(review["artifact_digest"], "review.artifact_digest")
    _workload(value["workload"], "workload")
    platform = _bare_metal_platform(value["platform"], "platform")
    if value["instance_policy"] is not None:
        raise ValueError("instance_policy must be null in mode bare-metal-receipt-statement")
    validate_bm_manifest(value["manifest"], platform)
    validate_bm_anchors(value["anchors"])
    if review["job_id"] != job_id_for(owner, review["review_id"]):
        raise ValueError("review.job_id is not uuid5(owner, review_id)")


def validate_bm_manifest(value, platform) -> dict:
    """A bare-metal file's ``manifest`` block: 1 to 8 entries of ``platform``'s release (its
    provider, TEE, image and measured profiles, each named once) and the catalog metadata,
    closed and typed; no signature is checked here."""
    manifest = _closed(value, BM_MANIFEST_KEYS, "manifest")
    entries = manifest["entries"]
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_BM_ENTRIES:
        raise ValueError(f"manifest.entries must list 1 to {MAX_BM_ENTRIES} entries")
    selectors, names = [], []
    for index, entry in enumerate(entries):
        label = f"manifest.entries[{index}]"
        _closed(entry, BM_ENTRY_KEYS, label)
        selector = _closed(entry["selector"], SELECTOR_KEYS, f"{label}.selector")
        _one_of(selector["runtime"], ("job",), f"{label}.selector.runtime")
        if selector["tee_type"] != platform["tee_type"]:
            raise ValueError(
                f"{label}.selector.tee_type must be platform.tee_type, {platform['tee_type']}"
            )
        _text(selector["image"], f"{label}.selector.image")
        _text(selector["image_version"], f"{label}.selector.image_version")
        raw = _decode_b64(entry["manifest_b64"], f"{label}.manifest_b64", MAX_MANIFEST_BYTES)
        _decode_b64(entry["manifest_signature"], f"{label}.manifest_signature", 16384)
        key = entry["manifest_key_pem"]
        if not isinstance(key, str) or not 1 <= len(key) <= MAX_KEY_PEM:
            raise ValueError(f"{label}.manifest_key_pem must be PEM text")
        document = _manifest_document(raw, f"{label}.manifest_b64")
        for field, wanted in (
            ("provider", "bare-metal"),
            ("tee_type", platform["tee_type"]),
            ("image_sha256", platform["image_sha256"]),
        ):
            if document.get(field) != wanted:
                raise ValueError(f"{label}'s manifest {field} is not {wanted}")
        if document.get("measurement_name") not in platform["measurement_names"]:
            raise ValueError(f"{label}'s manifest measurement_name is not in platform.measurement_names")
        selectors.append(canonical_bytes(selector))
        names.append(document["measurement_name"])
    if len(set(selectors)) != len(selectors):
        raise ValueError("manifest.entries must have distinct selectors")
    if sorted(names) != sorted(platform["measurement_names"]):
        raise ValueError(
            "manifest.entries must name each of platform.measurement_names exactly once"
        )
    catalog = _closed(manifest["catalog"], CATALOG_KEYS, "manifest.catalog")
    _hex64(catalog["payload_sha256"], "manifest.catalog.payload_sha256")
    _number(catalog["issued_at"], "manifest.catalog.issued_at")
    _number(catalog["expires_at"], "manifest.catalog.expires_at")
    _hex64(catalog["publisher_key_sha256"], "manifest.catalog.publisher_key_sha256")
    return manifest


def validate_bm_anchors(value) -> dict:
    """A bare-metal file's ``anchors`` block: the receipt anchors copied at save, the policy and
    exactly one content-addressed receipt with its verified checkpoint (or none), closed and
    typed; no signature is checked here."""
    anchors = _closed(value, BM_ANCHORS_KEYS, "anchors")
    source = _closed(anchors["source"], ANCHORS_SOURCE_KEYS, "anchors.source")
    _hex64(source["anchors_sha256"], "anchors.source.anchors_sha256")
    receipt_anchors.validate_key_anchors(anchors, "anchors")
    receipt_anchors.validate_policy(anchors["policy"], "anchors.policy")
    validate_receipts(anchors["receipt_ids"], anchors["receipts"], "anchors", content_address=True)
    # Null, or the receipt's own inclusion checkpoint that the save verified from log index 1.
    receipt_anchors.validate_saved_checkpoint(
        anchors["transparency_checkpoint"],
        anchors["receipts"][0],
        "anchors.transparency_checkpoint",
    )
    return anchors


def _validate_owner_vm_mode(value) -> None:
    """The closed key sets of mode ``owner-vm-stage0``; the stored catalog entry's manifest
    signature and ``owner_vm`` block are checked again (``owner_vm_release.verify_entry``)."""
    from chutes.entrypoint import owner_vm_release as rel

    _saved(value["saved"])
    owner = _text(value["owner"], "owner")
    if canonical_uuid(owner) is None:
        raise ValueError("owner must be the Chutes user id (a UUID)")
    review = _closed(value["review"], OVM_REVIEW_KEYS, "review")
    _uuid_text(review["review_id"], "review.review_id")
    _uuid_text(review["vm_id"], "review.vm_id")
    _number(review["reviewed_at"], "review.reviewed_at")
    gpu = value["workload"].get(OVM_GPU) if isinstance(value["workload"], dict) else None
    workload = _closed(
        value["workload"], OVM_WORKLOAD_KEYS | ({OVM_GPU} if gpu is not None else set()), "workload"
    )
    if gpu is not None:
        rel.validate_ordered_gpus(gpu)
    _one_of(workload["kind"], ("owner_vm",), "workload.kind")
    for name in ("vcpus", "memory_mib", "os_volume_gb"):
        if type(workload[name]) is not int or workload[name] < 1:
            raise ValueError(f"workload.{name} must be a positive integer")
    source = workload["source"]
    if isinstance(source, dict) and source.get("type") == "seed":
        _closed(source, {"type", "os"}, "workload.source")
        _text(source["os"], "workload.source.os")
    else:
        _closed(source, {"type", "image_id", "os"}, "workload.source")
        _one_of(source["type"], ("image",), "workload.source.type")
        _uuid_text(source["image_id"], "workload.source.image_id")
        _text(source["os"], "workload.source.os")
    platform = _closed(value["platform"], OVM_PLATFORM_KEYS, "platform")
    _one_of(platform["provider"], ("bare-metal", "gcp"), "platform.provider")
    _one_of(platform["tee_type"], TEE_TYPES, "platform.tee_type")
    _text(platform["release"], "platform.release")
    _text(platform["ownership_binding"], "platform.ownership_binding")
    policy = _closed(value["instance_policy"], OVM_POLICY_KEYS, "instance_policy")
    if (policy["provider"], policy["tee_type"]) != (platform["provider"], platform["tee_type"]):
        raise ValueError("instance_policy names another provider or TEE than platform")
    if platform["provider"] == "gcp":
        _text(policy["project_id"], "instance_policy.project_id")
        zones = policy["zones"]
        if not isinstance(zones, list) or not zones:
            raise ValueError("instance_policy.zones must list the signed zones")
        for index, zone in enumerate(zones):
            _text(zone, f"instance_policy.zones[{index}]")
        if policy["zone"] not in zones:
            raise ValueError("instance_policy.zone must be one of the signed zones")
    elif any(policy[name] is not None for name in ("project_id", "zones", "zone")):
        raise ValueError("a bare-metal instance_policy names no project or zone")
    manifest = _closed(value["manifest"], OVM_MANIFEST_KEYS, "manifest")
    try:
        entry = rel.verify_entry(manifest["entry"], allow_inactive=True)
    except rel.ReleaseRefusal as exc:
        raise ValueError(f"manifest.entry: {exc.text}") from None
    if manifest["selector"] != entry.selector:
        raise ValueError("manifest.selector is not the entry's selector")
    if (
        entry.release != platform["release"]
        or entry.block["backend"] != platform["provider"]
        or entry.selector["tee_type"] != platform["tee_type"]
        or entry.block["ownership_binding"] != platform["ownership_binding"]
        or entry.selector["vcpus"] != workload["vcpus"]
        or entry.selector["memory_mib"] != workload["memory_mib"]
    ):
        raise ValueError("manifest.entry differs from platform or workload")
    problem = rel.signed_gpus_problem(entry, gpu)
    if problem is not None:
        raise ValueError(problem)
    if platform["provider"] == "gcp" and (
        policy["project_id"] != entry.block["gcp"]["project_id"]
        or policy["zones"] != entry.block["gcp"]["zones"]
    ):
        raise ValueError("instance_policy is not the entry's signed project and zones")
    catalog = _closed(manifest["catalog"], CATALOG_KEYS, "manifest.catalog")
    _hex64(catalog["payload_sha256"], "manifest.catalog.payload_sha256")
    _number(catalog["issued_at"], "manifest.catalog.issued_at")
    _number(catalog["expires_at"], "manifest.catalog.expires_at")
    _hex64(catalog["publisher_key_sha256"], "manifest.catalog.publisher_key_sha256")
    if value["anchors"] is not None:
        raise ValueError("anchors must be null in mode owner-vm-stage0")
    if review["vm_id"] != job_id_for(owner, review["review_id"]):
        raise ValueError("review.vm_id is not uuid5(owner, review_id)")


def validate(value) -> dict:
    """A v2 document read in order: an object, ``schema``, ``mode`` (any mode other than those of
    :data:`MODES` is ``trust_file_mode_unsupported``), the ten top-level keys, then the mode's
    closed blocks; ``review.job_id`` must be ``uuid5(owner, review_id)``. Raises
    :class:`TrustFileRefusal`."""
    if not isinstance(value, dict):
        raise _invalid("The trust file is not a JSON object.")
    if value.get("schema") != SCHEMA:
        raise _invalid(f"The trust file's schema is not {SCHEMA}.")
    mode = value.get("mode")
    if not isinstance(mode, str) or mode not in MODES:
        shown = mode if isinstance(mode, str) and mode.isprintable() and len(mode) <= 128 else "?"
        raise TrustFileRefusal(
            "trust_file_mode_unsupported",
            f"This client checks trust files of mode {' or '.join(MODES)} only, not {shown}. "
            "Install the current program client.",
        )
    try:
        _closed(value, TOP_KEYS, "the trust file")
        if mode == BARE_METAL_MODE:
            _validate_bare_metal_mode(value)
        elif mode == OWNER_VM_MODE:
            _validate_owner_vm_mode(value)
        else:
            _validate_manifest_mode(value)
    except ValueError as exc:
        raise _invalid(f"The trust file is not valid: {exc}.") from None
    return value


def _parse(raw: bytes):
    def constant(name):
        raise ValueError(f"{name} is not JSON")

    return json.loads(raw, parse_constant=constant)


class OwnerTrust:
    """A loaded v2 trust file: its path, raw bytes, sha256 and validated document."""

    __slots__ = ("path", "raw", "value", "sha256")

    def __init__(self, path, raw: bytes, value: dict):
        self.path, self.raw, self.value = Path(path), raw, value
        self.sha256 = hashlib.sha256(raw).hexdigest()

    @property
    def job_id(self) -> str:
        """The file's identifier: the job id, or for an owner-VM file its VM id."""
        review = self.value["review"]
        return review["vm_id"] if self.owner_vm else review["job_id"]

    @property
    def owner_vm(self) -> bool:
        return self.value["mode"] == OWNER_VM_MODE

    @property
    def review_id(self) -> str:
        return self.value["review"]["review_id"]

    @property
    def owner(self) -> str:
        return self.value["owner"]

    @property
    def tee_type(self) -> str:
        return self.value["platform"]["tee_type"]

    @property
    def mode(self) -> str:
        return self.value["mode"]

    @property
    def bare_metal(self) -> bool:
        return self.value["mode"] == BARE_METAL_MODE

    # The signed manifest of a Google Cloud trust file (mode gcp-manifest-statement).
    @property
    def manifest_bytes(self) -> bytes:
        return base64.b64decode(self.value["manifest"]["manifest_b64"], validate=True)

    @property
    def manifest_signature(self) -> str:
        return self.value["manifest"]["manifest_signature"]

    @property
    def manifest_key(self) -> str:
        return self.value["manifest"]["manifest_key_pem"]

    # The signed manifests of a bare-metal file (mode bare-metal-receipt-statement).
    def manifest_entries(self) -> list:
        """``(selector, manifest bytes, signature, key PEM)`` of each entry, in file order."""
        if not self.bare_metal:
            raise ValueError("a Google Cloud trust file has one manifest, not entries")
        return [
            (
                dict(entry["selector"]),
                base64.b64decode(entry["manifest_b64"], validate=True),
                entry["manifest_signature"],
                entry["manifest_key_pem"],
            )
            for entry in self.value["manifest"]["entries"]
        ]

    def manifest_for(self, selector) -> Optional[tuple]:
        """The bare-metal file's entry whose selector is exactly ``selector`` (the website's
        selection, built from discovery's hint), else None."""
        for entry in self.manifest_entries():
            if isinstance(selector, dict) and entry[0] == selector:
                return entry
        return None


def load(path) -> OwnerTrust:
    """The Connect loader: ``O_RDONLY|O_NOFOLLOW``, a regular file owned by this user and not
    writable by group or others, at most 256 KiB (``trust_file_unreadable`` otherwise), then JSON
    and :func:`validate` (``trust_file_invalid`` / ``trust_file_mode_unsupported``)."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        reason = "a symbolic link" if exc.errno == errno.ELOOP else (
            exc.strerror or type(exc).__name__
        )
        raise TrustFileRefusal(
            "trust_file_unreadable", f"Cannot read the trust file {path}: {reason}."
        ) from None
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            problem = "not a regular file"
        elif info.st_uid != os.getuid():
            problem = "not owned by you"
        elif info.st_mode & 0o022:
            problem = "writable by others"
        else:
            problem = None
        if problem is not None:
            raise TrustFileRefusal(
                "trust_file_unreadable", f"The trust file {path} is {problem}."
            )
        raw = stream.read(MAX_FILE_BYTES + 1)
    if len(raw) > MAX_FILE_BYTES:
        raise TrustFileRefusal(
            "trust_file_unreadable", f"The trust file {path} exceeds {MAX_FILE_BYTES} bytes."
        )
    try:
        value = _parse(raw)
    except (ValueError, UnicodeDecodeError):
        raise _invalid(f"The trust file {path} is not JSON.") from None
    return OwnerTrust(path, raw, validate(value))


def classify(path) -> Optional[OwnerTrust]:
    """``--trust-file``, read before any request: a v2 file is loaded with :func:`load` (and
    returned); a v1 file (``chutes.connection-trust.v1``) returns None and keeps its own reader
    (``website_auth._own_references``) unchanged. Unreadable, not JSON or another schema:
    :class:`TrustFileRefusal`."""
    try:
        # Non-blocking: a FIFO named as the trust file never stalls the command.
        descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise OSError(errno.EINVAL, "not a regular file")
            raw = stream.read(MAX_CLASSIFY_BYTES + 1)
    except OSError as exc:
        raise TrustFileRefusal(
            "trust_file_unreadable",
            f"Cannot read the trust file {path}: {exc.strerror or type(exc).__name__}.",
        ) from None
    if len(raw) > MAX_CLASSIFY_BYTES:
        raise TrustFileRefusal(
            "trust_file_unreadable", f"The trust file {path} exceeds {MAX_CLASSIFY_BYTES} bytes."
        )
    try:
        value = _parse(raw)
    except (ValueError, UnicodeDecodeError):
        raise _invalid(f"The trust file {path} is not JSON.") from None
    schema = value.get("schema") if isinstance(value, dict) else None
    if schema == SCHEMA:
        return load(path)
    if schema == V1_SCHEMA:
        return None
    raise _invalid("Unsupported owner trust file.")


def pins(trust: OwnerTrust, manifest_bytes: Optional[bytes] = None) -> dict:
    """The runtime statement check's ``owner_trust`` block: ``chutes.owner-trust-pins.v1`` for a
    Google Cloud trust file; for a bare-metal file ``chutes.owner-trust-pins.bare-metal.v1``, whose
    ``manifest_sha256`` is that of ``manifest_bytes``, the entry selected for this connection."""
    value = trust.value
    workload = value["workload"]
    if trust.bare_metal:
        if manifest_bytes is None:
            raise ValueError("a bare-metal trust file's pins name the selected manifest")
        return {
            "schema": BM_PINS_SCHEMA,
            "trust_file_sha256": trust.sha256,
            "review_id": value["review"]["review_id"],
            "job_id": value["review"]["job_id"],
            "owner": value["owner"],
            "chute_id": workload["chute_id"],
            "chute_version": workload["chute_version"],
            "container_manifest_digest": workload["container_manifest_digest"],
            "code_sha256": workload["code_sha256"],
            "platform": copy.deepcopy(value["platform"]),
            "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
            **_root_pin(workload),
            **_encryption_pin(workload),
        }
    return {
        "schema": PINS_SCHEMA,
        "trust_file_sha256": trust.sha256,
        "review_id": value["review"]["review_id"],
        "job_id": value["review"]["job_id"],
        "owner": value["owner"],
        "chute_id": workload["chute_id"],
        "chute_version": workload["chute_version"],
        "container_manifest_digest": workload["container_manifest_digest"],
        "code_sha256": workload["code_sha256"],
        "platform": dict(value["platform"]),
        "instance_policy": dict(value["instance_policy"]),
        "manifest_sha256": hashlib.sha256(trust.manifest_bytes).hexdigest(),
        **_root_pin(workload),
        **_encryption_pin(workload),
    }


def _root_pin(workload) -> dict:
    """The pins' ``container_root``: present (true) exactly when the file pins it."""
    return {CONTAINER_ROOT: True} if workload.get(CONTAINER_ROOT) is True else {}


def _encryption_pin(workload) -> dict:
    """The pins' ``image_encryption``: present exactly when the file pins an encrypted image."""
    value = workload.get(IMAGE_ENCRYPTION)
    return {IMAGE_ENCRYPTION: dict(value)} if isinstance(value, dict) else {}


def container_root(trust: OwnerTrust) -> bool:
    """The file pins root inside the container."""
    return not trust.owner_vm and trust.value["workload"].get(CONTAINER_ROOT) is True


def image_encryption(trust: OwnerTrust) -> Optional[dict]:
    """The encrypted image the file pins (a copy of ``workload.image_encryption``), else None."""
    if trust.owner_vm:
        return None
    value = trust.value["workload"].get(IMAGE_ENCRYPTION)
    return dict(value) if isinstance(value, dict) else None


def _image_line(trust: OwnerTrust) -> list:
    value = image_encryption(trust)
    return [IMAGE_LINE.format(**value)] if value is not None else []


def receipt_context(trust: OwnerTrust) -> dict:
    """A bare-metal file's ``receipt`` block for the runtime statement check: its anchors without
    ``source`` (the key material and the transparency checkpoint), its policy, receipt ids and
    receipts. Copies."""
    anchors = trust.value["anchors"]
    return copy.deepcopy(
        {
            "anchors": {
                name: anchors[name]
                for name in (
                    "receipt_public_keys",
                    "provenance_public_key",
                    "l0_publisher_registry",
                    "transparency_checkpoint",
                )
            },
            "policy": anchors["policy"],
            "receipt_ids": anchors["receipt_ids"],
            "receipts": anchors["receipts"],
        }
    )


def canonical_bytes(value) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


# --- the website's trust record ------------------------------------------------------------------


def validate_record(value) -> dict:
    """``chutes.gcp-deploy-trust-record.v1``: closed key sets with typed values; ``offer`` has
    exactly its six keys (no ``tee_type``: the TEE type is ``platform.tee_type``). Raises
    ``ValueError``."""
    _closed(value, RECORD_KEYS, "the trust record")
    if value["schema"] != RECORD_SCHEMA:
        raise ValueError(f"the trust record's schema is not {RECORD_SCHEMA}")
    _uuid_text(value["review_id"], "record.review_id")
    _uuid_text(value["job_id"], "record.job_id")
    _number(value["reviewed_at"], "record.reviewed_at")
    _number(value["expires_at"], "record.expires_at")
    _hex64(value["artifact_digest"], "record.artifact_digest")
    _text(value["owner"], "record.owner")
    offer = _closed(value["offer"], RECORD_OFFER_KEYS, "record.offer")
    _text(offer["id"], "record.offer.id")
    _hex64(offer["policy_sha256"], "record.offer.policy_sha256")
    _text(offer["zone"], "record.offer.zone")
    _one_of(
        offer["provider_identity_assurance"],
        ASSURANCES,
        "record.offer.provider_identity_assurance",
    )
    _text(offer["image"], "record.offer.image")
    _text(offer["image_version"], "record.offer.image_version")
    _workload(value["workload"], "record.workload")
    _platform(value["platform"], "record.platform")
    return value


def _inconsistent(reason: str) -> TrustFileRefusal:
    return TrustFileRefusal(
        "trust_record_inconsistent",
        f"The website's trust record for this review is not consistent: {reason}. Nothing was "
        f"written. {DO_NOT_DEPLOY}",
    )


def _manifest_problems(raw_manifest: bytes, platform: dict) -> list:
    """The signed manifest against the record's platform."""
    try:
        manifest = json.loads(raw_manifest)
    except ValueError:
        return ["the signed manifest is not JSON"]
    if not isinstance(manifest, dict):
        return ["the signed manifest is not a JSON object"]
    problems = [
        name
        for name, ok in (
            ("provider", manifest.get("provider") == "gcp"),
            ("tee_type", manifest.get("tee_type") == platform["tee_type"]),
            ("image_sha256", manifest.get("image_sha256") == platform["image_sha256"]),
            ("measurement_name", manifest.get("measurement_name") == platform["measurement_name"]),
        )
        if not ok
    ]
    # A firmware floor this client cannot read is never saved.
    from chutes.entrypoint import container_firmware

    try:
        container_firmware.parse_floor(manifest)
    except container_firmware.ContainerFirmwareRefusal:
        problems.append("firmware_floor")
    if platform["tee_type"] == "sev-snp":
        snp = manifest.get("snp")
        pcrs = snp.get("vtpm_pcrs") if isinstance(snp, dict) else None
        if not isinstance(pcrs, dict) or not pcrs:
            problems.append("snp.vtpm_pcrs")
    else:
        gcp_tdx = manifest.get("gcp_tdx")
        key_ids = gcp_tdx.get("identity_key_ids") if isinstance(gcp_tdx, dict) else None
        if not isinstance(key_ids, list) or not key_ids:
            problems.append("gcp_tdx.identity_key_ids")
    return problems


def validate_pool_record(value) -> dict:
    """``chutes.pool-job-trust-record.v1`` (the website's record of a pool job review):
    closed key sets with typed values; its platform is the bare-metal pool's release (SEV-SNP or
    TDX) and image (five keys); ``receipt_ids`` names the release receipts it accepts. Raises
    ``ValueError``."""
    _closed(value, POOL_RECORD_KEYS, "the trust record")
    if value["schema"] != POOL_RECORD_SCHEMA:
        raise ValueError(f"the trust record's schema is not {POOL_RECORD_SCHEMA}")
    _uuid_text(value["review_id"], "record.review_id")
    _uuid_text(value["job_id"], "record.job_id")
    _number(value["reviewed_at"], "record.reviewed_at")
    _number(value["expires_at"], "record.expires_at")
    _hex64(value["artifact_digest"], "record.artifact_digest")
    _text(value["owner"], "record.owner")
    _workload(value["workload"], "record.workload")
    platform = _closed(value["platform"], POOL_PLATFORM_KEYS, "record.platform")
    _one_of(platform["provider"], ("bare-metal",), "record.platform.provider")
    _one_of(platform["tee_type"], TEE_TYPES, "record.platform.tee_type")
    _one_of(platform["deployment_model"], ("model-b",), "record.platform.deployment_model")
    _text(platform["release_id"], "record.platform.release_id")
    _hex64(platform["image_sha256"], "record.platform.image_sha256")
    ids = value["receipt_ids"]
    if not isinstance(ids, list) or not 1 <= len(ids) <= 8:
        raise ValueError("record.receipt_ids must name 1 to 8 receipts")
    for index, receipt_id in enumerate(ids):
        _hex64(receipt_id, f"record.receipt_ids[{index}]")
    return value


def _snp_values(source) -> Optional[str]:
    """The signed SNP fields of :data:`SNP_PIN_FIELDS` as canonical JSON, the hex digests upper
    case (chutes-attest's ``ExpectedSnpMeasurement`` normalisation); None without a measurement."""
    if not isinstance(source, dict) or not isinstance(source.get("measurement"), str):
        return None
    values = {name: source.get(name) for name in SNP_PIN_FIELDS}
    for name in ("measurement", "id_key_digest"):
        if isinstance(values[name], str):
            values[name] = values[name].strip().upper()
    return json.dumps(values, sort_keys=True, separators=(",", ":"))


_HEX96 = re.compile(r"[0-9A-Fa-f]{96}")


def _tdx_values(source, *, pin: bool) -> Optional[str]:
    """A bare-metal TDX measurement as canonical JSON of MRTD and RTMR0-3, upper case: a receipt
    pin's (``pin``: RTMR3 is its ``runtime_rtmr3``, never the boot value) or a catalog manifest's
    ``measurements``; None unless every register is 96 hex characters."""
    if not isinstance(source, dict):
        return None
    values = {}
    for register, field in TDX_PIN_FIELDS:
        value = source.get(field if pin else register)
        if not isinstance(value, str) or _HEX96.fullmatch(value) is None:
            return None
        values[register] = value.upper()
    return json.dumps(values, sort_keys=True, separators=(",", ":"))


def _signed_measurement(tee_type, pin, document) -> bool:
    """A kept entry's signed measurement is the receipt pin's: SEV-SNP's six signed fields
    (:data:`SNP_PIN_FIELDS`), or TDX's MRTD and RTMR0-3 (:data:`TDX_PIN_FIELDS`)."""
    if tee_type == "tdx":
        signed = _tdx_values(pin, pin=True)
        return signed is not None and _tdx_values(document.get("measurements"), pin=False) == signed
    signed = _snp_values(pin)
    return signed is not None and _snp_values(document.get("snp")) == signed


def _chute_artifact(document) -> Optional[dict]:
    artifacts = [
        row
        for row in document.get("artifacts") or []
        if isinstance(row, dict) and row.get("role") == "chute"
    ]
    return artifacts[0] if len(artifacts) == 1 else None


def _chute_pins(document, image_sha256, tee_type="sev-snp") -> dict:
    """The receipt's signed bare-metal pins of the chute image on ``tee_type``, by measurement
    name."""
    pins = {}
    for row in document.get("expected_measurements") or []:
        if (
            isinstance(row, dict)
            and row.get("role") == "chute"
            and row.get("image_sha256") == image_sha256
            and row.get("provider") == "bare-metal"
            and row.get("tee_type") == tee_type
            and isinstance(row.get("name"), str)
        ):
            pins.setdefault(row["name"], []).append(row)
    return {name: rows[0] for name, rows in pins.items() if len(rows) == 1}


def _pool_entries(catalog, pins: dict, image_sha256: str, tee_type: str = "sev-snp") -> list:
    """The verified catalog's job entries on ``tee_type`` whose signed manifest is a bare-metal
    manifest of the release's chute image and whose signed measurement equals the receipt's chute
    pin for its measurement name (``_signed_measurement``): ``(selector, manifest bytes,
    signature, key, measurement name)``. An entry that does not verify or does not match is not
    kept."""
    from chutes.entrypoint import website_auth as auth

    kept = []
    for entry in catalog["entries"]:
        selector = entry.get("selector") if isinstance(entry, dict) else None
        if (
            not isinstance(selector, dict)
            or set(selector) != SELECTOR_KEYS
            or selector.get("runtime") != "job"
            or selector.get("tee_type") != tee_type
        ):
            continue
        try:
            raw, signature, key = auth.entry_manifest(entry, selector)
            document = json.loads(raw)
        except Exception:  # noqa: BLE001 - an entry that does not verify is not kept
            continue
        name = document.get("measurement_name") if isinstance(document, dict) else None
        if (
            not isinstance(document, dict)
            or document.get("provider") != "bare-metal"
            or document.get("image_sha256") != image_sha256
            or not isinstance(name, str)
            or name not in pins
        ):
            continue
        if not _signed_measurement(tee_type, pins[name], document):
            continue
        kept.append((dict(selector), raw, signature, key, name))
    return sorted(kept, key=lambda item: item[4])


def _client_version() -> str:
    try:
        from importlib.metadata import version

        return version("chutes")
    except Exception:  # noqa: BLE001 - provenance only
        from chutes import _version

        return _version.version


def build(*, record, selector, raw_manifest, signature, key, catalog, profile, origin, saved_at):
    """The v2 document for a checked record and catalog entry (mode ``gcp-manifest-statement``)."""
    offer, platform = record["offer"], record["platform"]
    return {
        "schema": SCHEMA,
        "mode": MODE,
        "saved": {
            "at": saved_at,
            "client": _client_version(),
            "profile": profile,
            "origin": origin,
        },
        "review": {
            "review_id": record["review_id"],
            "job_id": record["job_id"],
            "reviewed_at": record["reviewed_at"],
            "artifact_digest": record["artifact_digest"],
            "offer_id": offer["id"],
            "policy_sha256": offer["policy_sha256"],
        },
        "owner": record["owner"],
        "workload": dict(record["workload"]),
        "platform": dict(platform),
        "instance_policy": {
            "provider": "gcp",
            "tee_type": platform["tee_type"],
            "zone": offer["zone"],
            "provider_identity_assurance": offer["provider_identity_assurance"],
        },
        "manifest": {
            "selector": dict(selector),
            "manifest_b64": base64.b64encode(raw_manifest).decode("ascii"),
            "manifest_signature": signature,
            "manifest_key_pem": key,
            "catalog": dict(catalog),
        },
        "anchors": None,
    }


def build_bare_metal(
    *, record, entries, receipt, anchors, catalog, profile, origin, saved_at, checkpoint=None
) -> dict:
    """The v2 document of mode ``bare-metal-receipt-statement`` for a checked pool record, its
    kept catalog ``entries`` (:func:`_pool_entries`), the verified ``receipt``, this client's
    ``anchors`` (``receipt_anchors.Anchors``) and the transparency ``checkpoint`` chutes-attest
    verified for the receipt (None in mode ``none``)."""
    platform = record["platform"]
    value = anchors.value
    return {
        "schema": SCHEMA,
        "mode": BARE_METAL_MODE,
        "saved": {
            "at": saved_at,
            "client": _client_version(),
            "profile": profile,
            "origin": origin,
        },
        "review": {
            "review_id": record["review_id"],
            "job_id": record["job_id"],
            "reviewed_at": record["reviewed_at"],
            "artifact_digest": record["artifact_digest"],
        },
        "owner": record["owner"],
        "workload": dict(record["workload"]),
        "platform": {
            "provider": platform["provider"],
            "tee_type": platform["tee_type"],
            "deployment_model": platform["deployment_model"],
            "release_id": platform["release_id"],
            "image_sha256": platform["image_sha256"],
            "measurement_names": [entry[4] for entry in entries],
        },
        "instance_policy": None,
        "manifest": {
            "entries": [
                {
                    "selector": dict(selector),
                    "manifest_b64": base64.b64encode(raw).decode("ascii"),
                    "manifest_signature": signature,
                    "manifest_key_pem": key,
                }
                for selector, raw, signature, key, _ in entries
            ],
            "catalog": dict(catalog),
        },
        "anchors": {
            "source": {"anchors_sha256": anchors.sha256},
            "receipt_public_keys": copy.deepcopy(value["receipt_public_keys"]),
            "provenance_public_key": copy.deepcopy(value["provenance_public_key"]),
            "l0_publisher_registry": copy.deepcopy(value["l0_publisher_registry"]),
            "transparency_checkpoint": copy.deepcopy(checkpoint),
            "policy": copy.deepcopy(value["policy"]),
            "receipt_ids": [receipt["receipt_id"]],
            "receipts": [copy.deepcopy(receipt)],
        },
    }


# --- the atomic, create-only writer --------------------------------------------------------------

# Module names, so a test can interrupt a write at each step.
_write = os.write
_fsync = os.fsync
_link = os.link


def ensure_trust_dir() -> Path:
    """The trust directory, created mode 0700; refused unless it is a directory (not a symlink)
    owned by you that no one else can read or write."""
    directory = trust_dir()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = directory.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
    ):
        raise ValueError(f"The trust directory {directory} must be owned by you with mode 0700.")
    return directory


def remove_stale_temps(directory: Path, job_id: str, *, now=None) -> None:
    """Remove this job id's own temp files (``.<job_id>.<random>.tmp``, owned by you, older than
    10 minutes) left by an interrupted save."""
    now = time.time() if now is None else now
    for entry in os.scandir(directory):
        match = _TEMP.fullmatch(entry.name)
        if match is None or match.group("job") != job_id:
            continue
        info = entry.stat(follow_symlinks=False)
        if (
            stat.S_ISREG(info.st_mode)
            and info.st_uid == os.getuid()
            and now - info.st_mtime > STALE_TEMP_SECONDS
        ):
            try:
                os.unlink(entry.path)
            except FileNotFoundError:
                pass


def write_create_only(directory: Path, job_id: str, data: bytes) -> Path:
    """Write ``data`` to ``directory/<job_id>.json`` atomically and create-only: a temp file
    ``.<job_id>.<random>.tmp`` (``O_CREAT|O_EXCL|O_NOFOLLOW``, 0600) is written, fsynced and
    hard-linked to the final name (``FileExistsError`` when it exists: nothing is overwritten),
    then unlinked, and the directory is fsynced. A failure leaves at most the temp file, never a
    partial ``<job_id>.json``."""
    final = directory / f"{job_id}.json"
    temporary = directory / f".{job_id}.{secrets.token_hex(8)}.tmp"
    descriptor = os.open(
        temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
    )
    try:
        try:
            os.fchmod(descriptor, 0o600)
            view = memoryview(data)
            while view:
                written = _write(descriptor, view)
                view = view[written:]
            _fsync(descriptor)
        finally:
            os.close(descriptor)
        _link(temporary, final)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
    directory_fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        _fsync(directory_fd)
    finally:
        os.close(directory_fd)
    return final


# --- chutes trust save / show --------------------------------------------------------------------


def _echo_inert(text) -> None:
    from chutes.entrypoint.website_auth import _inert

    typer.echo(_inert(text))


def _catalog_metadata(envelope, publisher_pem: bytes) -> dict:
    from chutes.entrypoint.website_auth import _decode

    raw = _decode(envelope["payload"])
    catalog = json.loads(raw)
    return {
        "payload_sha256": hashlib.sha256(raw).hexdigest(),
        "issued_at": catalog["issued_at"],
        "expires_at": catalog["expires_at"],
        "publisher_key_sha256": hashlib.sha256(publisher_pem).hexdigest(),
    }


def catalog_key_words(profile) -> str:
    """The catalog publisher key built into this client for ``profile``, in a refusal."""
    return "this site's catalog key built into this client"


def receipt_key_words(profile) -> str:
    """The release-receipt anchors built into this client for ``profile``, in a refusal."""
    return "this site's receipt keys built into this client"


def _answer_volume(answer) -> Optional[dict]:
    """The reviewed volume the website names beside a GCP trust answer, checked; None when absent
    or not readable (it only offers an approval, so it never refuses the save)."""
    from chutes.entrypoint import volume_broker as broker

    volume = answer.get(TRUST_ANSWER_VOLUME) if isinstance(answer, dict) else None
    if (
        not isinstance(volume, dict)
        or set(volume) != TRUST_ANSWER_VOLUME_KEYS
        or canonical_uuid(volume["volume_id"]) != volume["volume_id"]
        or not isinstance(volume["name"], str)
        or broker.NAME.fullmatch(volume["name"]) is None
        or volume["custody"] not in broker.CUSTODIES
    ):
        return None
    return dict(volume)


def _fetch_and_write(
    profile, review_id, owner, job_id, token, directory: Path, extras: Optional[dict] = None
) -> OwnerTrust:
    """Read the review's trust record and the catalog, check both, write the file.
    ``extras`` receives the reviewed volume the website names (``_answer_volume``)."""
    from chutes.entrypoint import website_auth as auth

    answer = auth._request(profile, "trust", {"review_id": review_id}, token)
    if extras is not None and isinstance(answer, dict) and TRUST_ANSWER_VOLUME in answer:
        extras["volume"] = _answer_volume(answer)
        if answer.get("schema") == TRUST_ANSWER_SCHEMA:
            answer = {key: value for key, value in answer.items() if key != TRUST_ANSWER_VOLUME}
    from chutes.entrypoint import owner_vm

    if isinstance(answer, dict) and answer.get("schema") == owner_vm.TRUST_ANSWER_SCHEMA:
        # An owner-VM review.
        return _fetch_and_write_owner_vm(profile, review_id, owner, job_id, answer, directory)
    if isinstance(answer, dict) and answer.get("schema") == POOL_ANSWER_SCHEMA:
        # A bare-metal job's review.
        return _fetch_and_write_pool(profile, review_id, owner, job_id, answer, directory)
    if (
        not isinstance(answer, dict)
        or set(answer) != TRUST_ANSWER_KEYS
        or answer["schema"] != TRUST_ANSWER_SCHEMA
    ):
        raise _inconsistent(f"the website's answer is not {TRUST_ANSWER_SCHEMA}")
    if answer["review_id"] != review_id:
        raise _inconsistent("the website's answer names another review")
    try:
        record = validate_record(answer["record"])
    except ValueError as exc:
        raise _inconsistent(str(exc)) from None
    if record["review_id"] != review_id:
        raise _inconsistent("the record names another review")
    if record["owner"] != owner:
        raise _inconsistent("the record names another owner than the paired CLI session's")
    if record["job_id"] != job_id:
        raise _inconsistent(
            f"the record's job id is not uuid5(owner, review id) = {job_id}"
        )
    selector, raw_manifest, signature, key, catalog = check_gcp_base_image(
        profile, record["platform"], record["offer"], answer["trust_catalog"]
    )
    value = build(
        record=record,
        selector=selector,
        raw_manifest=raw_manifest,
        signature=signature,
        key=key,
        catalog=catalog,
        profile=profile,
        origin=auth._profile(profile)["origin"],
        saved_at=time.time(),
    )
    return _publish(directory, job_id, value)


def check_gcp_base_image(profile, platform, offer, trust_catalog):
    """The checks of a Google Cloud job record's ``platform`` and ``offer``: the signed catalog
    verified under the publisher key built into this client for ``profile``, the offer's base
    image entry (its manifest signed by the entry's key) and the signed manifest against the
    platform. Returns ``(selector, manifest bytes, signature, key PEM, catalog metadata)``; any
    failure is ``trust_record_inconsistent``. ``chutes endpoint trust save`` checks an endpoint's
    launch record with it too."""
    from chutes.entrypoint import website_auth as auth

    # catalog_entry requires tee_type in the selector; the record's only TEE field is platform's.
    selector = {
        "runtime": "job",
        "tee_type": platform["tee_type"],
        "image": offer["image"],
        "image_version": offer["image_version"],
    }
    publisher = auth._bounded(auth._profile(profile)["publisher"])
    try:
        raw_manifest, signature, key = auth.catalog_entry(
            trust_catalog, selector, profile=profile, public_key=publisher
        )
        catalog = _catalog_metadata(trust_catalog, publisher)
    except (ValueError, KeyError, TypeError) as exc:
        raise _inconsistent(
            f"the signed catalog does not verify for this offer under {catalog_key_words(profile)} "
            f"({exc})"
        ) from None
    problems = _manifest_problems(raw_manifest, platform)
    if problems:
        raise _inconsistent(
            "the signed manifest differs from the record's platform: " + ", ".join(problems)
        )
    return selector, raw_manifest, signature, key, catalog


def _publish(directory: Path, job_id: str, value: dict) -> OwnerTrust:
    """Write a checked document create-only and load it back with the Connect loader."""
    # The exact bytes to write pass the loader's rules (size, JSON, validate) before any file
    # exists, so no file Connect cannot read is ever published.
    data = canonical_bytes(value)
    if len(data) > MAX_FILE_BYTES:
        raise _inconsistent(
            f"its trust file would be {len(data)} bytes, more than the {MAX_FILE_BYTES} bytes "
            "Connect reads"
        )
    try:
        validate(_parse(data))
    except TrustFileRefusal as exc:
        raise _inconsistent(exc.text) from None
    remove_stale_temps(directory, job_id)
    try:
        path = write_create_only(directory, job_id, data)
    except FileExistsError:
        raise ValueError(
            f"A trust file for this job appeared while saving: {directory / (job_id + '.json')}. "
            "Run the same command again."
        ) from None
    return load(path)


def _fetch_and_write_pool(profile, review_id, owner, job_id, answer, directory) -> OwnerTrust:
    """A pool job review's first save: the answer's and the record's shapes, owner and job id, then
    :func:`check_pool_release` (with the answer's receipt log rows, :data:`POOL_ANSWER_LOG`). The
    file keeps the transparency checkpoint chutes-attest verified, not the rows. Any failure is
    ``trust_record_inconsistent`` and writes nothing."""
    from chutes.entrypoint import website_auth as auth

    if set(answer) - {POOL_ANSWER_LOG} != POOL_ANSWER_KEYS:
        raise _inconsistent(f"the website's answer is not {POOL_ANSWER_SCHEMA}")
    if answer["review_id"] != review_id:
        raise _inconsistent("the website's answer names another review")
    try:
        record = validate_pool_record(answer["record"])
    except ValueError as exc:
        raise _inconsistent(str(exc)) from None
    if record["review_id"] != review_id:
        raise _inconsistent("the record names another review")
    if record["owner"] != owner:
        raise _inconsistent("the record names another owner than the paired CLI session's")
    if record["job_id"] != job_id:
        raise _inconsistent(f"the record's job id is not uuid5(owner, review id) = {job_id}")
    receipt, anchors, checkpoint, entries, metadata = check_pool_release(
        profile,
        record["platform"],
        record["receipt_ids"],
        answer["receipts"],
        answer.get(POOL_ANSWER_LOG),
        answer["trust_catalog"],
    )
    value = build_bare_metal(
        record=record,
        entries=entries,
        receipt=receipt,
        anchors=anchors,
        catalog=metadata,
        profile=profile,
        origin=auth._profile(profile)["origin"],
        saved_at=time.time(),
        checkpoint=checkpoint,
    )
    return _publish(directory, job_id, value)


def check_pool_release(profile, platform, receipt_ids, receipts, transparency_log, trust_catalog):
    """The checks of a pool job record's ``platform`` and ``receipt_ids`` (any failure:
    ``trust_record_inconsistent``; no cosign): the one receipt verified under this client's anchors
    (``receipt_anchors.verify``, with ``transparency_log`` rows when given) and meeting their
    requirements, its id in ``receipt_ids`` and its release and image the platform's; the catalog
    verified once and the entries kept that match the receipt's chute pins (at least one). Returns
    ``(receipt, anchors, verified transparency checkpoint, entries, catalog metadata)``."""
    from chutes.entrypoint import website_auth as auth

    try:
        anchors = receipt_anchors.load_anchors(profile)
    except (ValueError, OSError) as exc:
        raise _inconsistent(f"this client's release-receipt anchors cannot be read ({exc})") from None
    if not isinstance(receipts, list) or len(receipts) != 1:
        raise _inconsistent("the website's answer must carry exactly one release receipt")
    try:
        validate_receipts(
            [receipts[0].get("receipt_id") if isinstance(receipts[0], dict) else None],
            receipts,
            "answer",
            content_address=True,
        )
    except ValueError as exc:
        raise _inconsistent(str(exc)) from None
    receipt = receipts[0]
    try:
        verified = receipt_anchors.verify(
            receipt,
            anchors.value,
            anchors.value["policy"],
            transparency_entries=transparency_log,
        )
    except receipt_anchors.ReceiptAnchorsError as exc:
        raise _inconsistent(
            f"the release receipt does not verify under {receipt_key_words(profile)} ({exc})"
        ) from None
    except ImportError:
        raise ValueError(
            "Saving a bare-metal job's trust file verifies its release receipt with "
            "chutes-attest (>= 0.3.0), which is not installed. Nothing was written."
        ) from None
    # The policy's qualification and reproduction requirements apply at save too, not only at
    # Connect (receipt_binding's select_receipt).
    unmet = receipt_anchors.unmet_requirements(receipt["document"], anchors.value["policy"])
    if unmet:
        raise _inconsistent(
            "the release receipt does not meet this client's receipt policy, which requires "
            + " and ".join(unmet)
        )
    document = receipt["document"]
    chute = _chute_artifact(document)
    problems = [
        name
        for name, ok in (
            ("receipt_id", receipt["receipt_id"] in receipt_ids),
            ("release_id", document.get("release_id") == platform["release_id"]),
            ("tee_type", document.get("tee_type") == platform["tee_type"]),
            ("image_sha256", chute is not None and chute.get("sha256") == platform["image_sha256"]),
        )
        if not ok
    ]
    if problems:
        raise _inconsistent(
            "the release receipt differs from the record: " + ", ".join(problems)
        )
    publisher = auth._bounded(auth._profile(profile)["publisher"])
    try:
        catalog = auth.verified_catalog(trust_catalog, profile=profile, public_key=publisher)
        metadata = _catalog_metadata(trust_catalog, publisher)
    except (ValueError, KeyError, TypeError) as exc:
        raise _inconsistent(
            f"the signed catalog does not verify under {catalog_key_words(profile)} ({exc})"
        ) from None
    tee_type = platform["tee_type"]
    entries = _pool_entries(
        catalog,
        _chute_pins(document, platform["image_sha256"], tee_type),
        platform["image_sha256"],
        tee_type,
    )
    if not entries:
        raise _inconsistent(
            "no entry of the signed catalog is a base image of this release whose signed "
            "measurement equals the release receipt's"
        )
    selectors = [canonical_bytes(entry[0]) for entry in entries]
    names = [entry[4] for entry in entries]
    if len(set(selectors)) != len(selectors) or len(set(names)) != len(names):
        raise _inconsistent("the signed catalog names one base image under more than one entry")
    if len(entries) > MAX_BM_ENTRIES:
        raise _inconsistent(f"the signed catalog names more than {MAX_BM_ENTRIES} base images")
    return receipt, anchors, verified["checkpoint"], entries, metadata


def build_owner_vm(*, record, entry, catalog, profile, origin, saved_at) -> dict:
    """The v2 document of mode ``owner-vm-stage0`` for a checked record and its verified catalog
    entry (``owner_vm_release.Stage0Entry``)."""
    gcp = record["backend"] == "gcp"
    source = (
        {"type": "seed", "os": entry.block["seed"]["os"]}
        if record["source"]["type"] == "seed"
        else {"type": "image", "image_id": record["source"]["image_id"], "os": "image"}
    )
    return {
        "schema": SCHEMA,
        "mode": OWNER_VM_MODE,
        "saved": {"at": saved_at, "client": _client_version(), "profile": profile, "origin": origin},
        "review": {
            "review_id": record["review_id"],
            "vm_id": record["vm_id"],
            "reviewed_at": record["reviewed_at"],
        },
        "owner": record["owner"],
        "workload": {
            "kind": "owner_vm",
            "vcpus": entry.selector["vcpus"],
            "memory_mib": entry.selector["memory_mib"],
            "os_volume_gb": record["os_volume_gb"],
            "source": source,
            **({OVM_GPU: dict(record["gpu"])} if "gpu" in record else {}),
        },
        "platform": {
            "provider": record["backend"],
            "tee_type": record["tee_type"],
            "release": entry.release,
            "ownership_binding": entry.block["ownership_binding"],
        },
        "instance_policy": {
            "provider": record["backend"],
            "tee_type": record["tee_type"],
            "project_id": entry.block["gcp"]["project_id"] if gcp else None,
            "zones": list(entry.block["gcp"]["zones"]) if gcp else None,
            "zone": record["zone"] if gcp else None,
        },
        "manifest": {
            "selector": dict(entry.selector),
            "entry": copy.deepcopy(entry.entry),
            "catalog": dict(catalog),
        },
        "anchors": None,
    }


def _fetch_and_write_owner_vm(profile, review_id, owner, vm_id, answer, directory) -> OwnerTrust:
    """An owner-VM review's save: the answer and record shapes, owner and VM id, the catalog under
    the built-in key, the selector's one active entry naming the reviewed release, backend and TEE,
    and the source; any failure is ``trust_record_inconsistent`` with nothing written. Then the
    owner state is created and the trust file published (a failed publish removes the state)."""
    from chutes.entrypoint import owner_vm
    from chutes.entrypoint import owner_vm_release as rel
    from chutes.entrypoint import owner_vm_state as ovs
    from chutes.entrypoint import website_auth as auth

    if set(answer) != {"schema", "review_id", "record", "trust_catalog"}:
        raise _inconsistent(f"the website's answer is not {owner_vm.TRUST_ANSWER_SCHEMA}")
    if answer["review_id"] != review_id:
        raise _inconsistent("the website's answer names another review")
    try:
        record = owner_vm.validate_trust_record(answer["record"])
    except ValueError as exc:
        raise _inconsistent(str(exc)) from None
    if record["review_id"] != review_id:
        raise _inconsistent("the record names another review")
    if record["owner"] != owner:
        raise _inconsistent("the record names another owner than the paired CLI session's")
    if record["vm_id"] != vm_id:
        raise _inconsistent(f"the record's VM id is not uuid5(owner, review id) = {vm_id}")
    publisher = auth._bounded(auth._profile(profile)["publisher"])
    try:
        catalog = auth.verified_catalog(answer["trust_catalog"], profile=profile, public_key=publisher)
        metadata = _catalog_metadata(answer["trust_catalog"], publisher)
        entry = rel.select_entry(catalog, record["selector"])
    except rel.ReleaseRefusal as exc:
        raise _inconsistent(f"the signed catalog has no valid entry for this VM ({exc.text})") from None
    except (ValueError, KeyError, TypeError) as exc:
        raise _inconsistent(
            f"the signed catalog does not verify under {catalog_key_words(profile)} ({exc})"
        ) from None
    problems = [
        name
        for name, ok in (
            ("release", entry.release == record["release"]),
            ("backend", entry.block["backend"] == record["backend"]),
            ("tee_type", entry.selector["tee_type"] == record["tee_type"]),
            (
                "zone",
                record["backend"] != "gcp" or record["zone"] in entry.block["gcp"]["zones"],
            ),
        )
        if not ok
    ]
    if problems:
        raise _inconsistent("the signed stage-0 entry differs from the record: " + ", ".join(problems))
    gpu_problem = rel.signed_gpus_problem(entry, record.get("gpu"))
    if gpu_problem is not None:
        raise _inconsistent(gpu_problem)
    if ovs.exists(vm_id):
        raise TrustFileRefusal(
            "trust_file_invalid",
            f"Owner VM state for {vm_id} exists without its trust file. It is not overwritten. "
            f"{DO_NOT_DEPLOY}",
        )
    try:
        source = owner_vm.state_source(record, entry)
    except (ValueError, OSError) as exc:
        raise _inconsistent(f"the reviewed image cannot be used from this computer ({exc})") from None
    value = build_owner_vm(
        record=record,
        entry=entry,
        catalog=metadata,
        profile=profile,
        origin=auth._profile(profile)["origin"],
        saved_at=time.time(),
    )
    if source["type"] == "image":
        value["workload"]["source"]["os"] = source["os"]
    data = canonical_bytes(value)
    try:
        validate(_parse(data))
    except TrustFileRefusal as exc:
        raise _inconsistent(exc.text) from None
    state = owner_vm.new_state(
        vm_id=vm_id,
        owner=owner,
        profile=profile,
        origin=auth._profile(profile)["origin"],
        backend=record["backend"],
        tee_type=record["tee_type"],
        trust_file_sha256=hashlib.sha256(data).hexdigest(),
        entry=entry,
        os_volume_gb=record["os_volume_gb"],
        ssh_public_key=" ".join(record["ssh_public_key"].split()[:2]),
        source=source,
        zone=record["zone"],
        access=record.get("access"),
    )
    ovs.create(state)
    try:
        return _publish(directory, vm_id, value)
    except BaseException:
        ovs.delete(vm_id)
        raise


BM_SAVE_CLAIM = (
    "These values come from Chutes at this review. Your client refuses a later change to the "
    "release, its receipt, the base images, the confidential-computing type, job, image digest, "
    "code hash or account; later catalog publications do not replace them. The release receipt "
    "was checked against this site's receipt, provenance and L0 keys built into your client. "
    "Connect with: chutes connect --job {job_id}{profile_flag} --trust-file {path}"
)


def _print_saved_bare_metal(trust: OwnerTrust, profile: str) -> None:
    value = trust.value
    review, platform, workload = value["review"], value["platform"], value["workload"]
    catalog, anchors = value["manifest"]["catalog"], value["anchors"]
    _echo_inert(f"Saved trust file: {trust.path}")
    _echo_inert(f"sha256: {trust.sha256}")
    # Only a TDX file names its TEE on this line.
    where = "Bare metal"
    if platform["tee_type"] != "sev-snp":
        where += " " + TEE_LABELS[platform["tee_type"]]
    _echo_inert(
        f"Review {review['review_id']} · job {review['job_id']} · {where} (this site's pool) · "
        f"release {platform['release_id']} · receipt {anchors['receipt_ids'][0][:16]}…"
    )
    _echo_inert(
        f"Base images: {', '.join(platform['measurement_names'])} (signed by this site's catalog "
        f"key {catalog['publisher_key_sha256']})"
    )
    _echo_inert(
        f"Workload: image digest {workload['container_manifest_digest']} · code sha256 "
        f"{workload['code_sha256']} · definition "
        f"{workload['chute_id'] or 'created after review'}"
    )
    if container_root(trust):
        _echo_inert(ROOT_ACCESS)
    for line in _image_line(trust):
        _echo_inert(line)
    _echo_inert(
        BM_SAVE_CLAIM.format(job_id=review["job_id"], profile_flag=_flag(profile), path=trust.path)
    )


OWNER_VM_KEYS_CLAIM = (
    "Your client created this VM's keys; they never leave this computer except to the attested boot stage."
)
OWNER_VM_SAVE_CLAIM = (
    OWNER_VM_KEYS_CLAIM + " Launch the VM on the website, then make the offline key backup before the first "
    "unlock: vms vm key-backup {vm_id} --out <file>. Unlock and connect with: vms vm connect "
    "{vm_id}"
)


def _owner_vm_gpus(value) -> str:
    """The ordered GPUs, for the shape's line; empty for a VM without."""
    from chutes.entrypoint.owner_vm_release import ordered_gpus_text

    gpu = value["workload"].get(OVM_GPU)
    return f", {ordered_gpus_text(gpu)}" if gpu else ""


def _print_saved_owner_vm(trust: OwnerTrust, ordered_here: bool = False) -> None:
    from chutes.entrypoint import owner_vm_state as ovs

    value = trust.value
    platform, workload = value["platform"], value["workload"]
    _echo_inert(f"Saved trust file: {trust.path}")
    _echo_inert(f"sha256: {trust.sha256}")
    _echo_inert(
        f"Owner VM {trust.job_id} · {platform['provider']} {TEE_LABELS[platform['tee_type']]} · "
        f"stage-0 release {platform['release']} · {workload['vcpus']} vCPU, "
        f"{workload['memory_mib']} MiB{_owner_vm_gpus(value)}, {workload['os_volume_gb']} GiB OS volume"
    )
    _echo_inert(f"Owner state: {ovs.state_path(trust.job_id)} (mode 0600)")
    _echo_inert(OWNER_VM_KEYS_CLAIM if ordered_here else OWNER_VM_SAVE_CLAIM.format(vm_id=trust.job_id))


def firmware_floor_line(trust: OwnerTrust) -> Optional[str]:
    """The saved manifest's firmware floor as one line (``container_firmware``), or None."""
    from chutes.entrypoint import container_firmware

    try:
        floor = container_firmware.parse_floor(json.loads(trust.manifest_bytes))
    except (ValueError, container_firmware.ContainerFirmwareRefusal):
        return None
    if floor is None:
        return None
    return (
        "Firmware: any Google-endorsed build at or above changelist "
        f"{max(container_firmware.CL_SPEC_CODE_FLOOR, floor.min_cl_spec)} and SVN "
        f"{max(2, floor.min_svn)} (qualified on {floor.reference_uefi_sha384[:16]}…); the site's "
        "current catalog can only raise this floor"
    )


def _print_saved(trust: OwnerTrust, profile: str, ordered_here: bool = False) -> None:
    if trust.owner_vm:
        _print_saved_owner_vm(trust, ordered_here)
        return
    if trust.bare_metal:
        _print_saved_bare_metal(trust, profile)
        return
    value = trust.value
    review, offer_id = value["review"], value["review"]["offer_id"]
    platform, workload = value["platform"], value["workload"]
    catalog = value["manifest"]["catalog"]
    _echo_inert(f"Saved trust file: {trust.path}")
    _echo_inert(f"sha256: {trust.sha256}")
    _echo_inert(
        f"Review {review['review_id']} · job {review['job_id']} · GCP "
        f"{TEE_LABELS[platform['tee_type']]} · offer {offer_id} · zone "
        f"{value['instance_policy']['zone']}"
    )
    _echo_inert(
        f"Base image: {platform['measurement_name']} (manifest sha256 "
        f"{hashlib.sha256(trust.manifest_bytes).hexdigest()}, signed by this site's catalog key "
        f"{catalog['publisher_key_sha256']})"
    )
    _echo_inert(
        f"Workload: image digest {workload['container_manifest_digest']} · code sha256 "
        f"{workload['code_sha256']} · definition "
        f"{workload['chute_id'] or 'created after review'}"
    )
    if container_root(trust):
        _echo_inert(ROOT_ACCESS)
    for line in _image_line(trust):
        _echo_inert(line)
    floor_line = firmware_floor_line(trust)
    if floor_line is not None:
        _echo_inert(floor_line)
    _echo_inert(SAVE_CLAIM.format(job_id=review["job_id"], profile_flag=_flag(profile), path=trust.path))


def _print_already(trust: OwnerTrust, *, closed: bool) -> None:
    _echo_inert(f"Trust file already saved: {trust.path}")
    _echo_inert(f"sha256: {trust.sha256}")
    if closed:
        _echo_inert(CLOSED_REVIEW.format(job_id=trust.job_id))


def ensure_saved(profile: str, review: str, *, approve: bool = False, ordered_here: bool = False):
    """``chutes trust save``. Exits 0 on a confirmed (or, for an existing file, a closed
    review's) save; every refusal raises. Returns ``(trust, existed)``. ``approve``: a reviewed
    Chutes-managed volume's approval is signed without asking (``--yes``). ``ordered_here``: the
    command goes on to launch the VM itself (``vms vm create``), so no next step is named."""
    from chutes.entrypoint import website_auth as auth

    auth._profile(profile)
    review_id = canonical_uuid(review)
    if review_id is None:
        from chutes.cli_contract import InputError

        raise InputError("--review must be the review id the website shows (a UUID).")
    credential = auth._load(profile)
    owner = credential.get("owner_id")
    if canonical_uuid(owner) is None:
        raise ValueError(
            f"The paired CLI session names no Chutes user id. Run vms auth login{_flag(profile)}."
        )
    job_id = job_id_for(owner, review_id)
    directory = ensure_trust_dir()
    path = directory / f"{job_id}.json"
    token = credential["access_token"]
    existed = os.path.lexists(path)
    if existed:
        # Ensure: an existing file is only re-confirmed, never rewritten or re-read.
        try:
            trust = load(path)
        except TrustFileRefusal:
            trust = None
        if (
            trust is None
            or trust.review_id != review_id
            or trust.owner != owner
            or trust.job_id != job_id
        ):
            raise TrustFileRefusal("trust_file_invalid", EXISTING_INVALID.format(path=path))
        problem = profile_problem(trust, profile, auth._profile(profile)["origin"])
        if problem is not None:
            # Never confirmed to another website than the one it was saved from.
            raise TrustFileRefusal(
                "trust_file_other_profile", EXISTING_OTHER_PROFILE.format(path=path, problem=problem)
            )
    extras: dict = {}
    if not existed:
        trust = _fetch_and_write(profile, review_id, owner, job_id, token, directory, extras)
    body = {"review_id": review_id, "trust_file_sha256": trust.sha256}
    if trust.owner_vm:
        body["claim_key_set_sha256"] = _owner_vm_key_set(trust, path)
    try:
        confirmed = auth._request(profile, "trust-saved", body, token)
    except auth.TrustBrokerRefusal as exc:
        if existed and exc.code == "review_closed":
            _print_already(trust, closed=True)
            return trust, existed
        raise ValueError(NOT_RECORDED) from None
    except Exception:  # noqa: BLE001 - any other failure: the file is saved, not recorded
        raise ValueError(NOT_RECORDED) from None
    if trust.owner_vm:
        from chutes.entrypoint.owner_vm import TRUST_SAVED_SCHEMA as OWNER_VM_SAVED

        saved_schemas = (OWNER_VM_SAVED,)
    else:
        saved_schemas = POOL_SAVED_SCHEMAS if trust.bare_metal else (TRUST_SAVED_SCHEMA,)
    if (
        not isinstance(confirmed, dict)
        or confirmed.get("schema") not in saved_schemas
        or confirmed.get("review_id") != review_id
    ):
        raise ValueError(NOT_RECORDED)
    if existed:
        _print_already(trust, closed=False)
    else:
        _print_saved(trust, profile, ordered_here)
    if extras.get("volume") is not None and trust.mode == MODE:
        offer_volume_approval(
            profile,
            extras["volume"],
            trust.value["workload"]["container_manifest_digest"],
            review_id=review_id,
            approve=approve,
        )
    return trust, existed


def _interactive() -> bool:
    import sys

    return sys.stdin.isatty()


def _client_ssh_key(profile: str):
    """``(line, name)`` of this client's own SSH key for ``profile`` (``chutes ssh`` and ``chutes
    connect`` push it; made now when this computer has none yet), or None when it cannot be read."""
    from chutes.entrypoint import volume_approval as va
    from chutes.entrypoint import website_auth as auth

    try:
        public, _path = auth.profile_ssh_identity(profile)
        return va.canonical_ssh_key(public)[0], f"{profile} profile key"
    except (ValueError, OSError):
        return None


def offer_volume_approval(
    profile: str, volume: dict, digest: str, *, review_id=None, interactive=None, approve=False
) -> None:
    """The deploy flow's approval prompt for a reviewed Chutes-managed volume whose current approval
    does not name the reviewed image's exact digest or this client's SSH key: with ``approve``
    (``--yes``) or a yes on a terminal it signs the next approval, otherwise the command is
    printed. Never fails the save."""
    from chutes.entrypoint import volume_approval as va
    from chutes.entrypoint import volume_broker as broker

    if volume["custody"] != broker.VAULT_CUSTODY:
        return
    command = f"chutes volume approve {volume['name']} --image {digest}"
    try:
        current = broker.get(profile, volume["volume_id"])
        if current["custody"] != broker.VAULT_CUSTODY:
            return
        problem = va.vault_problem(profile, current)
        if problem is not None:
            _echo_inert(f"Volume {current['name']}: " + va.VAULT_NOT_VERIFIED.format(reason=problem))
            return
        record = va.load_record(profile)
        approval = va.current_approval(current, current["approval_key"], record["owner_id"])
        image_held = approval is not None and digest in approval["images"]
        key = _client_ssh_key(profile)
        key_needed = key is not None and not (approval is not None and key[0] in approval["ssh_keys"])
        if image_held and not key_needed:
            return
        if key_needed:
            # By fingerprint: --ssh-key finds the key on this computer, and no key material is printed.
            command += f" --ssh-key {va.fingerprint(key[0])}"
        if not image_held:
            _echo_inert(
                f"Volume {current['name']} opens only for images you approve. This image is not "
                f"approved: run {command} before or after you deploy; the container waits up to 30 "
                "minutes."
            )
        if key_needed:
            _echo_inert(
                f"Only SSH keys you approve open a shell in containers using volume "
                f"{current['name']}, and this client's key is not approved: approve it with the "
                f"image before you deploy ({command}). A running "
                "container keeps the approvals it started with."
            )
        if not approve and not (_interactive() if interactive is None else interactive):
            return

        def confirm(lines):
            for line in lines:
                _echo_inert(line)
            return approve or typer.confirm("Approve?", default=False)

        va.approve(
            profile,
            current["id"],
            resolved_images=[
                (digest, va.FROM_REVIEW.format(review_id=review_id) if review_id else "reviewed")
            ],
            resolved_ssh=[key] if key_needed else [],
            confirm=confirm,
            echo=_echo_inert,
        )
    except Exception as exc:  # noqa: BLE001 - the trust file is saved and recorded: never fail it
        _echo_inert(f"Not approved: {str(exc) or type(exc).__name__} Run: {command}")


def review_digest(profile: str, review) -> tuple:
    """``(review_id, digest, volume)`` of a Google Cloud job's review (``chutes volume approve
    --review``): its trust record read through the CLI trust route as ``chutes trust save`` reads
    it, checked by the same validators (the answer's and the record's shapes, review, paired owner
    and ``uuid5(owner, review)`` job id), and its ``workload.container_manifest_digest``, the exact
    digest the review shows. ``volume`` is the reviewed volume the website names
    (``_answer_volume``), or None when it names none; one this client cannot read is refused."""
    from chutes.entrypoint import website_auth as auth

    auth._profile(profile)
    review_id = canonical_uuid(review)
    if review_id is None:
        from chutes.cli_contract import InputError

        raise InputError("--review must be the review id the website shows (a UUID).")
    credential = auth._load(profile)
    owner = credential.get("owner_id")
    if canonical_uuid(owner) is None:
        raise ValueError(
            f"The paired CLI session names no Chutes user id. Run vms auth login{_flag(profile)}."
        )

    def refused(reason: str) -> TrustFileRefusal:
        return TrustFileRefusal(
            "trust_record_inconsistent",
            f"The website's trust record for review {review_id} is not consistent: {reason}. "
            "Nothing was approved.",
        )

    answer = auth._request(
        profile, "trust", {"review_id": review_id}, credential["access_token"]
    )
    volume = None
    if isinstance(answer, dict) and answer.get(TRUST_ANSWER_VOLUME) is not None:
        volume = _answer_volume(answer)
        if volume is None:
            raise refused("the website names a reviewed volume this client cannot read")
    if isinstance(answer, dict):
        answer = {key: value for key, value in answer.items() if key != TRUST_ANSWER_VOLUME}
    if (
        not isinstance(answer, dict)
        or set(answer) != TRUST_ANSWER_KEYS
        or answer["schema"] != TRUST_ANSWER_SCHEMA
    ):
        raise refused(
            f"the website's answer is not {TRUST_ANSWER_SCHEMA}: only a Google Cloud job's review "
            "attaches a volume"
        )
    if answer["review_id"] != review_id:
        raise refused("the website's answer names another review")
    try:
        record = validate_record(answer["record"])
    except ValueError as exc:
        raise refused(str(exc)) from None
    if record["review_id"] != review_id:
        raise refused("the record names another review")
    if record["owner"] != owner:
        raise refused("the record names another owner than the paired CLI session's")
    if record["job_id"] != job_id_for(owner, review_id):
        raise refused(
            f"the record's job id is not uuid5(owner, review id) = {job_id_for(owner, review_id)}"
        )
    return review_id, record["workload"]["container_manifest_digest"], volume


def _owner_vm_key_set(trust: OwnerTrust, path) -> str:
    """H(set) of the owner state created with this file (it must name this file's sha256)."""
    from chutes.entrypoint import owner_vm_state as ovs

    try:
        state = ovs.load(trust.job_id)
    except ovs.StateError:
        state = None
    if state is None or state["trust_file_sha256"] != trust.sha256:
        raise TrustFileRefusal(
            "trust_file_invalid",
            f"The owner VM state for {trust.job_id} is missing or names another trust file than "
            f"{path}. {DO_NOT_DEPLOY}",
        )
    # Unlock over SSH: H(document), the hash the website binds the VM to; else H(set).
    return ovs.key_set_sha256(state)


def _when(value) -> str:
    from datetime import datetime, timezone

    return datetime.fromtimestamp(value, timezone.utc).isoformat().replace("+00:00", "Z")


def _waivers(policy) -> str:
    named = [
        text
        for flag, text in (
            ("require_transparency", "no transparency log"),
            ("require_hardware_qualified", "measurements predicted, not hardware-captured"),
            ("require_reproduced", "image not independently reproduced"),
        )
        if policy[flag] is False
    ]
    return "; ".join(named) if named else "none"


def _show_lines_bare_metal(trust: OwnerTrust) -> list:
    value = trust.value
    review, platform, workload = value["review"], value["platform"], value["workload"]
    manifest, saved, anchors = value["manifest"], value["saved"], value["anchors"]
    catalog, policy = manifest["catalog"], anchors["policy"]
    checkpoint = anchors["transparency_checkpoint"]
    definition = (
        f"definition {workload['chute_id']} version {workload['chute_version']}"
        if workload["chute_id"] is not None
        else "definition created after review"
    )
    lines = [
        f"Trust file: {trust.path}",
        f"sha256: {trust.sha256}",
        f"Schema: {value['schema']} (mode {value['mode']})",
        f"Review {review['review_id']} · job {review['job_id']} · owner {value['owner']}",
        "Compared at Connect:",
        f"  Platform: bare metal {TEE_LABELS[platform['tee_type']]} (this site's pool, host not "
        "pinned) · "
        f"{platform['deployment_model']} · release {platform['release_id']} · "
        f"image sha256 {platform['image_sha256']} · measurements "
        f"{', '.join(platform['measurement_names'])}",
        f"  Release receipt: {anchors['receipt_ids'][0]}, under this site's receipt key "
        f"{anchors['receipt_public_keys'][0]['key_id']}, provenance key "
        f"{anchors['provenance_public_key']['spki_sha256']} and L0 publisher registry in this file",
        *(
            [
                f"  Transparency: receipt log index {checkpoint['log_index']}, entry "
                f"{checkpoint['entry_sha256']} (its chain from index 1, as the website served it, "
                "checked at save)"
            ]
            if checkpoint is not None
            else []
        ),
        f"  Policy: waivers: {_waivers(policy)}; "
        "development build "
        f"{'accepted' if policy['allow_dev_identity'] else 'refused'}",
        f"  Workload: image digest {workload['container_manifest_digest']} · code sha256 "
        f"{workload['code_sha256']} · {definition}",
        *([f"  {ROOT_ACCESS}"] if container_root(trust) else []),
        *(f"  {line}" for line in _image_line(trust)),
    ]
    for selector, raw, _, _ in trust.manifest_entries():
        lines.append(
            f"  Base image: {selector['image']} {selector['image_version']} (manifest sha256 "
            f"{hashlib.sha256(raw).hexdigest()})"
        )
    return lines + [
        "Recorded, not compared at Connect:",
        f"  Saved {_when(saved['at'])} by client {saved['client']} ({saved['profile']}, "
        f"{saved['origin']})",
        f"  Reviewed {_when(review['reviewed_at'])}; artifact digest {review['artifact_digest']}; "
        f"image id {workload['image_id']}",
        f"  Catalog payload sha256 {catalog['payload_sha256']}, issued {_when(catalog['issued_at'])}, "
        f"expires {_when(catalog['expires_at'])}, publisher key sha256 "
        f"{catalog['publisher_key_sha256']}",
        f"  Anchors copied from the client's file sha256 {anchors['source']['anchors_sha256']}",
    ]


def _show_lines_owner_vm(trust: OwnerTrust) -> list:
    value = trust.value
    review, platform, workload = value["review"], value["platform"], value["workload"]
    policy, manifest, saved = value["instance_policy"], value["manifest"], value["saved"]
    catalog, selector = manifest["catalog"], manifest["selector"]
    where = (
        f"GCP project {policy['project_id']} zone {policy['zone']} (signed zones "
        f"{', '.join(policy['zones'])})"
        if platform["provider"] == "gcp"
        else "bare metal (host chosen at launch)"
    )
    return [
        f"Trust file: {trust.path}",
        f"sha256: {trust.sha256}",
        f"Schema: {value['schema']} (mode {value['mode']})",
        f"Review {review['review_id']} · VM {review['vm_id']} · owner {value['owner']}",
        "Approved at review:",
        f"  Platform: {where} · {TEE_LABELS[platform['tee_type']]} · stage-0 release "
        f"{platform['release']} · binding {platform['ownership_binding']}",
        f"  Shape: {workload['vcpus']} vCPU, {workload['memory_mib']} MiB{_owner_vm_gpus(value)} · OS volume "
        f"{workload['os_volume_gb']} GiB · source {workload['source']['type']} "
        f"({workload['source']['os']})",
        f"  Stage-0 artifact: {selector['artifact_id']} (manifest sha256 "
        f"{hashlib.sha256(base64.b64decode(manifest['entry']['manifest'])).hexdigest()})",
        "Recorded:",
        f"  Saved {_when(saved['at'])} by client {saved['client']} ({saved['profile']}, "
        f"{saved['origin']}); reviewed {_when(review['reviewed_at'])}",
        f"  Catalog payload sha256 {catalog['payload_sha256']}, issued {_when(catalog['issued_at'])}, "
        f"expires {_when(catalog['expires_at'])}, publisher key sha256 "
        f"{catalog['publisher_key_sha256']}",
    ]


def show_lines(trust: OwnerTrust) -> list:
    if trust.owner_vm:
        return _show_lines_owner_vm(trust)
    if trust.bare_metal:
        return _show_lines_bare_metal(trust)
    value = trust.value
    review, platform, workload = value["review"], value["platform"], value["workload"]
    policy, manifest, saved = value["instance_policy"], value["manifest"], value["saved"]
    catalog, selector = manifest["catalog"], manifest["selector"]
    definition = (
        f"definition {workload['chute_id']} version {workload['chute_version']}"
        if workload["chute_id"] is not None
        else "definition created after review"
    )
    return [
        f"Trust file: {trust.path}",
        f"sha256: {trust.sha256}",
        f"Schema: {value['schema']} (mode {value['mode']})",
        f"Review {review['review_id']} · job {review['job_id']} · owner {value['owner']}",
        "Compared at Connect:",
        f"  Platform: GCP {TEE_LABELS[platform['tee_type']]} · {platform['deployment_model']} · "
        f"release {platform['release_id']} · image sha256 {platform['image_sha256']} · "
        f"measurement {platform['measurement_name']}",
        f"  Instance policy: {policy['provider']} {policy['tee_type']} · zone {policy['zone']} · "
        f"assurance {policy['provider_identity_assurance']}",
        f"  Workload: image digest {workload['container_manifest_digest']} · code sha256 "
        f"{workload['code_sha256']} · {definition}",
        *([f"  {ROOT_ACCESS}"] if container_root(trust) else []),
        *(f"  {line}" for line in _image_line(trust)),
        f"  Base image: {selector['image']} {selector['image_version']} (manifest sha256 "
        f"{hashlib.sha256(trust.manifest_bytes).hexdigest()})",
        *([f"  {firmware_floor_line(trust)}"] if firmware_floor_line(trust) else []),
        "Recorded, not compared at Connect:",
        f"  Saved {_when(saved['at'])} by client {saved['client']} ({saved['profile']}, "
        f"{saved['origin']})",
        f"  Reviewed {_when(review['reviewed_at'])}; artifact digest {review['artifact_digest']}",
        f"  Offer {review['offer_id']}, policy sha256 {review['policy_sha256']}; image id "
        f"{workload['image_id']}",
        f"  Catalog payload sha256 {catalog['payload_sha256']}, issued {_when(catalog['issued_at'])}, "
        f"expires {_when(catalog['expires_at'])}, publisher key sha256 "
        f"{catalog['publisher_key_sha256']}",
    ]


@trust_app.command("save")
def save(
    profile: Optional[str] = typer.Option(
        None,
        help="The website: vms. Default: the site this client was installed for.",
    ),
    review: str = typer.Option(..., help="The review id the website shows for this deployment."),
    yes: bool = typer.Option(
        False,
        "--yes",
        help="A reviewed volume with a Chutes-managed key that does not yet open for this image: "
        "approve it without asking (without --yes and without a terminal, the command to run is "
        "printed instead).",
    ),
):
    """Save this review's trust file before you deploy (a Google Cloud or bare-metal job, or an
    owner VM): the signed base-image references, the launch record and, for bare metal, the release
    receipt checked against the keys built into this client for the profile's website; written
    once. It never asks before saving: it accepts what the review shows, and its result names the
    policy and base image it pinned."""
    import requests

    from chutes import cli_contract
    from chutes.entrypoint import website_auth as auth

    try:
        trust, existed = ensure_saved(
            auth.required_profile(profile), review, approve=cli_contract.assume_yes(yes)
        )
    except (ValueError, OSError, requests.RequestException) as exc:
        cli_contract.fail(exc)
    cli_contract.result(**saved_result(trust, existed))


def saved_result(trust: "OwnerTrust", existed: bool) -> dict:
    """``chutes trust save --json`` and ``trust show --json``: the file, the review and what it
    pins (the reviewed policy and base image, for an unattended caller to check or pin)."""
    value = trust.value
    review, manifest = value["review"], value.get("manifest") or {}
    selector = manifest.get("selector") if isinstance(manifest, dict) else None
    kind = "owner_vm" if trust.owner_vm else "bare_metal" if trust.bare_metal else "gcp"
    fields = {
        "kind": "trust_file",
        "id": trust.job_id,
        "path": str(trust.path),
        "sha256": trust.sha256,
        "trust_schema": value.get("schema"),
        "mode": trust.mode,
        "platform": kind,
        "review_id": review.get("review_id"),
        "owner": value.get("owner"),
        "already_saved": bool(existed),
        "offer_id": review.get("offer_id"),
        "policy_sha256": review.get("policy_sha256"),
        "base_image": selector,
    }
    workload = value.get("workload") if isinstance(value.get("workload"), dict) else {}
    for name in ("container_manifest_digest", "code_sha256", OVM_GPU):
        if name in workload:
            fields[name] = workload[name]
    return fields


@trust_app.command("show")
def show(file: Path = typer.Argument(..., help="A trust file chutes trust save wrote.")):
    """Print a trust file's pins, job id, sha256 and recorded provenance (exit 2 if invalid)."""
    from chutes import cli_contract

    try:
        trust = load(file)
    except (ValueError, OSError) as exc:
        cli_contract.fail(exc, exit_code=cli_contract.EXIT_USAGE)
    for line in show_lines(trust):
        _echo_inert(line)
    cli_contract.result(**saved_result(trust, True))
