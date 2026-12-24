"""Check a job's agent-signed runtime statement against the owner's trust file before Connect.

After the machine and its manifest verify, and before anything says "Verified" or a key leaves this
computer, the client fetches a fresh statement bound to its own nonce and signed by the agent key it
just attested, and requires every row of :func:`evaluate` (Google Cloud SEV-SNP or TDX) or
:func:`evaluate_bare_metal` (the bare-metal pool, with the job's release receipt). The expectations
are the trust file's pins only; the website's launch record is compared with them, never used in
their place. On GCP TDX, Google must vouch for the instance (row ``provider_root``).
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import copy
import json
import math
import re
import secrets
import time
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Optional

import typer

CONTEXT_SCHEMA = "chutes.g4-statement-context.v3"
# v3 plus ``firmware`` (container_firmware.substitution_record) when the verified manifest has a
# firmware floor; ``evaluate`` re-derives the substituted manifest from it.
CONTEXT_SCHEMA_V4 = "chutes.g4-statement-context.v4"
EXPECTATIONS_SCHEMA = "chutes.gcp-deploy-statement-expectations.v1"
PINS_SCHEMA = "chutes.owner-trust-pins.v1"
# A saved (evidence, context, now, rows) quadruple of the Google Cloud check.
CAPTURE_SCHEMA = "gcpx.c4-capture.v1"

# The one runtime development flag a context may allow, only on the development network. No
# built-in profile is on that network, so no built-in profile accepts it.
DEV_STATEMENT_FLAGS = ("CHUTES_SEND_CLIENT_CERT_HEADER",)
DEV_STATEMENT_FLAGS_PROFILE = "development"

ROWS_SNP = (
    "statement",
    "gcp_identity",
    "hardware",
    "instance_policy",
    "intent",
    "agent_key",
    "platform",
    "expected_placement",
    "placement",
    "token_placement",
    "workload",
    "website_record",
    "posture",
    "relay",
)
ROWS_TDX = (
    "statement",
    "model_a_identity",
    "hardware",
    "provider_root",
    "instance_policy",
    "intent",
    "agent_key",
    "platform",
    "expected_placement",
    "placement",
    "token_placement",
    "workload",
    "website_record",
    "posture",
    "relay",
)
# A row's status.
STATUSES = ("pass", "fail", "not_run")

CONTEXT_KEYS = frozenset(
    {
        "schema",
        "job_id",
        "owner",
        "cert_spki_sha256",
        "placement_identity",
        "server_id",
        "instance_id",
        "serving_spki_sha256",
        "token_placement_claims",
        "expected_gcp_identity",
        "expected_placement",
        "manifest_bytes",
        "nonce",
        "allowed_dev_flags",
        "model_a_identity",
        "owner_trust",
        "website_record",
    }
)
CONTEXT_KEYS_V4 = CONTEXT_KEYS | {"firmware"}
TOKEN_CLAIM_NAMES = ("server_id", "config_id", "enrollment_generation", "placement_generation")
EXPECTATION_KEYS = frozenset(
    {
        "schema",
        "job_id",
        "owner",
        "chute_id",
        "chute_version",
        "container_manifest_digest",
        "code_sha256",
        "platform",
        "recorded_at",
    }
)
EXPECTATION_PLATFORM_KEYS = frozenset(
    {"provider", "tee_type", "deployment_model", "release_id", "image_sha256", "measurement_name"}
)
# The trust file's pins (chutes.owner-trust-pins.v1; owner_trust.pins) and the website's record.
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
INSTANCE_POLICY_KEYS = frozenset({"provider", "tee_type", "zone", "provider_identity_assurance"})
WEBSITE_RECORD_KEYS = frozenset({"review_id", "statement_expectations"})
# Root inside the job's container through a user namespace: an optional workload key of the
# statement, the pins and the website records, present only as ``true``; the ``workload`` and
# ``website_record`` rows require all three to agree.
CONTAINER_ROOT = "container_root"
# The statement's workload.image_encryption (chutes-attest 0.7.0) is {scheme, config_digest,
# recipient_spki_sha256, key_state}; pins carry the first three. key_state must be applied
# (Connect) or awaiting (chutes image unlock).
IMAGE_ENCRYPTION = "image_encryption"
IMAGE_ENCRYPTION_KEYS = frozenset({"scheme", "config_digest", "recipient_spki_sha256"})
IMAGE_SCHEME = "ocicrypt-jwe/v1"
# The optional context key of the image-key check (absent: Connect's check).
PURPOSE = "purpose"
PURPOSE_IMAGE_KEY = "image-key"
# Checking an encrypted image's runtime statement needs chutes-attest 0.7.1 or later.
# chutes-runtime-events/v1 (attested container identity): an image whose signed manifest names
# ``runtime_events`` records its agent-ready, guest-ops, placement, key-release and teardown events
# in the runtime register (TDX RTMR3, Google Cloud SEV-SNP the vTPM's PCR15; bare-metal SEV-SNP keeps
# the log under the signed statement only). chutes-attest 0.9.0 replays the log in its hardware
# rows (``runtime_events``, ``runtime_events_placement``); an older one cannot.
RUNTIME_EVENTS_PROTOCOL = "chutes-runtime-events/v1"
RUNTIME_EVENTS_ATTEST_MIN_VERSION = (0, 9, 0)
RUNTIME_EVENTS_SUBCHECKS = ("runtime_events", "runtime_events_placement")
# The client floor: True once every image line the site offers records runtime events; from then
# on an image without them is refused (no downgrade). False until that line is out.
REQUIRE_RUNTIME_EVENTS = False
RUNTIME_EVENTS_ATTEST_LINE = (
    "This job's image records runtime events (chutes-runtime-events/v1), and the installed "
    "chutes-attest cannot check them (chutes-attest 0.9.0 or later). Install the current "
    "program client; refusing to connect."
)
RUNTIME_EVENTS_REQUIRED_LINE = (
    "This job's image records no runtime events, and this client requires them; refusing to "
    "connect."
)
RUNTIME_EVENTS_LINE = (
    "Runtime events: the machine's runtime register replays to its log ({count} events this "
    "boot); no operator login was granted in the guest this boot; this placement was recorded "
    "before any key{earlier}."
)
RUNTIME_EVENTS_REPORT_DATA_LINE = (
    "Runtime events: {count} events this boot, signed by the attested agent and bound into this "
    "report (bare-metal SEV-SNP has no runtime register); no operator login is recorded."
)
IMAGE_ATTEST_MIN_VERSION = (0, 7, 1)
IMAGE_ATTEST_LINE = (
    "This job runs an encrypted image, and the installed chutes-attest cannot check an encrypted "
    "image's runtime statement (workload.image_encryption; chutes-attest 0.7.1 or later). Install "
    "the current program client; refusing to connect."
)
IMAGE_APPLIED_LINE = (
    "Encrypted image: the machine applied your image key and runs the image whose config digest "
    "is {config_digest}."
)
IMAGE_AWAITING_LINE = (
    "Encrypted image: the machine waits for your image key (config digest {config_digest}, key "
    "sha256 {recipient_spki_sha256})."
)
ROOT_LINE = "Root inside the container (user namespace)."
ROOT_ATTEST_LINE = (
    "This job runs as root inside its container, and the installed chutes-attest cannot read a "
    "container-root runtime statement (workload.container_root). Install the current "
    "program client; refusing to connect."
)
# The instance policy's assurance per TEE, as the accepted offer states it: google-ak on SEV-SNP,
# unassured on TDX (the client then checks Google's provenance itself, row provider_root).
INSTANCE_ASSURANCE = {"sev-snp": "google-ak", "tdx": "unassured"}
REQUIRED_ROOTS = {"amd": "verified", "google": "verified"}
# The grammar of the validator's signed identity statement in the context: confidential.py's
# owner-token shape (a compact JWS of at most 8192 bytes, full match).
_MODEL_A_TOKEN = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
MAX_MODEL_A_TOKEN_BYTES = 8192
# chutes-attest 0.3.0's td_identity marker of a manifest naming gcp_tdx.identity_key_ids.
MR_OWNER_BINDING = "model-a-identity"
# The sub-checks chutes-attest's hardware_checks returns for every TDX quote (from 0.3.0); the TDX
# hardware row fails when any is missing.
TDX_REQUIRED_HARDWARE_CHECKS = (
    "hardware_signature",
    "quote_consistency",
    "report_data_consistency",
    "measurements",
    "td_identity",
    "statement_binding",
)
# The hardware rows' fixed inputs: no option of the command reaches evaluate(), so a saved
# (evidence, context, now) replays exactly. SEV-SNP reads no advisory switch.
HARDWARE_TIMEOUT_SECONDS = 30
MAX_MANIFEST_BYTES = 1024 * 1024

PASS_LINE = (
    "Runtime statement verified: signed by the attested agent key; owner, job, placement, image "
    "digest and code hash match your trust file saved at review."
)
TRUST_LINE = (
    "Trust file: review {review_id}, job {job_id}, sha256 {sha256}; the website's launch record "
    "matches it."
)
ALLOWANCE_LINE = (
    "Development allowance: the statement reports CHUTES_SEND_CLIENT_CERT_HEADER (accepted only "
    "on a network whose validator reads the agent certificate from a header)."
)
PROVIDER_LINE_TDX = (
    "Provider root: Google. This Intel TDX machine's MR_OWNER is the one Google's host sets for "
    "the instance the validator names, and Google's host registry lists its host as a Google host "
    "in that zone's region."
)
FAILED_LINE = "Runtime statement check failed; refusing to connect."
# A just-running Google Cloud job's machine can refuse while it starts (409
# EVIDENCE_PLACEMENT_RETIRED, a 502 without a code, 409 EVIDENCE_PLACEMENT_STARTING); only these
# are asked again, for about 90 s, and every answer is verified as a first one is.
STARTING_CODE = "EVIDENCE_PLACEMENT_STARTING"
STARTING_REFUSALS = frozenset(
    {(409, "EVIDENCE_PLACEMENT_RETIRED"), (409, STARTING_CODE), (502, None)}
)
STARTING_DELAYS = (2, 4, 8, 16, 30, 30)
# The delays (90 s) plus 10 s for the asks themselves: no ask starts later than this.
STARTING_WINDOW_SECONDS = sum(STARTING_DELAYS) + 10
STARTING_LINE = (
    "The machine is still starting; asking for its runtime statement again for up to 90 seconds."
)
GATE_LINE = (
    "The website expects a runtime statement check for a Google Cloud job, but the verified "
    "manifest is {provider}/{tee_type}; refusing to connect."
)
CLOCK_DETAIL = (
    "the statement was issued {seconds:.3f} s after this computer's current time: this "
    "computer's clock is behind (or the machine's is ahead); synchronise the clock and connect "
    "again."
)

# --- the bare-metal check (release receipt and statement, on the website's pool) -------------
BARE_METAL_MODE = "bare-metal-receipt-statement"
BM_CONTEXT_SCHEMA = "chutes.bm-statement-context.v1"
BM_PINS_SCHEMA = "chutes.owner-trust-pins.bare-metal.v1"
POOL_EXPECTATIONS_SCHEMA = "chutes.pool-job-statement-expectations.v1"
BM_CAPTURE_SCHEMA = "gcpx.g4b2-capture.v1"
ROWS_BM_SNP = (
    "statement",
    "hardware",
    "receipt",
    "receipt_binding",
    "release",
    "intent",
    "agent_key",
    "platform",
    "expected_placement",
    "placement",
    "token_placement",
    "workload",
    "website_record",
    "posture",
    "relay",
)
ROW_GPUS = "gpus"


def rows_with_gpus(rows: tuple, document: dict) -> tuple:
    """A check's ``rows`` for a signed manifest's ``document``: one with GPUs has ``gpus`` too."""
    if document.get("gpu") is None:
        return rows
    after = rows.index("hardware") + 1
    return rows[:after] + (ROW_GPUS,) + rows[after:]


def bare_metal_rows(document: dict) -> tuple:
    return rows_with_gpus(ROWS_BM_SNP, document)


BM_CONTEXT_KEYS = frozenset(
    {
        "schema",
        "job_id",
        "owner",
        "cert_spki_sha256",
        "placement_identity",
        "server_id",
        "instance_id",
        "serving_spki_sha256",
        "token_placement_claims",
        "expected_placement",
        "manifest_bytes",
        "nonce",
        "allowed_dev_flags",
        "owner_trust",
        "website_record",
        "receipt",
    }
)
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
BM_PLATFORM_KEYS = frozenset(
    {"provider", "tee_type", "deployment_model", "release_id", "image_sha256", "measurement_names"}
)
POOL_EXPECTATION_KEYS = frozenset(
    {
        "schema",
        "job_id",
        "owner",
        "chute_id",
        "chute_version",
        "container_manifest_digest",
        "code_sha256",
        "platform",
        "receipt_ids",
        "recorded_at",
    }
)
POOL_PLATFORM_KEYS = frozenset(
    {"provider", "tee_type", "deployment_model", "release_id", "image_sha256"}
)
RECEIPT_BLOCK_KEYS = frozenset({"anchors", "policy", "receipt_ids", "receipts"})
RECEIPT_ANCHOR_KEYS = frozenset(
    {"receipt_public_keys", "provenance_public_key", "l0_publisher_registry", "transparency_checkpoint"}
)
# The bare-metal pools' TEEs, and the short names the rows' texts give them.
BM_TEE_TYPES = ("sev-snp", "tdx")
BM_TEE_NAMES = {"sev-snp": "SEV-SNP", "tdx": "TDX"}
# The hardware row's roots on bare metal: AMD only on SEV-SNP, Intel only on TDX (no Google root).
BM_REQUIRED_ROOTS = {"amd": "verified"}
BM_REQUIRED_ROOTS_BY_TEE = {"sev-snp": BM_REQUIRED_ROOTS, "tdx": {"intel": "verified"}}
# The website's record of a pool job's placement (tee_type null, or the pool's TEE; a TDX pool
# record names tdx).
BM_EXPECTED_PLACEMENTS = (
    {"provider": "bare-metal", "tee_type": None},
    {"provider": "bare-metal", "tee_type": "sev-snp"},
)
BM_EXPECTED_PLACEMENTS_BY_TEE = {
    "sev-snp": BM_EXPECTED_PLACEMENTS,
    "tdx": (
        {"provider": "bare-metal", "tee_type": None},
        {"provider": "bare-metal", "tee_type": "tdx"},
    ),
}
# The SNP fields of the receipt's pin the verified manifest must carry (receipt_binding).
SNP_PIN_FIELDS = (
    "measurement",
    "policy",
    "processor_model",
    "min_tcb",
    "expected_vmpl",
    "id_key_digest",
)
# The TDX registers of the receipt's pin the verified manifest must carry (receipt_binding):
# MRTD and RTMR0-3, RTMR3 the runtime value (chutes-attest's ``measurement_manifest``).
TDX_PIN_REGISTERS = ("mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3")
RECEIPT_LINE = (
    "Release receipt verified: {receipt_id} for release {release_id}, under the receipt, "
    "provenance and L0 keys in your trust file. Waivers: no transparency log; measurements "
    "predicted, not hardware-captured; image not independently reproduced."
)
# The same pass line on a site's profile (vms.chutes.ai): the site's own keys, and the waivers the
# trust file's policy names (the site's anchors have none).
RECEIPT_LINE_SITE = (
    "Release receipt verified: {receipt_id} for release {release_id}, under this site's "
    "receipt, provenance and L0 keys in your trust file. Waived by policy: {waivers}."
)
SUPERSEDED_LINE = (
    "Release {release_id} is superseded by {successor}; accepted until retired. The release "
    "status is reported by the validator's relay, not signed by the hardware."
)
DEV_BUILD_LINE = (
    "Development build: the release's signed provenance marks it a development build "
    "(build_identity.dev_identity true); accepted by your trust file's policy."
)
BM_GATE_LINE = (
    "The website expects a runtime statement check for a bare-metal job, but the verified "
    "manifest is {provider}/{tee_type}; refusing to connect."
)
# receipt_binding's dev_identity sub-check details (the pass line reads the accepted one).
DEV_IDENTITY_ACCEPTED = (
    "the release's signed chute provenance marks a development build "
    "(build_identity.dev_identity true), accepted by your trust file's policy"
)
DEV_IDENTITY_ABSENT = (
    "the release's signed chute provenance does not mark a development build"
)
# The details texts of the receipt row's empty-record sub-checks.
NO_REPRODUCTION_RECORDS = "no records (not reproduced{waived})"
NO_QUALIFICATION_RECORDS = "no records (predicted-only{waived})"
WAIVED = "; waived by policy"
TRANSPARENCY_WAIVED = (
    "transparency mode none, waived by policy (require_transparency: false): receipt-log "
    "inclusion NOT verified"
)
INPROCESS_DETAIL = "{count} signed records verified in-process under the provenance key"
# chutes-attest's state words in the receipt row's details lines.
RECEIPT_STATE_WORDS = {
    "pass": "passed",
    "skipped": "skipped",
    "fail": "failed",
    "not_run": "not run",
}

_HEX64 = re.compile(r"[0-9a-f]{64}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


# --- context and expectations ---------------------------------------------------------------


def _text(value, name: str) -> str:
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= 128
        or not value.isprintable()
    ):
        raise ValueError(f"{name} must be a printable string of 1 to 128 characters")
    return value


def _hex64(value, name: str) -> str:
    if not isinstance(value, str) or _HEX64.fullmatch(value) is None:
        raise ValueError(f"{name} must be 64 lowercase hexadecimal characters")
    return value


def _closed(value, keys, name: str) -> dict:
    if not isinstance(value, dict):
        raise ValueError(f"{name} must be a JSON object")
    if set(value) != set(keys):
        raise ValueError(f"{name} must carry exactly the keys {', '.join(sorted(keys))}")
    return value


def validate_image_encryption(value, name: str) -> dict:
    """A pin's or a record's ``image_encryption``: exactly its three keys, the scheme, a digest and
    a 64-hex recipient key digest."""
    _closed(value, IMAGE_ENCRYPTION_KEYS, name)
    if value["scheme"] != IMAGE_SCHEME:
        raise ValueError(f"{name}.scheme must be {IMAGE_SCHEME}")
    if not isinstance(value["config_digest"], str) or _DIGEST.fullmatch(value["config_digest"]) is None:
        raise ValueError(
            f"{name}.config_digest must be sha256: and 64 lowercase hexadecimal characters"
        )
    _hex64(value["recipient_spki_sha256"], f"{name}.recipient_spki_sha256")
    return value


def _closed_root(value, keys, name: str) -> dict:
    """:func:`_closed` over ``keys`` plus the optional :data:`CONTAINER_ROOT`, which is present
    only as ``true`` (never ``false`` or ``null``), and the optional :data:`IMAGE_ENCRYPTION`
    (:func:`validate_image_encryption`)."""
    optional = {
        key for key in (CONTAINER_ROOT, IMAGE_ENCRYPTION) if isinstance(value, dict) and key in value
    }
    _closed(value, set(keys) | optional, name)
    if CONTAINER_ROOT in optional and value[CONTAINER_ROOT] is not True:
        raise ValueError(f"{name}.{CONTAINER_ROOT} is present only as true")
    if IMAGE_ENCRYPTION in optional:
        validate_image_encryption(value[IMAGE_ENCRYPTION], f"{name}.{IMAGE_ENCRYPTION}")
    return value


def container_root(value) -> bool:
    """A pins or launch-record block that names root inside the container."""
    return isinstance(value, dict) and value.get(CONTAINER_ROOT) is True


def _intent_container_root(pins) -> Optional[bool]:
    """The verification intent's ``container_root`` from the trust file's pin: ``True`` when the
    file pins root, else None (absent: chutes-attest then admits only a locked-down statement)."""
    return True if container_root(pins) else None


def statement_container_root(workload) -> bool:
    """The verified statement's workload states root inside the container (chutes-attest's
    ``Workload.container_root``; a chutes-attest without the field reads every statement it accepts
    as locked down, and refuses a container-root one)."""
    return getattr(workload, CONTAINER_ROOT, None) is True


def attest_reads_container_root() -> bool:
    """The installed chutes-attest's statement model has ``workload.container_root``."""
    from chutes_attest.statement import Workload

    return CONTAINER_ROOT in getattr(Workload, "model_fields", {})


def _access(root: bool) -> str:
    return "root inside the container" if root else "locked down (user chutes, UID 1000)"


def _container_root_subs(stated: bool, pinned: bool, stated_by: str) -> list:
    """The ``container_root`` sub-check: ``stated_by``'s access mode is the trust file's, both
    ways. It is listed whenever either side names root; when both are locked down there is nothing
    to state and no sub-check is listed."""
    if not stated and not pinned:
        return []
    if stated == pinned:
        return [_sub(CONTAINER_ROOT, True, f"{stated_by} and your trust file: {_access(pinned)}")]
    return [
        _sub(
            CONTAINER_ROOT,
            False,
            f"{stated_by} says {_access(stated)}; your trust file pins {_access(pinned)}",
        )
    ]


def statement_image_encryption(workload) -> Optional[dict]:
    """The verified statement's ``workload.image_encryption`` as a mapping (chutes-attest 0.7.0's
    ``ImageEncryption``), else None (a plain image, or a chutes-attest without the field, which
    refuses an encrypted statement)."""
    value = getattr(workload, IMAGE_ENCRYPTION, None)
    if value is None:
        return None
    return value.model_dump(mode="json") if hasattr(value, "model_dump") else dict(value)


def attest_reads_image_encryption() -> bool:
    """The installed chutes-attest is at least ``IMAGE_ATTEST_MIN_VERSION`` (a final, post or
    local release) and its statement model has ``workload.image_encryption``."""
    import chutes_attest
    from chutes_attest.statement import Workload

    from chutes.entrypoint.confidential import _verifier_version_ok

    return _verifier_version_ok(
        getattr(chutes_attest, "__version__", None), IMAGE_ATTEST_MIN_VERSION
    ) and IMAGE_ENCRYPTION in getattr(Workload, "model_fields", {})


def expected_key_state(context) -> str:
    """The image key state the check requires: ``awaiting`` for the image-key check, else
    ``applied``."""
    return "awaiting" if context.get(PURPOSE) == PURPOSE_IMAGE_KEY else "applied"


KEY_STATE_DETAILS = {
    ("applied", "awaiting"): (
        "the machine has not applied your image key yet (key state awaiting): send it with chutes "
        "image unlock, then connect again"
    ),
    ("awaiting", "applied"): (
        "the machine already applied an image key (key state applied); it waits for no key"
    ),
}


def _image_encryption_subs(stated, pinned, wanted: str) -> list:
    """The ``image_encryption`` sub-check of the ``workload`` row: the statement's encryption facts
    are the trust file's pin and its key state is ``wanted``, both ways. Listed whenever either
    side names an encrypted image; a plain image lists none."""
    if stated is None and pinned is None:
        return []
    if pinned is None:
        return [
            _sub(
                IMAGE_ENCRYPTION,
                False,
                "the statement names an encrypted image; your trust file pins a plain image",
            )
        ]
    if stated is None:
        return [
            _sub(
                IMAGE_ENCRYPTION,
                False,
                "the statement names a plain image; your trust file pins an encrypted image "
                f"(config digest {pinned['config_digest']})",
            )
        ]
    differs = [name for name in sorted(IMAGE_ENCRYPTION_KEYS) if not _same(stated.get(name), pinned[name])]
    if differs:
        return [
            _sub(
                IMAGE_ENCRYPTION,
                False,
                "the statement's encrypted image differs from your trust file's: "
                + ", ".join(differs),
            )
        ]
    state = stated.get("key_state")
    if state != wanted:
        return [
            _sub(
                IMAGE_ENCRYPTION,
                False,
                KEY_STATE_DETAILS.get((wanted, state), f"the image key state is {state}, not {wanted}"),
            )
        ]
    return [
        _sub(
            IMAGE_ENCRYPTION,
            True,
            f"the statement and your trust file: config digest {pinned['config_digest']}, image "
            f"key sha256 {pinned['recipient_spki_sha256']}; key {state}",
        )
    ]


def _image_record_subs(expectations, pins) -> list:
    """The ``image_encryption`` sub-check of the ``website_record`` row: listed when the website's
    launch record names an encrypted image, which must then be the trust file's pin."""
    named = expectations.get(IMAGE_ENCRYPTION)
    if named is None:
        return []
    pinned = pins.get(IMAGE_ENCRYPTION)
    same = pinned is not None and all(
        _same(named[name], pinned[name]) for name in IMAGE_ENCRYPTION_KEYS
    )
    return [
        _sub(
            IMAGE_ENCRYPTION,
            same,
            "the website's and the file's"
            if same
            else "the website's launch record names another image encryption than your trust file",
        )
    ]


def _token_placement_image_key(claims, done) -> None:
    """The image-key check's ``token_placement`` row: the website mints no provisioning token for
    an image-key connection (the key endpoint is tokenless), so the connection carries none."""
    done(
        "token_placement",
        claims is None,
        "an image-key connection carries no provisioning token (the key endpoint is tokenless)"
        if claims is None
        else "an image-key connection carries a provisioning token",
    )


# The process incarnation of a launch awaiting its image key (no container yet).
AWAITING_PROCESS = "awaiting-image-key"
# The generation keys an awaiting placement identity must publish, per deployment model.
AWAITING_REQUIRED_GENERATION = {
    "model-a": ("enrollment_generation", "placement_generation"),
    "model-b": (),
}


def _image_key_intent_row(bundle, statement, pins, context, providers, min_image_version, done):
    """The image-key check's ``intent`` row: chutes-attest's ``intent_checks`` admits only a running
    placement, so this row checks the awaiting statement's launch facts: ``instance_id`` equal to
    ``config_id`` and discovery's, incarnation ``awaiting-image-key``, the agent's own serving key
    and certificate, no E2E key and key state ``awaiting``."""
    from chutes_attest.statement import cert_identity

    workload, keys, generation, posture = (
        statement.workload, statement.keys, statement.generation, statement.posture
    )
    config_id = context["placement_identity"].get("config_id")
    try:
        _, agent_spki, agent_digest = cert_identity(bundle.agent_certificate)
    except Exception:  # noqa: BLE001 - an unreadable certificate names no key
        agent_spki = agent_digest = None
    encryption = statement_image_encryption(workload) or {}
    sub = [
        _sub("workload_owner", _same(workload.owner, pins["owner"]), "the statement's and the file's"),
        _sub("workload_job_id", _same(workload.job_id, pins["job_id"]), "the statement's and the file's"),
        *(
            [_sub("workload_chute_id", _same(workload.chute_id, pins["chute_id"]), "the statement's and the file's")]
            if pins["chute_id"] is not None
            else []
        ),
        _sub(
            "workload_config_id",
            isinstance(config_id, str) and _same(workload.config_id, config_id),
            "the statement's and the connection's",
        ),
        _sub(
            "workload_container_manifest_digest",
            _same(workload.container_manifest_digest, pins["container_manifest_digest"]),
            "the statement's and the file's",
        ),
        _sub("code_intent", _same(workload.code_sha256, pins["code_sha256"]), "the statement's and the file's"),
        _sub(
            "container_root_intent",
            statement_container_root(workload) == container_root(pins),
            "the statement's access mode and the file's",
        ),
        _sub("provider_allowed", statement.platform.provider in providers, statement.platform.provider),
        _sub(
            "serving_key_intent",
            _same(keys.serving_spki_sha256, context["serving_spki_sha256"]),
            "the statement's serving key and the connection's",
        ),
        _sub(
            "statement_posture",
            posture.debug_attribute is not True
            and set(posture.dev_flags) <= set(context["allowed_dev_flags"]),
            "debug attribute off; dev flags allowed",
        ),
        _sub(
            "statement_key_private",
            posture.statement_key_exported_to_workload is False,
            "the statement key is not exported to a workload",
        ),
        _sub(
            "awaiting_instance",
            _same(workload.instance_id, workload.config_id)
            and _same(workload.instance_id, context["instance_id"]),
            "instance_id is the config_id (no instance exists before the key)",
        ),
        _sub(
            "awaiting_process",
            generation.workload_process_incarnation == AWAITING_PROCESS,
            f"workload_process_incarnation {AWAITING_PROCESS} (no container yet)",
        ),
        _sub(
            "awaiting_serving_key",
            agent_spki is not None
            and keys.serving_spki_sha256 == keys.agent_spki_sha256 == agent_spki
            and keys.serving_certificate_sha256 == agent_digest
            and posture.serving_key_is_agent_key is True,
            "the serving key and certificate are the agent's attested certificate",
        ),
        _sub("awaiting_e2e_key", keys.e2e_pubkey is None, "no E2E key before the container"),
        _sub(
            "awaiting_key_state",
            encryption.get("key_state") == "awaiting",
            "image_encryption.key_state awaiting",
        ),
    ]
    if min_image_version is not None:
        from chutes_attest import runtime_verifier

        floor = runtime_verifier.image_version_floor(statement.platform.image_version, min_image_version)
        sub.append(_sub("image_version_floor", floor.passed is True, str(floor.detail or "")))
    failed = [item["name"] for item in sub if item["status"] != "pass"]
    done(
        "intent",
        not failed,
        "failed: " + ", ".join(failed)
        if failed
        else "owner, job, chute, placement, image digest, code hash and posture of the awaiting "
        "statement, whose serving key is the agent's (no container before the key)",
        sub,
    )


def _awaiting_identity_mismatches(published, verified) -> list:
    """``placement_identity_mismatches`` for an awaiting placement: every top-level key
    discovery publishes equal to the statement's, its generation keys a subset of its deployment
    model's sets with each value the statement's, and the model's placement generations present."""
    from chutes.util.placement_identity import (
        DEPLOYMENT_MODEL_KEY_SETS,
        GENERATION_KEY_SETS,
        TOP_LEVEL_KEYS,
    )

    if not isinstance(published, dict):
        return ["placement_identity"]
    problems = [
        key
        for key in TOP_LEVEL_KEYS
        if key != "generation" and (key not in published or not _same(published[key], verified.get(key)))
    ]
    problems += [key for key in published if key not in TOP_LEVEL_KEYS]
    generation, stated = published.get("generation"), verified.get("generation") or {}
    model = published.get("deployment_model")
    allowed = set()
    for kind in DEPLOYMENT_MODEL_KEY_SETS.get(model, ()) if isinstance(model, str) else ():
        allowed |= GENERATION_KEY_SETS[kind]
    if (
        not isinstance(generation, dict)
        or not set(generation) <= allowed
        or any(key not in stated or not _same(value, stated[key]) for key, value in generation.items())
        or any(key not in generation for key in AWAITING_REQUIRED_GENERATION.get(model, ("?",)))
    ):
        problems.append("generation")
    return sorted(set(problems))


def _image_key_placement_row(statement_value, context, done):
    """The image-key check's ``placement`` row: the awaiting statement has no agent-issued serving
    leaf to name its server, so the server is the connection's (bound by the agent key the
    validator attested for it: ``agent_key`` and discovery's ``cert_spki_sha256``), and the rest
    of the projected identity must be discovery's (:func:`_awaiting_identity_mismatches`). Returns
    the identity on a pass."""
    from chutes.util.placement_identity import project_statement_identity

    identity = project_statement_identity(statement_value, context["server_id"])
    mismatches = _awaiting_identity_mismatches(context["placement_identity"], identity)
    done(
        "placement",
        not mismatches,
        "differs: " + ", ".join(mismatches)
        if mismatches
        else "config, instance (its config: no instance before the key), both keys and the "
        "generations match the connection; the server is the one whose attested agent key this is",
    )
    return identity if not mismatches else None


def _validate_purpose(context, pins) -> None:
    if PURPOSE not in context:
        return
    if context[PURPOSE] != PURPOSE_IMAGE_KEY:
        raise ValueError(f"context.purpose must be {PURPOSE_IMAGE_KEY} when present")
    if IMAGE_ENCRYPTION not in pins:
        raise ValueError("context.purpose image-key needs the trust file's encrypted image pin")


def validate_statement_expectations(value) -> dict:
    """``statement_expectations`` (``chutes.gcp-deploy-statement-expectations.v1``, the website's
    launch record): a closed key set with typed values. Semantic disagreements (another owner,
    another TEE) are rows of :func:`evaluate`, not malformed input. Returns a copy."""
    _closed_root(value, EXPECTATION_KEYS, "statement_expectations")
    if value["schema"] != EXPECTATIONS_SCHEMA:
        raise ValueError(f"statement_expectations.schema must be {EXPECTATIONS_SCHEMA}")
    for name in ("job_id", "owner", "chute_id", "chute_version"):
        _text(value[name], f"statement_expectations.{name}")
    digest = value["container_manifest_digest"]
    if not isinstance(digest, str) or _DIGEST.fullmatch(digest) is None:
        raise ValueError(
            "statement_expectations.container_manifest_digest must be sha256: and 64 lowercase "
            "hexadecimal characters"
        )
    _hex64(value["code_sha256"], "statement_expectations.code_sha256")
    _platform_block(value["platform"], "statement_expectations.platform")
    recorded = value["recorded_at"]
    if (
        type(recorded) not in (int, float)
        or not math.isfinite(recorded)
        or recorded < 0
    ):
        raise ValueError("statement_expectations.recorded_at must be a non-negative number")
    return json.loads(json.dumps(value))


def _platform_block(value, name: str) -> dict:
    """A launch record's ``platform`` (the statement's own vocabularies,
    ``chutes_attest.statement.Platform``)."""
    platform = _closed(value, EXPECTATION_PLATFORM_KEYS, name)
    for key, allowed in (
        ("provider", ("gcp", "bare-metal")),
        ("tee_type", ("sev-snp", "tdx")),
        ("deployment_model", ("model-a", "model-b")),
    ):
        if platform[key] not in allowed:
            raise ValueError(f"{name}.{key} must be one of {', '.join(allowed)}")
    _text(platform["release_id"], f"{name}.release_id")
    _text(platform["measurement_name"], f"{name}.measurement_name")
    _hex64(platform["image_sha256"], f"{name}.image_sha256")
    return platform


def validate_owner_trust_pins(value) -> dict:
    """``context.owner_trust`` (``chutes.owner-trust-pins.v1``): the trust file's pins
    (``owner_trust.pins``), a closed key set with typed values. ``chute_id`` and
    ``chute_version`` are null together (a definition created after review). Semantic
    disagreements are rows of :func:`evaluate`."""
    _closed_root(value, PINS_KEYS, "context.owner_trust")
    if value["schema"] != PINS_SCHEMA:
        raise ValueError(f"context.owner_trust.schema must be {PINS_SCHEMA}")
    for name in ("trust_file_sha256", "code_sha256", "manifest_sha256"):
        _hex64(value[name], f"context.owner_trust.{name}")
    for name in ("review_id", "job_id", "owner"):
        _text(value[name], f"context.owner_trust.{name}")
    if (value["chute_id"] is None) != (value["chute_version"] is None):
        raise ValueError("context.owner_trust.chute_id and chute_version must be null together")
    if value["chute_id"] is not None:
        _text(value["chute_id"], "context.owner_trust.chute_id")
        _text(value["chute_version"], "context.owner_trust.chute_version")
    digest = value["container_manifest_digest"]
    if not isinstance(digest, str) or _DIGEST.fullmatch(digest) is None:
        raise ValueError(
            "context.owner_trust.container_manifest_digest must be sha256: and 64 lowercase "
            "hexadecimal characters"
        )
    _platform_block(value["platform"], "context.owner_trust.platform")
    policy = _closed(
        value["instance_policy"], INSTANCE_POLICY_KEYS, "context.owner_trust.instance_policy"
    )
    for name in ("provider", "tee_type", "zone"):
        _text(policy[name], f"context.owner_trust.instance_policy.{name}")
    if policy["provider_identity_assurance"] not in ("google-ak", "unassured"):
        raise ValueError(
            "context.owner_trust.instance_policy.provider_identity_assurance must be one of "
            "google-ak, unassured"
        )
    return value


def validate_website_record(value) -> dict:
    """``context.website_record``: the website's own launch record for this job, each part
    possibly null: ``review_id`` (the Connect answer's) and ``statement_expectations`` (a
    ``chutes.gcp-deploy-statement-expectations.v1`` object)."""
    _closed(value, WEBSITE_RECORD_KEYS, "context.website_record")
    if value["review_id"] is not None:
        _text(value["review_id"], "context.website_record.review_id")
    if value["statement_expectations"] is not None:
        validate_statement_expectations(value["statement_expectations"])
    return value


def _local_firmware_index(now):
    """The evaluator's own GCE firmware index (``~/.chutes/owner-vm/firmware``) for the CFV
    cross-check of a v4 replay, or None when it cannot be read: the check then rests on the
    recorded CFV."""
    from chutes.entrypoint import owner_vm_firmware

    try:
        return owner_vm_firmware.load_index(now=now)
    except (owner_vm_firmware.FirmwareRefusal, OSError, ValueError):
        return None


def _manifest(encoded) -> tuple[bytes, dict]:
    """``context.manifest_bytes``: the exact signed manifest bytes the client verified, as
    standard base64 (the context is JSON). Returns the bytes and their JSON document."""
    if not isinstance(encoded, str):
        raise ValueError("context.manifest_bytes must be base64 text")
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("context.manifest_bytes must be base64 text") from None
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ValueError(f"context.manifest_bytes exceeds {MAX_MANIFEST_BYTES} bytes")
    try:
        document = json.loads(raw)
    except ValueError:
        raise ValueError("context.manifest_bytes is not a JSON manifest") from None
    if not isinstance(document, dict):
        raise ValueError("context.manifest_bytes is not a JSON manifest")
    return raw, document


def _model_a_token_shape_ok(token) -> bool:
    return (
        isinstance(token, str)
        and len(token.encode()) <= MAX_MODEL_A_TOKEN_BYTES
        and _MODEL_A_TOKEN.fullmatch(token) is not None
    )


def validate_context(context) -> None:
    """The closed context ``chutes.g4-statement-context.v3``: exactly :data:`CONTEXT_KEYS` with
    typed values (``owner_trust``: :func:`validate_owner_trust_pins`; ``website_record``:
    :func:`validate_website_record`), or ``ValueError`` before any row runs. No bearer token is a
    key or a value: ``model_a_identity`` (the validator's signed identity statement for the
    instance, a compact JWS, or null) is allowed only on a GCP TDX manifest and is null on every
    other one; ``expected_gcp_identity`` is null on a GCP TDX manifest."""
    v4 = isinstance(context, dict) and context.get("schema") == CONTEXT_SCHEMA_V4
    purpose = {PURPOSE} if isinstance(context, dict) and PURPOSE in context else set()
    _closed(context, (CONTEXT_KEYS_V4 if v4 else CONTEXT_KEYS) | purpose, "context")
    if context["schema"] not in (CONTEXT_SCHEMA, CONTEXT_SCHEMA_V4):
        raise ValueError(f"context.schema must be {CONTEXT_SCHEMA} or {CONTEXT_SCHEMA_V4}")
    if v4 and not isinstance(context["firmware"], dict):
        raise ValueError("context.firmware must be a firmware substitution record")
    for name in ("job_id", "owner", "server_id", "instance_id"):
        _text(context[name], f"context.{name}")
    for name in ("cert_spki_sha256", "serving_spki_sha256", "nonce"):
        _hex64(context[name], f"context.{name}")
    if not isinstance(context["placement_identity"], dict):
        raise ValueError("context.placement_identity must be a JSON object")
    claims = context["token_placement_claims"]
    if claims is not None:
        _closed(claims, TOKEN_CLAIM_NAMES, "context.token_placement_claims")
        for name, value in claims.items():
            if value is not None and not _claim_value(value):
                raise ValueError(
                    f"context.token_placement_claims.{name} must be null, a string or an integer"
                )
    if context["expected_gcp_identity"] is not None:
        from chutes.entrypoint.website_auth import validate_gcp_identity

        validate_gcp_identity(context["expected_gcp_identity"])
    placement = context["expected_placement"]
    if placement is not None:
        _closed(placement, ("provider", "tee_type"), "context.expected_placement")
        if any(item is not None and not isinstance(item, str) for item in placement.values()):
            raise ValueError("context.expected_placement values must be strings or null")
    _, document = _manifest(context["manifest_bytes"])
    token = context["model_a_identity"]
    if document.get("provider") == "gcp" and document.get("tee_type") == "tdx":
        if context["expected_gcp_identity"] is not None:
            raise ValueError(
                "context.expected_gcp_identity must be null on a GCP TDX manifest (the "
                "validator's signed identity statement names the instance and Google's "
                "provenance checks it; there is no vTPM identity)"
            )
        if token is not None and not _model_a_token_shape_ok(token):
            raise ValueError(
                "context.model_a_identity must be null or a compact JWS of at most "
                f"{MAX_MODEL_A_TOKEN_BYTES} bytes"
            )
    elif token is not None:
        raise ValueError("context.model_a_identity must be null outside a GCP TDX manifest")
    validate_owner_trust_pins(context["owner_trust"])
    validate_website_record(context["website_record"])
    _validate_purpose(context, context["owner_trust"])
    flags = context["allowed_dev_flags"]
    if not isinstance(flags, list) or flags not in ([], list(DEV_STATEMENT_FLAGS)):
        raise ValueError(
            "context.allowed_dev_flags must be [] or [" + ", ".join(DEV_STATEMENT_FLAGS) + "]"
        )


def _claim_value(value) -> bool:
    return (isinstance(value, str) and 1 <= len(value) <= 256) or (
        type(value) is int
    )


def token_placement_claims(token) -> Optional[dict]:
    """The provisioning token's four placement names, read from its payload without verifying the
    signature (the guest verifies it): ``server_id``, ``config_id``, ``enrollment_generation`` and
    ``placement_generation``. ``None`` without a token; a name that cannot be read (an undecodable
    token, a missing claim, a value that is neither a string nor an integer) is ``None``. With the
    signature dropped and only these names kept, the result is not a credential."""
    if token is None or token == "":
        return None
    claims = {}
    if isinstance(token, str):
        try:
            import jwt

            decoded = jwt.decode(token, options={"verify_signature": False})
        except Exception:  # noqa: BLE001 - an undecodable token names nothing
            decoded = None
        if isinstance(decoded, dict):
            claims = decoded
    return {
        name: claims.get(name) if _claim_value(claims.get(name)) else None
        for name in TOKEN_CLAIM_NAMES
    }


def site_check(context) -> bool:
    """Whether a check runs under a site's profile (vms.chutes.ai), whose built-in keys printed
    text names as that site's own. The context carries its profile as its flag allowance
    (``allowed_dev_flags``, empty under every built-in profile: :func:`allowed_dev_flags`)."""
    return context.get("allowed_dev_flags") != list(DEV_STATEMENT_FLAGS)


# A policy's waivers, as the receipt row and the site's pass line name them.
POLICY_WAIVERS = (
    ("require_transparency", "transparency log"),
    ("require_hardware_qualified", "hardware qualification"),
    ("require_reproduced", "independent reproduction"),
)


def policy_waivers(policy) -> str:
    """The waivers ``policy`` grants, comma-separated, else "none"."""
    return ", ".join(text for flag, text in POLICY_WAIVERS if policy[flag] is False) or "none"


def allowed_dev_flags(profile) -> list:
    """Exactly :data:`DEV_STATEMENT_FLAGS` under a profile of the
    :data:`DEV_STATEMENT_FLAGS_PROFILE` network, which no built-in profile uses; none otherwise."""
    from chutes.entrypoint import receipt_anchors

    on_network = receipt_anchors.network(profile) == DEV_STATEMENT_FLAGS_PROFILE
    return list(DEV_STATEMENT_FLAGS) if on_network else []


# --- evaluation ---------------------------------------------------------------------------------


def _same(left, right) -> bool:
    # Strict: True == 1 and 1 == 1.0 in Python, never in an identity.
    return type(left) is type(right) and left == right


def _check_rows(checks) -> list:
    return [
        {
            "name": str(check.name),
            "status": (
                "skipped"
                if getattr(check, "skipped", False)
                else ("pass" if check.passed else "fail")
            ),
            "detail": str(getattr(check, "detail", "") or ""),
        }
        for check in checks
    ]


def _issued_after(evidence, now) -> Optional[float]:
    """Seconds by which the evidence's UNVERIFIED ``issued_at`` is later than ``now`` (else None);
    read for the clock text only and trusted for nothing."""
    try:
        issued = datetime.fromisoformat(
            evidence["statement"]["issued_at"].replace("Z", "+00:00")
        )
        if issued.tzinfo is None:
            return None
        seconds = (issued - now).total_seconds()
    except Exception:  # noqa: BLE001 - an unreadable time explains nothing
        return None
    return seconds if seconds > 0 else None


def _reason(exc) -> str:
    text = str(exc).strip() or type(exc).__name__
    return text if len(text) <= 300 else text[:297] + "..."


def _sub(name, ok, detail="") -> dict:
    return {"name": name, "status": "pass" if ok else "fail", "detail": detail}


def _model_a_identity_row(statement, context, manifest, done):
    """TDX row ``model_a_identity``: the validator's signed identity statement verifies under the
    manifest's ``gcp_tdx.identity_key_ids`` and names this statement's key, this connection's key,
    the asked-for server, the enrollment generation, release, image and measurement. Returns the
    verified identity whenever the token verified (``hardware`` then runs), else None."""
    from chutes_attest.model_a_identity import verify_token

    measurements = manifest.measurements
    td_identity = measurements.td_identity if measurements is not None else None
    key_ids = manifest.gcp_tdx.identity_key_ids if manifest.gcp_tdx is not None else None
    if (
        not key_ids
        or td_identity is None
        or td_identity.mr_owner_binding != MR_OWNER_BINDING
        or "mr_owner" in td_identity.pinned()
    ):
        done(
            "model_a_identity",
            False,
            "the verified manifest does not bind the MR_OWNER to the validator's signed identity "
            "statement for the instance (gcp_tdx.identity_key_ids with "
            f"td_identity.mr_owner_binding {MR_OWNER_BINDING}, and no pinned mr_owner)",
        )
        return None
    token = context["model_a_identity"]
    if token is None:
        done(
            "model_a_identity",
            False,
            "the connection carries no signed identity statement from the validator for the "
            "instance",
        )
        return None
    try:
        identity = verify_token(token, key_ids)
    except Exception as exc:  # noqa: BLE001 - every refusal (ModelAIdentityError) fails the row
        code = getattr(exc, "code", None)
        done(
            "model_a_identity",
            False,
            "the validator's signed identity statement for the instance did not verify under the "
            "manifest's launch key ids"
            + (f" ({code})" if isinstance(code, str) else "")
            + f": {_reason(exc)}",
        )
        return None
    keys, platform, generation = statement.keys, statement.platform, statement.generation
    sub = [
        _sub(
            "token",
            True,
            "ES256 under an anchored launch key id of the signed manifest; assurance unassured",
        ),
        _sub(
            "attested_key",
            _same(identity.attested_spki_sha256, keys.agent_spki_sha256)
            and _same(keys.agent_spki_sha256, context["cert_spki_sha256"]),
            "the token's TD key, the statement's agent key and the pinned key",
        ),
        _sub(
            "server",
            _same(identity.server_id, context["server_id"]),
            "the token's server and the asked-for server",
        ),
        _sub(
            "enrollment_generation",
            _same(identity.enrollment_generation, generation.enrollment_generation),
            "the token's and the statement's enrollment generation",
        ),
        *(
            _sub(name, _same(getattr(identity, name), getattr(platform, name)),
                 f"the token's and the statement's {name}")
            for name in ("release_id", "image_sha256", "measurement_name")
        ),
    ]
    failed = [item["name"] for item in sub if item["status"] != "pass"]
    done(
        "model_a_identity",
        not failed,
        "differs: " + ", ".join(failed)
        if failed
        else "validator-signed for this server, the attested agent key, its enrollment "
        "generation, release, image and measurement (the validator's statement, not Google's)",
        sub,
    )
    return identity


async def _tdx_hardware_rows(bundle, identity, document, manifest, now, done):
    """TDX rows ``hardware`` and ``provider_root``: ``hardware_checks`` on a copy of the verified
    manifest pinning the token's MR_OWNER must pass every :data:`TDX_REQUIRED_HARDWARE_CHECKS`
    sub-check but ``provider_root`` unskipped, with the Intel root verified; ``provider_root`` needs
    exactly one passing sub-check with ``google`` verified."""
    from chutes_attest import runtime_verifier
    from chutes_attest.manifest import MeasurementManifest
    from chutes_attest.model_a_identity import gcp_tdx_owner_problems

    try:
        pinned_document = copy.deepcopy(document)
        pinned_document["measurements"]["td_identity"]["mr_owner"] = identity.td_mr_owner
        pinned = MeasurementManifest.model_validate_json(json.dumps(pinned_document))
        checks, roots, parsed = await runtime_verifier.hardware_checks(
            bundle,
            pinned,
            allow_advisories=False,
            timeout=HARDWARE_TIMEOUT_SECONDS,
            gcp_identity=None,
            now=int(now.timestamp()),
            gcp_tdx_identity={
                "project_number": identity.project_number,
                "zone": identity.zone,
                "instance_id": identity.instance_id,
            },
        )
        checks = list(checks or [])
        provider = [check for check in checks if check.name == "provider_root"]
        library = _check_rows([check for check in checks if check.name != "provider_root"])
        problems = gcp_tdx_owner_problems(
            parsed.td_identity, identity.td_mr_owner, manifest.measurements.td_identity.pinned()
        )
        roots = dict(roots or {})
    except Exception as exc:  # noqa: BLE001 - provider_root stays not_run
        done("hardware", False, f"hardware verification raised: {_reason(exc)}")
        return
    present = {row["name"] for row in library}
    missing = [
        _sub(name, False, "chutes-attest returned no such sub-check")
        for name in TDX_REQUIRED_HARDWARE_CHECKS
        if name not in present
    ] + _runtime_events_missing_subs(manifest, present)
    sub = library + missing + [
        _sub(
            "gcp_tdx_owner_rule",
            not problems,
            "; ".join(problems)
            if problems
            else "MR_OWNER is the one the validator's signed identity statement binds; MR_CONFIG_ID "
            "and MR_OWNER_CONFIG all-zero",
        )
    ]
    failed = [row["name"] for row in sub if row["status"] != "pass"]
    detail = "trust roots: " + (
        ", ".join(
            f"{name}={state}" for name, state in sorted(roots.items()) if name != "google"
        )
        or "none"
    )
    if failed:
        detail += "; failed or skipped: " + ", ".join(failed)
    done(
        "hardware",
        bool(library) and not failed and roots.get("intel") == "verified",
        detail,
        sub,
    )
    (only,) = provider if len(provider) == 1 else (None,)
    if (
        only is not None
        and only.passed is True
        and not getattr(only, "skipped", False)
        and roots.get("google") == "verified"
    ):
        done("provider_root", True, str(getattr(only, "detail", "") or ""), _check_rows(provider))
    else:
        done(
            "provider_root",
            False,
            "Google does not vouch for the instance the validator names: "
            + (
                str(getattr(only, "detail", "") or "no detail")
                if only is not None
                else f"{len(provider)} provider_root sub-check(s)"
            )
            + f" (google={roots.get('google')})",
            _check_rows(provider),
        )


def _instance_policy_row(pins, tee_type, zone, zone_source, done):
    """Row ``instance_policy``: the trust file's instance policy (pinned from the accepted offer:
    provider, TEE, zone and assurance; never the GCP project) against the machine. SEV-SNP: the
    GCE instance the website names (the identity the ``hardware`` row's Google AK check binds the
    quote to) is in the policy's zone, with assurance ``google-ak``. TDX: the validator's verified
    identity statement names the policy's zone (the zone row ``provider_root`` checks with Google),
    with assurance ``unassured`` (the validator's own enrollment holds no Google evidence)."""
    policy = pins["instance_policy"]
    wanted = INSTANCE_ASSURANCE[tee_type]
    sub = [
        _sub("provider", policy["provider"] == "gcp", "the policy's provider is gcp"),
        _sub(
            "tee_type",
            policy["tee_type"] == tee_type,
            f"the policy's TEE is the verified manifest's ({tee_type})",
        ),
        _sub(
            "zone",
            isinstance(zone, str) and _same(zone, policy["zone"]),
            f"{zone_source} is in the zone you reviewed",
        ),
        _sub(
            "provider_identity_assurance",
            policy["provider_identity_assurance"] == wanted,
            f"the policy's assurance is {wanted}",
        ),
    ]
    failed = [item["name"] for item in sub if item["status"] != "pass"]
    label = "GCP TDX" if tee_type == "tdx" else "GCP SEV-SNP"
    done(
        "instance_policy",
        not failed,
        "differs: " + ", ".join(failed)
        if failed
        else f"{label} in the zone you reviewed ({policy['zone']}); assurance {wanted}",
        sub,
    )


def _website_record_row(record, pins, context, statement, done):
    """Row ``website_record``: the website's own launch record still equals the trust file. Its
    ``review_id`` and ``job_id`` are the file's (and the job is this connection's), its owner,
    image digest, code hash and platform are the file's, and its chute and version are the file's
    when the file pins them; when the file pins no chute (a definition created after review), the
    statement's chute is the one the website names. Absent: fail."""
    expectations = record["statement_expectations"]
    if expectations is None:
        done(
            "website_record",
            False,
            "the website names no launch record for this job",
            [_sub("present", False, "the website's answer carries no statement_expectations")],
        )
        return
    platform_differs = sorted(
        name
        for name in EXPECTATION_PLATFORM_KEYS
        if not _same(expectations["platform"][name], pins["platform"][name])
    )
    sub = [
        _sub("present", True, "the website names a launch record for this job"),
        _sub(
            "review_id",
            _same(record["review_id"], pins["review_id"]),
            "the website's review and your trust file's",
        ),
        _sub(
            "job_id",
            _same(expectations["job_id"], pins["job_id"])
            and _same(pins["job_id"], context["job_id"]),
            "the website's job, your trust file's and this connection's",
        ),
        _sub("owner", _same(expectations["owner"], pins["owner"]), "the website's and the file's"),
        _sub(
            "container_manifest_digest",
            _same(expectations["container_manifest_digest"], pins["container_manifest_digest"]),
            "the website's and the file's",
        ),
        _sub(
            "code_sha256",
            _same(expectations["code_sha256"], pins["code_sha256"]),
            "the website's and the file's",
        ),
        _sub(
            "platform",
            not platform_differs,
            "differs: " + ", ".join(platform_differs)
            if platform_differs
            else "the website's and the file's",
        ),
        *_container_root_subs(
            container_root(expectations), container_root(pins), "the website's launch record"
        ),
        *_image_record_subs(expectations, pins),
    ]
    if pins["chute_id"] is not None:
        sub += [
            _sub(
                "chute_id",
                _same(expectations["chute_id"], pins["chute_id"]),
                "the website's and the file's",
            ),
            _sub(
                "chute_version",
                _same(expectations["chute_version"], pins["chute_version"]),
                "the website's and the file's",
            ),
        ]
    else:
        sub.append(
            _sub(
                "chute_id",
                _same(statement.workload.chute_id, expectations["chute_id"]),
                "chute (website-named, created after review): the statement's and the website's",
            )
        )
    failed = [item["name"] for item in sub if item["status"] != "pass"]
    done(
        "website_record",
        not failed,
        "differs: " + ", ".join(failed)
        if failed
        else "the website's launch record matches your trust file",
        sub,
    )


# --- rows shared by the Connect evaluators and the endpoint verifier (chutes.endpoint) -----------


def statement_row(evidence, nonce, now, done):
    """Row ``statement``: chutes-attest's ``validate_runtime_evidence`` (size, schema, freshness,
    the caller's nonce, the quote binding slot, keys, the agent's signature, the envelope).
    Returns the validated bundle, or None after a failing row."""
    from chutes_attest.statement import validate_runtime_evidence

    try:
        bundle = validate_runtime_evidence(evidence, nonce, now=now)
    except Exception as exc:  # noqa: BLE001 - every refusal is this row's failure
        ahead = _issued_after(evidence, now)
        done(
            "statement",
            False,
            CLOCK_DETAIL.format(seconds=ahead)
            if ahead is not None
            else f"the relayed statement failed validation: {_reason(exc)}",
        )
        return None
    done(
        "statement",
        True,
        "fresh, bound to this connection's nonce and signed by the agent key it names",
    )
    return bundle


async def gcp_snp_hardware_row(bundle, manifest, gcp_identity, now, done):
    """Row ``hardware`` on GCP SEV-SNP: chutes-attest's ``hardware_checks`` with the GCE instance
    identity (the Google AK binds the quote to it); every sub-check passes and the AMD and Google
    roots are verified."""
    from chutes_attest import runtime_verifier

    try:
        checks, roots, _ = await runtime_verifier.hardware_checks(
            bundle,
            manifest,
            allow_advisories=False,
            timeout=HARDWARE_TIMEOUT_SECONDS,
            gcp_identity=gcp_identity,
            now=int(now.timestamp()),
        )
        sub = _check_rows(checks)
        sub += _runtime_events_missing_subs(manifest, {row["name"] for row in sub})
        failed = [row["name"] for row in sub if row["status"] != "pass"]
        roots = dict(roots or {})
        passed = bool(sub) and not failed and roots == REQUIRED_ROOTS
        detail = "trust roots: " + (
            ", ".join(f"{name}={state}" for name, state in sorted(roots.items())) or "none"
        )
        if failed:
            detail += "; failed or skipped: " + ", ".join(failed)
        done("hardware", passed, detail, sub)
    except Exception as exc:  # noqa: BLE001
        done("hardware", False, f"hardware verification raised: {_reason(exc)}")


async def bm_hardware_row(bundle, manifest, file_tee, now, done):
    """Row ``hardware`` on bare metal: AMD only on SEV-SNP, Intel only on TDX (the trust file's
    TEE); no Google root and no instance identity."""
    from chutes_attest import runtime_verifier

    try:
        checks, roots, _ = await runtime_verifier.hardware_checks(
            bundle,
            manifest,
            allow_advisories=False,
            timeout=HARDWARE_TIMEOUT_SECONDS,
            gcp_identity=None,
            now=int(now.timestamp()),
        )
        sub = _check_rows(checks)
        sub += _runtime_events_missing_subs(manifest, {row["name"] for row in sub})
        failed = [row["name"] for row in sub if row["status"] != "pass"]
        roots = dict(roots or {})
        detail = "trust roots: " + (
            ", ".join(f"{name}={state}" for name, state in sorted(roots.items())) or "none"
        )
        if failed:
            detail += "; failed or skipped: " + ", ".join(failed)
        done(
            "hardware",
            bool(sub) and not failed and roots == BM_REQUIRED_ROOTS_BY_TEE.get(file_tee),
            detail,
            sub,
        )
    except Exception as exc:  # noqa: BLE001
        done("hardware", False, f"hardware verification raised: {_reason(exc)}")


def gcp_platform_row(platform, document, expected_platform, tdx, done):
    """Row ``platform`` on GCP: the statement's platform is the verified manifest's and the trust
    file's (GCP, the manifest's TEE, deployment model ``model-a``, image, measurement and
    release)."""
    tee_type = document.get("tee_type")
    wanted_tee, label = ("tdx", "GCP TDX") if tdx else ("sev-snp", "GCP SEV-SNP")
    platform_problems = [
        name
        for name, ok in (
            ("provider", platform.provider == "gcp" == document.get("provider")
             and expected_platform["provider"] == "gcp"),
            ("tee_type", platform.tee_type == wanted_tee == tee_type
             and expected_platform["tee_type"] == wanted_tee),
            ("deployment_model", platform.deployment_model == "model-a"
             and expected_platform["deployment_model"] == "model-a"),
            ("image_sha256", platform.image_sha256 == document.get("image_sha256")
             == expected_platform["image_sha256"]),
            ("measurement_name", platform.measurement_name == document.get("measurement_name")
             == expected_platform["measurement_name"]),
            ("release_id", platform.release_id == expected_platform["release_id"]),
        )
        if not ok
    ]
    done(
        "platform",
        not platform_problems,
        "differs: " + ", ".join(platform_problems)
        if platform_problems
        else f"{label} placement on the accepted offer's release, image and measurement",
    )


def bm_platform_row(platform, document, expected_platform, file_tee, done):
    """Row ``platform`` on bare metal: the statement's platform is the selected verified
    manifest's and the trust file's (bare metal, its TEE, deployment model ``model-b``, image, a
    measured profile the file names, release)."""
    platform_problems = [
        name
        for name, ok in (
            ("provider", platform.provider == "bare-metal" == document.get("provider")
             and expected_platform["provider"] == "bare-metal"),
            ("tee_type", platform.tee_type == file_tee == document.get("tee_type")
             and expected_platform["tee_type"] in BM_TEE_TYPES),
            ("deployment_model", platform.deployment_model == "model-b"
             and expected_platform["deployment_model"] == "model-b"),
            ("image_sha256", platform.image_sha256 == document.get("image_sha256")
             == expected_platform["image_sha256"]),
            ("measurement_name", platform.measurement_name == document.get("measurement_name")
             and platform.measurement_name in expected_platform["measurement_names"]),
            ("release_id", platform.release_id == expected_platform["release_id"]),
        )
        if not ok
    ]
    done(
        "platform",
        not platform_problems,
        "differs: " + ", ".join(platform_problems)
        if platform_problems
        else f"bare-metal {BM_TEE_NAMES.get(file_tee, file_tee)} pool placement on your trust "
        f"file's release, image and measurement ({platform.measurement_name})",
    )


async def bm_gpu_row(bundle, manifest, done):
    """Row ``gpus``: the signed statement names as many GPUs as the signed manifest, the evidence it
    carries is theirs, and NVIDIA verifies it, together with that of the NVSwitches. The evidence
    answers a number made from this statement and the machine's attested key. Without an answer from
    NVIDIA there is no verdict: chutes-attest's ``VerifierUnavailable`` is passed on."""
    from chutes_attest import gpu_verify
    from chutes_attest.tdx_verify import VerifierUnavailable

    from chutes.entrypoint.confidential import gpu_verifier_problem

    statement, signed = bundle.statement, manifest.gpu
    stated = statement.gpu
    try:
        problem = gpu_verifier_problem()
        if problem is not None:
            raise ValueError(problem)
        if stated is None:
            raise ValueError("the statement names no GPUs")
        if len(stated.gpu_uuids) != signed.count:
            raise ValueError(
                f"the statement names {len(stated.gpu_uuids)} GPUs, the signed manifest {signed.count}"
            )
        devices = gpu_verify.evidence_identities(bundle.nvidia_evidence)
        if [
            device["attestation_certificate_sha256"] for device in devices
        ] != stated.assigned_device_certificate_sha256s:
            raise ValueError("the evidence is not that of the GPUs the statement names")
        if {device["architecture"] for device in devices} != gpu_verify.manifest_architectures(signed):
            raise ValueError("the GPUs are of another architecture than the signed manifest names")
        mode = await gpu_verify.verify_nvidia(
            bundle.nvidia_evidence,
            gpu_verify.gpu_nonce(stated.nvidia_nonce, statement.keys.agent_spki_sha256),
            HARDWARE_TIMEOUT_SECONDS,
            nvswitch_evidence=bundle.nvswitch_evidence,
            gpu_count=signed.count,
        )
        done(ROW_GPUS, True, f"NVIDIA verified {signed.count} of {signed.count}; multi-GPU mode {mode}")
    except VerifierUnavailable:
        raise
    except Exception as exc:  # noqa: BLE001 - anything else is a failed row
        done(ROW_GPUS, False, _reason(exc))


def posture_row(statement, allowed_dev_flags, done, *, gpus=False):
    """Row ``posture``: no development flag outside the profile's allowance, the debug attribute
    off, and GPUs exactly when the signed manifest names some (``gpus``)."""
    posture = statement.posture
    flags = list(posture.dev_flags)
    allowed = set(allowed_dev_flags)
    posture_problems = []
    if not set(flags) <= allowed:
        posture_problems.append("dev_flags")
    if posture.debug_attribute is True:
        posture_problems.append("debug_attribute")
    if (statement.gpu is not None) != gpus:
        posture_problems.append("gpu")
    allowance = sorted(set(flags) & allowed)
    done(
        "posture",
        not posture_problems,
        "differs: " + ", ".join(posture_problems)
        if posture_problems
        else "dev flags: "
        + (
            ", ".join(f"{flag} (development allowance)" for flag in allowance)
            if allowance
            else "none"
        )
        + "; debug attribute off; "
        + ("GPUs as signed" if gpus else "no GPU"),
    )


def relay_row(bundle, done):
    """Row ``relay``: the bundle was relayed by the validator (never the direct listener)."""
    done(
        "relay",
        bundle.relay == "validator",
        "relayed by the validator" if bundle.relay == "validator" else "not relayed by the validator",
    )


async def evaluate(evidence, context, *, now):
    """Every row of the Google Cloud check over ``(evidence, context, now)``; returns
    ``(passed, rows, identity)``: :data:`ROWS_TDX` or :data:`ROWS_SNP` in order (a row whose input
    failed is ``not_run``) and, on a pass, the projected placement identity. ``now`` is
    timezone-aware; a malformed context or manifest raises ``ValueError`` before any row runs. A
    bare-metal context goes to :func:`evaluate_bare_metal`.
    """
    if isinstance(context, dict) and context.get("schema") == BM_CONTEXT_SCHEMA:
        return await evaluate_bare_metal(evidence, context, now=now)
    if not isinstance(now, datetime) or now.tzinfo is None:
        raise ValueError("now must be a timezone-aware datetime")
    validate_context(context)
    from chutes_attest import runtime_verifier
    from chutes_attest.manifest import MeasurementManifest
    from chutes_attest.statement import cert_identity
    from chutes_attest.workload_delegation import leaf_claims

    from chutes.util.placement_identity import identity_mismatches, project_statement_identity

    # MeasurementManifest.load's parse of the in-memory bytes (no file to swap); the platform row
    # reads image_sha256 and measurement_name from the JSON document of the same bytes.
    raw_manifest, document = _manifest(context["manifest_bytes"])
    if context["schema"] == CONTEXT_SCHEMA_V4:
        # The firmware-substituted manifest, re-derived from the signed bytes, their floor and the
        # recorded endorsement; a record that does not re-derive raises before any row runs.
        from chutes.entrypoint import container_firmware

        try:
            document = container_firmware.rederive(
                raw_manifest, context["firmware"], now=now, index=_local_firmware_index(now)
            )
        except container_firmware.ContainerFirmwareRefusal as exc:
            raise ValueError(f"context.firmware does not re-derive ({exc.code}: {exc.text})") from None
        raw_manifest = container_firmware.canonical(document)
    loaded_manifest = MeasurementManifest.model_validate_json(raw_manifest)
    # The expectations are the trust file's pins only; the website's record is compared.
    pins = context["owner_trust"]
    tee_type = document.get("tee_type")
    tdx = tee_type == "tdx"
    names = ROWS_TDX if tdx else ROWS_SNP
    rows = {name: {"row": name, "status": "not_run", "detail": "", "checks": []} for name in names}

    def done(name, passed, detail, checks=None):
        rows[name].update(
            status="pass" if passed else "fail", detail=detail, checks=checks or []
        )

    def result(identity=None):
        ordered = [rows[name] for name in names]
        passed = all(row["status"] == "pass" for row in ordered)
        return passed, ordered, identity if passed else None

    # statement: size, schema, freshness, nonce, binding, keys, signature, envelope, instance.
    bundle = statement_row(evidence, context["nonce"], now, done)
    if bundle is None:
        return result()
    statement = bundle.statement

    if tdx:
        # model_a_identity, then hardware and provider_root (under the token's MR_OWNER).
        verified = _model_a_identity_row(statement, context, loaded_manifest, done)
        if verified is not None:
            await _tdx_hardware_rows(bundle, verified, document, loaded_manifest, now, done)
            _instance_policy_row(
                pins,
                "tdx",
                getattr(verified, "zone", None),
                "the instance the validator's signed identity statement names (Google's "
                "provenance: provider_root)",
                done,
            )
    else:
        # gcp_identity, then hardware (which needs the identity on SEV-SNP).
        gcp_identity = context["expected_gcp_identity"]
        if tee_type == "sev-snp" and gcp_identity is None:
            done(
                "gcp_identity",
                False,
                "a SEV-SNP manifest needs the GCE instance identity: without it any Google AK "
                "would be accepted",
            )
        else:
            done(
                "gcp_identity",
                True,
                "GCE instance identity: "
                + (
                    "/".join(
                        str(gcp_identity.get(key))
                        for key in ("expected_project_id", "expected_zone", "expected_instance_id")
                    )
                    if gcp_identity
                    else "none applies"
                ),
            )
            await gcp_snp_hardware_row(bundle, loaded_manifest, gcp_identity, now, done)
        _instance_policy_row(
            pins,
            "sev-snp",
            (gcp_identity or {}).get("expected_zone"),
            "the GCE instance the website names (Google-attested by the hardware row)",
            done,
        )

    # intent: chutes-attest's own launch-fact, posture and serving-leaf delegation checks, on the
    # trust file's pins (a null chute, created after review, adds no chute check).
    placement_identity = context["placement_identity"]
    image_key = context.get(PURPOSE) == PURPOSE_IMAGE_KEY
    if image_key:
        _image_key_intent_row(bundle, statement, pins, context, ["gcp"], None, done)
    else:
        intent = SimpleNamespace(
            owner=pins["owner"],
            job_id=pins["job_id"],
            chute_id=pins["chute_id"],
            config_id=placement_identity.get("config_id"),
            instance_id=context["instance_id"],
            container_manifest_digest=pins["container_manifest_digest"],
            code_sha256=pins["code_sha256"],
            serving_spki_sha256=context["serving_spki_sha256"],
            providers_allowed=["gcp"],
            allowed_statement_dev_flags=list(context["allowed_dev_flags"]),
            require_agent_private_statement_key=True,
            validator_ss58=None,
            isolated_netuid=None,
            # chutes-attest's container_root_intent: True admits only a root statement, None only a
            # locked-down one; the trust file's pin decides.
            container_root=_intent_container_root(pins),
            # chutes-attest 0.7.0's image_encryption_intent row: the pinned image's config digest,
            # with the owner's key applied (absent: a plain image).
            image_config_digest=(pins.get(IMAGE_ENCRYPTION) or {}).get("config_digest"),
            min_image_version=None,
            min_boot_generation=None,
            min_lease_generation=None,
            release_target_sha256=None,
            e2e_pubkey_sha256=None,
            gpu_uuids=None,
            require_active_release=None,
            receipt_ids=None,
        )
        try:
            sub = _check_rows(runtime_verifier.intent_checks(bundle, intent))
            failed = [row["name"] for row in sub if row["status"] != "pass"]
            done(
                "intent",
                bool(sub) and not failed,
                "failed: " + ", ".join(failed)
                if failed
                else "owner, job, chute, placement, image digest, code hash, posture and the "
                "agent-issued serving leaf",
                sub,
            )
        except Exception as exc:  # noqa: BLE001 - the delegation verifier raises on a bad leaf
            done("intent", False, f"intent verification raised: {_reason(exc)}")

    keys, platform = statement.keys, statement.platform
    done(
        "agent_key",
        keys.agent_spki_sha256 == context["cert_spki_sha256"],
        "the statement's agent key is the attested key this connection is pinned to"
        if keys.agent_spki_sha256 == context["cert_spki_sha256"]
        else "the statement's agent key differs from the attested key this connection is pinned to",
    )

    # The TEE the verified manifest names.
    wanted_tee, label = ("tdx", "GCP TDX") if tdx else ("sev-snp", "GCP SEV-SNP")
    gcp_platform_row(platform, document, pins["platform"], tdx, done)

    named_placement = context["expected_placement"] == {"provider": "gcp", "tee_type": wanted_tee}
    done(
        "expected_placement",
        named_placement,
        f"the website's record names a {label} placement"
        if named_placement
        else f"the website's record does not name a {label} placement",
    )

    statement_value = statement.model_dump(mode="json", by_alias=True)
    leaf_server_id, identity = None, None
    if image_key:
        identity = _image_key_placement_row(statement_value, context, done)
    else:
        try:
            leaf, _, _ = cert_identity(bundle.serving_certificate)
            named = leaf_claims(leaf).get("server_id")
            leaf_server_id = named if isinstance(named, str) and named else None
        except Exception:  # noqa: BLE001 - a leaf without delegation claims names no server
            leaf_server_id = None
        if leaf_server_id is None:
            done("placement", False, "the serving leaf names no server")
        else:
            identity = project_statement_identity(statement_value, leaf_server_id)
            mismatches = identity_mismatches(placement_identity, identity)
            if leaf_server_id != context["server_id"]:
                mismatches = sorted(set(mismatches) | {"server_id"})
            done(
                "placement",
                not mismatches,
                "differs: " + ", ".join(mismatches)
                if mismatches
                else "config, instance, server, both keys and the generations match the connection",
            )

    claims = context["token_placement_claims"]
    if context.get(PURPOSE) == PURPOSE_IMAGE_KEY:
        _token_placement_image_key(claims, done)
    elif claims is None:
        done("token_placement", False, "the connection carries no provisioning token")
    elif identity is None:
        done("token_placement", False, "the statement names no placement to compare")
    else:
        generation = identity.get("generation", {})
        stated = {
            "server_id": identity["server_id"],
            "config_id": identity["config_id"],
            "enrollment_generation": generation.get("enrollment_generation"),
            "placement_generation": generation.get("placement_generation"),
        }
        differs = [
            name
            for name in TOKEN_CLAIM_NAMES
            if claims.get(name) is None or not _same(claims[name], stated[name])
        ]
        done(
            "token_placement",
            not differs,
            "differs: " + ", ".join(differs)
            if differs
            else "the provisioning token names the statement's placement",
        )

    workload = statement.workload
    pinned_chute = pins["chute_id"] is not None
    workload_checks = [
        _sub(
            "job_id",
            workload.job_id == context["job_id"] == pins["job_id"],
            "the statement's job, this connection's and the file's",
        ),
        _sub(
            "owner",
            workload.owner == context["owner"] == pins["owner"],
            "the statement's owner, the paired owner and the file's",
        ),
        _sub("chute_id", workload.chute_id == pins["chute_id"], "the statement's and the file's")
        if pinned_chute
        else {
            "name": "chute_id",
            "status": "skipped",
            "detail": "not pinned in the file (created after review); compared with the "
            "website's record in website_record",
        },
        _sub(
            "container_manifest_digest",
            workload.container_manifest_digest == pins["container_manifest_digest"],
            "the statement's and the file's",
        ),
        _sub(
            "code_sha256",
            workload.code_sha256 == pins["code_sha256"],
            "the statement's and the file's",
        ),
        *_container_root_subs(
            statement_container_root(workload), container_root(pins), "the statement"
        ),
        *_image_encryption_subs(
            statement_image_encryption(workload),
            pins.get(IMAGE_ENCRYPTION),
            expected_key_state(context),
        ),
        *_recorded_placement_subs(statement, pins, loaded_manifest),
    ]
    workload_problems = [item["name"] for item in workload_checks if item["status"] == "fail"]
    done(
        "workload",
        not workload_problems,
        "differs: " + ", ".join(workload_problems)
        if workload_problems
        else (
            "owner, job, chute, image digest and code hash match your trust file"
            if pinned_chute
            else "owner, job, image digest and code hash match your trust file (the chute, "
            "created after review, is compared in website_record)"
        ),
        workload_checks,
    )

    _website_record_row(context["website_record"], pins, context, statement, done)

    posture_row(statement, context["allowed_dev_flags"], done)
    relay_row(bundle, done)
    return result(identity)


# --- the bare-metal context and evaluator -----------------------------------------------------


def _vocabulary_platform(value, keys, name: str) -> dict:
    """A record's platform in the statement's own vocabularies (semantic differences are rows)."""
    platform = _closed(value, keys, name)
    for key, allowed in (
        ("provider", ("gcp", "bare-metal")),
        ("tee_type", ("sev-snp", "tdx")),
        ("deployment_model", ("model-a", "model-b")),
    ):
        if platform[key] not in allowed:
            raise ValueError(f"{name}.{key} must be one of {', '.join(allowed)}")
    _text(platform["release_id"], f"{name}.release_id")
    _hex64(platform["image_sha256"], f"{name}.image_sha256")
    return platform


def _receipt_ids(value, name: str, limit: int) -> list:
    if not isinstance(value, list) or not 1 <= len(value) <= limit:
        raise ValueError(f"{name} must list 1 to {limit} receipt ids")
    for index, item in enumerate(value):
        _hex64(item, f"{name}[{index}]")
    return value


def validate_pool_expectations(value) -> dict:
    """``statement_expectations`` of a bare-metal pool job
    (``chutes.pool-job-statement-expectations.v1``): a closed key set with typed values;
    its platform has five keys (no measurement: the pool places the job on a 4- or 8-vCPU
    profile) and ``receipt_ids`` names the receipts the website accepts. Semantic disagreements
    are rows of :func:`evaluate_bare_metal`. Returns a copy."""
    _closed_root(value, POOL_EXPECTATION_KEYS, "statement_expectations")
    if value["schema"] != POOL_EXPECTATIONS_SCHEMA:
        raise ValueError(f"statement_expectations.schema must be {POOL_EXPECTATIONS_SCHEMA}")
    for name in ("job_id", "owner", "chute_id", "chute_version"):
        _text(value[name], f"statement_expectations.{name}")
    digest = value["container_manifest_digest"]
    if not isinstance(digest, str) or _DIGEST.fullmatch(digest) is None:
        raise ValueError(
            "statement_expectations.container_manifest_digest must be sha256: and 64 lowercase "
            "hexadecimal characters"
        )
    _hex64(value["code_sha256"], "statement_expectations.code_sha256")
    _vocabulary_platform(value["platform"], POOL_PLATFORM_KEYS, "statement_expectations.platform")
    _receipt_ids(value["receipt_ids"], "statement_expectations.receipt_ids", 8)
    recorded = value["recorded_at"]
    if type(recorded) not in (int, float) or not math.isfinite(recorded) or recorded < 0:
        raise ValueError("statement_expectations.recorded_at must be a non-negative number")
    return json.loads(json.dumps(value))


def validate_bm_pins(value) -> dict:
    """``context.owner_trust`` of the bare-metal check (``chutes.owner-trust-pins.bare-metal.v1``,
    ``owner_trust.pins`` of a bare-metal file): a closed key set with typed values; its platform
    names the file's measured profiles (``measurement_names``)."""
    _closed_root(value, BM_PINS_KEYS, "context.owner_trust")
    if value["schema"] != BM_PINS_SCHEMA:
        raise ValueError(f"context.owner_trust.schema must be {BM_PINS_SCHEMA}")
    for name in ("trust_file_sha256", "code_sha256", "manifest_sha256"):
        _hex64(value[name], f"context.owner_trust.{name}")
    for name in ("review_id", "job_id", "owner"):
        _text(value[name], f"context.owner_trust.{name}")
    if (value["chute_id"] is None) != (value["chute_version"] is None):
        raise ValueError("context.owner_trust.chute_id and chute_version must be null together")
    if value["chute_id"] is not None:
        _text(value["chute_id"], "context.owner_trust.chute_id")
        _text(value["chute_version"], "context.owner_trust.chute_version")
    digest = value["container_manifest_digest"]
    if not isinstance(digest, str) or _DIGEST.fullmatch(digest) is None:
        raise ValueError(
            "context.owner_trust.container_manifest_digest must be sha256: and 64 lowercase "
            "hexadecimal characters"
        )
    platform = _vocabulary_platform(
        value["platform"], BM_PLATFORM_KEYS, "context.owner_trust.platform"
    )
    names = platform["measurement_names"]
    if not isinstance(names, list) or not 1 <= len(names) <= 8 or len(set(map(str, names))) != len(
        names
    ):
        raise ValueError(
            "context.owner_trust.platform.measurement_names must list 1 to 8 distinct names"
        )
    for index, item in enumerate(names):
        _text(item, f"context.owner_trust.platform.measurement_names[{index}]")
    return value


def validate_bm_website_record(value) -> dict:
    """``context.website_record`` of the bare-metal check: the Connect answer's ``review_id`` and
    the website's pool record (``chutes.pool-job-statement-expectations.v1``), each possibly
    null."""
    _closed(value, WEBSITE_RECORD_KEYS, "context.website_record")
    if value["review_id"] is not None:
        _text(value["review_id"], "context.website_record.review_id")
    if value["statement_expectations"] is not None:
        validate_pool_expectations(value["statement_expectations"])
    return value


def validate_receipt_block(value) -> dict:
    """``context.receipt``: closed keys and types; ``anchors`` the file's key
    material and its transparency checkpoint, null or the receipt's own
    (``receipt_anchors.validate_saved_checkpoint``; closed; no key is parsed here, the ``receipt``
    row checks them), ``policy`` closed, exactly one receipt with a 64-hex id and ``receipt_ids``
    equal to ``[receipts[0].receipt_id]``. The document's digest is not recomputed here: that is
    the ``receipt`` row's ``receipt_digest``."""
    from chutes.entrypoint import receipt_anchors
    from chutes.entrypoint.owner_trust import validate_receipts

    _closed(value, RECEIPT_BLOCK_KEYS, "context.receipt")
    anchors = _closed(value["anchors"], RECEIPT_ANCHOR_KEYS, "context.receipt.anchors")
    receipt_anchors.validate_key_anchors(anchors, "context.receipt.anchors")
    receipt_anchors.validate_policy(value["policy"], "context.receipt.policy")
    validate_receipts(
        value["receipt_ids"], value["receipts"], "context.receipt", content_address=False
    )
    receipt_anchors.validate_saved_checkpoint(
        anchors["transparency_checkpoint"],
        value["receipts"][0],
        "context.receipt.anchors.transparency_checkpoint",
    )
    return value


def validate_bm_context(context) -> None:
    """The closed context ``chutes.bm-statement-context.v1`` (the Google Cloud context v3 without
    ``expected_gcp_identity`` and ``model_a_identity``; ``owner_trust``: :func:`validate_bm_pins`;
    ``website_record``: :func:`validate_bm_website_record`; ``receipt``:
    :func:`validate_receipt_block`), or ``ValueError`` before any row runs. Credential-free: the
    token's claims only, as on Google Cloud."""
    purpose = {PURPOSE} if isinstance(context, dict) and PURPOSE in context else set()
    _closed(context, BM_CONTEXT_KEYS | purpose, "context")
    if context["schema"] != BM_CONTEXT_SCHEMA:
        raise ValueError(f"context.schema must be {BM_CONTEXT_SCHEMA}")
    for name in ("job_id", "owner", "server_id", "instance_id"):
        _text(context[name], f"context.{name}")
    for name in ("cert_spki_sha256", "serving_spki_sha256", "nonce"):
        _hex64(context[name], f"context.{name}")
    if not isinstance(context["placement_identity"], dict):
        raise ValueError("context.placement_identity must be a JSON object")
    claims = context["token_placement_claims"]
    if claims is not None:
        _closed(claims, TOKEN_CLAIM_NAMES, "context.token_placement_claims")
        for name, value in claims.items():
            if value is not None and not _claim_value(value):
                raise ValueError(
                    f"context.token_placement_claims.{name} must be null, a string or an integer"
                )
    placement = context["expected_placement"]
    if placement is not None:
        _closed(placement, ("provider", "tee_type"), "context.expected_placement")
        if any(item is not None and not isinstance(item, str) for item in placement.values()):
            raise ValueError("context.expected_placement values must be strings or null")
    _manifest(context["manifest_bytes"])
    validate_bm_pins(context["owner_trust"])
    validate_bm_website_record(context["website_record"])
    _validate_purpose(context, context["owner_trust"])
    flags = context["allowed_dev_flags"]
    if not isinstance(flags, list) or flags not in ([], list(DEV_STATEMENT_FLAGS)):
        raise ValueError(
            "context.allowed_dev_flags must be [] or [" + ", ".join(DEV_STATEMENT_FLAGS) + "]"
        )
    validate_receipt_block(context["receipt"])


BM_CAPTURE_KEYS = frozenset({"schema", "evidence", "context", "now", "passed", "rows"})


def validate_bm_capture(value) -> dict:
    """A saved ``gcpx.g4b2-capture.v1``: exactly ``(evidence, context, now)`` and the rows and
    verdict :func:`evaluate_bare_metal` gave (closed keys; a valid bare-metal context; an aware ISO
    time; :data:`ROWS_BM_SNP` in order with their statuses; ``passed`` equal to every row
    passing). Raises ``ValueError``."""
    _closed(value, BM_CAPTURE_KEYS, "the capture")
    if value["schema"] != BM_CAPTURE_SCHEMA:
        raise ValueError(f"the capture's schema is not {BM_CAPTURE_SCHEMA}")
    if not isinstance(value["evidence"], dict):
        raise ValueError("the capture's evidence must be a JSON object")
    validate_bm_context(value["context"])
    try:
        moment = datetime.fromisoformat(str(value["now"]).replace("Z", "+00:00"))
    except ValueError:
        moment = None
    if not isinstance(value["now"], str) or moment is None or moment.tzinfo is None:
        raise ValueError("the capture's now must be an ISO time with a timezone")
    rows = value["rows"]
    if (
        not isinstance(rows, list)
        or [row.get("row") if isinstance(row, dict) else None for row in rows]
        != list(bare_metal_rows(_manifest(value["context"]["manifest_bytes"])[1]))
        or any(
            set(row) != {"row", "status", "detail", "checks"}
            or row["status"] not in ("pass", "fail", "not_run")
            or not isinstance(row["detail"], str)
            or not isinstance(row["checks"], list)
            for row in rows
        )
    ):
        raise ValueError("the capture's rows are not the bare-metal check's rows")
    if type(value["passed"]) is not bool or value["passed"] != all(
        row["status"] == "pass" for row in rows
    ):
        raise ValueError("the capture's passed is not every row passing")
    return value


def _not_run(names, detail) -> list:
    return [{"name": name, "status": "not_run", "detail": detail} for name in names]


def _bm_receipt_row(receipt, block, done, *, site):
    """Row ``receipt``: the file's receipt verified under the file's anchors, policy and saved
    transparency checkpoint by ``receipt_anchors.verify`` (no log rows at Connect). ``site`` names
    the keys as the site's own. Returns ``verify``'s result on a pass (its verified payload digests
    feed ``receipt_binding``'s ``dev_identity``), else None."""
    from chutes.entrypoint import receipt_anchors

    policy = block["policy"]
    try:
        verified = receipt_anchors.verify(
            receipt,
            block["anchors"],
            policy,
            transparency_checkpoint=block["anchors"]["transparency_checkpoint"],
        )
    except receipt_anchors.ReceiptAnchorsError as exc:
        done(
            "receipt",
            False,
            exc.text,
            [{"name": exc.check, "status": "fail", "detail": exc.detail}],
        )
        return None
    except Exception as exc:  # noqa: BLE001 - no verdict is a failed row
        done("receipt", False, f"receipt verification raised: {_reason(exc)}")
        return None
    states, document = verified["checks"], receipt["document"]
    reproduction = len((document.get("reproduction") or {}).get("records") or [])
    qualification = len((document.get("qualification") or {}).get("bundles") or [])
    count = len(verified["verified_payload_sha256"])
    sub = []
    for name in (*receipt_anchors.RECEIPT_CHECKS, receipt_anchors.INPROCESS_CHECK):
        state = states.get(name)
        if name == "receipt_transparency" and state == "skipped":
            waived = policy["require_transparency"] is False
            sub.append(
                {
                    "name": name,
                    "status": "skipped" if waived else "fail",
                    "detail": TRANSPARENCY_WAIVED if waived else "skipped, but your policy requires it",
                }
            )
            continue
        ok, detail = state == "passed", ""
        if not ok:
            detail = f"chutes-attest reported {state!r}"
        elif name == "receipt_reproduction_signature" and reproduction == 0:
            detail = NO_REPRODUCTION_RECORDS.format(
                waived=WAIVED if policy["require_reproduced"] is False else ""
            )
        elif name == "receipt_qualification_signature" and qualification == 0:
            detail = NO_QUALIFICATION_RECORDS.format(
                waived=WAIVED if policy["require_hardware_qualified"] is False else ""
            )
        elif name == receipt_anchors.INPROCESS_CHECK:
            detail = INPROCESS_DETAIL.format(count=count)
        sub.append(_sub(name, ok, detail))
    failed = [row["name"] for row in sub if row["status"] == "fail"]
    waivers = [
        text
        for flag, text in (
            ("require_transparency", "transparency log"),
            ("require_hardware_qualified", "hardware qualification"),
            ("require_reproduced", "independent reproduction"),
        )
        if policy[flag] is False
    ]
    done(
        "receipt",
        not failed,
        "differs: " + ", ".join(failed)
        if failed
        else f"receipt {receipt['receipt_id']} for release {document.get('release_id')} under "
        + (
            "this site's receipt, provenance and L0 keys in your trust file"
            if site
            else "your trust file's receipt, provenance and L0 keys"
        )
        + f"; {count} signed records verified in-process; waived by policy: "
        + (", ".join(waivers) or "none"),
        sub,
    )
    return None if failed else verified


def _dev_identity_check(receipt, verified, policy) -> dict:
    """``receipt_binding``'s ``dev_identity``: the chute provenance's
    ``build_identity.dev_identity``, read only from the payload the in-process verifier verified
    (``receipt_anchors.verified_provenance``); true passes only with ``allow_dev_identity``."""
    from chutes.entrypoint import receipt_anchors

    if verified is None:
        return {
            "name": "dev_identity",
            "status": "not_run",
            "detail": "not read: the receipt row did not verify the release's signed provenance",
        }
    provenance = receipt_anchors.verified_provenance(receipt, "chute", verified)
    if provenance is None:
        return _sub(
            "dev_identity",
            False,
            "the release's chute provenance is not a record the in-process verifier verified",
        )
    build = provenance.get("build_identity")
    value = build.get("dev_identity") if isinstance(build, dict) else None
    if value is True:
        if policy["allow_dev_identity"] is True:
            return _sub("dev_identity", True, DEV_IDENTITY_ACCEPTED)
        return _sub(
            "dev_identity",
            False,
            "the release's signed chute provenance marks a development build "
            "(build_identity.dev_identity true); your trust file's policy does not accept one",
        )
    if value is None or value is False:
        return _sub("dev_identity", True, DEV_IDENTITY_ABSENT)
    return _sub("dev_identity", False, "build_identity.dev_identity is not a boolean")


def _bm_receipt_binding_row(bundle, statement_value, receipt, block, verified, manifest, document,
                            pins, done):
    """Row ``receipt_binding``: sub-checks ``relayed_id`` (chutes-attest filters by a non-null id
    only), ``selected`` (``select_receipt`` over the file's receipt ids and policy),
    ``launch_profile``, ``cpu_device_scope``, ``measurement``, ``image`` and ``dev_identity``. A
    failed ``relayed_id`` or ``selected`` leaves the later ones ``not_run``, which does not fail
    the row."""
    from chutes_attest import runtime_verifier
    from chutes_attest.intent import select_receipt

    policy = block["policy"]
    later = ("selected", "launch_profile", "cpu_device_scope", "measurement", "image", "dev_identity")
    relayed, wanted = bundle.receipt_id, block["receipt_ids"][0]
    if relayed is None or relayed != wanted:
        done(
            "receipt_binding",
            False,
            "differs: relayed_id",
            [
                _sub(
                    "relayed_id",
                    False,
                    "the relay names no receipt"
                    if relayed is None
                    else f"the relay names another receipt ({relayed})",
                ),
                *_not_run(later, "not run: the relayed receipt is not your trust file's"),
            ],
        )
        return
    sub = [_sub("relayed_id", True, "the relay names your trust file's receipt")]
    intent = SimpleNamespace(
        receipt_ids=list(block["receipt_ids"]),
        providers_allowed=["bare-metal"],
        require_hardware_qualified=policy["require_hardware_qualified"],
        require_reproduced=policy["require_reproduced"],
        release_target_sha256=None,
    )
    try:
        selected = select_receipt([receipt], statement_value, intent, envelope_receipt_id=relayed)
    except Exception as exc:  # noqa: BLE001 - every refusal fails the sub-check
        done(
            "receipt_binding",
            False,
            "differs: selected",
            [*sub, _sub("selected", False, _reason(exc)), *_not_run(later[1:], "not run: no receipt selected")],
        )
        return
    sub.append(
        _sub(
            "selected",
            True,
            "your trust file's receipt names this release, image, measurement, provider and TEE",
        )
    )
    receipt_document = selected.document
    platform = bundle.statement.platform
    # select_receipt matched exactly one such pin.
    pin = next(
        row
        for row in receipt_document["expected_measurements"]
        if row["name"] == platform.measurement_name
        and row["image_sha256"] == platform.image_sha256
        and row["provider"] == platform.provider
        and row["tee_type"] == platform.tee_type
    )
    try:
        for check in runtime_verifier.receipt_platform_checks(bundle, receipt_document, pin):
            sub.append(_sub(check.name, check.passed, str(getattr(check, "detail", "") or "")))
    except Exception as exc:  # noqa: BLE001
        sub.append(_sub("launch_profile", False, f"the receipt's launch profile raised: {_reason(exc)}"))
    tdx = platform.tee_type == "tdx"
    try:
        if tdx:
            # MRTD and RTMR0-3 (the receipt's runtime RTMR3, never its boot value).
            expected = runtime_verifier.measurement_manifest(pin, platform).measurements
            verified_tdx = manifest.measurements
            wanted = expected.as_upper() if expected is not None else {}
            measured = verified_tdx.as_upper() if verified_tdx is not None else {}
            differs = [
                name
                for name in TDX_PIN_REGISTERS
                if expected is None or verified_tdx is None or wanted[name] != measured[name]
            ]
            passed_detail = (
                "the receipt's signed MRTD and RTMR0-3 (runtime RTMR3) are the verified "
                "manifest's"
            )
        else:
            expected = runtime_verifier.measurement_manifest(pin, platform).snp
            verified_snp = manifest.snp
            differs = [
                name
                for name in SNP_PIN_FIELDS
                if expected is None
                or verified_snp is None
                or getattr(expected, name) != getattr(verified_snp, name)
            ]
            passed_detail = (
                "the receipt's signed measurement, policy, processor model, TCB floor, VMPL "
                "and ID key are the verified manifest's"
            )
        sub.append(
            _sub(
                "measurement",
                not differs,
                "differs: " + ", ".join(differs) if differs else passed_detail,
            )
        )
    except Exception as exc:  # noqa: BLE001
        sub.append(_sub("measurement", False, f"the receipt's measurement raised: {_reason(exc)}"))
    sub.append(
        _sub(
            "image",
            pin["image_sha256"]
            == document.get("image_sha256")
            == pins["platform"]["image_sha256"]
            == platform.image_sha256,
            "the receipt's pin, the verified manifest and your trust file name the same image",
        )
    )
    sub.append(_dev_identity_check(receipt, verified, policy))
    failed = [item["name"] for item in sub if item["status"] == "fail"]
    skipped = [item["name"] for item in sub if item["status"] == "not_run"]
    done(
        "receipt_binding",
        not failed,
        "differs: " + ", ".join(failed)
        if failed
        else "the relay names your receipt; it selects this release, image and measurement, its "
        "launch profile and device scope, and pins the verified manifest's "
        + ("TDX measurements" if tdx else "SNP measurement")
        + (f" ({', '.join(skipped)} not run)" if skipped else ""),
        sub,
    )


def _bm_website_record_row(record, pins, context, statement, receipt_ids, done):
    """Row ``website_record`` of the bare-metal check: the Google Cloud rule over the website's pool
    record, whose platform has five keys, plus its ``receipt_ids`` (your trust file's)."""
    expectations = record["statement_expectations"]
    if expectations is None:
        done(
            "website_record",
            False,
            "the website names no launch record for this job",
            [_sub("present", False, "the website's answer carries no statement_expectations")],
        )
        return
    platform_differs = sorted(
        name
        for name in POOL_PLATFORM_KEYS
        if not _same(expectations["platform"][name], pins["platform"][name])
    )
    sub = [
        _sub("present", True, "the website names a launch record for this job"),
        _sub(
            "review_id",
            _same(record["review_id"], pins["review_id"]),
            "the website's review and your trust file's",
        ),
        _sub(
            "job_id",
            _same(expectations["job_id"], pins["job_id"])
            and _same(pins["job_id"], context["job_id"]),
            "the website's job, your trust file's and this connection's",
        ),
        _sub("owner", _same(expectations["owner"], pins["owner"]), "the website's and the file's"),
        _sub(
            "container_manifest_digest",
            _same(expectations["container_manifest_digest"], pins["container_manifest_digest"]),
            "the website's and the file's",
        ),
        _sub(
            "code_sha256",
            _same(expectations["code_sha256"], pins["code_sha256"]),
            "the website's and the file's",
        ),
        _sub(
            "platform",
            not platform_differs,
            "differs: " + ", ".join(platform_differs)
            if platform_differs
            else "the website's and the file's",
        ),
        _sub(
            "receipt_ids",
            _same(expectations["receipt_ids"], list(receipt_ids)),
            "the website's accepted receipts and your trust file's",
        ),
        *_container_root_subs(
            container_root(expectations), container_root(pins), "the website's launch record"
        ),
        *_image_record_subs(expectations, pins),
    ]
    if pins["chute_id"] is not None:
        sub += [
            _sub(
                "chute_id",
                _same(expectations["chute_id"], pins["chute_id"]),
                "the website's and the file's",
            ),
            _sub(
                "chute_version",
                _same(expectations["chute_version"], pins["chute_version"]),
                "the website's and the file's",
            ),
        ]
    else:
        sub.append(
            _sub(
                "chute_id",
                _same(statement.workload.chute_id, expectations["chute_id"]),
                "chute (website-named, created after review): the statement's and the website's",
            )
        )
    failed = [item["name"] for item in sub if item["status"] != "pass"]
    done(
        "website_record",
        not failed,
        "differs: " + ", ".join(failed)
        if failed
        else "the website's launch record matches your trust file",
        sub,
    )


async def evaluate_bare_metal(evidence, context, *, now):
    """Every row of the bare-metal check over ``(evidence, context, now)``; returns
    ``(passed, rows, identity)`` as :func:`evaluate`, with :data:`ROWS_BM_SNP` and the trust file's
    receipt as a further expectation. Apart from chutes-attest's network checks the rows are a pure
    function of the inputs (the provenance signatures are verified in-process, no cosign). A
    malformed context or manifest raises ``ValueError`` before any row runs."""
    if not isinstance(now, datetime) or now.tzinfo is None:
        raise ValueError("now must be a timezone-aware datetime")
    validate_bm_context(context)
    from chutes_attest import runtime_verifier
    from chutes_attest.manifest import MeasurementManifest
    from chutes_attest.statement import cert_identity
    from chutes_attest.workload_delegation import leaf_claims

    from chutes.util.placement_identity import identity_mismatches, project_statement_identity

    raw_manifest, document = _manifest(context["manifest_bytes"])
    loaded_manifest = MeasurementManifest.model_validate_json(raw_manifest)
    pins, block = context["owner_trust"], context["receipt"]
    policy, receipt = block["policy"], block["receipts"][0]
    names = bare_metal_rows(document)
    rows = {name: {"row": name, "status": "not_run", "detail": "", "checks": []} for name in names}

    def done(name, passed, detail, checks=None):
        rows[name].update(status="pass" if passed else "fail", detail=detail, checks=checks or [])

    def result(identity=None):
        ordered = [rows[name] for name in names]
        passed = all(row["status"] == "pass" for row in ordered)
        return passed, ordered, identity if passed else None

    bundle = statement_row(evidence, context["nonce"], now, done)
    if bundle is None:
        return result()
    statement = bundle.statement

    # hardware: AMD only on bare-metal SEV-SNP, Intel only on bare-metal TDX (the file's TEE); no
    # Google root and no instance identity.
    file_tee = pins["platform"]["tee_type"]
    await bm_hardware_row(bundle, loaded_manifest, file_tee, now, done)
    gpus = ROW_GPUS in names
    if gpus:
        await bm_gpu_row(bundle, loaded_manifest, done)

    verified = _bm_receipt_row(receipt, block, done, site=site_check(context))
    statement_value = statement.model_dump(mode="json", by_alias=True)
    _bm_receipt_binding_row(
        bundle, statement_value, receipt, block, verified, loaded_manifest, document, pins, done
    )

    try:
        check = runtime_verifier.release_check(
            bundle, SimpleNamespace(require_active_release=policy["require_active_release"])
        )
        done("release", check.passed is True, str(getattr(check, "detail", "") or ""))
    except Exception as exc:  # noqa: BLE001
        done("release", False, f"release verification raised: {_reason(exc)}")

    placement_identity = context["placement_identity"]
    image_key = context.get(PURPOSE) == PURPOSE_IMAGE_KEY
    if image_key:
        _image_key_intent_row(bundle, statement, pins, context, ["bare-metal"], policy["min_image_version"], done)
    else:
        intent = SimpleNamespace(
            owner=pins["owner"],
            job_id=pins["job_id"],
            chute_id=pins["chute_id"],
            config_id=placement_identity.get("config_id"),
            instance_id=context["instance_id"],
            container_manifest_digest=pins["container_manifest_digest"],
            code_sha256=pins["code_sha256"],
            serving_spki_sha256=context["serving_spki_sha256"],
            providers_allowed=["bare-metal"],
            allowed_statement_dev_flags=list(context["allowed_dev_flags"]),
            require_agent_private_statement_key=True,
            validator_ss58=None,
            isolated_netuid=None,
            # As in evaluate (the container_root_intent row).
            container_root=_intent_container_root(pins),
            # chutes-attest 0.7.0's image_encryption_intent row: the pinned image's config digest,
            # with the owner's key applied (absent: a plain image).
            image_config_digest=(pins.get(IMAGE_ENCRYPTION) or {}).get("config_digest"),
            min_image_version=policy["min_image_version"],
            min_boot_generation=None,
            min_lease_generation=None,
            release_target_sha256=None,
            e2e_pubkey_sha256=None,
            gpu_uuids=None,
            require_active_release=None,
            receipt_ids=None,
        )
        try:
            sub = _check_rows(runtime_verifier.intent_checks(bundle, intent))
            failed = [row["name"] for row in sub if row["status"] != "pass"]
            done(
                "intent",
                bool(sub) and not failed,
                "failed: " + ", ".join(failed)
                if failed
                else "owner, job, chute, placement, image digest, code hash, posture and the "
                "agent-issued serving leaf",
                sub,
            )
        except Exception as exc:  # noqa: BLE001 - the delegation verifier raises on a bad leaf
            done("intent", False, f"intent verification raised: {_reason(exc)}")

    keys, platform = statement.keys, statement.platform
    done(
        "agent_key",
        keys.agent_spki_sha256 == context["cert_spki_sha256"],
        "the statement's agent key is the attested key this connection is pinned to"
        if keys.agent_spki_sha256 == context["cert_spki_sha256"]
        else "the statement's agent key differs from the attested key this connection is pinned to",
    )

    bm_platform_row(platform, document, pins["platform"], file_tee, done)

    named_placement = context["expected_placement"] in BM_EXPECTED_PLACEMENTS_BY_TEE.get(
        file_tee, ()
    )
    tee_name = BM_TEE_NAMES.get(file_tee, file_tee)
    done(
        "expected_placement",
        named_placement,
        f"the website's record names a bare-metal {tee_name} placement"
        if named_placement
        else f"the website's record does not name a bare-metal {tee_name} placement",
    )

    leaf_server_id, identity = None, None
    if image_key:
        identity = _image_key_placement_row(statement_value, context, done)
    else:
        try:
            leaf, _, _ = cert_identity(bundle.serving_certificate)
            named = leaf_claims(leaf).get("server_id")
            leaf_server_id = named if isinstance(named, str) and named else None
        except Exception:  # noqa: BLE001 - a leaf without delegation claims names no server
            leaf_server_id = None
        if leaf_server_id is None:
            done("placement", False, "the serving leaf names no server")
        else:
            identity = project_statement_identity(statement_value, leaf_server_id)
            mismatches = identity_mismatches(placement_identity, identity)
            if leaf_server_id != context["server_id"]:
                mismatches = sorted(set(mismatches) | {"server_id"})
            done(
                "placement",
                not mismatches,
                "differs: " + ", ".join(mismatches)
                if mismatches
                else "config, instance, server, both keys and the generations match the connection",
            )

    claims = context["token_placement_claims"]
    if context.get(PURPOSE) == PURPOSE_IMAGE_KEY:
        _token_placement_image_key(claims, done)
    elif claims is None:
        done("token_placement", False, "the connection carries no provisioning token")
    elif identity is None:
        done("token_placement", False, "the statement names no placement to compare")
    else:
        generation = identity.get("generation", {})
        stated = {
            "server_id": identity["server_id"],
            "config_id": identity["config_id"],
            "enrollment_generation": generation.get("enrollment_generation"),
            "placement_generation": generation.get("placement_generation"),
        }
        differs = [
            name
            for name in TOKEN_CLAIM_NAMES
            if claims.get(name) is None or not _same(claims[name], stated[name])
        ]
        done(
            "token_placement",
            not differs,
            "differs: " + ", ".join(differs)
            if differs
            else "the provisioning token names the statement's placement",
        )

    workload = statement.workload
    pinned_chute = pins["chute_id"] is not None
    workload_checks = [
        _sub(
            "job_id",
            workload.job_id == context["job_id"] == pins["job_id"],
            "the statement's job, this connection's and the file's",
        ),
        _sub(
            "owner",
            workload.owner == context["owner"] == pins["owner"],
            "the statement's owner, the paired owner and the file's",
        ),
        _sub("chute_id", workload.chute_id == pins["chute_id"], "the statement's and the file's")
        if pinned_chute
        else {
            "name": "chute_id",
            "status": "skipped",
            "detail": "not pinned in the file (created after review); compared with the "
            "website's record in website_record",
        },
        _sub(
            "container_manifest_digest",
            workload.container_manifest_digest == pins["container_manifest_digest"],
            "the statement's and the file's",
        ),
        _sub(
            "code_sha256",
            workload.code_sha256 == pins["code_sha256"],
            "the statement's and the file's",
        ),
        *_container_root_subs(
            statement_container_root(workload), container_root(pins), "the statement"
        ),
        *_image_encryption_subs(
            statement_image_encryption(workload),
            pins.get(IMAGE_ENCRYPTION),
            expected_key_state(context),
        ),
        *_recorded_placement_subs(statement, pins, loaded_manifest),
    ]
    workload_problems = [item["name"] for item in workload_checks if item["status"] == "fail"]
    done(
        "workload",
        not workload_problems,
        "differs: " + ", ".join(workload_problems)
        if workload_problems
        else (
            "owner, job, chute, image digest and code hash match your trust file"
            if pinned_chute
            else "owner, job, image digest and code hash match your trust file (the chute, "
            "created after review, is compared in website_record)"
        ),
        workload_checks,
    )

    _bm_website_record_row(
        context["website_record"], pins, context, statement, block["receipt_ids"], done
    )

    posture_row(statement, context["allowed_dev_flags"], done, gpus=gpus)
    relay_row(bundle, done)
    return result(identity)


def dev_build_accepted(rows) -> bool:
    """A passing bare-metal check's ``receipt_binding`` accepted a development build."""
    for row in rows:
        if row.get("row") == "receipt_binding":
            return any(
                check.get("name") == "dev_identity"
                and check.get("status") == "pass"
                and check.get("detail") == DEV_IDENTITY_ACCEPTED
                for check in row.get("checks") or []
            )
    return False


# --- the live check ---------------------------------------------------------------------------


def _sub_check_line(row, check) -> str:
    """One sub-check of the details table, as it is. The bare-metal ``receipt`` row's
    sub-checks read in chutes-attest's state words (``<check>: passed``, ``passed: no records
    (...; waived by policy)``, ``skipped: ...``)."""
    if row["row"] == "receipt":
        word = RECEIPT_STATE_WORDS.get(check["status"], check["status"])
        return f"{check['name']}: {word}" + (f": {check['detail']}" if check["detail"] else "")
    return f"{check['name']}: {check['status'].upper()}" + (
        f" {check['detail']}" if check["detail"] else ""
    )


def _render(rows, *, only_failed: bool, details: bool, out=None) -> None:
    """The rows as a table on ``out`` (the console's standard output by default)."""
    from rich.table import Table

    from chutes.entrypoint.confidential import _console_text, console

    marks = {
        "pass": "[green]PASS[/green]",
        "fail": "[red]FAIL[/red]",
        "not_run": "[yellow]NOT RUN[/yellow]",
    }
    table = Table(title="Runtime statement check")
    table.add_column("row", style="bold")
    table.add_column("result")
    table.add_column("detail", overflow="fold")
    for row in rows:
        # A failure's summary lists the failing rows.
        if only_failed and row["status"] != "fail":
            continue
        lines = [row["detail"]]
        if details:
            lines += [_sub_check_line(row, check) for check in row["checks"]]
        table.add_row(
            _console_text(row["row"]),
            marks[row["status"]],
            _console_text("\n".join(line for line in lines if line), keep_newlines=True),
        )
    (out or console).print(table)


def _refuse(message: str) -> None:
    from chutes import cli_contract
    from chutes.entrypoint.confidential import _printable

    typer.echo(_printable(message), err=True)
    typer.echo(FAILED_LINE, err=True)
    raise cli_contract.stop(cli_contract.EXIT_VERIFICATION, "verification_failed", _printable(message))


def _incomplete(exc) -> None:
    """The check ended without a verdict, which never passes. Only when NVIDIA gave no answer about
    the GPUs is it worth trying again."""
    from chutes.entrypoint import confidential as c

    unavailable = c._verifier_unavailable_class()
    if unavailable is None or not isinstance(exc, unavailable):
        _refuse(f"The runtime statement check could not complete: {_reason(exc)}")
    typer.echo(
        c._printable(
            "No verdict about this machine's GPUs, because NVIDIA's service gave no answer. Nothing was "
            f"sent to the machine. Try again in a few minutes. ({_reason(exc)})"
        ),
        err=True,
    )
    raise c._no_verdict()


def _client_too_old(text: str) -> None:
    """A refusal before the fetch because this computer's verifier or the check cannot read what
    the machine states: exit 1 (``verifier_unsupported``)."""
    from chutes import cli_contract

    typer.echo(text, err=True)
    raise cli_contract.stop(cli_contract.EXIT_ERROR, "verifier_unsupported", text)


def _evidence_unavailable(exc) -> None:
    """The website did not hand over the runtime statement: the exit of its HTTP status or code
    (a rate limit 11, a platform error 12), never a verification failure."""
    from chutes import cli_contract
    from chutes.entrypoint.confidential import _printable

    typer.echo(_printable(exc), err=True)
    cli_contract.fail(exc, printed=True)


def _not_verified() -> None:
    from chutes import cli_contract

    typer.echo(FAILED_LINE, err=True)
    raise cli_contract.stop(cli_contract.EXIT_VERIFICATION, "verification_failed", FAILED_LINE)


def _fetch(fetch_runtime_evidence, context: dict) -> dict:
    """The website's evidence for the context's job and nonce: Connect's request unchanged, the
    image-key check's with ``purpose: image-key``."""
    if context.get(PURPOSE) == PURPOSE_IMAGE_KEY:
        return fetch_runtime_evidence(context["job_id"], context["nonce"], purpose=PURPOSE_IMAGE_KEY)
    return fetch_runtime_evidence(context["job_id"], context["nonce"])


def fetch_while_starting(context: dict, *, fresh_nonce: bool) -> dict:
    """The website's evidence for the context's job and nonce, asked again after a
    :data:`STARTING_REFUSALS` answer, after each of :data:`STARTING_DELAYS` (never sooner than its
    ``Retry-After``) while inside :data:`STARTING_WINDOW_SECONDS`. With ``fresh_nonce`` each new ask
    uses a new nonce, written to ``context["nonce"]`` (the validator spends a nonce once it starts a
    collection). Any other refusal, or the last starting one, is raised unchanged."""
    from chutes.entrypoint.website_auth import RuntimeEvidenceUnavailable, fetch_runtime_evidence

    deadline = time.monotonic() + STARTING_WINDOW_SECONDS
    waits, announced = iter(STARTING_DELAYS), False
    while True:
        try:
            return _fetch(fetch_runtime_evidence, context)
        except RuntimeEvidenceUnavailable as exc:
            delay = next(waits, None)
            if (exc.status, exc.code) not in STARTING_REFUSALS or delay is None:
                raise
            if exc.code == STARTING_CODE and exc.retry_after is not None:
                delay = max(delay, exc.retry_after)
            if time.monotonic() + delay > deadline:
                raise
        if not announced:
            typer.echo(STARTING_LINE, err=True)
            announced = True
        time.sleep(delay)
        if fresh_nonce:
            context["nonce"] = secrets.token_hex(32)


def _require_root_reader(pins) -> None:
    """A trust file pinned to root needs a chutes-attest that reads ``workload.container_root``;
    an older one would refuse the statement with a model error. Refused before the fetch."""
    if container_root(pins) and not attest_reads_container_root():
        _client_too_old(ROOT_ATTEST_LINE)


def _verified_root(evidence, pins) -> bool:
    """After a pass: the verified statement and the trust file both name root inside the container
    (the ``workload`` row made them equal; both are read, so neither alone grants root)."""
    statement = evidence.get("statement") if isinstance(evidence, dict) else None
    workload = statement.get("workload") if isinstance(statement, dict) else None
    return (
        container_root(pins)
        and isinstance(workload, dict)
        and workload.get(CONTAINER_ROOT) is True
    )


def manifest_runtime_events(manifest_bytes) -> bool:
    """Whether the signed manifest's document names ``runtime_events`` (read from its bytes, so an
    older chutes-attest that ignores the block cannot hide it)."""
    try:
        document = json.loads(manifest_bytes)
    except (TypeError, ValueError):
        return False
    return isinstance(document, dict) and document.get("runtime_events") is not None


def attest_reads_runtime_events() -> bool:
    """The installed chutes-attest replays runtime events: its protocol module, the statement's
    ``runtime_events`` field and the manifest's block."""
    try:
        import chutes_attest.runtime_events  # noqa: F401
        from chutes_attest.manifest import MeasurementManifest
        from chutes_attest.statement import RuntimeStatementV1
    except ImportError:
        return False
    return (
        "runtime_events" in RuntimeStatementV1.model_fields
        and "runtime_events" in MeasurementManifest.model_fields
    )


def runtime_events_problem(manifest_bytes) -> Optional[str]:
    """Before any connection: a manifest naming runtime events needs a chutes-attest that replays
    them; under :data:`REQUIRE_RUNTIME_EVENTS` a manifest without them is refused."""
    if manifest_runtime_events(manifest_bytes):
        return None if attest_reads_runtime_events() else RUNTIME_EVENTS_ATTEST_LINE
    return RUNTIME_EVENTS_REQUIRED_LINE if REQUIRE_RUNTIME_EVENTS else None


def _require_runtime_events_reader(manifest_bytes) -> None:
    problem = runtime_events_problem(manifest_bytes)
    if problem is not None:
        _client_too_old(problem)


def _runtime_events_missing_subs(manifest, present) -> list:
    """Failing sub-checks for the runtime-events rows a manifest naming runtime events requires
    and chutes-attest did not return."""
    if getattr(manifest, "runtime_events", None) is None:
        return []
    return [
        _sub(name, False, "chutes-attest returned no such sub-check")
        for name in RUNTIME_EVENTS_SUBCHECKS
        if name not in present
    ]


def recorded_placement(statement, manifest):
    """The open placement of the statement's verified runtime event log (``State.current``), or
    None when the manifest names no runtime events. Raises when the log does not read."""
    if getattr(manifest, "runtime_events", None) is None:
        return None
    from chutes_attest import runtime_events as rt
    from chutes_attest import runtime_verifier

    log = getattr(statement, "runtime_events", None)
    if log is None:
        raise ValueError("the statement carries no runtime event log")
    register, baseline = runtime_verifier.runtime_events_register(manifest)
    events = rt.parse_log(
        log.model_dump(mode="json", by_alias=True), register=register, baseline=baseline
    )
    state = rt.evaluate(events, agent_spki_sha256=statement.keys.agent_spki_sha256)
    return state


def _recorded_placement_subs(statement, pins, manifest) -> list:
    """The ``workload`` row's ``recorded_placement`` sub-check: the placement the machine recorded
    in its runtime register before any key names the trust file's owner, job, image digest and
    code hash. None without runtime events (no sub-check)."""
    try:
        state = recorded_placement(statement, manifest)
    except Exception as exc:  # noqa: BLE001 - an unreadable log fails the sub-check
        return [_sub("recorded_placement", False, f"the runtime event log: {_reason(exc)}")]
    if state is None:
        return []
    current = state.current or {}
    differs = [
        name
        for name, pinned in (
            ("owner", pins["owner"]),
            ("job_id", pins["job_id"]),
            ("container_manifest_digest", pins["container_manifest_digest"]),
            ("code_sha256", pins["code_sha256"]),
        )
        if current.get(name) != pinned
    ]
    return [
        _sub(
            "recorded_placement",
            bool(current) and not differs,
            "the placement recorded in the runtime register before any key is your trust "
            "file's (owner, job, image digest, code hash)"
            if current and not differs
            else (
                "the runtime register records no open placement"
                if not current
                else "the recorded placement differs in " + ", ".join(differs)
            ),
        )
    ]


def runtime_events_line(evidence, manifest_bytes) -> Optional[str]:
    """The pass line about runtime events, or None for an image that records none (the client
    floor :data:`REQUIRE_RUNTIME_EVENTS` refuses such an image once the line is out)."""
    statement = evidence.get("statement") if isinstance(evidence, dict) else None
    log = statement.get("runtime_events") if isinstance(statement, dict) else None
    if not manifest_runtime_events(manifest_bytes) or not isinstance(log, dict):
        return None
    events = log.get("events") or []
    if log.get("register") == "report-data":
        return RUNTIME_EVENTS_REPORT_DATA_LINE.format(count=len(events))
    placements = sum(1 for item in events if str(item.get("label", "")).endswith("/placement"))
    earlier = placements - 1
    return RUNTIME_EVENTS_LINE.format(
        count=len(events),
        earlier=(
            f"; {earlier} earlier placement(s) on this machine this boot" if earlier > 0 else ""
        ),
    )


def _runtime_events_line(evidence, manifest_bytes) -> None:
    line = runtime_events_line(evidence, manifest_bytes)
    if line is not None:
        typer.echo(line)


def statement_volume_key_line(evidence) -> Optional[str]:
    """The owner-held volume's key facts in the verified runtime statement (``member_volume_key``,
    ``volume_key_facts``), checked against the recovery phrase this computer keeps for the volume:
    the line to print, None when the statement states none. A machine that opened the volume with
    another key raises :class:`volume_key_facts.VolumeKeyAlarm`; a malformed member
    ``ValueError``."""
    from chutes.entrypoint import volume_key_facts as vkf
    from chutes.entrypoint.website_auth import _presentation

    statement = evidence.get("statement") if isinstance(evidence, dict) else None
    if not isinstance(statement, dict) or vkf.MEMBER not in statement:
        return None
    facts = statement[vkf.MEMBER]
    if not vkf.valid(facts):
        raise ValueError(vkf.INVALID)
    presentation = _presentation.get()
    profile = presentation.get("profile") if isinstance(presentation, dict) else None
    line, _ = vkf.compare(facts, profile=profile, volume_id=facts["storage_uuid"])
    return f"Volume {facts['storage_uuid']} (stated by the verified machine): {line}."


def _volume_key_line(evidence) -> Optional[str]:
    """:func:`statement_volume_key_line` of a statement that passed; an alarm or a malformed member
    refuses (exit 1, before the pass line and any key, tunnel or command)."""
    from chutes.entrypoint import volume_key_facts as vkf

    try:
        return statement_volume_key_line(evidence)
    except (vkf.VolumeKeyAlarm, ValueError) as exc:
        _refuse(str(exc))


def direct_recorded_placement(result, manifest_bytes) -> Optional[dict]:
    """After a direct (manifest) verification: the open placement of the quoted runtime event
    log prefix (``VerificationResult.runtime_events``), or None when the manifest names no runtime
    events or the platform has no register (bare-metal SEV-SNP). Raises when a manifest naming them
    produced no passing ``runtime_events`` row."""
    if not manifest_runtime_events(manifest_bytes):
        return None
    row = result.check("runtime_events") if hasattr(result, "check") else None
    if row is None or not row.passed:
        raise ValueError("the verification returned no passing runtime_events row")
    if getattr(row, "skipped", False):
        return None
    summary = getattr(result, "runtime_events", None)
    if not isinstance(summary, dict):
        raise ValueError("the verification returned no runtime events summary")
    return summary.get("placement") or {}


def _require_image_reader(pins) -> None:
    """A trust file pinned to an encrypted image needs a chutes-attest that reads
    ``workload.image_encryption``, at least 0.7.1; an older one is refused before the fetch."""
    if IMAGE_ENCRYPTION in pins and not attest_reads_image_encryption():
        _client_too_old(IMAGE_ATTEST_LINE)


def _image_key_purpose(statement_inputs: dict, context: dict) -> None:
    """The image-key check (``chutes image unlock``): ``statement_inputs["purpose"]`` names it,
    and the context carries it (absent for Connect's check)."""
    if statement_inputs.get(PURPOSE) == PURPOSE_IMAGE_KEY:
        context[PURPOSE] = PURPOSE_IMAGE_KEY


def _image_line(context: dict) -> None:
    from chutes.entrypoint.confidential import _printable

    pinned = context["owner_trust"].get(IMAGE_ENCRYPTION)
    if pinned is None:
        return
    line = IMAGE_AWAITING_LINE if context.get(PURPOSE) == PURPOSE_IMAGE_KEY else IMAGE_APPLIED_LINE
    typer.echo(_printable(line.format(**pinned)))


def check_or_exit(
    statement_inputs: dict,
    *,
    manifest,
    manifest_bytes: bytes,
    cert_spki_sha256,
    expected_gcp_identity,
    model_a_identity,
    firmware=None,
) -> None:
    """The live Google Cloud check: fetch the statement, :func:`evaluate` it and print the result;
    on a pass store the verified identity in ``statement_inputs["verified_identity"]``. Every
    failure exits 1 before ``/provision`` or ``/wg/peer``. ``model_a_identity`` is discovery's
    identity statement (GCP TDX), ``firmware`` the firmware admission when the manifest has a
    floor; bare-metal mode runs :func:`check_bare_metal_or_exit` instead."""
    if statement_inputs.get("mode") == BARE_METAL_MODE:
        check_bare_metal_or_exit(
            statement_inputs,
            manifest=manifest,
            manifest_bytes=manifest_bytes,
            cert_spki_sha256=cert_spki_sha256,
            expected_gcp_identity=expected_gcp_identity,
            model_a_identity=model_a_identity,
        )
        return
    from chutes.entrypoint.confidential import _printable
    from chutes.entrypoint.website_auth import (
        RuntimeEvidenceUnavailable,
        connection_details_enabled,
    )

    provider = getattr(manifest, "provider", None)
    tee_type = getattr(manifest, "tee_type", None)
    if provider != "gcp" or tee_type not in ("sev-snp", "tdx"):
        _client_too_old(
            GATE_LINE.format(
                provider=_printable(provider or "?"), tee_type=_printable(tee_type or "?")
            )
        )
    context = {
        "schema": CONTEXT_SCHEMA,
        "job_id": statement_inputs.get("job_id"),
        "owner": statement_inputs.get("owner"),
        "cert_spki_sha256": cert_spki_sha256,
        "placement_identity": statement_inputs.get("placement_identity"),
        "server_id": statement_inputs.get("server_id"),
        "instance_id": statement_inputs.get("instance_id"),
        "serving_spki_sha256": statement_inputs.get("serving_spki_sha256"),
        "token_placement_claims": statement_inputs.get("token_placement_claims"),
        "expected_gcp_identity": expected_gcp_identity,
        "expected_placement": statement_inputs.get("expected_placement"),
        "manifest_bytes": base64.b64encode(manifest_bytes).decode("ascii"),
        "nonce": statement_inputs.get("nonce"),
        "allowed_dev_flags": statement_inputs.get("allowed_dev_flags"),
        "model_a_identity": model_a_identity,
        "owner_trust": statement_inputs.get("owner_trust"),
        "website_record": statement_inputs.get("website_record"),
    }
    if firmware is not None:
        from chutes.entrypoint import container_firmware

        context["schema"] = CONTEXT_SCHEMA_V4
        context["firmware"] = container_firmware.substitution_record(firmware)
    _image_key_purpose(statement_inputs, context)
    try:
        validate_context(context)
    except ValueError as exc:
        _refuse(f"The runtime statement check cannot run: {exc}.")
    _require_root_reader(context["owner_trust"])
    _require_image_reader(context["owner_trust"])
    _require_runtime_events_reader(manifest_bytes)
    try:
        # A just-started Google Cloud machine's first answers are asked again.
        evidence = fetch_while_starting(
            context, fresh_nonce=statement_inputs.get("nonce_given") is not True
        )
    except RuntimeEvidenceUnavailable as exc:
        _evidence_unavailable(exc)
    now = datetime.now(timezone.utc)
    try:
        passed, rows, identity = asyncio.run(evaluate(evidence, context, now=now))
    except Exception as exc:  # noqa: BLE001 - no verdict is a refusal, never a pass
        _refuse(f"The runtime statement check could not complete: {_reason(exc)}")
    details = connection_details_enabled()
    if not passed:
        _render(rows, only_failed=not details, details=details)
        _not_verified()
    volume_key_line = _volume_key_line(evidence)
    typer.echo(PASS_LINE)
    pins = context["owner_trust"]
    typer.echo(
        _printable(
            TRUST_LINE.format(
                review_id=pins["review_id"],
                job_id=pins["job_id"],
                sha256=pins["trust_file_sha256"],
            )
        )
    )
    root = _verified_root(evidence, context["owner_trust"])
    if root:
        typer.echo(ROOT_LINE)
    _image_line(context)
    _runtime_events_line(evidence, manifest_bytes)
    if volume_key_line is not None:
        typer.echo(volume_key_line)
    if tee_type == "tdx":
        typer.echo(PROVIDER_LINE_TDX)
    if DEV_STATEMENT_FLAGS[0] in evidence["statement"]["posture"]["dev_flags"]:
        typer.echo(ALLOWANCE_LINE)
    if details:
        _render(rows, only_failed=False, details=True)
    statement_inputs["verified_identity"] = identity
    statement_inputs["container_root"] = root
    if context.get(PURPOSE) == PURPOSE_IMAGE_KEY:
        # The key goes over TLS pinned to this certificate; the relayed PEM is unsigned, its
        # digest is the signed statement's.
        statement_inputs["agent_certificate"] = evidence["agent_certificate"]
        statement_inputs["agent_certificate_sha256"] = evidence["statement"]["keys"][
            "serving_certificate_sha256"
        ]


def check_bare_metal_or_exit(
    statement_inputs: dict,
    *,
    manifest,
    manifest_bytes: bytes,
    cert_spki_sha256,
    expected_gcp_identity,
    model_a_identity,
) -> None:
    """The live bare-metal check, run by ``_verify_or_exit`` after the hardware and the trust file's
    selected signed manifest verified and before any success output: fetch the statement through the
    website, :func:`evaluate` it with the file's pins and receipt and print the result; on a pass
    store the verified placement identity in ``statement_inputs["verified_identity"]``. Every
    failure exits 1 before ``/provision`` or ``/wg/peer``; no cosign is read."""
    from chutes.entrypoint.confidential import _printable
    from chutes.entrypoint.website_auth import (
        RuntimeEvidenceUnavailable,
        connection_details_enabled,
        fetch_runtime_evidence,
    )

    provider = getattr(manifest, "provider", None)
    tee_type = getattr(manifest, "tee_type", None)
    if provider != "bare-metal" or tee_type not in BM_TEE_TYPES:
        _client_too_old(
            BM_GATE_LINE.format(
                provider=_printable(provider or "?"), tee_type=_printable(tee_type or "?")
            )
        )
    context = {
        "schema": BM_CONTEXT_SCHEMA,
        "job_id": statement_inputs.get("job_id"),
        "owner": statement_inputs.get("owner"),
        "cert_spki_sha256": cert_spki_sha256,
        "placement_identity": statement_inputs.get("placement_identity"),
        "server_id": statement_inputs.get("server_id"),
        "instance_id": statement_inputs.get("instance_id"),
        "serving_spki_sha256": statement_inputs.get("serving_spki_sha256"),
        "token_placement_claims": statement_inputs.get("token_placement_claims"),
        "expected_placement": statement_inputs.get("expected_placement"),
        "manifest_bytes": base64.b64encode(manifest_bytes).decode("ascii"),
        "nonce": statement_inputs.get("nonce"),
        "allowed_dev_flags": statement_inputs.get("allowed_dev_flags"),
        "owner_trust": statement_inputs.get("owner_trust"),
        "website_record": statement_inputs.get("website_record"),
        "receipt": statement_inputs.get("receipt"),
    }
    try:
        if expected_gcp_identity is not None or model_a_identity is not None:
            raise ValueError(
                "a bare-metal job has no GCE instance identity and no signed identity statement "
                "from the validator"
            )
        _image_key_purpose(statement_inputs, context)
        validate_bm_context(context)
    except ValueError as exc:
        _refuse(f"The runtime statement check cannot run: {exc}.")
    _require_root_reader(context["owner_trust"])
    _require_image_reader(context["owner_trust"])
    _require_runtime_events_reader(manifest_bytes)
    try:
        evidence = _fetch(fetch_runtime_evidence, context)
    except RuntimeEvidenceUnavailable as exc:
        _evidence_unavailable(exc)
    now = datetime.now(timezone.utc)
    try:
        passed, rows, identity = asyncio.run(evaluate(evidence, context, now=now))
    except Exception as exc:  # noqa: BLE001 - no verdict is a refusal, never a pass
        _incomplete(exc)
    details = connection_details_enabled()
    if not passed:
        _render(rows, only_failed=not details, details=details)
        _not_verified()
    pins, block = context["owner_trust"], context["receipt"]
    volume_key_line = _volume_key_line(evidence)
    typer.echo(PASS_LINE)
    receipt_line = RECEIPT_LINE_SITE if site_check(context) else RECEIPT_LINE
    typer.echo(
        _printable(
            receipt_line.format(
                receipt_id=block["receipt_ids"][0],
                release_id=block["receipts"][0]["document"].get("release_id"),
                waivers=policy_waivers(block["policy"]),
            )
        )
    )
    if evidence.get("release_status") == "superseded":
        typer.echo(
            _printable(
                SUPERSEDED_LINE.format(
                    release_id=evidence["statement"]["platform"]["release_id"],
                    successor=evidence.get("superseded_by_release_id") or "<unnamed successor>",
                )
            )
        )
    typer.echo(
        _printable(
            TRUST_LINE.format(
                review_id=pins["review_id"],
                job_id=pins["job_id"],
                sha256=pins["trust_file_sha256"],
            )
        )
    )
    root = _verified_root(evidence, context["owner_trust"])
    if root:
        typer.echo(ROOT_LINE)
    _image_line(context)
    _runtime_events_line(evidence, manifest_bytes)
    if volume_key_line is not None:
        typer.echo(volume_key_line)
    if DEV_STATEMENT_FLAGS[0] in evidence["statement"]["posture"]["dev_flags"]:
        typer.echo(ALLOWANCE_LINE)
    if dev_build_accepted(rows):
        typer.echo(DEV_BUILD_LINE)
    if details:
        _render(rows, only_failed=False, details=True)
    statement_inputs["verified_identity"] = identity
    statement_inputs["container_root"] = root
    if context.get(PURPOSE) == PURPOSE_IMAGE_KEY:
        # The key goes over TLS pinned to this certificate; the relayed PEM is unsigned, its
        # digest is the signed statement's.
        statement_inputs["agent_certificate"] = evidence["agent_certificate"]
        statement_inputs["agent_certificate_sha256"] = evidence["statement"]["keys"][
            "serving_certificate_sha256"
        ]
