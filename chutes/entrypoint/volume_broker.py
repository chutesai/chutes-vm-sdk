"""GCP container volumes through the website: every volume request and answer goes through here.

A container volume is a GCP persistent disk in one zone that outlives the machine; its key is held
by Chutes (custody ``chutes_escrow``), the owner (``owner``) or the attested key service
(``chutes_vault``). Volumes are attached in the website's Container review, not by the CLI.

Every call is ``POST /api/compute/cli/volumes/<operation>`` with the paired session
(``website_auth.volume_request``); the answers are the website's volume view and volume list:

=========  ============================================  ==============================================
operation  body                                          answer
=========  ============================================  ==============================================
create     ``{name, size_gb, zone}``                     a volume view (state ``creating`` or
                                                         ``available``)
list       ``{}``                                        ``{"enabled", "reason", "items": [view, ...]}``
get        ``{volume_id}``                               a volume view
detach     ``{volume_id}``                               a volume view
delete     ``{volume_id}``                               a volume view (state ``deleting``/``deleted``)
=========  ============================================  ==============================================

A volume view has exactly :data:`VIEW_KEYS`. ``attached`` is null, or :data:`ATTACHED_KEYS` exactly
while the volume is attached or releasing; its ``job_id`` is null until the container's job exists
(the volume is attached when the machine is created), and its ``deployment_id``, ``name``
and ``state`` are null when the website does not know the container. A
refusal is its HTTP status and pattern-checked ``X-Compute-Problem`` code; the codes of
:data:`PROBLEMS` have fixed text. Every answer is
validated before anything of it is printed, and printed inert.
"""

from __future__ import annotations

import re
from typing import Optional
from uuid import UUID

OPERATIONS = (
    "create", "list", "get", "detach", "delete", "key_check", "awaiting", "approve", "ssh_keys"
)
PATH_PREFIX = "volumes/"
PATHS = tuple(PATH_PREFIX + operation for operation in OPERATIONS)

LOCATION = "gcp"
STATES = ("creating", "available", "attached", "releasing", "deleting", "deleted", "failed")
# A volume names a container exactly while it is attached or being released.
HELD = frozenset({"attached", "releasing"})
VIEW_KEYS = frozenset(
    {"id", "name", "location", "zone", "size_gb", "state", "created_at", "attached", "actions"}
)
# Owner-held keys: for a client naming ``owner-volume-keys/v1`` the view adds who holds the key
# (``custody``: ``owner`` or ``chutes_escrow``), whether the owner's key is set and its public
# check (null until then). A view with ``VIEW_KEYS`` alone reads as custody ``chutes_escrow``.
OWNER_VIEW_KEYS = VIEW_KEYS | {"custody", "key_set", "key_check"}
# Chutes-managed keys (custody chutes_vault): for a client naming key-vault-volumes/v1 the view adds
# the sealed approval key, the creation receipt and the latest approval (null with sequence 0).
VAULT_CUSTODY = "chutes_vault"
VAULT_FIELDS = frozenset({"approval_key", "key_receipt", "approval_sequence", "approval"})
VAULT_VIEW_KEYS = OWNER_VIEW_KEYS | VAULT_FIELDS
CUSTODIES = ("owner", "chutes_escrow", VAULT_CUSTODY)
KEY_HOLDERS = {"you": "owner", "chutes": "chutes"}
_KEY_CHECK = re.compile(r"[0-9a-f]{64}")
_APPROVAL_KEY = re.compile(r"[A-Za-z0-9_-]{43}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
MAX_APPROVAL_SEQUENCE = 2**31 - 1
ATTACHED_KEYS = frozenset({"job_id", "deployment_id", "name", "state"})
ACTIONS = frozenset({"delete", "detach"})
LIST_KEYS = frozenset({"enabled", "reason", "items"})
# The website's volume name and size rules.
NAME = re.compile(r"[a-z][a-z0-9-]{2,62}")
MIN_SIZE_GB, MAX_SIZE_GB = 10, 1024
MAX_VOLUMES = 100
_ZONE = re.compile(r"[a-z]+-[a-z]+[0-9]+-[a-z]")

CUSTODY_LINE = (
    "Chutes holds this volume's key (escrow custody), and the disk is encrypted at rest with it; "
    "your container's code and SSH users can read the volume. It is not a backup. Delete erases "
    "the key and the disk."
)
OWNER_CUSTODY_LINE = (
    "You hold the key: the disk is encrypted at rest with a key only you hold (a 24-word recovery "
    "phrase); Chutes does not keep it. Your container's code and SSH users can read the volume "
    "while it runs. Lose the phrase and the data is gone. The container waits for your unlock "
    "after every start: chutes container unlock JOB, or ssh JOB.ssh.chutes.ai with Easy connect."
)
# The fixed label of a Chutes-managed key, shown verbatim.
VAULT_CUSTODY_LINE = (
    "Chutes-managed key. Stored encrypted; the key is held in an attested key service with "
    "published measurements, which releases it only to containers running images you approve."
)
CLOSED = "Volumes are not available right now."
CREATE_IN_CLIENT = (
    "Create Chutes-managed volumes with the client: chutes volume create NAME --key chutes"
)
APPROVAL_CHANGED = "This volume's approval changed meanwhile. Run the command again."
# approval_names_template_digest (422): an approval adding an OS template's published digest. The
# website's own text is shown verbatim (SITE_TEXT_CODES); this one only when it sends none.
TEMPLATE_DIGEST = (
    "That digest is an OS template's published digest, not the image its containers run. Approve "
    "the digest the deploy review shows, the image as Chutes runs it, including the runtime layer: "
    "chutes trust save --review REVIEW offers it, or run chutes volume approve VOLUME --review "
    "REVIEW."
)
# The website's refusals with their own text ({status}: the HTTP status).
PROBLEMS = {
    # Chutes-managed keys.
    "approval_key_required": CREATE_IN_CLIENT,
    "volume_create_in_client": CREATE_IN_CLIENT,
    "approval_invalid": "This approval is not signed by this volume's approval key.",
    "approval_stale": APPROVAL_CHANGED,
    "approval_sequence_gap": APPROVAL_CHANGED,
    "approval_store_unavailable": (
        "The key service can't record approvals right now. Try again in a few minutes."
    ),
    "key_vault_unavailable": (
        "The key service can't be reached, so this volume can't be created or opened. Try again "
        "in a few minutes."
    ),
    "volume_needs_newer_machine": (
        "This volume opens only on current machine images. Choose a machine offered with "
        "Chutes-managed volumes."
    ),
    "custody_not_vault": (
        "This volume's key is not a Chutes-managed key, so it takes no approvals."
    ),
    "member_volume_access_not_approved": (
        "This container's SSH key is not approved for its volume."
    ),
    # An approval naming an OS template's published (index) digest: the container runs the image
    # as Chutes prepared it (with its runtime layer), another digest.
    "approval_names_template_digest": TEMPLATE_DIGEST,
    "volumes_closed": CLOSED,
    "volume_not_found": "This volume was not found for your account (HTTP {status}).",
    "volume_tee_unsupported": (
        "Volumes attach only to AMD SEV-SNP machines on Google Cloud. Choose an SEV-SNP "
        "machine, or no volume."
    ),
    "volume_zone_mismatch": (
        "This volume is in another zone. Choose a machine in its zone, or another volume."
    ),
    "volume_not_available": (
        "This volume is not available: it is attached, still being created or released, or being "
        "deleted."
    ),
    "volume_zone_invalid": "Choose a zone where volumes are offered.",
    "volume_name_invalid": (
        "Use 3-63 characters: lowercase letters, numbers and hyphens, starting with a letter."
    ),
    "volume_size_invalid": f"Use {MIN_SIZE_GB}-{MAX_SIZE_GB} GiB.",
    "volume_in_use": (
        "This volume is attached to a running container. Stop that container first (HTTP "
        "{status})."
    ),
    "volume_name_taken": "You already have a volume with this name.",
    "volume_quota_exceeded": "You have reached your volume limit.",
    # The validator's create refusals the website relays by code; its coded 503 while the
    # validator's volumes are off is volumes_closed above.
    "custody_mode_conflict": (
        "Your account uses sealed custody, and a volume's key is held by Chutes, so volumes are "
        "not available to it."
    ),
    "container_volume_zone_ambiguous": (
        "This zone cannot take a volume right now. Choose another zone."
    ),
    "container_volume_provider_capacity_exceeded": (
        "Chutes has no room for another volume in this region right now. Try a smaller volume, "
        "another zone or later."
    ),
}


# Codes whose refusal shows the website's own ``detail`` verbatim (printed inert), when it carries
# one (``website_auth.BrokerRefusal.detail``); else the fixed text of :data:`PROBLEMS`.
SITE_TEXT_CODES = frozenset({"approval_names_template_digest"})
MAX_SITE_TEXT = 1024


def site_text(value) -> Optional[str]:
    """The website's refusal text when it is one line of printable text, at most
    :data:`MAX_SITE_TEXT` characters; else None."""
    if not isinstance(value, str) or not 0 < len(value) <= MAX_SITE_TEXT or not value.isprintable():
        return None
    return value


class VolumeRefusal(ValueError):
    """A refused or invalid volume operation: fixed text, exit 2. ``status`` and ``code`` are the
    website's (None for a local refusal or an invalid answer)."""

    # The website's Retry-After seconds for a rate limit (or None).
    retry_after: Optional[int] = None

    def __init__(self, text: str, status: Optional[int] = None, code: Optional[str] = None):
        self.status, self.code = status, code
        super().__init__(text)


def _refused(
    operation: str, status: int, code: Optional[str], detail: Optional[str] = None
) -> VolumeRefusal:
    if code in SITE_TEXT_CODES and site_text(detail) is not None:
        return VolumeRefusal(detail, status, code)
    if code in PROBLEMS:
        return VolumeRefusal(PROBLEMS[code].format(status=status), status, code)
    return VolumeRefusal(
        f"CLI volumes/{operation} refused (HTTP {status}"
        + (f", {code}" if code else "")
        + "). Sign in again if the session ended.",
        status,
        code,
    )


def _invalid_answer(operation: str) -> VolumeRefusal:
    return VolumeRefusal(
        f"The website's volumes/{operation} answer is invalid; nothing was changed locally."
    )


# --- local input -------------------------------------------------------------------------------


def canonical_id(value, what: str) -> str:
    """A volume id: any spelling ``uuid.UUID`` parses, sent canonical."""
    try:
        return str(UUID(str(value)))
    except (ValueError, TypeError, AttributeError):
        raise VolumeRefusal(f"A {what} id is a UUID.") from None


def volume_name(value) -> str:
    if not isinstance(value, str) or NAME.fullmatch(value) is None:
        raise VolumeRefusal(PROBLEMS["volume_name_invalid"])
    return value


def size_gb(value) -> int:
    if type(value) is not int or not MIN_SIZE_GB <= value <= MAX_SIZE_GB:
        raise VolumeRefusal(PROBLEMS["volume_size_invalid"])
    return value


def zone(value) -> str:
    if not isinstance(value, str) or _ZONE.fullmatch(value) is None:
        raise VolumeRefusal("A zone is a Google Cloud zone such as us-central1-a.")
    return value


# --- answers -----------------------------------------------------------------------------------


def _uuid(value) -> bool:
    try:
        return isinstance(value, str) and str(UUID(value)) == value
    except ValueError:
        return False


def _optional_text(value) -> bool:
    return value is None or isinstance(value, str) and len(value) <= 256


def _signed_object(value) -> bool:
    return isinstance(value, dict) and set(value) == {"document", "signature"}


def _vault_fields_ok(value) -> bool:
    """The Chutes-managed key fields: present for custody ``chutes_vault`` (the approval key, the
    receipt or null, the latest approval exactly when its sequence is positive), empty for every
    other custody."""
    sequence, approval = value["approval_sequence"], value["approval"]
    if type(sequence) is not int or not 0 <= sequence <= MAX_APPROVAL_SEQUENCE:
        return False
    if value["custody"] != VAULT_CUSTODY:
        return (
            value["approval_key"] is None
            and value["key_receipt"] is None
            and approval is None
            and sequence == 0
        )
    return (
        isinstance(value["approval_key"], str)
        and _APPROVAL_KEY.fullmatch(value["approval_key"]) is not None
        and (value["key_receipt"] is None or _signed_object(value["key_receipt"]))
        and (approval is None) == (sequence == 0)
        and (approval is None or _signed_object(approval))
    )


def validate_volume(value, operation: str, *, volume_id: Optional[str] = None) -> dict:
    """The website's volume view: exactly :data:`VIEW_KEYS`, :data:`OWNER_VIEW_KEYS` or
    :data:`VAULT_VIEW_KEYS` with typed values; with ``volume_id`` it must be that volume. Returns a
    copy with every custody and Chutes-managed key field present (a view without custody fields:
    Chutes holds the key; a view without the Chutes-managed fields: none)."""
    if not isinstance(value, dict) or set(value) not in (VIEW_KEYS, OWNER_VIEW_KEYS, VAULT_VIEW_KEYS):
        raise _invalid_answer(operation)
    if set(value) == VIEW_KEYS:
        value = {**value, "custody": "chutes_escrow", "key_set": True, "key_check": None}
    if set(value) == OWNER_VIEW_KEYS:
        if value["custody"] == VAULT_CUSTODY:
            raise _invalid_answer(operation)
        value = {
            **value, "approval_key": None, "key_receipt": None, "approval_sequence": 0,
            "approval": None,
        }
    if not _vault_fields_ok(value):
        raise _invalid_answer(operation)
    check = value["key_check"]
    if (
        value["custody"] not in CUSTODIES
        or type(value["key_set"]) is not bool
        or not (check is None or isinstance(check, str) and _KEY_CHECK.fullmatch(check))
        or value["custody"] == "owner"
        and value["key_set"] != (check is not None)
    ):
        raise _invalid_answer(operation)
    attached, actions, created = value["attached"], value["actions"], value["created_at"]
    if (
        not _uuid(value["id"])
        or volume_id is not None
        and value["id"] != volume_id
        or not isinstance(value["name"], str)
        or NAME.fullmatch(value["name"]) is None
        or value["location"] != LOCATION
        or not isinstance(value["zone"], str)
        or _ZONE.fullmatch(value["zone"]) is None
        or type(value["size_gb"]) is not int
        or not MIN_SIZE_GB <= value["size_gb"] <= MAX_SIZE_GB
        or value["state"] not in STATES
        or not (created is None or type(created) in (int, float) or _optional_text(created))
        or not isinstance(actions, list)
        or not set(actions) <= ACTIONS
        or len(set(actions)) != len(actions)
        or (attached is not None) != (value["state"] in HELD)
    ):
        raise _invalid_answer(operation)
    if attached is not None and (
        not isinstance(attached, dict)
        or set(attached) != ATTACHED_KEYS
        or attached["job_id"] is not None
        and not _uuid(attached["job_id"])
        or not all(_optional_text(attached[key]) for key in ("deployment_id", "name", "state"))
    ):
        raise _invalid_answer(operation)
    return {
        **value,
        "actions": list(actions),
        "attached": dict(attached) if attached is not None else None,
    }


def validate_list(value) -> dict:
    """``{"enabled", "reason", "items"}``: while volumes are off, no items and the reason."""
    if (
        not isinstance(value, dict)
        or set(value) != LIST_KEYS
        or type(value["enabled"]) is not bool
        or not _optional_text(value["reason"])
        or not isinstance(value["items"], list)
        or len(value["items"]) > MAX_VOLUMES
        or not value["enabled"]
        and (value["items"] or not value["reason"])
    ):
        raise _invalid_answer("list")
    items = [validate_volume(item, "list") for item in value["items"]]
    if len({item["id"] for item in items}) != len(items):
        raise _invalid_answer("list")
    return {"enabled": value["enabled"], "reason": value["reason"], "items": items}


# --- calls -------------------------------------------------------------------------------------


def call(profile: str, operation: str, body: dict) -> dict:
    """One volume request through the website. Every failure is :class:`VolumeRefusal`."""
    import requests

    from chutes.entrypoint import website_auth as auth

    if operation not in OPERATIONS:
        raise VolumeRefusal("Unsupported volume operation.")
    try:
        return auth.volume_request(profile, operation, body)
    except auth.BrokerRefusal as exc:
        refusal = _refused(operation, exc.status, exc.code, getattr(exc, "detail", None))
        refusal.retry_after = exc.retry_after
        raise refusal from None
    except requests.RequestException:
        raise VolumeRefusal(
            f"The website did not answer volumes/{operation}.", code="site_unreachable"
        ) from None


def create(
    profile: str,
    *,
    name: str,
    size: int,
    gcp_zone: str,
    key: Optional[str] = None,
    approval_key: Optional[str] = None,
) -> dict:
    """Create a volume; ``key`` ``you`` (you hold the key) or ``chutes`` (a Chutes-managed key,
    sealed to ``approval_key``, this computer's approval key), or None for the website's
    default."""
    body = {"name": volume_name(name), "size_gb": size_gb(size), "zone": zone(gcp_zone)}
    if key is not None:
        if key not in KEY_HOLDERS:
            raise VolumeRefusal("--key takes chutes or owner.")
        body["key_holder"] = KEY_HOLDERS[key]
    if approval_key is not None:
        if key != "chutes" or not _APPROVAL_KEY.fullmatch(approval_key):
            raise VolumeRefusal("An approval key goes only with --key chutes.")
        body["approval_key"] = approval_key
    volume = validate_volume(call(profile, "create", body), "create")
    if volume["custody"] == VAULT_CUSTODY and volume["approval_key"] != approval_key:
        raise _invalid_answer("create")
    if (volume["name"], volume["size_gb"], volume["zone"]) != (
        body["name"], body["size_gb"], body["zone"]
    ) or volume["state"] not in ("creating", "available"):
        raise _invalid_answer("create")
    return volume


def list_volumes(profile: str) -> dict:
    return validate_list(call(profile, "list", {}))


def get(profile: str, volume_id: str) -> dict:
    volume_id = canonical_id(volume_id, "volume")
    return validate_volume(call(profile, "get", {"volume_id": volume_id}), "get", volume_id=volume_id)


def detach(profile: str, volume_id: str) -> dict:
    volume_id = canonical_id(volume_id, "volume")
    volume = validate_volume(
        call(profile, "detach", {"volume_id": volume_id}), "detach", volume_id=volume_id
    )
    if volume["state"] not in ("available", "releasing"):
        raise _invalid_answer("detach")
    return volume


def delete(profile: str, volume_id: str) -> dict:
    volume_id = canonical_id(volume_id, "volume")
    volume = validate_volume(
        call(profile, "delete", {"volume_id": volume_id}), "delete", volume_id=volume_id
    )
    if volume["state"] not in ("deleting", "deleted"):
        raise _invalid_answer("delete")
    return volume


def set_key_check(profile: str, volume_id: str, key_check: str) -> dict:
    """Register an owner-held volume's key check (``volumes/key_check``) before its first use."""
    volume_id = canonical_id(volume_id, "volume")
    if not isinstance(key_check, str) or not _KEY_CHECK.fullmatch(key_check):
        raise VolumeRefusal("A key check is 64 lowercase hex characters.")
    volume = validate_volume(
        call(profile, "key_check", {"volume_id": volume_id, "key_check": key_check}),
        "key_check",
        volume_id=volume_id,
    )
    if volume["custody"] != "owner" or volume["key_check"] != key_check:
        raise _invalid_answer("key_check")
    return volume


APPROVE_ANSWER_KEYS = frozenset({"sequence", "approval_sha256", "receipt"})


def approve(profile: str, volume_id: str, approval: dict) -> dict:
    """Record an owner-signed approval of a Chutes-managed volume (``volumes/approve``): the key
    service's ``{sequence, approval_sha256, receipt}``, relayed (the caller verifies the receipt;
    the website may add ``volume_id``, which must be this volume)."""
    volume_id = canonical_id(volume_id, "volume")
    answer = call(profile, "approve", {"volume_id": volume_id, "approval": approval})
    if (
        not isinstance(answer, dict)
        or not APPROVE_ANSWER_KEYS <= set(answer) <= APPROVE_ANSWER_KEYS | {"volume_id"}
        or answer.get("volume_id", volume_id) != volume_id
        or type(answer["sequence"]) is not int
        or not isinstance(answer["approval_sha256"], str)
        or not _KEY_CHECK.fullmatch(answer["approval_sha256"])
        or not _signed_object(answer["receipt"])
    ):
        raise _invalid_answer("approve")
    return {key: answer[key] for key in APPROVE_ANSWER_KEYS}


def ssh_keys(profile: str) -> list:
    """The account's saved SSH keys (``volumes/ssh_keys``): ``[{name, public_key}]``, each read
    strictly (an entry this client cannot read is left out)."""
    answer = call(profile, "ssh_keys", {})
    items = answer.get("items") if isinstance(answer, dict) else None
    if not isinstance(items, list) or len(items) > 256:
        raise _invalid_answer("ssh_keys")
    return [
        {"name": item["name"], "public_key": item["public_key"]}
        for item in items
        if isinstance(item, dict)
        and isinstance(item.get("name"), str)
        and 1 <= len(item["name"]) <= 128
        and item["name"].isprintable()
        and isinstance(item.get("public_key"), str)
        and len(item["public_key"]) <= 16384
    ]


AWAITING_KEYS = frozenset(
    {"workload_id", "runtime", "name", "volume_id", "volume_name", "key_set", "deadline", "ssh"}
)
# A deployment on a Chutes-managed volume that waits for the owner's approval:
# the guest's wait code, the image digest and SSH key hash it asserted, and the command the
# website builds. Optional, each typed when present.
AWAITING_APPROVAL_KEYS = frozenset(
    {"approval_code", "image_digest", "ssh_key_sha256", "approval_command", "custody", "state", "since"}
)
APPROVAL_WAIT_CODES = frozenset(
    {"approval_missing", "image_not_approved", "ssh_key_not_approved", "approval_not_current"}
)


def _approval_fields_ok(item) -> bool:
    code, digest, key = item.get("approval_code"), item.get("image_digest"), item.get("ssh_key_sha256")
    command, state, since = item.get("approval_command"), item.get("state"), item.get("since")
    return (
        (code is None or code in APPROVAL_WAIT_CODES)
        and (digest is None or isinstance(digest, str) and _DIGEST.fullmatch(digest) is not None)
        and (key is None or isinstance(key, str) and _KEY_CHECK.fullmatch(key) is not None)
        and (
            command is None
            or isinstance(command, str)
            and len(command) <= 1024
            and command.isprintable()
            and command.startswith("chutes volume approve ")
        )
        and item.get("custody") in (None, *CUSTODIES)
        and (state is None or isinstance(state, str) and len(state) <= 32 and state.isprintable())
        and (_optional_text(since) or type(since) in (int, float))
    )


def approval_wait(item: dict) -> bool:
    """The entry waits for the owner's approval (not for a key this computer sends)."""
    return item.get("approval_code") is not None or item.get("state") == "awaiting_approval"


def validate_awaiting(item) -> Optional[dict]:
    """One deployment waiting for its volume key or its volume's approval, else None (an entry
    this client cannot read)."""
    if (
        not isinstance(item, dict)
        or not AWAITING_KEYS <= set(item) <= AWAITING_KEYS | AWAITING_APPROVAL_KEYS
        or not _approval_fields_ok(item)
    ):
        return None
    name, deadline = item["name"], item["deadline"]
    if (
        not _uuid(item["workload_id"])
        or item["runtime"] != "job"
        or not (name is None or (isinstance(name, str) and 1 <= len(name) <= 128 and name.isprintable()))
        or not _uuid(item["volume_id"])
        or not isinstance(item["volume_name"], str)
        or NAME.fullmatch(item["volume_name"]) is None
        or type(item["key_set"]) is not bool
        or type(item["ssh"]) is not bool
        or not (deadline is None or _optional_text(deadline))
    ):
        return None
    return dict(item)


def awaiting(profile: str) -> tuple[list, int]:
    """``(items, unread)``: the account's deployments waiting for a volume key
    (``volumes/awaiting``), and how many entries this client could not read."""
    answer = call(profile, "awaiting", {})
    items = answer.get("items") if isinstance(answer, dict) else None
    if not isinstance(items, list) or len(items) > MAX_VOLUMES:
        raise _invalid_answer("awaiting")
    found = [validate_awaiting(item) for item in items]
    return [item for item in found if item is not None], sum(item is None for item in found)
