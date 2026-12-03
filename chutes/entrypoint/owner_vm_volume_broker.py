"""Owner-VM data volumes through the website: the one transport module of ``chutes vm volume``.

``POST /api/compute/cli/owner-vm/volumes/<operation>`` with the paired session
(``website_auth.owner_vm_volume_request``); the website relays the validator's
``/operator-cloud/owner-vm-volumes``. Discovery only: the client's own binding
(``owner_vm_volumes``) decides which VM gets a key.

=========  ======================================  ===============================================
operation  body                                    answer
=========  ======================================  ===============================================
create     ``{name, size_gb, zone}``               ``chutes-owner-vm/v1/volume`` (``creating`` or
                                                   ``available``); no ``request_id`` is sent, so the
                                                   website replays its own after a lost answer
list       ``{}``                                  ``chutes-owner-vm/v1/volume-list``: ``{enabled,
                                                   items}`` (no deleted volume)
get        ``{volume_id}``                         ``chutes-owner-vm/v1/volume``, a ``deleted``
                                                   tombstone too (how a website delete is seen)
attach     ``{vm_id, volume_id, mount_path}``      ``chutes-owner-vm/v1/volume-operation``
detach     ``{vm_id, volume_id}``                  ``chutes-owner-vm/v1/volume-operation``
delete     ``{volume_id}``                         ``chutes-owner-vm/v1/volume``
                                                   (``deleting``/``deleted``)
=========  ======================================  ===============================================

A record is the validator's volume view with exactly :data:`RECORD_KEYS`; its
``attachment`` is :data:`ATTACHMENT_KEYS` exactly while the volume is ``attached`` or
``releasing``; its ``message`` is the controller's code (``code[:detail]``), never free text. An
operation answer is ``{vm_id, volume_id, vm_state, attachment: null | {mount_path, phase}}``. A
refusal is its HTTP status and pattern-checked ``X-Compute-Problem`` code; the codes of
:data:`PROBLEMS` have fixed text. Every answer is validated before anything of it is printed, and
printed inert.
"""

from __future__ import annotations

import re
from typing import Optional
from uuid import UUID

from chutes.entrypoint.owner_vm_volumes import (
    MAX_SIZE_GB,
    MIN_SIZE_GB,
    NAME,
    VolumeRefusal,
    canonical_id,
    check_mount_path,
    device_name,
)

OPERATIONS = ("create", "list", "get", "attach", "detach", "delete")
RECORD_SCHEMA = "chutes-owner-vm/v1/volume"
LIST_SCHEMA = "chutes-owner-vm/v1/volume-list"
OPERATION_SCHEMA = "chutes-owner-vm/v1/volume-operation"
STATES = ("creating", "available", "attached", "releasing", "deleting", "deleted", "failed")
HELD = frozenset({"attached", "releasing"})
PHASES = ("attaching", "attached", "detaching")
RECORD_KEYS = frozenset(
    {"schema", "volume_id", "kind", "owner_id", "name", "backend", "project_id", "zone", "size_gb", "state",
     "custody", "disk_name", "device_name", "attachment", "message", "failure_code", "created_at", "updated_at",
     "deleted_at"}
)
ATTACHMENT_KEYS = frozenset({"vm_id", "vm_name", "mount_path", "phase", "requested_at", "attached_at"})
OPERATION_KEYS = frozenset({"schema", "vm_id", "volume_id", "vm_state", "attachment"})
MAX_ITEMS = 1000
_ZONE = re.compile(r"[a-z]+-[a-z]+[0-9]+-[a-z]")
_CODE = re.compile(r"[a-z0-9_]{1,64}")
# The controller's message is a code with an optional detail, never free text; the API writes GCE
# error codes and exception class names in upper or mixed case (``volume_attach_uncertain:
# RESOURCE_IN_USE_BY_ANOTHER_RESOURCE``, ``controller_TimeoutError``), as ``failure_code`` may be.
_MESSAGE = re.compile(r"([A-Za-z0-9_]{1,64})(?::([A-Za-z0-9_]{1,128}))?")
_FAILURE = re.compile(r"[A-Za-z0-9_]{1,128}(?::[A-Za-z0-9_]{1,128})?")
# Fixed texts for the controller's messages; the code is shown beside them.
MESSAGES = {
    "volume_attach_uncertain": "the attach did not confirm, but the disk is on the VM: Start the VM, or detach the volume",
    "volume_attach_failed": "the attach did not complete: attach the volume again",
    "volume_detach_failed": "the detach did not complete: detach it again, or Start the VM with it",
    "volume_attach_completed_late": "a cancelled attach completed after all: detach the volume again",
    "owner_vm_volume_index_unstable": (
        "Google Cloud did not place the disk where the VM's measurement expects it, so it was detached; the VM "
        "can start without it: attach it again"
    ),
    "owner_vm_volume_index_reseat": "re-seating the volume: Start the VM again afterwards",
    "owner_vm_volume_disk_missing": "the volume's disk is missing on the platform",
    "owner_vm_volumes_not_enabled": "VM data volumes are switched off on the platform; this waits",
    "provider_volume_still_attached": "the disk is still attached at Google Cloud; the platform tries the release again",
    "provider_disk_identity_mismatch": (
        "the disk at Google Cloud is not the one this volume recorded, so the platform does not act on it"
    ),
}
PROVIDER_HTTP_PREFIX = "provider_http_"
PROVIDER_HTTP_TEXT = "Google Cloud answered HTTP {status}; the platform tries again"
CONTROLLER_TEXT = "the platform's controller deferred this volume's work and retries it"
GENERIC_TEXT = "the platform reported a change for this volume"

PROBLEMS = {
    "owner_vm_volumes_closed": "VM data volumes are not open right now (HTTP {status}).",
    "owner_vm_volumes_not_enabled": "VM data volumes are switched off on the platform right now (HTTP {status}).",
    "owner_vm_volumes_gcp_only": "Data volumes attach to Google Cloud VMs only.",
    "owner_vm_volume_unknown": (
        "The answer did not arrive: the request may have been applied. Run the same create again (the same "
        "name, size and zone make at most one volume), or list your volumes."
    ),
    "volume_name_invalid": "Use 3-63 characters: lowercase letters, numbers and hyphens, starting with a letter.",
    "volume_size_invalid": f"Use a whole number of GiB from {MIN_SIZE_GB} to {MAX_SIZE_GB}.",
    "volume_zone_invalid": "Choose a zone where Google Cloud VMs take data volumes.",
    "owner_vm_volume_zone_ambiguous": "This zone cannot take a VM data volume right now. Choose another zone.",
    "volume_name_taken": "You already have a VM data volume with this name.",
    "owner_vm_volume_request_conflict": "This create request was already used for another volume. Create it again.",
    "owner_vm_volume_quota_exceeded": "You have reached your VM data volume limit (count or GiB). Delete one first.",
    "owner_vm_volume_provider_capacity_exceeded": (
        "Chutes has no room for this disk in this region right now. Try a smaller volume or try again later."
    ),
    "volume_not_found": "This volume was not found for your account (HTTP {status}).",
    "volume_not_available": (
        "This volume is not available: it is attached, still being created or detached, or being deleted."
    ),
    "vm_not_stopped": "Stop the VM first: volumes attach only while it is stopped.",
    "volume_zone_mismatch": "This volume is in another project or zone than the VM.",
    "volume_release_unsupported": (
        "This VM's boot stage release does not take data volumes: approve one that does (chutes vm "
        "boot-update while stopped)."
    ),
    "volume_per_vm_limit": "This VM already has its maximum number of volumes.",
    "volume_mount_path_invalid": "The mount path is not allowed (for example /data).",
    "owner_vm_volume_operation_pending": "Another volume operation of this VM is still pending; try again later.",
    # On Intel TDX the website offers an attach or a detach only where the VM's release signs the
    # disk layout it leads to; these two texts are the website's own wording.
    "owner_vm_volume_attach_layout": (
        "On this release, an Intel TDX VM takes a data volume only when it is created with one. Create the VM "
        "with the volume."
    ),
    "owner_vm_volume_detach_layout": "This VM can't boot without its volume on this release.",
    "operator_cloud_owner_vm_boot_update_pending": "A boot update is pending. Attach or detach a volume after it is applied.",
    "owner_vm_not_found": "This owner VM was not found for your account (HTTP {status}).",
    "operator_cloud_owner_vm_not_found": "This owner VM was not found for your account (HTTP {status}).",
    "owner_vm_unavailable": "The VM's platform could not be reached. Try again.",
    "owner_vm_invalid": "The VM's platform returned an invalid answer.",
    "owner_vm_refused": "The VM's platform refused this request.",
}
# volume_in_use means different things on a detach and a delete; volume_not_available on a detach.
IN_USE = {"detach": "Stop the VM first (HTTP {status}).", "delete": "Detach it first (HTTP {status})."}
NOT_AVAILABLE = {"detach": "This volume is not attached to this VM: it may already be detached, or attached to another VM."}


def _refused(operation: str, status: int, code: Optional[str]) -> VolumeRefusal:
    from chutes.entrypoint import website_auth as auth

    if code == "volume_in_use" and operation in IN_USE:
        return VolumeRefusal(code, IN_USE[operation].format(status=status))
    if code == "volume_not_available" and operation in NOT_AVAILABLE:
        return VolumeRefusal(code, NOT_AVAILABLE[operation])
    if code in PROBLEMS:
        return VolumeRefusal(code, PROBLEMS[code].format(status=status))
    return VolumeRefusal(
        "broker_refused",
        f"CLI owner-vm/volumes/{operation} refused (HTTP {status}" + (f", {code}" if code else "")
        + ("). Sign in again if the session ended." if status == auth.SESSION_ENDED_STATUS else ")."),
    )


def _invalid_answer(operation: str) -> VolumeRefusal:
    return VolumeRefusal(
        "broker_answer_invalid",
        f"the website's owner-vm/volumes/{operation} answer is invalid; nothing was changed on this computer",
    )


def _uuid(value) -> bool:
    try:
        return isinstance(value, str) and str(UUID(value)) == value
    except ValueError:
        return False


def _text(value, limit) -> bool:
    return isinstance(value, str) and 0 < len(value) <= limit and value.isprintable()


def _stamp(value) -> bool:
    return value is None or type(value) in (int, float) or (isinstance(value, str) and len(value) <= 64)


def validate_record(value, operation: str, *, volume_id: Optional[str] = None) -> dict:
    """The validator's record of one volume as the website relays it, exactly
    :data:`RECORD_KEYS`, typed; with ``volume_id`` it must be that volume. Returns a copy."""
    if not isinstance(value, dict) or set(value) != RECORD_KEYS or value["schema"] != RECORD_SCHEMA:
        raise _invalid_answer(operation)
    attachment, state = value["attachment"], value["state"]
    if (
        not _uuid(value["volume_id"])
        or volume_id is not None and value["volume_id"] != volume_id
        or not _uuid(value["owner_id"])
        or value["kind"] != "owner_vm_volume" or value["backend"] != "gcp" or value["custody"] != "owner"
        or not isinstance(value["name"], str) or NAME.fullmatch(value["name"]) is None
        or not _text(value["project_id"], 64)
        or not isinstance(value["zone"], str) or _ZONE.fullmatch(value["zone"]) is None
        or type(value["size_gb"]) is not int or not MIN_SIZE_GB <= value["size_gb"] <= MAX_SIZE_GB
        or state not in STATES
        or value["disk_name"] != device_name(value["volume_id"])
        or value["device_name"] != device_name(value["volume_id"])
        or value["message"] is not None and not (isinstance(value["message"], str)
                                                 and _MESSAGE.fullmatch(value["message"]))
        or value["failure_code"] is not None and not (isinstance(value["failure_code"], str)
                                                      and _FAILURE.fullmatch(value["failure_code"]))
        or not all(_stamp(value[key]) for key in ("created_at", "updated_at", "deleted_at"))
        or (attachment is not None) != (state in HELD)
    ):
        raise _invalid_answer(operation)
    if attachment is not None and (
        not isinstance(attachment, dict)
        or set(attachment) != ATTACHMENT_KEYS
        or not _uuid(attachment["vm_id"])
        or attachment["vm_name"] is not None and not _text(attachment["vm_name"], 256)
        or not _text(attachment["mount_path"], 4096)
        or not (attachment["phase"] in PHASES or (state == "releasing" and attachment["phase"] is None))
        or not _stamp(attachment["requested_at"]) or not _stamp(attachment["attached_at"])
    ):
        raise _invalid_answer(operation)
    return {**value, "attachment": dict(attachment) if attachment is not None else None}


def message_text(value) -> Optional[str]:
    """A record's ``message`` as the client prints it: the fixed text of its code with the code
    (and detail) beside it; never any other text (a value that is not a code prints no text)."""
    match = _MESSAGE.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        return None if value is None else GENERIC_TEXT
    code = match.group(1)
    text = MESSAGES.get(code)
    if text is None and code.startswith(PROVIDER_HTTP_PREFIX) and code[len(PROVIDER_HTTP_PREFIX):].isdigit():
        text = PROVIDER_HTTP_TEXT.format(status=code[len(PROVIDER_HTTP_PREFIX):])
    if text is None:
        text = CONTROLLER_TEXT if code.startswith("controller_") else GENERIC_TEXT
    return f"{text} [{value}]"


def validate_list(value) -> dict:
    """``chutes-owner-vm/v1/volume-list``: ``{enabled, items}`` (``enabled``: new volumes can be
    created and attached now); never a deleted volume, each listed once."""
    if (
        not isinstance(value, dict)
        or set(value) != {"schema", "enabled", "items"}
        or value["schema"] != LIST_SCHEMA
        or type(value["enabled"]) is not bool
        or not isinstance(value["items"], list)
        or len(value["items"]) > MAX_ITEMS
    ):
        raise _invalid_answer("list")
    items = [validate_record(item, "list") for item in value["items"]]
    if len({item["volume_id"] for item in items}) != len(items) or any(item["state"] == "deleted" for item in items):
        raise _invalid_answer("list")
    return {"enabled": value["enabled"], "items": items}


def validate_operation(value, operation: str, *, vm_id: str, volume_id: str) -> dict:
    """``chutes-owner-vm/v1/volume-operation``: this VM, this volume, the VM's state and the
    volume's attachment on it now (``{mount_path, phase}``, or null once detached or cancelled)."""
    if (
        not isinstance(value, dict)
        or set(value) != OPERATION_KEYS
        or value["schema"] != OPERATION_SCHEMA
        or (value["vm_id"], value["volume_id"]) != (vm_id, volume_id)
        or not isinstance(value["vm_state"], str) or _CODE.fullmatch(value["vm_state"]) is None
    ):
        raise _invalid_answer(operation)
    attachment = value["attachment"]
    if attachment is not None and (
        not isinstance(attachment, dict)
        or set(attachment) != {"mount_path", "phase"}
        or not _text(attachment["mount_path"], 4096)
        or attachment["phase"] not in PHASES
    ):
        raise _invalid_answer(operation)
    return {**value, "attachment": dict(attachment) if attachment is not None else None}


def call(profile: str, operation: str, body: dict) -> dict:
    """One call the website relays; every failure is :class:`VolumeRefusal`."""
    import requests

    from chutes.entrypoint import website_auth as auth

    if operation not in OPERATIONS:
        raise VolumeRefusal("broker_refused", "Unsupported owner VM volume operation.")
    try:
        answer = auth.owner_vm_volume_request(profile, operation, body)
    except auth.BrokerRefusal as exc:
        raise _refused(operation, exc.status, exc.code) from None
    except requests.RequestException:
        raise VolumeRefusal("broker_unavailable", f"the website did not answer owner-vm/volumes/{operation}") from None
    if not isinstance(answer, dict):
        raise _invalid_answer(operation)
    return answer


def _id(value, what="volume") -> str:
    canonical = canonical_id(value)
    if canonical is None:
        raise VolumeRefusal("volume_unknown", f"a {what} id is a UUID")
    return canonical


def create(profile: str, *, name: str, size_gb: int, zone: str) -> dict:
    if not isinstance(name, str) or NAME.fullmatch(name) is None:
        raise VolumeRefusal("volume_name_invalid", PROBLEMS["volume_name_invalid"])
    if type(size_gb) is not int or not MIN_SIZE_GB <= size_gb <= MAX_SIZE_GB:
        raise VolumeRefusal("volume_size_invalid", PROBLEMS["volume_size_invalid"])
    if not isinstance(zone, str) or _ZONE.fullmatch(zone) is None:
        raise VolumeRefusal("volume_zone_invalid", "A zone is a Google Cloud zone such as us-central1-a.")
    record = validate_record(call(profile, "create", {"name": name, "size_gb": size_gb, "zone": zone}), "create")
    if (record["name"], record["size_gb"], record["zone"]) != (name, size_gb, zone) or record["state"] not in (
            "creating", "available"):
        raise _invalid_answer("create")
    return record


def list_volumes(profile: str) -> dict:
    return validate_list(call(profile, "list", {}))


def get(profile: str, volume_id: str) -> dict:
    volume_id = _id(volume_id)
    return validate_record(call(profile, "get", {"volume_id": volume_id}), "get", volume_id=volume_id)


def attach(profile: str, *, vm_id: str, volume_id: str, mount_path: str) -> dict:
    """Attach (the VM stopped); accepted only when the answer shows this volume on this VM at this
    path (the client then pins its binding)."""
    vm_id, volume_id = _id(vm_id, "VM"), _id(volume_id)
    check_mount_path(mount_path)
    answer = validate_operation(
        call(profile, "attach", {"vm_id": vm_id, "volume_id": volume_id, "mount_path": mount_path}), "attach",
        vm_id=vm_id, volume_id=volume_id)
    attachment = answer["attachment"]
    if attachment is None or attachment["mount_path"] != mount_path or attachment["phase"] == "detaching":
        raise _invalid_answer("attach")
    return answer


def detach(profile: str, *, vm_id: str, volume_id: str) -> dict:
    vm_id, volume_id = _id(vm_id, "VM"), _id(volume_id)
    return validate_operation(call(profile, "detach", {"vm_id": vm_id, "volume_id": volume_id}), "detach",
                              vm_id=vm_id, volume_id=volume_id)


def delete(profile: str, volume_id: str) -> dict:
    volume_id = _id(volume_id)
    record = validate_record(call(profile, "delete", {"volume_id": volume_id}), "delete", volume_id=volume_id)
    if record["state"] not in ("deleting", "deleted"):
        raise _invalid_answer("delete")
    return record
