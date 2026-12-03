"""Owner-VM data volumes: the client side.

Chutes never holds a volume key. This client makes one random 32-byte key per volume, keeps it in
the volume's state file and the owner's keyring backup, and sends it only in the stage-0 keys
message, to the VM and mount path the volume's state binds it to, after the evidence passed.

- Per-volume state ``~/.chutes/owner-vm/volumes/<volume_id>.json`` (``$CHUTES_OWNER_VM_DIR``):
  ``chutes-owner-vm/v1/volume-state``, 0600 in a 0700 directory, replaced atomically under a
  per-volume lock; it pins the LUKS header, the generation floor and the binding (VM and path).
- Keyring backup (``chutes vm volume key-backup``): every VM-volume key of the profile's owner,
  scrypt + AES-256-GCM, indexed in ``~/.chutes/owner-vm/volumes/keyring-backups.json``. A restore
  yields only ``initialised`` (with pins) or ``unknown``.

Volume ids are canonical lowercase UUIDs; ``ovol-<hex>`` names the GCE disk and device.
"""

from __future__ import annotations

import contextlib
import copy
import datetime as dt
import os
import re
import secrets
import stat
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional
from uuid import UUID

from chutes.entrypoint import owner_vm_state as st
from chutes.entrypoint.owner_vm_state import b64, canonical, sha256_hex, unb64

VOLUME_STATE_SCHEMA = "chutes-owner-vm/v1/volume-state"
KEYRING_SCHEMA = "chutes-owner-vm/v1/volume-keyring-backup"
KEYRING_CONTENT_SCHEMA = "chutes-owner-vm/v1/volume-keyring-content"
KEYRING_INDEX_SCHEMA = "chutes-owner-vm/v1/volume-keyring-index"
KEYS_V2_SCHEMA = "chutes-owner-vm/v2/keys"
RESULT_V2_SCHEMA = "chutes-owner-vm/v2/claim-result"
DISCOVERY_PATH = "/owner-vm/v2/volumes"
GENERATION_LABEL = "chutes-owner-vm/v1/volume-generation"

VOLUME_STATES = ("new", "first_use_started", "initialised", "unknown")
MODES = ("first_use", "resume_first_use", "open", "recover")
PHASES = ("attaching", "attached", "detaching")
DISK_STATES = ("blank", "luks2", "other")
STATUSES = ("mounted", "open", "closed")
FS_CHECKS = ("clean", "repaired", "needs_repair")
MOUNT_ERRORS = ("path_not_directory", "mount_failed")
# A closed volume's codes: they appear in the result only, and the session goes on.
CLOSED_REFUSALS = (
    "volume_data_key_rejected",
    "volume_data_luks_policy",
    "volume_data_foreign",
    "volume_data_generation_stale",
    "volume_data_initialised",
    "volume_data_unused",
    "volume_data_io_error",
)
MIN_SIZE_GB, MAX_SIZE_GB = 10, 1024
MAX_VOLUMES = 64
MAX_INDEX_FILES = 1024
MAX_KEYRING_BYTES = 512 * 1024
MAX_STATE_BYTES = 64 * 1024
NAME = re.compile(r"[a-z][a-z0-9-]{2,62}")
DEVICE = re.compile(r"ovol-[0-9a-f]{32}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_ZONE = re.compile(r"[a-z]+-[a-z]+[0-9]+-[a-z]")
DEFAULT_MOUNT_PATH = "/data"

# The exposure across VMs, shown next to every "attach to another VM".
EXPOSURE_TEXT = (
    "Root on any VM that has mounted this volume can read its encryption key. Attach it only to VMs "
    "you trust with everything on it."
)
# The repair guidance, worded only here. Stage 0 makes the filesystem without orphan_file and
# metadata_csum_seed, so the e2fsprogs of the owner's OS can repair it.
REPAIR_TEXT = "in your OS or in rescue, run e2fsck -f {mapping}"
# Every refusal that stops the whole unlock (rescue included) names the way past it.
WITHOUT_TEXT = "To unlock without your data volumes: --without-volumes (or detach the volume while the VM is stopped)."
CRYPTO_ERASE_TEXT = (
    "The volume's data is unreadable only once every older keyring backup that holds its key is "
    "destroyed. This computer's copy is shredded on a best-effort basis: earlier revisions of its state "
    "file may remain in the disk's free space."
)


class VolumeRefusal(ValueError):
    """A data-volume refusal with its fixed code; printed ``Owner VM volume refused (<code>):
    <text>``, exit 2."""

    def __init__(self, code: str, text: str = ""):
        self.code, self.text = code, text or code
        super().__init__(f"Owner VM volume refused ({code}): {self.text}")


def _flag(profile: str) -> str:
    """`` --profile NAME`` in a printed command, or "" for the installation's default website."""
    from chutes.entrypoint import website_auth

    return website_auth.profile_flag(profile)


def now_text(now: Optional[float] = None) -> str:
    """A UTC time as the volume files write it: ``YYYY-MM-DDTHH:MM:SSZ``."""
    value = time.time() if now is None else now
    return dt.datetime.fromtimestamp(value, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def device_name(volume_id: str) -> str:
    """``ovol-<hex>``: the GCE disk name, its ``deviceName`` and stage 0's device."""
    return "ovol-" + UUID(volume_id).hex


def canonical_id(value) -> Optional[str]:
    """A canonical lowercase UUID spelling of ``value``, or None."""
    try:
        return str(UUID(str(value)))
    except (ValueError, TypeError, AttributeError):
        return None


# --- the mount path ------------------------------------------------------------------------------

_PATH_PART = re.compile(r"[A-Za-z0-9._-]{1,128}")
MOUNT_PATH_MAX_BYTES = 255
MOUNT_PATH_MAX_PARTS = 16
REFUSED_PATHS = frozenset(
    {
        "/", "/bin", "/boot", "/dev", "/etc", "/lib", "/lib32", "/lib64", "/libx32", "/proc", "/root",
        "/run", "/sbin", "/sys", "/tmp", "/usr", "/var", "/var/run", "/var/lock", "/var/tmp", "/var/lib",
        "/var/log", "/var/cache",
    }
)
# Refused below these. ``/lib*`` means exactly the four lib directories listed, so
# ``/library/data`` is a valid path.
REFUSED_UNDER = (
    "/bin/", "/boot/", "/dev/", "/etc/", "/lib/", "/lib32/", "/lib64/", "/libx32/", "/proc/", "/run/",
    "/sbin/", "/sys/", "/usr/", "/tmp/", "/var/tmp/", "/var/run/", "/var/lock/",
)
MOUNT_PATH_TEXT = (
    "a volume mounts at an absolute directory such as /data, /home…, /srv…, /opt…, /mnt/… or a "
    "deeper /var/… path such as /var/lib/docker: 2-255 bytes, at most 16 components of "
    "[A-Za-z0-9._-] (not . or ..), no trailing /, never a system directory or a path below /bin, "
    "/boot, /dev, /etc, /lib, /lib32, /lib64, /libx32, /proc, /run, /sbin, /sys, /usr, /tmp, /var/tmp, "
    "/var/run or /var/lock"
)


def mount_path_problem(path) -> Optional[str]:
    """The mount-path rule (test vectors: ``owner-vm-volume-mount-paths.v1.json``): None when
    ``path`` is a valid mount path, else why not."""
    if not isinstance(path, str):
        return "it is not text"
    try:
        size = len(path.encode("utf-8"))
    except UnicodeEncodeError:
        return "it is not UTF-8 text"
    if not 2 <= size <= MOUNT_PATH_MAX_BYTES:
        return f"it is not 2 to {MOUNT_PATH_MAX_BYTES} bytes"
    if not path.startswith("/") or path.endswith("/"):
        return "it is not absolute or ends with /"
    parts = path[1:].split("/")
    if len(parts) > MOUNT_PATH_MAX_PARTS:
        return f"it has more than {MOUNT_PATH_MAX_PARTS} components"
    if any(part in (".", "..") or not _PATH_PART.fullmatch(part) for part in parts):
        return "a component is empty, . or .., or not [A-Za-z0-9._-]{1,128}"
    if path in REFUSED_PATHS:
        return "it is a system directory"
    if path.startswith(REFUSED_UNDER):
        return "it lies below a system directory"
    return None


def check_mount_path(path) -> str:
    problem = mount_path_problem(path)
    if problem is not None:
        raise VolumeRefusal("volume_mount_path_invalid", f"{path!r}: {problem}; {MOUNT_PATH_TEXT}")
    return path


# --- the per-volume state ------------------------------------------------------------------------

STATE_KEYS = frozenset(
    {
        "schema", "revision", "volume_id", "name", "owner", "profile", "origin", "backend", "gcp",
        "size_gb", "device_name", "key", "state", "luks_uuid", "header_sha256", "header_bytes",
        "generation_floor", "binding", "platform_deleted_at", "backup",
    }
)
GCP_KEYS = frozenset({"project_id", "zone", "disk_name"})
BINDING_KEYS = frozenset({"vm_id", "mount_path", "confirmed_at"})
VOLUME_BACKUP_KEYS = frozenset({"file_sha256", "verified_at", "header_sha256", "generation_floor"})


def _closed(value, keys, name):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise ValueError(f"{name} must carry exactly the keys {', '.join(sorted(keys))}")
    return value


def _uuid(value, name):
    if not isinstance(value, str) or canonical_id(value) != value:
        raise ValueError(f"{name} must be a lowercase hyphenated UUID")
    return value


def _text(value, name, limit=256):
    if not isinstance(value, str) or not 1 <= len(value) <= limit or not value.isprintable():
        raise ValueError(f"{name} must be printable text of 1 to {limit} characters")
    return value


def _int(value, name, minimum=0, maximum=None):
    if type(value) is not int or value < minimum or (maximum is not None and value > maximum):
        raise ValueError(f"{name} must be an integer of at least {minimum}")
    return value


def _time(value, name, nullable=True):
    if value is None and nullable:
        return value
    if not isinstance(value, str) or not _TIME.fullmatch(value):
        raise ValueError(f"{name} must be a UTC time YYYY-MM-DDTHH:MM:SSZ")
    return value


def _hex64(value, name, nullable=False):
    if value is None and nullable:
        return value
    if not isinstance(value, str) or not _HEX64.fullmatch(value):
        raise ValueError(f"{name} must be 64 lowercase hexadecimal characters")
    return value


def _validate_pins(value, name, initialised):
    """The LUKS pins are set exactly when the volume is initialised; then its floor is >= 1."""
    if initialised:
        _text(value["luks_uuid"], f"{name}.luks_uuid", 64)
        _hex64(value["header_sha256"], f"{name}.header_sha256")
        _int(value["header_bytes"], f"{name}.header_bytes", 1)
        _int(value["generation_floor"], f"{name}.generation_floor", 1)
    elif any(value[key] is not None for key in ("luks_uuid", "header_sha256", "header_bytes")):
        raise ValueError(f"{name}'s pins are set exactly when it is initialised")


def _validate_binding(binding, name, *, with_time=True):
    _closed(binding, BINDING_KEYS if with_time else {"vm_id", "mount_path"}, name)
    if (binding["vm_id"] is None) != (binding["mount_path"] is None):
        raise ValueError(f"{name} names a VM and a mount path together, or neither")
    if binding["vm_id"] is not None:
        _uuid(binding["vm_id"], f"{name}.vm_id")
        if mount_path_problem(binding["mount_path"]) is not None:
            raise ValueError(f"{name}.mount_path is not a valid mount path")
    if with_time:
        _time(binding["confirmed_at"], f"{name}.confirmed_at")
    return binding


def _validate_identity(value, name):
    """The fields a state and a keyring entry share."""
    volume_id = _uuid(value["volume_id"], f"{name}.volume_id")
    if not isinstance(value["name"], str) or not NAME.fullmatch(value["name"]):
        raise ValueError(f"{name}.name is not a volume name")
    _text(value["origin"], f"{name}.origin")
    if value["backend"] != "gcp":
        raise ValueError(f"{name}.backend must be gcp")
    gcp = _closed(value["gcp"], GCP_KEYS, f"{name}.gcp")
    _text(gcp["project_id"], f"{name}.gcp.project_id", 64)
    if not isinstance(gcp["zone"], str) or not _ZONE.fullmatch(gcp["zone"]):
        raise ValueError(f"{name}.gcp.zone is not a zone")
    if gcp["disk_name"] != device_name(volume_id) or value["device_name"] != device_name(volume_id):
        raise ValueError(f"{name}'s disk and device names are not ovol-<hex of its id>")
    _int(value["size_gb"], f"{name}.size_gb", MIN_SIZE_GB, MAX_SIZE_GB)
    unb64(value["key"], f"{name}.key", 32)
    _int(value["generation_floor"], f"{name}.generation_floor")


def validate_state(value) -> dict:
    """The closed ``chutes-owner-vm/v1/volume-state`` schema. Raises ``StateError``."""
    try:
        _closed(value, STATE_KEYS, "the volume state")
        if value["schema"] != VOLUME_STATE_SCHEMA:
            raise ValueError(f"schema is not {VOLUME_STATE_SCHEMA}")
        _int(value["revision"], "revision", 1)
        _validate_identity(value, "the volume")
        _uuid(value["owner"], "owner")
        _text(value["profile"], "profile", 64)
        if value["state"] not in VOLUME_STATES:
            raise ValueError(f"state must be one of {', '.join(VOLUME_STATES)}")
        _validate_pins(value, "the volume", value["state"] == "initialised")
        _validate_binding(value["binding"], "binding")
        _time(value["platform_deleted_at"], "platform_deleted_at")
        backup = value["backup"]
        if backup is not None:
            _closed(backup, VOLUME_BACKUP_KEYS, "backup")
            _hex64(backup["file_sha256"], "backup.file_sha256")
            _time(backup["verified_at"], "backup.verified_at", nullable=False)
            _hex64(backup["header_sha256"], "backup.header_sha256", nullable=True)
            _int(backup["generation_floor"], "backup.generation_floor")
    except ValueError as exc:
        if isinstance(exc, st.StateError):
            raise
        raise st.StateError("volume_state_invalid", f"The volume state is not valid: {exc}.") from None
    return value


def volume_dir() -> Path:
    return st.state_dir() / "volumes"


def ensure_volume_dir() -> Path:
    st.ensure_dir()
    return st.ensure_dir(volume_dir())


def state_path(volume_id: str) -> Path:
    if canonical_id(volume_id) != volume_id:
        raise st.StateError("volume_state_invalid", "A volume id is a lowercase hyphenated UUID.")
    return volume_dir() / f"{volume_id}.json"


def exists(volume_id) -> bool:
    canonical = canonical_id(volume_id)
    return canonical is not None and os.path.lexists(volume_dir() / f"{canonical}.json")


def load(volume_id: str) -> dict:
    raw = st.read_private(state_path(volume_id), MAX_STATE_BYTES, "volume_state_unreadable")
    try:
        value = st.parse_json(raw)
    except (ValueError, UnicodeDecodeError):
        raise st.StateError("volume_state_invalid", "The volume state is not JSON.") from None
    validate_state(value)
    if value["volume_id"] != volume_id:
        raise st.StateError("volume_state_invalid", "The volume state names another volume.")
    return value


def load_optional(volume_id: str) -> Optional[dict]:
    return load(volume_id) if exists(volume_id) else None


def list_states() -> tuple[list, list]:
    """Every readable volume state (sorted by id) and the names of the files that are not."""
    directory = volume_dir()
    states, problems = [], []
    if not directory.is_dir():
        return states, problems
    for entry in sorted(os.scandir(directory), key=lambda item: item.name):
        name = entry.name
        if not name.endswith(".json") or name.startswith(".") or name == INDEX_NAME:
            continue
        volume_id = name[: -len(".json")]
        try:
            states.append(load(volume_id))
        except st.StateError as exc:
            problems.append(f"{name}: {exc.code}")
    return states, problems


@contextlib.contextmanager
def _lock(name: str):
    directory = ensure_volume_dir()
    path = directory / name
    descriptor = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            raise st.StateError("state_dir_unsafe", f"The lock file {path} is not your regular file.")
        import fcntl

        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        os.close(descriptor)


def locked(volume_id: str):
    return _lock(f"{state_path(volume_id).stem}.lock")


def _encode(value: dict) -> bytes:
    data = canonical(value)
    if len(data) > MAX_STATE_BYTES:
        raise st.StateError("volume_state_invalid", "The volume state would exceed its size bound.")
    return data


def create(value: dict) -> dict:
    """Write a new volume state create-only (``volume_state_exists`` when one exists)."""
    ensure_volume_dir()
    value = copy.deepcopy(value)
    value["revision"] = 1
    validate_state(value)
    with locked(value["volume_id"]):
        try:
            st.write_atomic(state_path(value["volume_id"]), _encode(value), create_only=True)
        except FileExistsError:
            raise st.StateError(
                "volume_state_exists", f"Volume state for {value['volume_id']} already exists; it is not overwritten."
            ) from None
    return value


def update(volume_id: str, mutate: Callable[[dict], Optional[dict]]) -> dict:
    """Load under the volume's lock, apply ``mutate`` to a copy, validate and replace atomically
    with ``revision + 1``."""
    with locked(volume_id):
        current = load(volume_id)
        candidate = copy.deepcopy(current)
        result = mutate(candidate)
        if result is not None:
            candidate = result
        if candidate["volume_id"] != volume_id or candidate["revision"] != current["revision"]:
            raise st.StateError("volume_state_invalid", "A volume update may not change its id or revision.")
        if candidate["key"] != current["key"]:
            raise st.StateError("volume_state_invalid", "A volume update never changes its key.")
        candidate["revision"] = current["revision"] + 1
        validate_state(candidate)
        st.write_atomic(state_path(volume_id), _encode(candidate))
        return candidate


def shred(volume_id: str) -> Path:
    """Overwrite, fsync and unlink the volume's state (its key) and remove its lock file."""
    path = state_path(volume_id)
    with locked(volume_id):
        st.shred(path)
    with contextlib.suppress(FileNotFoundError):
        os.unlink(volume_dir() / f"{volume_id}.lock")
    return path


def new_state(*, volume_id, name, size_gb, vm_state, vm_id, mount_path, now=None) -> dict:
    """A state made at the owner's confirmation of a blank volume's first use: a fresh random key
    (never sent to Chutes) and the binding to this VM and path."""
    instance = vm_state["instance"]
    return {
        "schema": VOLUME_STATE_SCHEMA,
        "revision": 1,
        "volume_id": volume_id,
        "name": name,
        "owner": vm_state["owner"],
        "profile": vm_state["profile"],
        "origin": vm_state["origin"],
        "backend": "gcp",
        "gcp": {"project_id": instance["project_id"], "zone": instance["zone"], "disk_name": device_name(volume_id)},
        "size_gb": size_gb,
        "device_name": device_name(volume_id),
        "key": b64(secrets.token_bytes(32)),
        "state": "new",
        "luks_uuid": None,
        "header_sha256": None,
        "header_bytes": None,
        "generation_floor": 0,
        "binding": {"vm_id": vm_id, "mount_path": mount_path, "confirmed_at": now_text(now)},
        "platform_deleted_at": None,
        "backup": None,
    }


def resolve_ref(ref, *, profile: Optional[str] = None) -> str:
    """A volume named on the command line: its id (any UUID spelling), or a name resolved
    against this client's own volume states, never a name the API reports."""
    canonical = canonical_id(ref)
    if canonical is not None:
        return canonical
    states, _ = list_states()
    matches = [item for item in states if item["name"] == ref and (profile is None or item["profile"] == profile)]
    if len(matches) == 1:
        return matches[0]["volume_id"]
    if not matches:
        raise VolumeRefusal(
            "volume_unknown",
            f"{ref!r} is neither a volume id nor the name of a volume this computer holds a key for: use its id",
        )
    raise VolumeRefusal("volume_unknown", f"several volumes on this computer are named {ref!r}: use the id")


# --- the keyring index ---------------------------------------------------------------------------
# A delete leaves a keyring rewrite pending for the volume's profile (its volumes read stale until
# a new key-backup); a file listed for destruction never covers again, so no remaining volume can
# have every keyring holding its key listed.

INDEX_NAME = "keyring-backups.json"
INDEX_KEYS = frozenset({"schema", "files", "rewrite_required"})
INDEX_FILE_KEYS = frozenset(
    {"file_sha256", "profile", "exported_at", "verified_at", "volume_ids", "destroy_listed_at"}
)


def index_path() -> Path:
    return volume_dir() / INDEX_NAME


def _ids(value, name):
    if not isinstance(value, list) or len(value) > MAX_INDEX_FILES or value != sorted(set(value)):
        raise ValueError(f"{name} is a sorted list of distinct ids")
    for volume_id in value:
        _uuid(volume_id, name)
    return value


def validate_index(value) -> dict:
    try:
        _closed(value, INDEX_KEYS, "the keyring index")
        if value["schema"] != KEYRING_INDEX_SCHEMA:
            raise ValueError(f"schema is not {KEYRING_INDEX_SCHEMA}")
        files = value["files"]
        if not isinstance(files, list) or len(files) > MAX_INDEX_FILES:
            raise ValueError(f"files lists at most {MAX_INDEX_FILES} keyrings")
        for index, item in enumerate(files):
            _closed(item, INDEX_FILE_KEYS, f"files[{index}]")
            _hex64(item["file_sha256"], f"files[{index}].file_sha256")
            _text(item["profile"], f"files[{index}].profile", 64)
            _time(item["exported_at"], f"files[{index}].exported_at")
            _time(item["verified_at"], f"files[{index}].verified_at", nullable=False)
            _time(item["destroy_listed_at"], f"files[{index}].destroy_listed_at")
            if len(_ids(item["volume_ids"], f"files[{index}].volume_ids")) > MAX_VOLUMES:
                raise ValueError(f"files[{index}].volume_ids lists at most {MAX_VOLUMES} volumes")
        if len({item["file_sha256"] for item in files}) != len(files):
            raise ValueError("a keyring is listed twice")
        rewrite = value["rewrite_required"]
        if not isinstance(rewrite, dict) or len(rewrite) > 64:
            raise ValueError("rewrite_required maps a profile to its deleted volumes")
        for profile, ids in rewrite.items():
            _text(profile, "rewrite_required profile", 64)
            if not _ids(ids, f"rewrite_required[{profile}]"):
                raise ValueError("rewrite_required names no profile without a deleted volume")
    except ValueError as exc:
        raise st.StateError("keyring_index_invalid", f"The keyring index is not valid: {exc}.") from None
    return value


def load_index() -> dict:
    if not os.path.lexists(index_path()):
        return {"schema": KEYRING_INDEX_SCHEMA, "files": [], "rewrite_required": {}}
    raw = st.read_private(index_path(), MAX_KEYRING_BYTES, "keyring_index_unreadable")
    try:
        value = st.parse_json(raw)
    except (ValueError, UnicodeDecodeError):
        raise st.StateError("keyring_index_invalid", "The keyring index is not JSON.") from None
    return validate_index(value)


def update_index(mutate: Callable[[dict], None]) -> dict:
    with _lock("keyring-backups.lock"):
        value = copy.deepcopy(load_index())
        mutate(value)
        value["rewrite_required"] = {profile: sorted(set(ids)) for profile, ids in value["rewrite_required"].items()
                                     if ids}
        validate_index(value)
        st.write_atomic(index_path(), canonical(value))
        return value


def index_file(index: dict, file_sha256: Optional[str]) -> Optional[dict]:
    return next((item for item in index["files"] if item["file_sha256"] == file_sha256), None)


def rewrite_pending(index: dict, profile: str) -> list:
    """The deleted volumes of ``profile`` whose older keyrings still wait to be listed for
    destruction."""
    return list(index["rewrite_required"].get(profile, []))


def backup_current(volume: dict, index: dict) -> bool:
    """Whether the keyring the volume's ``backup`` record names is indexed, holds its key, is not
    listed for destruction and holds its current header pin (or the volume has no pin), and no
    keyring rewrite is pending for its profile (a delete under one profile never blocks
    another)."""
    backup = volume["backup"]
    if backup is None or rewrite_pending(index, volume["profile"]):
        return False
    item = index_file(index, backup["file_sha256"])
    if item is None or item["destroy_listed_at"] is not None or volume["volume_id"] not in item["volume_ids"]:
        return False
    return volume["state"] != "initialised" or backup["header_sha256"] == volume["header_sha256"]


def _list_for_destruction(value: dict, profile: str, remaining: set, stamp: str, cover: Optional[dict]) -> list:
    """Settle the pending rewrites of ``profile`` that can be settled now, marking the files listed;
    returns the files newly listed. A deleted volume D settles when every unlisted file holding D
    holds no remaining volume that ``cover`` (the keyring just written, the only cover) does not
    hold; with no new keyring (``cover`` None, at delete time) only when those files hold no
    remaining volume at all. A D whose state still exists (a shred that did not finish) waits."""
    listed = []
    keep = []
    covered = set(cover["volume_ids"]) if cover is not None else set()
    for deleted in value["rewrite_required"].get(profile, []):
        holding = [item for item in value["files"] if deleted in item["volume_ids"]
                   and item["destroy_listed_at"] is None and item is not cover]
        if deleted in remaining or any(volume_id in remaining and volume_id not in covered
                                       for item in holding for volume_id in item["volume_ids"]):
            keep.append(deleted)
            continue
        for item in holding:
            item["destroy_listed_at"] = stamp
            if item not in listed:
                listed.append(item)
    value["rewrite_required"][profile] = keep
    return listed


def destroy_lines(files: list) -> list:
    if not files:
        return []
    lines = ["Destroy these older keyring backups: they hold the deleted volume's key."]
    for item in files:
        when = item["exported_at"] or item["verified_at"]
        lines.append(f"  sha256 {item['file_sha256']} (written or restored {when})")
    lines.append(CRYPTO_ERASE_TEXT)
    return lines


def _remaining_ids() -> set:
    states, _ = list_states()
    return {item["volume_id"] for item in states}


@dataclass
class ForgetOutcome:
    path: Path
    destroy: list  # older keyrings listed for destruction now
    pending: bool  # a rewrite stays pending for the profile: its volumes read stale until key-backup
    profile: str


def forget(volume_id: str, *, now=time.time) -> ForgetOutcome:
    """Shred a deleted volume's key (the owner's own delete, or a confirmed tombstone) and require
    a keyring rewrite for its profile. The rewrite is recorded before the key is shredded. The
    older keyrings that held the key are listed now only when none of them holds a remaining
    volume; otherwise at the next ``key-backup``."""
    profile = load(volume_id)["profile"]
    update_index(lambda value: value["rewrite_required"].setdefault(profile, []).append(volume_id))
    path = shred(volume_id)
    remaining = _remaining_ids()

    def mutate(value):
        mutate.files = _list_for_destruction(value, profile, remaining, now_text(now()), None)
        mutate.pending = bool(value["rewrite_required"].get(profile))

    mutate.files, mutate.pending = [], True
    update_index(mutate)
    return ForgetOutcome(path, mutate.files, mutate.pending, profile)


# --- the keyring backup and restore -------------------------------------------------------------

KEYRING_ENTRY_KEYS = frozenset(
    {
        "volume_id", "name", "origin", "backend", "gcp", "size_gb", "device_name", "key", "luks_uuid",
        "header_sha256", "header_bytes", "generation_floor", "binding",
    }
)


def _aad(owner: str) -> bytes:
    return KEYRING_SCHEMA.encode() + owner.encode()


def keyring_entry(volume: dict) -> dict:
    """A volume as the keyring holds it, without ``state``: pins present means initialised."""
    return {
        "volume_id": volume["volume_id"],
        "name": volume["name"],
        "origin": volume["origin"],
        "backend": volume["backend"],
        "gcp": copy.deepcopy(volume["gcp"]),
        "size_gb": volume["size_gb"],
        "device_name": volume["device_name"],
        "key": volume["key"],
        "luks_uuid": volume["luks_uuid"],
        "header_sha256": volume["header_sha256"],
        "header_bytes": volume["header_bytes"],
        "generation_floor": volume["generation_floor"],
        "binding": {"vm_id": volume["binding"]["vm_id"], "mount_path": volume["binding"]["mount_path"]},
    }


def keyring_content(owner: str, volumes: list) -> dict:
    return {
        "schema": KEYRING_CONTENT_SCHEMA,
        "owner": owner,
        "volumes": sorted((keyring_entry(item) for item in volumes), key=lambda item: item["volume_id"]),
    }


def encrypt_keyring(content: dict, passphrase: str) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    key = st._aesgcm_key(passphrase, salt)
    ciphertext = AESGCM(key).encrypt(nonce, canonical(content), _aad(content["owner"]))
    return canonical(
        {
            "schema": KEYRING_SCHEMA,
            "owner": content["owner"],
            "kdf": {"name": "scrypt", "n": st.SCRYPT_N, "r": st.SCRYPT_R, "p": st.SCRYPT_P, "salt": b64(salt)},
            "cipher": "aes-256-gcm",
            "nonce": b64(nonce),
            "ciphertext": b64(ciphertext),
        }
    )


def validate_keyring_content(content) -> dict:
    try:
        _closed(content, {"schema", "owner", "volumes"}, "the keyring")
        if content["schema"] != KEYRING_CONTENT_SCHEMA:
            raise ValueError(f"its schema is not {KEYRING_CONTENT_SCHEMA}")
        _uuid(content["owner"], "owner")
        volumes = content["volumes"]
        if not isinstance(volumes, list) or len(volumes) > MAX_VOLUMES:
            raise ValueError(f"it lists at most {MAX_VOLUMES} volumes")
        for index, item in enumerate(volumes):
            name = f"volumes[{index}]"
            _closed(item, KEYRING_ENTRY_KEYS, name)
            _validate_identity(item, name)
            _validate_pins(item, name, item["header_sha256"] is not None)
            _validate_binding(item["binding"], f"{name}.binding", with_time=False)
            profile_for_origin(item["origin"])
        ids = [item["volume_id"] for item in volumes]
        if ids != sorted(set(ids)):
            raise ValueError("its volumes are not sorted by distinct id")
        # A keyring is written per profile: one website origin, at least one volume.
        if not volumes or len({item["origin"] for item in volumes}) != 1:
            raise ValueError("it holds the volumes of exactly one website profile")
        if len({item["key"] for item in volumes}) != len(volumes):
            raise ValueError("two volumes share a key")
    except ValueError as exc:
        raise st.StateError("backup_invalid", f"The keyring backup is not valid: {exc}.") from None
    return content


def decrypt_keyring(raw: bytes, passphrase: str) -> dict:
    """The keyring's content; ``backup_invalid`` for any shape, parameter or AEAD failure."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    try:
        if len(raw) > MAX_KEYRING_BYTES:
            raise ValueError(f"it exceeds {MAX_KEYRING_BYTES} bytes")
        outer = st.parse_json(raw)
        _closed(outer, {"schema", "owner", "kdf", "cipher", "nonce", "ciphertext"}, "the keyring")
        if outer["schema"] != KEYRING_SCHEMA or outer["cipher"] != "aes-256-gcm":
            raise ValueError(f"it is not a {KEYRING_SCHEMA}")
        _uuid(outer["owner"], "owner")
        kdf = _closed(outer["kdf"], {"name", "n", "r", "p", "salt"}, "kdf")
        # Fixed parameters only: a keyring naming weaker ones is refused, never used.
        if (kdf["name"], kdf["n"], kdf["r"], kdf["p"]) != ("scrypt", st.SCRYPT_N, st.SCRYPT_R, st.SCRYPT_P):
            raise ValueError("its key derivation parameters are not scrypt 2^17/8/1")
        salt = unb64(kdf["salt"], "kdf.salt", 16)
        nonce = unb64(outer["nonce"], "nonce", 12)
        ciphertext = unb64(outer["ciphertext"], "ciphertext")
    except (ValueError, UnicodeDecodeError) as exc:
        raise st.StateError("backup_invalid", f"The keyring backup is not valid: {exc}.") from None
    key = st._aesgcm_key(passphrase, salt)
    try:
        plain = AESGCM(key).decrypt(nonce, ciphertext, _aad(outer["owner"]))
    except InvalidTag:
        raise st.StateError(
            "backup_invalid", "The keyring backup does not decrypt: wrong passphrase or a changed file."
        ) from None
    try:
        content = st.parse_json(plain)
    except (ValueError, UnicodeDecodeError):
        raise st.StateError("backup_invalid", "The keyring backup's content is not JSON.") from None
    validate_keyring_content(content)
    if content["owner"] != outer["owner"]:
        raise st.StateError("backup_invalid", "The keyring backup's content names another owner.")
    return content


def profile_for_origin(origin: str) -> str:
    from chutes.entrypoint import website_auth as auth

    names = [name for name, value in auth.SITES.items() if value == origin]
    if len(names) != 1:
        raise ValueError(f"origin {origin!r} is not a known website profile's")
    return names[0]


def _write_new(out: Path, data: bytes) -> bytes:
    """Write a new keyring create-only and read it back through the same descriptor (never by
    path), then fsync its directory."""
    descriptor = os.open(out, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w+b") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
        stream.seek(0)
        raw = stream.read(MAX_KEYRING_BYTES + 1)
    st._fsync_dir(Path(os.path.abspath(out)).parent)
    return raw


@dataclass
class BackupOutcome:
    file_sha256: str
    volume_ids: list
    destroy: list = field(default_factory=list)


def check_passphrase(passphrase) -> str:
    """The keyring passphrase rule, checked before anything irreversible."""
    if not isinstance(passphrase, str) or len(passphrase) < 8:
        raise st.StateError("backup_passphrase", "A backup passphrase has at least 8 characters.")
    return passphrase


def key_backup(profile: str, out: Path, passphrase: str, *, now=time.time) -> BackupOutcome:
    """Write every VM-volume key the profile's owner holds on this computer create-only (0600),
    read it back and decrypt it once, then enter it in the index and point each volume's
    ``backup`` record at it. The profile's pending keyring rewrites then settle, with this keyring
    as the only cover, and the older files listed for destruction are returned."""
    states, problems = list_states()
    if problems:
        raise VolumeRefusal("volume_state_invalid", "unreadable volume states: " + ", ".join(problems))
    check_passphrase(passphrase)
    mine = [item for item in states if item["profile"] == profile]
    owners = {item["owner"] for item in mine}
    if not mine:
        raise VolumeRefusal("volume_keys_none", f"this computer holds no VM-volume key for profile {profile}")
    if len(owners) != 1:
        raise VolumeRefusal("keyring_owner_ambiguous", f"the volume keys of profile {profile} name several owners")
    owner = owners.pop()
    content = keyring_content(owner, mine)
    raw = _write_new(out, encrypt_keyring(content, passphrase))
    if decrypt_keyring(raw, passphrase) != content:
        raise st.StateError("backup_invalid", "The written keyring does not read back as this computer's volumes.")
    digest = sha256_hex(raw)
    stamp = now_text(now())
    ids = [item["volume_id"] for item in content["volumes"]]
    remaining = _remaining_ids()

    def index_mutate(value):
        cover = {"file_sha256": digest, "profile": profile, "exported_at": stamp, "verified_at": stamp,
                 "volume_ids": ids, "destroy_listed_at": None}
        value["files"].append(cover)
        # The profile's pending rewrites settle now, with this keyring as the only cover.
        index_mutate.files = _list_for_destruction(value, profile, remaining, stamp, cover)

    index_mutate.files = []
    update_index(index_mutate)
    for volume in mine:
        expected = keyring_entry(volume)

        def record(value, expected=expected):
            if keyring_entry(value) != expected:
                raise st.StateError("backup_invalid", "A volume changed while the keyring was written; run it again.")
            value["backup"] = {"file_sha256": digest, "verified_at": stamp,
                               "header_sha256": value["header_sha256"], "generation_floor": value["generation_floor"]}

        update(volume["volume_id"], record)
    return BackupOutcome(digest, ids, index_mutate.files)


def merge_restored(local: Optional[dict], entry: dict, owner: str, *, file_sha256: str, stamp: str) -> dict:
    """One volume of a restore: the floor is ``max(local, backup)``; the pins come from the side
    with the higher floor (never from a side without pins); the result is ``initialised`` with
    pins, else ``unknown``. The binding is the local state's if any, else the file's."""
    floor = entry["generation_floor"] if local is None else max(entry["generation_floor"], local["generation_floor"])
    theirs = entry["header_sha256"] is not None
    mine = local is not None and local["state"] == "initialised"
    if theirs and (not mine or entry["generation_floor"] > local["generation_floor"]):
        pins = {key: entry[key] for key in ("luks_uuid", "header_sha256", "header_bytes")}
    elif mine:
        pins = {key: local[key] for key in ("luks_uuid", "header_sha256", "header_bytes")}
    else:
        pins = {"luks_uuid": None, "header_sha256": None, "header_bytes": None}
    copied = ("volume_id", "name", "origin", "backend", "gcp", "size_gb", "device_name", "key")
    base = copy.deepcopy(local) if local is not None else {
        "schema": VOLUME_STATE_SCHEMA,
        "revision": 1,
        **{key: copy.deepcopy(entry[key]) for key in copied},
        "owner": owner,
        "profile": profile_for_origin(entry["origin"]),
        "binding": {**entry["binding"], "confirmed_at": None},
        "platform_deleted_at": None,
        "backup": None,
    }
    merged = {**base, **pins, "generation_floor": floor,
              "state": "initialised" if pins["header_sha256"] is not None else "unknown"}
    record = {"file_sha256": file_sha256, "verified_at": stamp, "header_sha256": entry["header_sha256"],
              "generation_floor": entry["generation_floor"]}
    previous = local["backup"] if local is not None else None
    if previous is not None and (merged["state"] != "initialised"
                                 or previous["header_sha256"] == merged["header_sha256"]):
        record = copy.deepcopy(previous)
    merged["backup"] = record
    return merged


@dataclass
class RestoreOutcome:
    file_sha256: str
    restored: list  # (volume_id, state)


def key_restore(raw: bytes, passphrase: str, *, volume: Optional[str] = None, profile: Optional[str] = None,
                now=time.time) -> RestoreOutcome:
    """Refuse ``backup_other_volume`` (nothing written) when a volume of the file has local state
    with another key or owner; else merge each volume (only ``volume`` when named) and enter the
    file in the index. A named ``profile`` other than the keyring's own is refused
    (``backup_other_profile``) before anything is written."""
    content = decrypt_keyring(raw, passphrase)
    keyring_profile = profile_for_origin(content["volumes"][0]["origin"])
    if profile is not None and profile != keyring_profile:
        raise VolumeRefusal(
            "backup_other_profile",
            f"this keyring holds the volume keys of --profile {keyring_profile}, not --profile {profile}: run "
            f"the command without --profile, or with --profile {keyring_profile}; nothing was restored",
        )
    entries = content["volumes"]
    if volume is not None:
        entries = [item for item in entries if item["volume_id"] == volume]
        if not entries:
            raise VolumeRefusal("volume_not_in_backup", f"the keyring holds no volume {volume}")
    ensure_volume_dir()
    locals_ = {}
    for entry in entries:
        local = load_optional(entry["volume_id"])
        if local is not None and (local["key"] != entry["key"] or local["owner"] != content["owner"]):
            raise VolumeRefusal(
                "backup_other_volume",
                f"the keyring holds another key for volume {entry['volume_id']} than this computer's state: "
                "nothing was restored",
            )
        locals_[entry["volume_id"]] = local
    digest, stamp = sha256_hex(raw), now_text(now())
    restored = []
    for entry in entries:
        local = locals_[entry["volume_id"]]
        merged = merge_restored(local, entry, content["owner"], file_sha256=digest, stamp=stamp)
        if local is None:
            create(merged)
        else:
            update(entry["volume_id"], lambda value, merged=merged: {**merged, "revision": value["revision"]})
        restored.append((entry["volume_id"], merged["state"]))
    ids = [item["volume_id"] for item in content["volumes"]]

    def index_mutate(value):
        # A keyring already listed for destruction stays listed: it never covers again.
        if index_file(value, digest) is None:
            value["files"].append({"file_sha256": digest, "profile": keyring_profile, "exported_at": None,
                                   "verified_at": stamp, "volume_ids": ids, "destroy_listed_at": None})

    update_index(index_mutate)
    return RestoreOutcome(digest, restored)


# --- the connection document's volumes -----------------------------------------------------------

CONNECTION_VOLUME_KEYS = frozenset({"volume_id", "name", "device_name", "size_gb", "mount_path", "phase"})


def validate_connection_volumes(value, backend: str) -> list:
    """The connection document's optional ``volumes`` (present only when the VM has
    attachments): 1..8 entries, each exactly its keys, a canonical id, its ``ovol-<hex>`` device,
    a known phase; distinct. The mount path is checked against the mount-path rule later, only for
    a volume whose key would be released. Raises ``ValueError`` with the reason."""
    if backend != "gcp":
        raise ValueError("a bare-metal VM has no data volumes")
    if not isinstance(value, list) or not 1 <= len(value) <= 8:
        raise ValueError("volumes lists 1 to 8 attachments when present")
    for item in value:
        if not isinstance(item, dict) or set(item) != CONNECTION_VOLUME_KEYS:
            raise ValueError("a volume entry does not carry exactly its keys")
        if not isinstance(item["volume_id"], str) or canonical_id(item["volume_id"]) != item["volume_id"]:
            raise ValueError("a volume id is not a canonical UUID")
        if not isinstance(item["name"], str) or not NAME.fullmatch(item["name"]):
            raise ValueError("a volume name is not a volume name")
        if item["device_name"] != device_name(item["volume_id"]):
            raise ValueError("a volume's device name is not ovol-<hex of its id>")
        if type(item["size_gb"]) is not int or not MIN_SIZE_GB <= item["size_gb"] <= MAX_SIZE_GB:
            raise ValueError("a volume size is not 10 to 1024 GiB")
        path = item["mount_path"]
        if not isinstance(path, str) or not 1 <= len(path) <= 4096 or not path.isprintable():
            raise ValueError("a volume mount path is not text")
        if item["phase"] not in PHASES:
            raise ValueError("a volume phase is not attaching, attached or detaching")
    if len({item["volume_id"] for item in value}) != len(value):
        raise ValueError("a volume is listed twice")
    return value


def listed(connection) -> list:
    return sorted(connection.get("volumes") or [], key=lambda item: item["volume_id"])


def pending_operation(connection) -> Optional[dict]:
    """A listed attachment whose operation is not done (refused ``volume_operation_pending``)."""
    return next((item for item in listed(connection) if item["phase"] != "attached"), None)


# --- stage 0's discovery -------------------------------------------------------------------------

DISCOVERY_DATA_KEYS = frozenset({"device_name", "size_bytes", "state", "header_sha256", "header_bytes", "luks_uuid"})


def validate_discovery(value) -> tuple[dict, list]:
    """``GET /owner-vm/v2/volumes``: ``{"os": <the v1 answer>, "data": [...]}``, sorted by device
    name; each data disk's pins are present exactly for ``luks2``. Returns ``(os, data)``."""
    if not isinstance(value, dict) or set(value) != {"os", "data"}:
        raise ValueError("the volumes answer does not carry exactly os and data")
    os_answer, data = value["os"], value["data"]
    if not isinstance(os_answer, dict) or os_answer.get("state") not in ("blank", "luks2"):
        raise ValueError("the volumes answer names no OS volume state")
    if not isinstance(data, list) or len(data) > 8:
        raise ValueError("the volumes answer lists at most 8 data disks")
    for item in data:
        if not isinstance(item, dict) or set(item) != DISCOVERY_DATA_KEYS:
            raise ValueError("a data disk entry does not carry exactly its keys")
        if not isinstance(item["device_name"], str) or not DEVICE.fullmatch(item["device_name"]):
            raise ValueError("a data disk is not ovol-<32 hex>")
        if type(item["size_bytes"]) is not int or item["size_bytes"] < 0:
            raise ValueError("a data disk size is not a byte count")
        if item["state"] not in DISK_STATES:
            raise ValueError("a data disk state is not blank, luks2 or other")
        pins = (item["header_sha256"], item["header_bytes"], item["luks_uuid"])
        if item["state"] == "luks2":
            if (not isinstance(pins[0], str) or not _HEX64.fullmatch(pins[0]) or type(pins[1]) is not int
                    or pins[1] < 1 or not isinstance(pins[2], str) or not 1 <= len(pins[2]) <= 64):
                raise ValueError("a luks2 data disk names its header pins")
        elif pins != (None, None, None):
            raise ValueError("only a luks2 data disk names header pins")
    devices = [item["device_name"] for item in data]
    if devices != sorted(set(devices)):
        raise ValueError("the data disks are not sorted by distinct device name")
    return os_answer, data


# --- the plan: binding and mode per volume, before the claim -------------------------------------


@dataclass(frozen=True)
class Options:
    """The owner's per-unlock choices: ``without`` (``--without-volumes``) and the sets of
    volume ids named by ``--accept-volume``, ``--accept-volume-counters`` and
    ``--accept-reinitialise-volume``."""

    without: bool = False
    accept: frozenset = frozenset()
    accept_counters: frozenset = frozenset()
    accept_reinitialise: frozenset = frozenset()


@dataclass(frozen=True)
class Entry:
    """One volume's decision for this session (persisted in ``pending_claim.volumes``)."""

    volume_id: str
    mode: str
    expected_header_sha256: Optional[str]
    generation_floor: int
    mount_path: str
    accept_counters: bool
    reinitialise: bool = False

    def pending(self) -> dict:
        return {"volume_id": self.volume_id, "mode": self.mode,
                "expected_header_sha256": self.expected_header_sha256,
                "generation_floor": self.generation_floor, "mount_path": self.mount_path,
                "accept_counters": self.accept_counters}


@dataclass(frozen=True)
class Need:
    """A listed volume the owner must confirm before its key is released: ``unconfirmed``
    (unknown to this client, its blank disk to be formatted), ``vm_changed``, ``path_changed``,
    ``platform_deleted`` or ``first_use`` (a first use to finish after a ``recover`` found it
    never finished: its binding carries no confirmation)."""

    kind: str
    item: dict
    state: Optional[dict]

    @property
    def code(self) -> str:
        return {"unconfirmed": "volume_unconfirmed", "first_use": "volume_unconfirmed",
                "vm_changed": "volume_vm_changed", "path_changed": "volume_mount_path_changed",
                "platform_deleted": "volume_vm_changed"}[self.kind]


@dataclass
class Plan:
    entries: list
    needs: list
    warnings: list


def decide_mode(volume: dict, disk: dict, *, reinitialise: bool) -> tuple[str, Optional[str], int]:
    """The mode table for a known volume: ``(mode, expected_header_sha256, floor)`` or a
    refusal. Stage 0 checks the same before it uses any key."""
    state, observed = volume["state"], disk["state"]
    name = f"volume {volume['name']} ({volume['volume_id']})"
    if observed == "other":
        raise VolumeRefusal("volume_data_luks_policy",
                            f"{name}: its disk holds neither a blank area nor this client's LUKS2 layout")
    if state == "new":
        if observed == "blank":
            return "first_use", None, 0
        # A key that never completed a first use against a LUKS2 disk: proof of ownership only.
        return "recover", disk["header_sha256"], volume["generation_floor"]
    if state == "first_use_started":
        return "resume_first_use", None, 0
    if state == "initialised":
        if observed == "blank":
            raise VolumeRefusal("volume_data_blank",
                                f"{name} is blank on the disk, but this client initialised it: a lost or swapped disk")
        if disk["header_sha256"] != volume["header_sha256"]:
            raise VolumeRefusal("volume_data_header_mismatch", f"{name}'s LUKS header is not your pinned one")
        return "open", volume["header_sha256"], volume["generation_floor"]
    # unknown: restored without pins.
    if observed == "luks2":
        return "recover", disk["header_sha256"], volume["generation_floor"]
    if not reinitialise:
        raise VolumeRefusal(
            "volume_blank_after_use",
            f"{name} is blank, but it may have been used after your keyring backup: a lost or swapped disk. "
            "Formatting it again replaces whatever it held; only if you accept that, run again with "
            f"--accept-reinitialise-volume {volume['volume_id']}",
        )
    return "first_use", None, 0


def plan(*, vm_id: str, items: list, disks: list, volumes: dict, os_key: str, rescue: bool,
         options: Options, owner: Optional[str] = None, profile: Optional[str] = None) -> Plan:
    """The pure per-volume decision before the claim. ``items`` are the connection's listed
    volumes, ``disks`` stage 0's discovery, ``volumes`` this client's states by id (None when
    unknown). A refusal raises; a volume the owner must confirm is a :class:`Need` (its mode is
    decided only once it is bound)."""
    by_device = {item["device_name"]: item for item in disks}
    if set(by_device) != {item["device_name"] for item in items}:
        raise VolumeRefusal(
            "volume_discovery_mismatch",
            "the data disks the attested stage 0 sees are not the volumes the platform lists for this VM",
        )
    entries, needs, warnings = [], [], []
    for item in sorted(items, key=lambda value: value["volume_id"]):
        check_mount_path(item["mount_path"])
        volume_id, disk = item["volume_id"], by_device[item["device_name"]]
        volume = volumes.get(volume_id)
        if volume is None:
            if disk["state"] != "blank":
                raise VolumeRefusal(
                    "volume_key_missing",
                    f"volume {item['name']} ({volume_id}) is in use but this computer holds no key for it: "
                    "restore your keyring backup (chutes vm volume key-restore FILE)",
                )
            if rescue:
                warnings.append(f"volume {item['name']}: its first use waits for a normal unlock (not opened in rescue)")
                continue
            needs.append(Need("unconfirmed", item, None))
            continue
        if (owner, profile) != (None, None) and (volume["owner"], volume["profile"]) != (owner, profile):
            # A key is released only to a VM of the volume's own owner and website profile.
            raise VolumeRefusal(
                "volume_owner_mismatch",
                f"volume {volume['name']} ({volume_id}) belongs on this computer to owner {volume['owner']} under "
                f"profile {volume['profile']}, not to this VM's owner {owner} under profile {profile}",
            )
        binding = volume["binding"]
        if volume["platform_deleted_at"] is not None:
            needs.append(Need("platform_deleted", item, volume))
            continue
        if binding["vm_id"] != vm_id:
            needs.append(Need("vm_changed", item, volume))
            continue
        if binding["mount_path"] != item["mount_path"]:
            needs.append(Need("path_changed", item, volume))
            continue
        if volume["state"] == "first_use_started" and binding["confirmed_at"] is None and not rescue:
            needs.append(Need("first_use", item, volume))
            continue
        mode, expected, floor = decide_mode(volume, disk, reinitialise=volume_id in options.accept_reinitialise)
        if mode in ("first_use", "resume_first_use"):
            if rescue:
                warnings.append(f"volume {volume['name']}: its first use waits for a normal unlock (not opened in rescue)")
                continue
            if volume["backup"] is None:
                raise VolumeRefusal(
                    "key_backup_required",
                    f"volume {volume['name']}'s key is in no verified keyring backup yet: make one first "
                    f"(chutes vm volume key-backup{_flag(volume['profile'])} --out <file>), then unlock again",
                )
        counters = volume_id in options.accept_counters
        if counters and mode not in ("open", "recover"):
            warnings.append(f"--accept-volume-counters {volume_id}: ignored (volume {volume['name']} is on its first use)")
            counters = False
        entries.append(Entry(volume_id, mode, expected, floor, item["mount_path"], counters,
                             reinitialise=volume["state"] == "unknown" and mode == "first_use"))
    keys = [os_key] + [volumes[entry.volume_id]["key"] for entry in entries]
    if len(set(keys)) != len(keys):
        raise VolumeRefusal("volume_key_reused", "a volume key equals the OS key or another volume's key")
    return Plan(entries, needs, warnings)


def describe(item: dict, volume: Optional[dict]) -> str:
    """A listed volume as the owner reads it: for a volume this computer knows, its own name and
    size, and the platform's when they differ (the platform's words never stand in for the
    client's); only a volume never seen here goes by the platform's name."""
    if volume is None:
        return (f"volume {item['name']} ({item['size_gb']} GiB, {item['volume_id']}; the platform's name, this "
                "computer has never seen it)")
    what = f"volume {volume['name']} ({volume['size_gb']} GiB, {volume['volume_id']})"
    if (item["name"], item["size_gb"]) != (volume["name"], volume["size_gb"]):
        what += f" [the platform calls it {item['name']}, {item['size_gb']} GiB]"
    return what


def need_prompt(need: Need, vm_id: str) -> str:
    """The confirmation the owner answers (or ``--accept-volume <id>``), showing name, size, VM
    and path."""
    item = need.item
    what = describe(item, need.state)
    if need.kind == "unconfirmed":
        return (
            f"The platform attached {what} to VM {vm_id} at {item['mount_path']}. This computer holds no key for it "
            "and its disk is blank: your client makes its key now, and the VM's boot stage formats the whole disk "
            f"(integrity tags over the whole disk: about 10-15 minutes per 100 GiB) and mounts it at "
            f"{item['mount_path']}. Your client then asks for a keyring backup before it sends the key. "
            f"{EXPOSURE_TEXT} Use it on this VM?"
        )
    volume = need.state
    if need.kind == "first_use":
        return (
            f"The first use of {what} at {item['mount_path']} never finished, so its disk holds no data yet. Your "
            "client finishes it now: the VM's boot stage may format the whole disk again (integrity tags over the "
            f"whole disk: about 10-15 minutes per 100 GiB) and mounts it at {item['mount_path']}. Finish it on VM {vm_id}?"
        )
    if need.kind == "path_changed":
        return (
            f"{what} is bound on this computer to this VM at {volume['binding']['mount_path']}; the platform now "
            f"mounts it at {item['mount_path']}. Mount it at {item['mount_path']}?"
        )
    if need.kind == "platform_deleted":
        lead = f"The platform reported {what} deleted on {volume['platform_deleted_at']}, but now attaches it"
    else:
        bound = volume["binding"]["vm_id"]
        lead = (f"{what} is bound on this computer to VM {bound}" if bound else
                f"{what} is bound on this computer to no VM") + ", and the platform now attaches it"
    return (
        f"{lead} to VM {vm_id} at {item['mount_path']}. Releasing its key lets this VM read everything on it. "
        f"{EXPOSURE_TEXT} Release its key to VM {vm_id}?"
    )


def need_refusal(need: Need, vm_id: str) -> VolumeRefusal:
    item = need.item
    return VolumeRefusal(
        need.code,
        f"{describe(item, need.state)} needs your confirmation before its key goes to VM {vm_id} at "
        f"{item['mount_path']}: run interactively, or pass --accept-volume {item['volume_id']}. {WITHOUT_TEXT}",
    )


def stale_entries(entries: list) -> list:
    """The volumes of this session's ``open`` entries, initialised, whose keyring backup is not
    current, whatever their binding was before the owner confirmed it."""
    index = load_index()
    stale = []
    for entry in entries:
        volume = load_optional(entry.volume_id)
        if (entry.mode == "open" and volume is not None and volume["state"] == "initialised"
                and not backup_current(volume, index)):
            stale.append(volume)
    return stale


def confirm_need(need: Need, *, vm_state: dict, vm_id: str, now=None) -> dict:
    """The owner confirmed ``need``: pin the binding (vm, path, ``confirmed_at``), clear a
    platform deletion mark, or, for a volume this client has never seen, make its state."""
    item = need.item
    if need.state is None:
        return create(new_state(volume_id=item["volume_id"], name=item["name"], size_gb=item["size_gb"],
                                vm_state=vm_state, vm_id=vm_id, mount_path=item["mount_path"], now=now))

    def pin(value):
        value["binding"] = {"vm_id": vm_id, "mount_path": item["mount_path"], "confirmed_at": now_text(now)}
        value["platform_deleted_at"] = None

    return update(item["volume_id"], pin)


def bound_not_listed(vm_id: str, connection) -> list:
    """This client's volumes bound to ``vm_id`` that the platform does not list."""
    names = {item["volume_id"] for item in listed(connection)}
    states, _ = list_states()
    return [item for item in states if item["binding"]["vm_id"] == vm_id and item["volume_id"] not in names]


def stale_bound(vm_id: str, connection) -> list:
    """``key_backup_stale``: listed volumes bound to ``vm_id``, initialised, whose keyring
    backup is not current."""
    index = load_index()
    result = []
    for item in listed(connection):
        volume = load_optional(item["volume_id"])
        if (volume is not None and volume["binding"]["vm_id"] == vm_id and volume["state"] == "initialised"
                and not backup_current(volume, index)):
            result.append(volume)
    return result


def stale_text(volumes: list, *, after_unlock: bool) -> str:
    """Why these volumes' keyring backups are not current, and the ``key-backup`` of exactly their
    profile(s) that makes them current."""
    index = load_index()
    names = ", ".join(sorted(item["name"] for item in volumes))
    profiles = sorted({item["profile"] for item in volumes})
    pending = [name for name in profiles if rewrite_pending(index, name)]
    lead = "Your VM is unlocked, but your" if after_unlock else "Your"
    reason = (
        f"a volume of profile {' and '.join(pending)} was deleted, and its older keyrings, which also hold the "
        "deleted key, must be replaced"
        if pending else f"it does not hold the current key and pins of volume {names}"
    )
    return (
        f"{lead} keyring backup of volume {names} is not current ({reason}), so it may not restore access to it. "
        "Make a new one now: "
        + " and ".join(f"chutes vm volume key-backup{_flag(name)} --out <file>" for name in profiles)
        + ", then connect again. " + WITHOUT_TEXT
    )


def mark_platform_deleted(volume_id: str, deleted_at: Optional[str], *, now=None) -> dict:
    """The API reads the volume ``deleted``: mark it and stop offering it; the key stays
    until the owner confirms (``chutes vm volume list --prune``) or deletes it."""

    def mark(value):
        if value["platform_deleted_at"] is None:
            value["platform_deleted_at"] = deleted_at if deleted_at and _TIME.fullmatch(deleted_at) else now_text(now)

    return update(volume_id, mark)


# --- keys v2 entries, the result v2 and its persistence ---------------------------------------------


def keys_entries(pending_volumes: list) -> list:
    """The keys v2 ``volumes`` from the persisted decisions and this client's keys, sorted
    by volume id; a volume whose state vanished is ``volume_key_missing``."""
    result = []
    for item in sorted(pending_volumes, key=lambda value: value["volume_id"]):
        volume = load_optional(item["volume_id"])
        if volume is None:
            raise VolumeRefusal("volume_key_missing", f"volume {item['volume_id']}'s key is no longer on this computer")
        result.append({
            "volume_id": item["volume_id"],
            "device_name": device_name(item["volume_id"]),
            "mode": item["mode"],
            "expected_header_sha256": item["expected_header_sha256"],
            "volume_key": volume["key"],
            "generation_floor": item["generation_floor"],
            "mount_path": item["mount_path"],
            "accept_counters": item["accept_counters"],
        })
    return result


PENDING_VOLUME_KEYS = frozenset(
    {"volume_id", "mode", "expected_header_sha256", "generation_floor", "mount_path", "accept_counters"}
)


def validate_pending(value, name="pending_claim.volumes") -> list:
    """``pending_claim.volumes``: 1..8 decisions, each exactly its keys, sorted by id."""
    if not isinstance(value, list) or not 1 <= len(value) <= 8:
        raise ValueError(f"{name} lists 1 to 8 volume decisions")
    for item in value:
        _closed(item, PENDING_VOLUME_KEYS, name)
        _uuid(item["volume_id"], f"{name}.volume_id")
        if item["mode"] not in MODES:
            raise ValueError(f"{name}.mode is not a volume mode")
        _hex64(item["expected_header_sha256"], f"{name}.expected_header_sha256",
               nullable=item["mode"] in ("first_use", "resume_first_use"))
        if item["mode"] in ("first_use", "resume_first_use") and item["expected_header_sha256"] is not None:
            raise ValueError(f"{name}: a first use expects no header")
        _int(item["generation_floor"], f"{name}.generation_floor", 1 if item["mode"] == "open" else 0)
        if mount_path_problem(item["mount_path"]) is not None:
            raise ValueError(f"{name}.mount_path is not a valid mount path")
        if type(item["accept_counters"]) is not bool or (item["accept_counters"] and item["mode"] not in ("open", "recover")):
            raise ValueError(f"{name}.accept_counters is true only for open or recover")
    ids = [item["volume_id"] for item in value]
    if ids != sorted(set(ids)):
        raise ValueError(f"{name} is not sorted by distinct volume id")
    return value


RESULT_VOLUME_KEYS = frozenset(
    {
        "volume_id", "device_name", "mode", "status", "refusal", "luks_uuid", "header_sha256", "header_bytes",
        "generation_read", "generation_written", "generation_record", "fs_check", "fs_counters_ok", "mount_path",
        "mount_error",
    }
)
RECORD_KEYS = frozenset({"volume_id", "generation", "stage0_release", "written_at", "ext4_kbytes_written", "jbd2_sequence"})


def _record_generation(record, volume_id) -> Optional[int]:
    if (
        not isinstance(record, dict)
        or set(record) != RECORD_KEYS
        or record["volume_id"] != volume_id
        or not isinstance(record["stage0_release"], str)
        or any(type(record[key]) is not int or record[key] < 0
               for key in ("generation", "written_at", "ext4_kbytes_written", "jbd2_sequence"))
    ):
        return None
    return record["generation"]


def _pins(entry) -> bool:
    return (isinstance(entry["luks_uuid"], str) and 1 <= len(entry["luks_uuid"]) <= 64
            and isinstance(entry["header_sha256"], str) and _HEX64.fullmatch(entry["header_sha256"]) is not None
            and type(entry["header_bytes"]) is int and entry["header_bytes"] >= 1)


def result_problem(volumes, pending_volumes: list, *, rescue: bool) -> Optional[tuple]:
    """The result's per-volume outcomes against the PERSISTED decisions (never the volume
    files): one per keys entry, same ids, devices and modes; per mode the generations and pins;
    the status, refusal, fs_check and mount_error values. ``(code, text)`` or None."""
    def bad(text):
        return ("result_invalid", f"the result's volumes: {text}")

    expected = sorted(pending_volumes, key=lambda item: item["volume_id"])
    if not isinstance(volumes, list) or len(volumes) != len(expected):
        return bad("not one outcome per volume sent")
    for got, sent in zip(volumes, expected):
        volume_id = sent["volume_id"]
        if not isinstance(got, dict) or set(got) != RESULT_VOLUME_KEYS:
            return bad("an outcome does not carry exactly its keys")
        if (got["volume_id"], got["device_name"], got["mode"]) != (volume_id, device_name(volume_id), sent["mode"]):
            return bad("an outcome names another volume, device or mode (or they are not sorted)")
        status, refusal, mode = got["status"], got["refusal"], sent["mode"]
        if status not in STATUSES:
            return bad("a status is not mounted, open or closed")
        read, written = got["generation_read"], got["generation_written"]
        if read is not None and (type(read) is not int or read < 0):
            return bad("generation_read is not a generation")
        if written is not None and (type(written) is not int or read is None or written not in (read, read + 1)):
            return bad("generation_written is not generation_read or generation_read + 1")
        if got["generation_record"] is not None and mode != "recover":
            return bad("only a recover names the generation record")
        # Always a boolean: false after a counter regression, also one re-baselined with
        # accept_counters, and when no ext4 superblock is readable.
        if type(got["fs_counters_ok"]) is not bool:
            return bad("fs_counters_ok is not true or false")
        if got["mount_path"] != sent["mount_path"] and not (rescue and got["mount_path"] == f"/mnt/volumes/{volume_id}"):
            return bad("an outcome names another mount path than the one sent")
        if status == "closed":
            # A closed volume keeps the client's state and floor; its record is unchanged, or
            # advanced once (volume_data_io_error only) before an unexpected error closed it.
            if refusal not in CLOSED_REFUSALS or got["mount_error"] is not None or got["fs_check"] is not None:
                return bad("a closed volume names a closed code and no fs_check or mount error")
            if written is not None and written != read and refusal != "volume_data_io_error":
                return bad("a closed volume's record advanced only before an unexpected error (volume_data_io_error)")
            if refusal == "volume_data_unused" and (mode != "recover" or (read, written) != (0, 0)):
                return bad("volume_data_unused answers only a recover, on a zero record region (read 0, written 0)")
            continue
        if refusal is not None:
            return bad("an open or mounted volume names no refusal")
        if not _pins(got) or read is None or written is None:
            return bad("an open or mounted volume names its header pins and generations")
        counters_ok, fs_check, mount_error = got["fs_counters_ok"], got["fs_check"], got["mount_error"]
        if rescue:
            # Rescue: G+1 always, a counter regression reported (never refused), e2fsck -n; the
            # mount follows the rescue commit, so the result reads open.
            if status != "open" or written != read + 1 or fs_check not in ("clean", "needs_repair") or mount_error:
                return bad("a rescue outcome is open, writes G+1 and reports fs_check clean or needs_repair")
        elif status == "mounted" or mount_error is not None:
            # Clean or repaired, record G+1; the counters passed or the owner re-baselined them.
            if (fs_check not in ("clean", "repaired") or written != read + 1
                    or not (counters_ok or sent["accept_counters"])
                    or (status == "mounted") != (mount_error is None) or mount_error not in (None, *MOUNT_ERRORS)):
                return bad("a mounted (or mount-failed) volume is clean or repaired with its record advanced")
        elif fs_check is None:
            # A counter regression the owner did not accept: open, not mounted, the record unchanged.
            if counters_ok or written != read or sent["accept_counters"]:
                return bad("an open volume without fs_check is a counter regression, its record unchanged")
        elif fs_check != "needs_repair" or written != read + 1:
            return bad("an open volume names why it is not mounted (needs_repair, counters, mount error)")
        if mode == "first_use":
            if (read, written) != (0, 1):
                return bad("a first use reads 0 and writes 1")
        elif mode == "resume_first_use":
            if read == 0 and written != 1:
                return bad("a first use redone reads 0 and writes 1")
        elif mode == "open":
            if got["header_sha256"] != sent["expected_header_sha256"]:
                return ("volume_data_header_mismatch", f"volume {volume_id}'s result header is not your pinned one")
            if read < sent["generation_floor"]:
                return ("generation_stale", f"volume {volume_id}'s generation {read} is below your floor")
        elif mode == "recover":
            if got["header_sha256"] != sent["expected_header_sha256"]:
                return ("volume_data_header_mismatch", f"volume {volume_id}'s recovered header is not the one stage 0 reported")
            record = _record_generation(got["generation_record"], volume_id)
            if record is None:
                return bad("a recover names the volume's own generation record")
            if record != read:
                return bad("the reported record is not the generation stage 0 read")
            if read < sent["generation_floor"]:
                return ("generation_stale", f"volume {volume_id}'s record {read} is below your backup's floor")
    return None


def result_target(volume: dict, sent: dict, got: dict) -> dict:
    """The volume file after this result: pins, ``initialised`` and the floor
    (= generation_written; a recover never below the restored floor or the record) for an open or
    mounted volume; a closed one keeps its state and floor, except a recover on an all-zero record
    (``volume_data_unused``), which becomes ``first_use_started``."""
    target = copy.deepcopy(volume)
    if got["status"] == "closed":
        # Never a floor from a closed outcome: a write stage 0 reports but that did not land would
        # otherwise lock the volume out with generation_stale.
        if got["refusal"] == "volume_data_unused" and sent["mode"] == "recover":
            # The next unlock asks the owner to confirm finishing the first use.
            target.update(state="first_use_started", luks_uuid=None, header_sha256=None, header_bytes=None)
            target["binding"] = {**target["binding"], "confirmed_at": None}
        return target
    floor = got["generation_written"]
    if sent["mode"] == "recover":
        floor = max(volume["generation_floor"], got["generation_record"]["generation"], floor)
    target.update(state="initialised", luks_uuid=got["luks_uuid"], header_sha256=got["header_sha256"],
                  header_bytes=got["header_bytes"], generation_floor=max(floor, 1))
    return target


def _pre_session(volume: dict, sent: dict) -> bool:
    """Whether the volume file is as the claim left it (so a repeated persist can resume)."""
    mode = sent["mode"]
    if mode in ("first_use", "resume_first_use"):
        return volume["state"] == "first_use_started"
    if mode == "open":
        return (volume["state"], volume["header_sha256"], volume["generation_floor"]) == (
            "initialised", sent["expected_header_sha256"], sent["generation_floor"])
    return volume["state"] in ("new", "unknown") and volume["generation_floor"] == sent["generation_floor"]


_COMPARED = ("state", "luks_uuid", "header_sha256", "header_bytes", "generation_floor")


def persist_results(pending_volumes: list, result_volumes: list) -> None:
    """Idempotent: each volume file goes from its pre-session values to the result's; a file
    already at the result's values is left; any other file refuses (another process changed
    it)."""
    by_id = {item["volume_id"]: item for item in result_volumes}
    for sent in sorted(pending_volumes, key=lambda item: item["volume_id"]):
        got = by_id[sent["volume_id"]]

        def apply(value, sent=sent, got=got):
            target = result_target(value, sent, got)
            if all(value[key] == target[key] for key in _COMPARED):
                return value
            if not _pre_session(value, sent):
                raise VolumeRefusal("volume_state_changed",
                                    f"volume {sent['volume_id']}'s state changed during this unlock; nothing was committed")
            return target

        update(sent["volume_id"], apply)


def claim_updates(entries: list, *, now=None) -> None:
    """Before the claim: a ``first_use`` volume becomes ``first_use_started`` (a
    reinitialised one also restarts its floor at 0, as the OS ``--accept-reinitialise``; the
    owner's flag is its confirmation)."""
    for entry in entries:
        if entry.mode != "first_use":
            continue

        def started(value, entry=entry):
            value["state"] = "first_use_started"
            if value["binding"]["confirmed_at"] is None:
                value["binding"] = {**value["binding"], "confirmed_at": now_text(now)}
            if entry.reinitialise:
                value["generation_floor"] = 0

        update(entry.volume_id, started)


# --- what the owner reads after the commit -------------------------------------------------------

_CLOSED_TEXT = {
    "volume_data_key_rejected": "your key does not open its disk (not this volume's, or swapped)",
    "volume_data_luks_policy": "its LUKS2 header is not this client's layout",
    "volume_data_foreign": "its generation record names another volume or is not valid",
    "volume_data_generation_stale": "its generation record is below your floor (an older copy of the disk)",
    "volume_data_initialised": "its first use found an existing record: it unlocks as a resumed first use next time",
    "volume_data_unused": "its first use never finished: the next unlock asks you to confirm finishing it",
    "volume_data_io_error": "stage 0 hit an error while opening it; it was closed",
}


def outcome_lines(result_volumes: list, names: dict, *, rescue: bool = False) -> list:
    lines = []
    for got in result_volumes:
        name = names.get(got["volume_id"], got["volume_id"])
        mapping = f"/dev/mapper/{got['device_name']}-data"
        if rescue and got["status"] != "closed":
            lines.append(f"volume {name}: open in rescue (fs_check {got['fs_check']}"
                         + ("" if got["fs_counters_ok"] else ", its filesystem counters are below its record")
                         + f"); a clean one is mounted at /mnt/volumes/{got['volume_id']} after the rescue commit")
        elif got["status"] == "mounted":
            rebaselined = "" if got["fs_counters_ok"] else ", its filesystem counters re-baselined"
            lines.append(f"volume {name}: mounted at {got['mount_path']} (generation {got['generation_written']}, "
                         f"fs_check {got['fs_check']}{rebaselined})")
        elif got["status"] == "open":
            if got["mount_error"] is not None:
                reason = f"the mount at {got['mount_path']} failed ({got['mount_error']}): fix the path in your OS, then mount {mapping}"
            elif got["fs_check"] == "needs_repair":
                reason = "its filesystem needs a repair: " + REPAIR_TEXT.format(mapping=mapping)
            else:
                reason = ("its filesystem's lifetime counters are below its record (as after a repair "
                          "from a backup superblock): if you repaired it, re-baseline once with "
                          f"--accept-volume-counters {got['volume_id']}")
            lines.append(f"volume {name}: open, not mounted: {reason}")
        else:
            reason = _CLOSED_TEXT.get(got["refusal"], got["refusal"])
            lines.append(f"volume {name}: closed ({got['refusal']}): {reason}")
    return lines
