"""The owner-VM client state (one file per VM) and the primitives every owner-VM module shares.

``~/.chutes/owner-vm/<vm_id>.json`` (``$CHUTES_OWNER_VM_DIR``): mode 0600 in a mode-0700 directory
owned by you, a closed schema ``chutes-owner-vm/v1/state``, created create-only and replaced
atomically (temp file, fsync, rename, directory fsync) with a monotonic ``revision`` under a per-VM
lock. Deleting overwrites, fsyncs and unlinks (best effort on SSDs).

Encodings: canonical JSON is
``json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)`` in
UTF-8; digests are lowercase hex; keys, signatures and other binary values are standard padded
base64.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import copy
import errno
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import stat
import time
from typing import Callable, Optional
from uuid import UUID

PREFIX = "chutes-owner-vm/v1/"
STATE_SCHEMA = PREFIX + "state"
CLAIM_KEY_SET_LABEL = PREFIX + "claim-key-set"
BACKUP_SCHEMA = PREFIX + "key-backup"
BACKUP_PLAIN_SCHEMA = PREFIX + "key-backup-content"

MAX_STATE_BYTES = 512 * 1024
MAX_BACKUP_BYTES = 512 * 1024
BACKENDS = ("bare-metal", "gcp")
TEE_TYPES = ("tdx", "sev-snp")
# unknown: restored from a backup taken before the first unlock completed (no pins); an initialised
# disk then opens only by proof of ownership (recover), a blank one is never silently re-claimed.
VOLUME_STATES = ("blank", "first_claim_started", "initialised", "unknown")
CLAIM_MODES = ("first_claim", "unlock", "recover")
# scrypt N = 2^17, r = 8, p = 1, a 16-byte salt; AES-256-GCM with a 12-byte nonce.
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**17, 8, 1

_HEX64 = re.compile(r"[0-9a-f]{64}")
_B64 = re.compile(r"[A-Za-z0-9+/]+={0,2}")


class StateError(ValueError):
    """A refusal about the owner state, with its fixed code (exit 2 at the CLI)."""

    def __init__(self, code: str, text: str):
        self.code, self.text = code, text
        super().__init__(f"Owner VM state refused ({code}): {text}")


# --- primitives ----------------------------------------------------------------------------------


def canonical(value) -> bytes:
    """The one canonical JSON encoding of every signed, hashed or stored owner-VM document."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def unb64(value, name: str, size: Optional[int] = None) -> bytes:
    if not isinstance(value, str) or len(value) > 1 << 20 or not _B64.fullmatch(value):
        raise ValueError(f"{name} must be standard base64 text")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError(f"{name} must be standard base64 text") from None
    if size is not None and len(raw) != size:
        raise ValueError(f"{name} must decode to {size} bytes")
    return raw


def parse_json(raw: bytes):
    """Strict JSON (no NaN/Infinity)."""

    def constant(name):
        raise ValueError(f"{name} is not JSON")

    return json.loads(raw, parse_constant=constant)


def claim_key_set_sha256(key_set) -> str:
    """H(set) = sha256(``chutes-owner-vm/v1/claim-key-set\\0`` ‖ canonical(sorted set)), hex."""
    if (
        not isinstance(key_set, list)
        or not key_set
        or any(not isinstance(item, str) or not _HEX64.fullmatch(item) for item in key_set)
        or key_set != sorted(set(key_set))
    ):
        raise ValueError("a claim key set is a sorted list of distinct SPKI sha256 values")
    return sha256_hex(CLAIM_KEY_SET_LABEL.encode() + b"\0" + canonical(key_set))


def canonical_uuid(value) -> Optional[str]:
    if not isinstance(value, str):
        return None
    try:
        return str(UUID(value))
    except (ValueError, AttributeError, TypeError):
        return None


# --- validation ----------------------------------------------------------------------------------


def _closed(value, keys, name):
    if not isinstance(value, dict):
        raise ValueError(f"{name} must be a JSON object")
    if set(value) != set(keys):
        raise ValueError(f"{name} must carry exactly the keys {', '.join(sorted(keys))}")
    return value


def _text(value, name, limit=256):
    if not isinstance(value, str) or not 1 <= len(value) <= limit or not value.isprintable():
        raise ValueError(f"{name} must be printable text of 1 to {limit} characters")
    return value


def _uuid(value, name):
    if canonical_uuid(value) != value:
        raise ValueError(f"{name} must be a lowercase hyphenated UUID")
    return value


def _hex64(value, name, nullable=False):
    if value is None and nullable:
        return value
    if not isinstance(value, str) or not _HEX64.fullmatch(value):
        raise ValueError(f"{name} must be 64 lowercase hexadecimal characters")
    return value


def _int(value, name, minimum=0, nullable=False):
    if value is None and nullable:
        return value
    if type(value) is not int or value < minimum:
        raise ValueError(f"{name} must be an integer of at least {minimum}")
    return value


def _number(value, name, nullable=False):
    if value is None and nullable:
        return value
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise ValueError(f"{name} must be a non-negative number")
    return value


def _bool(value, name):
    if type(value) is not bool:
        raise ValueError(f"{name} must be true or false")
    return value


def _one_of(value, allowed, name):
    if value not in allowed:
        raise ValueError(f"{name} must be one of {', '.join(map(str, allowed))}")
    return value


TOP_KEYS = frozenset(
    {
        "schema",
        "revision",
        "vm_id",
        "owner",
        "profile",
        "origin",
        "backend",
        "tee_type",
        "trust_file_sha256",
        "instance",
        "keys",
        "volume",
        "stage0",
        "pending_claim",
        "ssh",
        "wireguard",
        "boot",
        "backup",
        "source",
    }
)
# Unlock over SSH: a VM reviewed with it uses no claim keys; the website confirmed it with
# H(document) instead of H(set).
TOP_OPTIONAL = frozenset({"access"})
ACCESS_KEYS = frozenset({"mode", "document"})
ACCESS_MODE = "ssh-phrase/v1"
ACCESS_DOCUMENT_KEYS = frozenset({"mode", "ssh_authorized_keys", "gateway_wireguard_key"})
BM_INSTANCE_KEYS = frozenset({"last_claimed_launch_generation", "snp_releaser"})
GCP_INSTANCE_KEYS = frozenset({"project_id", "zone", "instance_id"})
KEYS_KEYS = frozenset({"claim_key", "claim_key_set", "volume_key", "wireguard_private_key"})
VOLUME_KEYS = frozenset(
    {"state", "size_gb", "luks_uuid", "header_sha256", "header_bytes", "generation_floor"}
)
STAGE0_KEYS = frozenset({"approved", "next_boot"})
APPROVAL_KEYS = frozenset({"entry", "variants"})
PENDING_KEYS = frozenset(
    {
        "boot_id",
        "claim_sha256",
        "stage0_spki_sha256",
        "mode",
        "rescue",
        "launch_generation",
        "sent_at",
        "keys_sent",
        "result_sha256",
        "committed",
        "expected_header_sha256",
        "stage0_release",
    }
)
# A session with data-volume entries persists their decisions in ``pending_claim.volumes`` before
# the claim; absent otherwise, so a state without such a session keeps its exact keys.
PENDING_OPTIONAL = frozenset({"volumes"})
SSH_KEYS = frozenset({"host_key", "rescue_host_key", "authorized_keys"})
WIREGUARD_KEYS = frozenset({"peers"})
BOOT_KEYS = frozenset(
    {
        "boot_id",
        "launch_generation",
        "rescue",
        "server_public_key",
        "listen_port",
        "overlay_server_ip",
        "client_address",
        "result_sha256",
    }
)
# ``header_sha256``/``generation_floor``/``launch_generation``: what the verified backup holds
# (``header_sha256`` null: taken before the first unlock, so it cannot pin the volume).
BACKUP_KEYS = frozenset(
    {
        "exported_at",
        "verified_at",
        "file_sha256",
        "header_sha256",
        "generation_floor",
        "launch_generation",
    }
)
SEED_SOURCE_KEYS = frozenset({"type", "os"})
IMAGE_SOURCE_KEYS = frozenset(
    {
        "type",
        "os",
        "image_id",
        "header_sha256",
        "ciphertext_sha256",
        "plaintext_sha256",
        "plaintext_bytes",
        "image_key",
    }
)
SSH_LINE = re.compile(r"ssh-ed25519 [A-Za-z0-9+/]+={0,3}( [ -~]{0,256})?")


def validate_source(value, name="source"):
    if not isinstance(value, dict):
        raise ValueError(f"{name} must be a JSON object")
    if value.get("type") == "seed":
        _closed(value, SEED_SOURCE_KEYS, name)
        _text(value["os"], f"{name}.os", 64)
        return value
    _closed(value, IMAGE_SOURCE_KEYS, name)
    _one_of(value["type"], ("image",), f"{name}.type")
    _text(value["os"], f"{name}.os", 64)
    _uuid(value["image_id"], f"{name}.image_id")
    for key in ("header_sha256", "ciphertext_sha256", "plaintext_sha256"):
        _hex64(value[key], f"{name}.{key}")
    _int(value["plaintext_bytes"], f"{name}.plaintext_bytes", 1)
    unb64(value["image_key"], f"{name}.image_key", 32)
    return value


def validate_approval(value, name):
    _closed(value, APPROVAL_KEYS, name)
    if not isinstance(value["entry"], dict):
        raise ValueError(f"{name}.entry must be a catalog entry")
    variants = value["variants"]
    if not isinstance(variants, list) or not 1 <= len(variants) <= 32:
        raise ValueError(f"{name}.variants must list 1 to 32 measurement sets")
    if any(not isinstance(item, dict) for item in variants):
        raise ValueError(f"{name}.variants must be JSON objects")
    return value


def validate_access(value, name="access") -> dict:
    """``{mode: "ssh-phrase/v1", document}``: an unlock-over-SSH VM's document (its exact keys)."""
    _closed(value, ACCESS_KEYS, name)
    _one_of(value["mode"], (ACCESS_MODE,), f"{name}.mode")
    document = _closed(value["document"], ACCESS_DOCUMENT_KEYS, f"{name}.document")
    _one_of(document["mode"], (ACCESS_MODE,), f"{name}.document.mode")
    keys = document["ssh_authorized_keys"]
    if not isinstance(keys, list) or not 1 <= len(keys) <= 8 or len(set(map(str, keys))) != len(keys):
        raise ValueError(f"{name}.document.ssh_authorized_keys must list 1 to 8 distinct keys")
    for index, line in enumerate(keys):
        _text(line, f"{name}.document.ssh_authorized_keys[{index}]", 16384)
    unb64(document["gateway_wireguard_key"], f"{name}.document.gateway_wireguard_key", 32)
    return value


def document_sha256(document: dict) -> str:
    """H(document): the claim-key-set label over the canonical document (an object, so never the
    hash of a key set, a list)."""
    return sha256_hex(CLAIM_KEY_SET_LABEL.encode("ascii") + b"\0" + canonical(document))


def key_set_sha256(state: dict) -> str:
    """The VM's bound claim-key-set hash: H(document) for unlock over SSH, else H(set)."""
    access = state.get("access")
    if access is not None:
        return document_sha256(access["document"])
    return claim_key_set_sha256(state["keys"]["claim_key_set"])


def validate(value) -> dict:
    """The closed ``chutes-owner-vm/v1/state`` schema. Raises :class:`StateError`."""
    try:
        if not isinstance(value, dict):
            raise ValueError("the state must be a JSON object")
        _closed(value, TOP_KEYS | (TOP_OPTIONAL & set(value)), "the state")
        if "access" in value:
            validate_access(value["access"])
        if value["schema"] != STATE_SCHEMA:
            raise ValueError(f"schema is not {STATE_SCHEMA}")
        _int(value["revision"], "revision", 1)
        _uuid(value["vm_id"], "vm_id")
        _uuid(value["owner"], "owner")
        _text(value["profile"], "profile", 64)
        _text(value["origin"], "origin")
        backend = _one_of(value["backend"], BACKENDS, "backend")
        _one_of(value["tee_type"], TEE_TYPES, "tee_type")
        _hex64(value["trust_file_sha256"], "trust_file_sha256")
        instance = value["instance"]
        if backend == "bare-metal":
            _closed(instance, BM_INSTANCE_KEYS, "instance")
            _int(instance["last_claimed_launch_generation"], "instance.last_claimed_launch_generation")
            _bool(instance["snp_releaser"], "instance.snp_releaser")
        else:
            _closed(instance, GCP_INSTANCE_KEYS, "instance")
            _text(instance["project_id"], "instance.project_id", 64)
            _text(instance["zone"], "instance.zone", 64)
            _int(instance["instance_id"], "instance.instance_id", 1, nullable=True)
        keys = _closed(value["keys"], KEYS_KEYS, "keys")
        unb64(keys["claim_key"], "keys.claim_key", 32)
        claim_key_set_sha256(keys["claim_key_set"])
        unb64(keys["volume_key"], "keys.volume_key", 32)
        unb64(keys["wireguard_private_key"], "keys.wireguard_private_key", 32)
        volume = _closed(value["volume"], VOLUME_KEYS, "volume")
        state = _one_of(volume["state"], VOLUME_STATES, "volume.state")
        _int(volume["size_gb"], "volume.size_gb", 1)
        _int(volume["generation_floor"], "volume.generation_floor")
        initialised = state == "initialised"
        if initialised:
            _text(volume["luks_uuid"], "volume.luks_uuid", 64)
            _hex64(volume["header_sha256"], "volume.header_sha256")
            _int(volume["header_bytes"], "volume.header_bytes", 1)
        elif any(volume[key] is not None for key in ("luks_uuid", "header_sha256", "header_bytes")):
            raise ValueError("volume pins are set exactly when the volume is initialised")
        stage0 = _closed(value["stage0"], STAGE0_KEYS, "stage0")
        approved = stage0["approved"]
        if not isinstance(approved, list) or not 1 <= len(approved) <= 8:
            raise ValueError("stage0.approved must list 1 to 8 approved releases")
        for index, item in enumerate(approved):
            validate_approval(item, f"stage0.approved[{index}]")
        if stage0["next_boot"] is not None:
            validate_approval(stage0["next_boot"], "stage0.next_boot")
        pending = value["pending_claim"]
        if pending is not None:
            _closed(pending, PENDING_KEYS | (PENDING_OPTIONAL & set(pending) if isinstance(pending, dict) else set()),
                    "pending_claim")
            if "volumes" in pending:
                from chutes.entrypoint import owner_vm_volumes

                owner_vm_volumes.validate_pending(pending["volumes"])
            _text(pending["boot_id"], "pending_claim.boot_id", 128)
            _hex64(pending["claim_sha256"], "pending_claim.claim_sha256")
            _hex64(pending["stage0_spki_sha256"], "pending_claim.stage0_spki_sha256")
            _one_of(pending["mode"], CLAIM_MODES, "pending_claim.mode")
            _bool(pending["rescue"], "pending_claim.rescue")
            _int(pending["launch_generation"], "pending_claim.launch_generation", 1, nullable=True)
            _number(pending["sent_at"], "pending_claim.sent_at")
            _bool(pending["keys_sent"], "pending_claim.keys_sent")
            _hex64(pending["result_sha256"], "pending_claim.result_sha256", nullable=True)
            _bool(pending["committed"], "pending_claim.committed")
            _hex64(pending["expected_header_sha256"], "pending_claim.expected_header_sha256",
                   nullable=pending["mode"] == "first_claim")
            if pending["mode"] == "first_claim" and pending["expected_header_sha256"] is not None:
                raise ValueError("a first claim expects no header")
            _text(pending["stage0_release"], "pending_claim.stage0_release", 64)
        ssh = _closed(value["ssh"], SSH_KEYS, "ssh")
        for key in ("host_key", "rescue_host_key"):
            if ssh[key] is not None and not SSH_LINE.fullmatch(ssh[key]):
                raise ValueError(f"ssh.{key} must be one ssh-ed25519 public key line")
        authorized = _closed(ssh["authorized_keys"], {"root"}, "ssh.authorized_keys")
        roots = authorized["root"]
        if not isinstance(roots, list) or not 1 <= len(roots) <= 16:
            raise ValueError("ssh.authorized_keys.root must list 1 to 16 keys")
        for index, line in enumerate(roots):
            _text(line, f"ssh.authorized_keys.root[{index}]", 16384)
        wireguard = _closed(value["wireguard"], WIREGUARD_KEYS, "wireguard")
        if not isinstance(wireguard["peers"], list) or len(wireguard["peers"]) > 8:
            raise ValueError("wireguard.peers must list at most 8 keys")
        for index, peer in enumerate(wireguard["peers"]):
            unb64(peer, f"wireguard.peers[{index}]", 32)
        boot = value["boot"]
        if boot is not None:
            _closed(boot, BOOT_KEYS, "boot")
            _text(boot["boot_id"], "boot.boot_id", 128)
            _int(boot["launch_generation"], "boot.launch_generation", 1, nullable=True)
            _bool(boot["rescue"], "boot.rescue")
            unb64(boot["server_public_key"], "boot.server_public_key", 32)
            _int(boot["listen_port"], "boot.listen_port", 1)
            _text(boot["overlay_server_ip"], "boot.overlay_server_ip", 64)
            _text(boot["client_address"], "boot.client_address", 64)
            _hex64(boot["result_sha256"], "boot.result_sha256")
        backup = _closed(value["backup"], BACKUP_KEYS, "backup")
        _number(backup["exported_at"], "backup.exported_at", nullable=True)
        _number(backup["verified_at"], "backup.verified_at", nullable=True)
        _hex64(backup["file_sha256"], "backup.file_sha256", nullable=True)
        _hex64(backup["header_sha256"], "backup.header_sha256", nullable=True)
        _int(backup["generation_floor"], "backup.generation_floor", nullable=True)
        _int(backup["launch_generation"], "backup.launch_generation", nullable=True)
        validate_source(value["source"])
    except ValueError as exc:
        if isinstance(exc, StateError):
            raise
        raise StateError("state_invalid", f"The owner VM state is not valid: {exc}.") from None
    return value


# --- the directory and files ---------------------------------------------------------------------


def state_dir() -> Path:
    """``$CHUTES_OWNER_VM_DIR``, else ``~/.chutes/owner-vm``."""
    configured = os.environ.get("CHUTES_OWNER_VM_DIR")
    return Path(configured) if configured else Path.home() / ".chutes" / "owner-vm"


def ensure_dir(directory: Optional[Path] = None) -> Path:
    """The directory, created mode 0700; refused unless it is a directory (not a symlink) owned by
    you that no one else can read or write."""
    directory = directory or state_dir()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise StateError(
            "state_dir_unsafe", f"The owner VM directory {directory} must be owned by you with mode 0700."
        )
    return directory


def state_path(vm_id: str) -> Path:
    if canonical_uuid(vm_id) != vm_id:
        raise StateError("state_invalid", "A VM id is a lowercase hyphenated UUID.")
    return state_dir() / f"{vm_id}.json"


def exists(vm_id) -> bool:
    """True when this computer holds owner state for ``vm_id`` (any UUID spelling)."""
    canonical = canonical_uuid(vm_id)
    if canonical is None:
        return False
    return os.path.lexists(state_dir() / f"{canonical}.json")


def read_private(path: Path, limit: int, code: str) -> bytes:
    """``O_NOFOLLOW`` read of a regular file owned by you with no group or other permission."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        reason = "a symbolic link" if exc.errno == errno.ELOOP else (exc.strerror or type(exc).__name__)
        raise StateError(code, f"Cannot read {path}: {reason}.") from None
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise StateError(code, f"{path} must be a regular file owned by you with mode 0600.")
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise StateError(code, f"{path} exceeds {limit} bytes.")
    return raw


def load(vm_id: str) -> dict:
    raw = read_private(state_path(vm_id), MAX_STATE_BYTES, "state_unreadable")
    try:
        value = parse_json(raw)
    except (ValueError, UnicodeDecodeError):
        raise StateError("state_invalid", "The owner VM state is not JSON.") from None
    validate(value)
    if value["vm_id"] != vm_id:
        raise StateError("state_invalid", "The owner VM state names another VM.")
    return value


# Module names, so a test can interrupt a write at each step.
_write = os.write
_fsync = os.fsync
_replace = os.replace
_link = os.link


def _write_temp(directory: Path, name: str, data: bytes) -> Path:
    temporary = directory / f".{name}.{secrets.token_hex(8)}.tmp"
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(descriptor, 0o600)
        view = memoryview(data)
        while view:
            view = view[_write(descriptor, view):]
        _fsync(descriptor)
    except BaseException:
        os.close(descriptor)
        os.unlink(temporary)
        raise
    os.close(descriptor)
    return temporary


def _fsync_dir(directory: Path) -> None:
    descriptor = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        _fsync(descriptor)
    finally:
        os.close(descriptor)


def write_atomic(path: Path, data: bytes, *, create_only: bool = False) -> None:
    """Publish ``data`` at ``path``: a fsynced 0600 temp file renamed (or, create-only, hard-linked:
    ``FileExistsError`` when it exists) over it, then the directory fsynced. A failure leaves the
    previous file (or none) intact, never a partial one."""
    directory = path.parent
    temporary = _write_temp(directory, path.name, data)
    try:
        if create_only:
            _link(temporary, path)
        else:
            _replace(temporary, path)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary)
    _fsync_dir(directory)


@contextlib.contextmanager
def locked(vm_id: str):
    """An exclusive per-VM lock (``<vm_id>.lock``) around a read-modify-write."""
    directory = ensure_dir()
    path = directory / f"{state_path(vm_id).stem}.lock"
    descriptor = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            raise StateError("state_dir_unsafe", f"The lock file {path} is not your regular file.")
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        os.close(descriptor)


def create(value: dict) -> dict:
    """Write a new state create-only (``state_exists`` when this VM already has one)."""
    ensure_dir()
    value = copy.deepcopy(value)
    value["revision"] = 1
    validate(value)
    data = canonical(value)
    if len(data) > MAX_STATE_BYTES:
        raise StateError("state_invalid", "The owner VM state would exceed its size bound.")
    try:
        write_atomic(state_path(value["vm_id"]), data, create_only=True)
    except FileExistsError:
        raise StateError(
            "state_exists", f"Owner VM state for {value['vm_id']} already exists; it is not overwritten."
        ) from None
    return value


def update(vm_id: str, mutate: Callable[[dict], Optional[dict]]) -> dict:
    """Load under the lock, apply ``mutate`` to a copy, validate and replace atomically with
    ``revision + 1``. Returns the saved state."""
    with locked(vm_id):
        current = load(vm_id)
        candidate = copy.deepcopy(current)
        result = mutate(candidate)
        if result is not None:
            candidate = result
        if candidate["vm_id"] != vm_id or candidate["revision"] != current["revision"]:
            raise StateError("state_invalid", "A state update may not change the VM or the revision.")
        candidate["revision"] = current["revision"] + 1
        validate(candidate)
        data = canonical(candidate)
        if len(data) > MAX_STATE_BYTES:
            raise StateError("state_invalid", "The owner VM state would exceed its size bound.")
        write_atomic(state_path(vm_id), data)
        return candidate


def shred(path: Path) -> None:
    """Overwrite with zeros, fsync, unlink, fsync the directory (best effort on SSDs)."""
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return
    try:
        size = os.fstat(descriptor).st_size
        os.lseek(descriptor, 0, os.SEEK_SET)
        remaining = size
        block = b"\0" * 65536
        while remaining > 0:
            remaining -= _write(descriptor, block[: min(remaining, len(block))])
        _fsync(descriptor)
    finally:
        os.close(descriptor)
    os.unlink(path)
    _fsync_dir(path.parent)


def delete(vm_id: str) -> None:
    with locked(vm_id):
        shred(state_path(vm_id))
    with contextlib.suppress(FileNotFoundError):
        os.unlink(state_dir() / f"{vm_id}.lock")


# --- the key backup ------------------------------------------------------------------------------


def _aesgcm_key(passphrase: str, salt: bytes) -> bytes:
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

    if not isinstance(passphrase, str) or len(passphrase) < 8:
        raise StateError("backup_passphrase", "A backup passphrase has at least 8 characters.")
    return Scrypt(salt=salt, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P).derive(
        passphrase.encode("utf-8")
    )


def _aad(vm_id: str) -> bytes:
    return BACKUP_SCHEMA.encode() + vm_id.encode()


def backup_content(state: dict) -> dict:
    """What a backup holds: the VM id, the claim key and set, the volume key, the
    source including its image key (a backup taken before the first claim must be able to make
    it), the volume block (after the first unlock: the pins, the header digest and the floor), the
    last claimed launch generation, and the identity, approvals and SSH pins needed to rebuild a
    state. Never the WireGuard key (a new one is made at restore)."""
    instance = state["instance"]
    return {
        "schema": BACKUP_PLAIN_SCHEMA,
        "vm_id": state["vm_id"],
        "owner": state["owner"],
        "profile": state["profile"],
        "origin": state["origin"],
        "backend": state["backend"],
        "tee_type": state["tee_type"],
        "trust_file_sha256": state["trust_file_sha256"],
        "claim_key": state["keys"]["claim_key"],
        "claim_key_set": list(state["keys"]["claim_key_set"]),
        "volume_key": state["keys"]["volume_key"],
        "volume": copy.deepcopy(state["volume"]),
        "ssh": copy.deepcopy(state["ssh"]),
        "stage0": copy.deepcopy(state["stage0"]),
        "instance": copy.deepcopy(instance),
        "last_claimed_launch_generation": instance.get("last_claimed_launch_generation", 0),
        "source": copy.deepcopy(state["source"]),
    }


def backup_record(content: dict, *, file_sha256, exported_at, verified_at) -> dict:
    """The state's ``backup`` block for a verified backup with ``content``."""
    volume = content["volume"]
    return {
        "exported_at": exported_at,
        "verified_at": verified_at,
        "file_sha256": file_sha256,
        "header_sha256": volume["header_sha256"] if volume["state"] == "initialised" else None,
        "generation_floor": volume["generation_floor"],
        "launch_generation": content.get("last_claimed_launch_generation", 0),
    }


def backup_current(state: dict) -> bool:
    """A verified backup that can restore access: before the first unlock any verified backup;
    after it (pins known), one that holds this volume's header digest."""
    backup = state["backup"]
    if backup["verified_at"] is None:
        return False
    if state["volume"]["state"] != "initialised":
        return True
    return backup["header_sha256"] == state["volume"]["header_sha256"]


def encrypt_backup(state: dict, passphrase: str) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    key = _aesgcm_key(passphrase, salt)
    ciphertext = AESGCM(key).encrypt(nonce, canonical(backup_content(state)), _aad(state["vm_id"]))
    return canonical(
        {
            "schema": BACKUP_SCHEMA,
            "vm_id": state["vm_id"],
            "kdf": {"name": "scrypt", "n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P, "salt": b64(salt)},
            "cipher": "aes-256-gcm",
            "nonce": b64(nonce),
            "ciphertext": b64(ciphertext),
        }
    )


def decrypt_backup(raw: bytes, passphrase: str) -> dict:
    """The backup's content; ``backup_invalid`` for any shape, parameter or AEAD failure."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    try:
        outer = parse_json(raw)
        _closed(outer, {"schema", "vm_id", "kdf", "cipher", "nonce", "ciphertext"}, "the backup")
        if outer["schema"] != BACKUP_SCHEMA or outer["cipher"] != "aes-256-gcm":
            raise ValueError("not a chutes-owner-vm/v1/key-backup")
        _uuid(outer["vm_id"], "vm_id")
        kdf = _closed(outer["kdf"], {"name", "n", "r", "p", "salt"}, "kdf")
        # Fixed parameters only: a backup naming weaker ones is refused, never used.
        if (kdf["name"], kdf["n"], kdf["r"], kdf["p"]) != ("scrypt", SCRYPT_N, SCRYPT_R, SCRYPT_P):
            raise ValueError("the backup's key derivation parameters are not scrypt 2^17/8/1")
        salt = unb64(kdf["salt"], "kdf.salt", 16)
        nonce = unb64(outer["nonce"], "nonce", 12)
        ciphertext = unb64(outer["ciphertext"], "ciphertext")
    except (ValueError, UnicodeDecodeError) as exc:
        raise StateError("backup_invalid", f"The key backup is not valid: {exc}.") from None
    key = _aesgcm_key(passphrase, salt)
    try:
        plain = AESGCM(key).decrypt(nonce, ciphertext, _aad(outer["vm_id"]))
    except InvalidTag:
        raise StateError(
            "backup_invalid", "The key backup does not decrypt: wrong passphrase or a changed file."
        ) from None
    content = parse_json(plain)
    if not isinstance(content, dict) or content.get("schema") != BACKUP_PLAIN_SCHEMA:
        raise StateError("backup_invalid", "The key backup's content is not valid.")
    if content.get("vm_id") != outer["vm_id"]:
        raise StateError("backup_invalid", "The key backup's content names another VM.")
    return content


def _restored_volume(volume: dict) -> dict:
    """A backup's volume block as a restore keeps it: the pins when it has them, else ``unknown``
    (never ``blank``: the first claim may have completed after the backup)."""
    volume = copy.deepcopy(volume)
    if volume["state"] != "initialised":
        volume.update(state="unknown", luks_uuid=None, header_sha256=None, header_bytes=None)
    return volume


def restore_merge(state: Optional[dict], content: dict, api_launch_generation: Optional[int], *,
                  releaser: bool = True, file_sha256: Optional[str] = None,
                  now: Optional[float] = None) -> dict:
    """The restore and copy merge: the floor is ``max(state, backup)`` and the pins of the side
    with the higher floor win (no pins anywhere: ``unknown``);
    ``last_claimed_launch_generation = max(state, backup, API current)``; on bare metal the
    restored copy becomes the one that releases the VM's keys (``snp_releaser``), or a read-only
    copy; a lagging pending claim and boot tunnel are dropped. With no state, one is rebuilt from
    the backup (rollback protection restarts from its floor)."""
    api_generation = api_launch_generation or 0
    now = time.time() if now is None else now
    backup_volume = _restored_volume(content["volume"])
    if state is None:
        merged = {
            "schema": STATE_SCHEMA,
            "revision": 1,
            "vm_id": content["vm_id"],
            "owner": content["owner"],
            "profile": content["profile"],
            "origin": content["origin"],
            "backend": content["backend"],
            "tee_type": content["tee_type"],
            "trust_file_sha256": content["trust_file_sha256"],
            "instance": copy.deepcopy(content["instance"]),
            "keys": {
                "claim_key": content["claim_key"],
                "claim_key_set": list(content["claim_key_set"]),
                "volume_key": content["volume_key"],
                "wireguard_private_key": b64(secrets.token_bytes(32)),
            },
            "volume": backup_volume,
            "stage0": copy.deepcopy(content["stage0"]),
            "pending_claim": None,
            "ssh": copy.deepcopy(content["ssh"]),
            "wireguard": {"peers": []},
            "boot": None,
            "backup": None,
            "source": copy.deepcopy(content["source"]),
        }
        if backup_volume["state"] == "unknown":
            merged["ssh"]["host_key"] = merged["ssh"]["rescue_host_key"] = None
    else:
        if (state["vm_id"], state["owner"], state["keys"]["claim_key_set"]) != (
            content["vm_id"],
            content["owner"],
            content["claim_key_set"],
        ) or state["keys"]["claim_key"] != content["claim_key"] or (
            state["keys"]["volume_key"] != content["volume_key"]
        ):
            raise StateError(
                "backup_other_vm", "The key backup holds other keys than this VM's state."
            )
        merged = copy.deepcopy(state)
        mine = state["volume"]
        theirs_newer = backup_volume["generation_floor"] > mine["generation_floor"]
        if backup_volume["state"] == "initialised" and (mine["state"] != "initialised" or theirs_newer):
            merged["volume"] = backup_volume
            merged["ssh"] = copy.deepcopy(content["ssh"])
            merged["stage0"] = copy.deepcopy(content["stage0"])
        elif mine["state"] != "initialised":
            merged["volume"] = _restored_volume(mine)
        merged["pending_claim"] = None
        merged["boot"] = None
    merged["volume"]["generation_floor"] = max(
        content["volume"]["generation_floor"],
        state["volume"]["generation_floor"] if state is not None else 0,
    )
    if merged["backend"] == "bare-metal":
        merged["instance"]["last_claimed_launch_generation"] = max(
            content.get("last_claimed_launch_generation", 0),
            state["instance"]["last_claimed_launch_generation"] if state is not None else 0,
            api_generation,
        )
        merged["instance"]["snp_releaser"] = releaser
    merged["backup"] = backup_record(content, file_sha256=file_sha256, exported_at=None, verified_at=now)
    if state is not None and backup_current({**merged, "backup": state["backup"]}):
        # This computer already knew a backup that restores the merged volume: keep its record.
        merged["backup"] = copy.deepcopy(state["backup"])
    validate(merged)
    return merged
