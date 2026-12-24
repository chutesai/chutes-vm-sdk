"""Encrypted container images: ``chutes image``.

``chutes image upload <archive>`` scans the owner's OCI image-layout archive under the
validator's image-builder rules (``oci_archive``), encrypts every owner layer to a fresh RSA-3072
image key (``ocicrypt_layers``) behind a plaintext accounts layer, drops the config's ``history``
(the config stays plaintext: ``CONFIG_WARNING``), checks the new archive by decrypting it, uploads
it through the website and, as step 6 (``check_final``), checks that the final image is exactly
the upload plus the runtime bundle layer this client pins (``runtime_bundle_pins.json``).

The key is kept at ``~/.chutes/profiles/<profile>/image-keys/<image_id>.pem`` (0600, directory
0700) and leaves this computer only to a machine ``chutes image unlock`` (or Connect) verified; a
lost key means uploading again. An interrupted upload keeps ``image-uploads/<import_id>/`` for
``--resume``.
"""

from __future__ import annotations

import asyncio
import base64
import fcntl
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import stat
import tarfile
import tempfile
import time
import uuid
import zlib
from pathlib import Path
from typing import Callable, Optional

import typer

from chutes.entrypoint import oci_archive
from chutes.entrypoint import ocicrypt_layers as ocl
from chutes.entrypoint import runtime_bundle_scan as rbs

MAX_ARCHIVE_BYTES = 4 * 1024**3
MAX_UNCOMPRESSED_BYTES = 8 * 1024**3
MAX_LAYERS = 127
MAX_LAYER_ENTRIES = 1_000_000
MAX_CONFIG_BYTES = 1024 * 1024
MAX_FINAL_DOCUMENT = 1024 * 1024
MAX_STATE_BYTES = 16 * 1024 * 1024
PART_BYTES = 64 * 1024**2
CHUNK = 1024 * 1024
NAME = re.compile(r"[a-z0-9][a-z0-9_.-]{2,63}")
TAG = re.compile(r"[a-z0-9][a-z0-9_.-]{1,31}")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_CODE = re.compile(r"[a-z0-9_]{1,64}")
OCI_INDEX = oci_archive.OCI_INDEX
OCI_MANIFEST = oci_archive.OCI_MANIFEST
OCI_CONFIG = "application/vnd.oci.image.config.v1+json"
GZIP_TYPES = (ocl.GZIP_LAYER, "application/vnd.docker.image.rootfs.diff.tar.gzip")
TAR_TYPES = ("application/vnd.oci.image.layer.v1.tar", "application/vnd.docker.image.rootfs.diff.tar")
REF_NAME = "org.opencontainers.image.ref.name"
STATE_SCHEMA = "chutes.encrypted-image-upload.v1"
RECORD_STATES = ("uploading", "validating", "ready", "failed", "deleted")
# What the record must echo of the registration (name and tag too when it names them).
RECORD_IDENTITY = (
    "archive_bytes",
    "archive_sha256",
    "manifest_digest",
    "owner_config_digest",
    "recipient_spki_sha256",
)
READY_POLL_SECONDS = 5
READY_WAIT_SECONDS = 3600
RATE_LIMIT_WAIT_SECONDS = 600
CONFIG_WARNING = (
    "Chutes stores and moves this image's layers only as ciphertext, without their key. "
    "It does see: its whole image configuration, including environment, entrypoint, command, "
    "labels, working directory, user, exposed ports, healthcheck, volumes, created time and "
    "author, so never put a secret in ENV; the digests of every layer's unencrypted contents, "
    "which identify public base layers and can confirm a guessed layer (squash the image, or add "
    "a random file to each layer, if that matters); each layer's size and file count; the "
    "full /etc/passwd and /etc/group; and whether /bin/bash, /home and /app exist. Chutes adds its "
    "runtime layer and a fixed configuration change; before it sends the key, your client checks "
    "both against the runtime version pinned in the client. That published runtime code runs with "
    "your decrypted files. Container output is not collected for encrypted images: read logs "
    "inside the container."
)
# The validator's and the website's refusals of an upload, each with its own sentence.
STORE_PROBLEMS = {
    "encrypted_image_limit": (
        "this account already has 5 encrypted images (a failed one counts until it is deleted); "
        "delete one with chutes image delete"
    ),
    "encrypted_image_too_large": "the archive is over 4 GiB, or its layers over 8 GiB uncompressed",
    "encrypted_image_site_budget": "the site's upload budget is used up; try again later",
    "beta_storage_limit": (
        "this account's storage would be exceeded (container images count in the 256 GB)"
    ),
    "encrypted_image_invalid": "the validator refused the archive",
    # A name and tag are never reused on the site, even after the image is deleted.
    "image_identity_used": (
        "this image name and tag were used before, even if that image is deleted: choose a new "
        "tag and upload again with --tag"
    ),
    "image_name_conflict": (
        "you already have an image with this name and tag: choose a new tag and upload again "
        "with --tag"
    ),
    "image_in_use": "a deployment still uses this image: stop or delete it first",
    "update_program_client": "the website needs a newer program client: install the one it serves",
}

image_app = typer.Typer(
    no_args_is_help=True,
    help="Container images: public imports (import, imports, get, rm) and encrypted images (upload, "
    "list, delete, the image keys and unlock).",
)
key_app = typer.Typer(
    no_args_is_help=True,
    help="Copy an encrypted image's key (it never leaves this computer otherwise).",
)
image_app.add_typer(key_app, name="key")


class ImageRefusal(ValueError):
    """A refusal with its fixed code; printed ``Image refused (<code>): <text>``, exit 2."""

    def __init__(self, code: str, text: str):
        self.code, self.text = code, text
        super().__init__(f"Image refused ({code}): {text}")


class StoreRefusal(ImageRefusal):
    """The website refused or did not answer: ``status`` and ``store_code`` are the answer's (None
    when unknown or unreachable)."""

    def __init__(self, operation, status, store_code, *, unreachable=False):
        self.status, self.store_code, self.unreachable = status, store_code, unreachable
        named = f"HTTP {status}" if status else "no answer"
        detail = STORE_PROBLEMS.get(store_code) or (
            "the CLI session ended: sign in again with vms auth login" if status == 401 else None
        )
        text = (
            f"the website {'did not answer' if unreachable else 'refused'} container-images/"
            f"{operation} ({named}"
            + (f", {store_code}" if store_code else "")
            + ")"
            + (f": {detail}" if detail else "")
        )
        super().__init__("image_store_refused", text)


# --- private files -------------------------------------------------------------------------------


def _private_dir(path: Path) -> Path:
    """``path`` as a directory owned by this user with mode 0700 (created so), never a symlink."""
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        pass
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ImageRefusal(
            "image_key_store_invalid", f"{path} must be a directory owned by you with mode 0700"
        )
    return path


def profile_dir(profile: str) -> Path:
    """``~/.chutes/profiles/<profile>/`` (beside the profile's credential), mode 0700."""
    from chutes.entrypoint import website_auth as auth

    return _private_dir(auth._profile_path(profile).parent / profile)


def keys_dir(profile: str) -> Path:
    return _private_dir(profile_dir(profile) / "image-keys")


def uploads_dir(profile: str) -> Path:
    return _private_dir(profile_dir(profile) / "image-uploads")


def checked_image_id(image_id) -> str:
    if not isinstance(image_id, str) or not _UUID.fullmatch(image_id):
        raise ImageRefusal("image_id_invalid", "an image id is a lowercase hyphenated UUID")
    return image_id


def key_path(profile: str, image_id: str) -> Path:
    return keys_dir(profile) / f"{checked_image_id(image_id)}.pem"


def _read_private(path: Path, limit: int, code: str) -> bytes:
    """A regular file owned by this user, not readable by others (no symlink), at most
    ``limit`` bytes."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        raise ImageRefusal(code, f"{path} does not exist") from None
    except OSError as exc:
        raise ImageRefusal(code, f"cannot read {path}: {exc.strerror}") from None
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ImageRefusal(code, f"{path} must be a regular file owned by you with mode 0600")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ImageRefusal(code, f"{path} exceeds {limit} bytes")
    return data


def _write_new(path: Path, data: bytes) -> None:
    """A new mode-0600 file (never an existing path, never through a symlink), fsynced with its
    directory."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(descriptor, view) :]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    _fsync_dir(Path(path).parent)


def _fsync_dir(path: Path) -> None:
    directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


# --- the key store -------------------------------------------------------------------------------


def load_key(profile: str, image_id: str):
    """``(key, pem)`` of the image key this computer holds for ``image_id``
    (``image_key_missing`` when it holds none)."""
    path = key_path(profile, image_id)
    pem = _read_private(path, ocl.MAX_KEY_PEM, "image_key_missing")
    try:
        return ocl.load_private_key(pem), pem
    except ocl.OcicryptError as exc:
        raise ImageRefusal("image_key_invalid", f"{path}: {exc}") from None


def key_spki(profile: str, image_id: str) -> Optional[str]:
    """The SPKI sha256 of the key this computer holds for ``image_id``, else None."""
    try:
        key, _ = load_key(profile, image_id)
    except ImageRefusal:
        return None
    return ocl.spki_sha256(key.public_key())


def store_key(profile: str, image_id: str, pem: bytes, *, echo=typer.echo) -> Path:
    """Keep ``pem`` as ``image_id``'s key. The same key already kept is left as it is; another key
    under the same name (an image of the same name and tag deleted elsewhere) is moved aside with
    its checked facts, never removed."""
    key = ocl.load_private_key(pem)
    path = key_path(profile, image_id)
    if os.path.lexists(path):
        held = key_spki(profile, image_id)
        if held == ocl.spki_sha256(key.public_key()):
            return path
        stamp = int(time.time())
        aside = path.with_name(f"{image_id}.replaced-{stamp}.pem")
        os.rename(path, aside)
        facts = facts_path(profile, image_id)
        if os.path.lexists(facts):
            os.rename(facts, facts.with_name(f"{image_id}.replaced-{stamp}.json"))
        echo(f"Note: another key was kept for image {image_id}; it is now {aside}.")
    _write_new(path, pem)
    return path


# An imported key must be one the guest agent in the VM image accepts for an image key (at most
# 4 KiB, one unencrypted PKCS#8, RSA or EC private key PEM block, RSA 3072-4096 or EC
# P-256/P-384), with margin: a PEM of at most 3.5 KiB.
MAX_IMPORT_PEM = 3584
_PEM_LABELS = frozenset({"PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"})
_PEM_BLOCK = re.compile(
    r"\A\s*-----BEGIN ([A-Z ]+)-----\r?\n([A-Za-z0-9+/=\r\n]+)-----END \1-----\s*\Z"
)
KEY_TYPES_TEXT = (
    "one unencrypted PKCS#8, RSA or EC private key PEM block: RSA of 3072 to 4096 bits, or EC "
    "P-256 or P-384"
)


def importable_key(pem, source) -> tuple:
    """``(key, pem bytes)`` of a key the guest would accept, else ``image_key_too_large`` (a PEM
    over ``MAX_IMPORT_PEM`` bytes) or ``image_key_unsupported``. Nothing is stored before this."""
    data = pem.encode("utf-8") if isinstance(pem, str) else pem
    if not isinstance(data, bytes) or not data:
        raise ImageRefusal("image_key_unsupported", f"{source} holds no key; the machine takes {KEY_TYPES_TEXT}")
    if len(data) > MAX_IMPORT_PEM:
        raise ImageRefusal(
            "image_key_too_large",
            f"{source}'s key is a PEM of {len(data)} bytes; the machine takes at most "
            f"{MAX_IMPORT_PEM} (3.5 KiB)",
        )
    try:
        block = _PEM_BLOCK.fullmatch(data.decode("ascii"))
    except UnicodeDecodeError:
        block = None
    if block is None or block.group(1) not in _PEM_LABELS:
        raise ImageRefusal("image_key_unsupported", f"{source}'s key is not {KEY_TYPES_TEXT}")
    try:
        key = ocl.load_private_key(data)
    except ocl.OcicryptError as exc:
        raise ImageRefusal(
            "image_key_unsupported", f"{source}'s key is not {KEY_TYPES_TEXT} ({exc})"
        ) from None
    return key, data


FACTS_SCHEMA = "chutes.encrypted-image-checked.v2"
FACTS_KEYS = frozenset(
    {
        "schema",
        "image_id",
        "config_digest",
        "final_manifest_digest",
        "recipient_spki_sha256",
        "diff_ids",
        "layers",
        "owner_config_b64",
        "runtime_bundle_pin",
        "checked",
    }
)
# What ``chutes image key export`` carries beside the key: the uploading computer's checked facts.
EXPORT_SCHEMA = "chutes.encrypted-image-key-export.v1"
EXPORT_KEYS = frozenset({"schema", "image_id", "private_key_pem", "facts"})
EXPORTED_FACTS = (
    "config_digest",
    "final_manifest_digest",
    "recipient_spki_sha256",
    "diff_ids",
    "layers",
    "owner_config_b64",
    "runtime_bundle_pin",
)
MAX_EXPORT_BYTES = 4 * 1024 * 1024
EXPORT_AGAIN = "export again from the uploading computer (chutes image key export)"


def facts_path(profile: str, image_id: str) -> Path:
    """The final image this computer checked for ``image_id`` (beside its key)."""
    return keys_dir(profile) / f"{checked_image_id(image_id)}.json"


def _encrypted_descriptor(value) -> bool:
    annotations = value.get("annotations") if isinstance(value, dict) else None
    return (
        isinstance(value, dict)
        and set(value) == {"mediaType", "digest", "size", "annotations"}
        and value["mediaType"] == ocl.ENCRYPTED_LAYER
        and isinstance(value["digest"], str)
        and _DIGEST.fullmatch(value["digest"]) is not None
        and type(value["size"]) is int
        and value["size"] >= 0
        and isinstance(annotations, dict)
        and set(annotations) == set(ocl.ANNOTATIONS)
        and all(isinstance(item, str) for item in annotations.values())
    )


def _uploaded_config_ok(encoded, diff_ids) -> bool:
    try:
        document = strict_json(base64.b64decode(encoded, validate=True))
    except (ValueError, TypeError):
        return False
    return isinstance(document, dict) and (document.get("rootfs") or {}).get("diff_ids") == diff_ids


def valid_facts(value) -> bool:
    """The checked facts of one final image (without ``schema``, ``image_id`` and ``checked``):
    the config and final manifest digests, the recipient, the upload's DiffIDs and descriptors
    (the encrypted owner layers, then the plaintext accounts layer), the uploaded config and the
    runtime bundle pin it was checked against."""
    layers = value.get("layers") if isinstance(value, dict) else None
    return (
        isinstance(value, dict)
        and all(
            isinstance(value.get(name), str) and _DIGEST.fullmatch(value[name])
            for name in ("config_digest", "final_manifest_digest")
        )
        and isinstance(value.get("recipient_spki_sha256"), str)
        and _HEX64.fullmatch(value["recipient_spki_sha256"]) is not None
        and isinstance(value.get("diff_ids"), list)
        and isinstance(layers, list)
        and 2 <= len(value["diff_ids"]) == len(layers) <= MAX_LAYERS + 1
        and all(isinstance(item, str) and _DIGEST.fullmatch(item) for item in value["diff_ids"])
        and all(_encrypted_descriptor(item) for item in layers[:-1])
        and isinstance(layers[-1], dict)
        and set(layers[-1]) == {"mediaType", "digest", "size"}
        and layers[-1]["mediaType"] == ocl.GZIP_LAYER
        and isinstance(layers[-1]["digest"], str)
        and _DIGEST.fullmatch(layers[-1]["digest"]) is not None
        and type(layers[-1]["size"]) is int
        and isinstance(value.get("owner_config_b64"), str)
        and len(value["owner_config_b64"]) <= 2 * MAX_CONFIG_BYTES
        and _uploaded_config_ok(value["owner_config_b64"], value["diff_ids"])
        and valid_pin(value.get("runtime_bundle_pin"))
    )


def record_checked(profile: str, image_id: str, *, config_digest: str, final_manifest_digest: str,
                   recipient_spki_sha256: str, diff_ids: list, layers: list, owner_config_b64: str,
                   runtime_bundle_pin: dict, checked: str) -> Path:
    """Keep the final image the uploading computer checked (step 6): its config and manifest
    digests, the recipient, and the upload's local DiffIDs and encrypted descriptors.
    ``checked``: ``upload`` (this computer), or ``import`` (the uploading computer's facts, from
    its export, matched against the store's record). ``chutes image unlock`` releases the key only
    to a launch naming this config digest and this manifest."""
    from chutes.entrypoint import vm_upload

    value = {
        "schema": FACTS_SCHEMA,
        "image_id": image_id,
        "config_digest": config_digest,
        "final_manifest_digest": final_manifest_digest,
        "recipient_spki_sha256": recipient_spki_sha256,
        "diff_ids": list(diff_ids),
        "layers": list(layers),
        "owner_config_b64": owner_config_b64,
        "runtime_bundle_pin": dict(runtime_bundle_pin),
        "checked": checked,
    }
    if not valid_facts(value) or checked not in ("upload", "import"):
        raise ImageRefusal("image_facts_invalid", "the checked final image is not complete")
    path = facts_path(profile, image_id)
    vm_upload.checkpoint(path, value)
    return path


def checked_facts(profile: str, image_id: str) -> Optional[dict]:
    """The checked final image of ``image_id`` (:func:`record_checked`), else None."""
    path = facts_path(profile, image_id)
    if not os.path.lexists(path):
        return None
    try:
        value = json.loads(_read_private(path, MAX_EXPORT_BYTES, "image_facts_invalid"))
    except ValueError:
        return None
    if (
        not isinstance(value, dict)
        or set(value) != FACTS_KEYS
        or value["schema"] != FACTS_SCHEMA
        or value["image_id"] != image_id
        or value["checked"] not in ("upload", "import")
        or not valid_facts(value)
    ):
        return None
    return value


# --- the image store, through the website ---------------------------------------------------------


class ImageStore:
    """The image store as the website relays it (``POST
    /api/compute/cli/container-images/<operation>``) for a client paired with the website
    (``--profile``). A rate limit is waited out (its Retry-After,
    at most 600 s in all); a store that is unavailable (HTTP 502-504), or that does not answer an
    idempotent call, is asked again at most three more times."""

    def __init__(self, profile: str, *, sleep=None):
        self.profile, self.sleep = profile, sleep or time.sleep

    def call(self, operation: str, body: dict, *, idempotent: bool = True):
        import requests

        from chutes.entrypoint import website_auth as auth

        attempt, waited = 0, 0
        while True:
            try:
                return auth.container_image_request(self.profile, operation, body)
            except auth.BrokerRefusal as exc:
                limited = exc.status == 429 and (
                    exc.code is None or exc.code.endswith("rate_limited")
                )
                if limited:
                    wait = max(1, min(exc.retry_after or 2 ** min(attempt + 2, 8), 300))
                    if waited + wait <= RATE_LIMIT_WAIT_SECONDS:
                        waited += wait
                        self.sleep(wait)
                        continue
                if exc.status in (502, 503, 504) and attempt < 3:
                    self.sleep(2**attempt)
                    attempt += 1
                    continue
                raise StoreRefusal(operation, exc.status, exc.code) from None
            except requests.RequestException:
                if idempotent and attempt < 3:
                    self.sleep(2**attempt)
                    attempt += 1
                    continue
                raise StoreRefusal(operation, None, None, unreachable=True) from None
            except ValueError as exc:
                if isinstance(exc, json.JSONDecodeError) or str(exc).startswith(
                    ("Invalid website CLI answer", "The website's CLI answer exceeds")
                ):  # not JSON, or not the answer's JSON type
                    raise _invalid(f"container-images/{operation}") from None
                # The paired session itself (ended, or no profile): its own text.
                raise ImageRefusal("image_store_session", str(exc)) from None


def _invalid(what: str) -> ImageRefusal:
    return ImageRefusal("image_store_answer_invalid", f"the website's {what} answer is not valid")


def validate_record(value, *, image_id: Optional[str] = None) -> dict:
    """An encrypted upload's record (the validator's ``describe()``, relayed): an image id, a known
    state and the registered identity (``RECORD_IDENTITY``), typed; other keys are the store's."""
    if not isinstance(value, dict):
        raise _invalid("image record")
    if not isinstance(value.get("image_id"), str) or not _UUID.fullmatch(value["image_id"]):
        raise _invalid("image record")
    if image_id is not None and value["image_id"] != image_id:
        raise ImageRefusal("image_store_other_image", "the website's record names another image")
    if value.get("state") not in RECORD_STATES:
        raise _invalid("image record")
    if (
        type(value.get("archive_bytes")) is not int
        or not all(
            isinstance(value.get(name), str) and _DIGEST.fullmatch(value[name])
            for name in ("manifest_digest", "owner_config_digest")
        )
        or not all(
            isinstance(value.get(name), str) and _HEX64.fullmatch(value[name])
            for name in ("archive_sha256", "recipient_spki_sha256")
        )
    ):
        raise _invalid("image record")
    return value


def check_registered(record: dict, body: dict) -> None:
    """The record names exactly what this client registered (without a ``compute_type``: for CPU
    machines)."""
    if record.get("compute_type", "cpu") != body.get("compute_type", "cpu"):
        raise ImageRefusal(
            "image_store_other_image",
            "the website did not register the image for the kind of machine you chose",
        )
    for name in RECORD_IDENTITY + tuple(key for key in ("name", "tag") if key in record):
        if record[name] != body[name]:
            raise ImageRefusal("image_store_other_image", f"the website registered another {name}")


def validate_session(value, image_id: str, session_id: str, size: int) -> dict:
    """An upload session, verbatim from the validator: ``{image_id, session_id, state, part_size,
    files: {archive: {size_bytes, parts, completed}}}``."""
    keys = {"image_id", "session_id", "state", "part_size", "files"}
    if not isinstance(value, dict) or set(value) != keys:
        raise _invalid("upload session")
    files = value["files"]
    if (
        value["image_id"] != image_id
        or value["session_id"] != session_id
        or value["state"] not in ("uploading", "completing", "completed")
        or value["part_size"] != PART_BYTES
        or not isinstance(files, dict)
        or set(files) != {"archive"}
        or not isinstance(files["archive"], dict)
        or set(files["archive"]) != {"size_bytes", "parts", "completed"}
        or files["archive"]["size_bytes"] != size
        or files["archive"]["parts"] != -(-size // PART_BYTES)
        or type(files["archive"]["completed"]) is not bool
    ):
        raise _invalid("upload session")
    return value


def validate_parts(value, image_id: str, session_id: str, first: int) -> str:
    """One presigned part URL (``https://``) for part ``first``."""
    from chutes.entrypoint.owner_vm_image import _https

    keys = {"image_id", "session_id", "file", "part_size", "parts"}
    if not isinstance(value, dict) or set(value) != keys:
        raise _invalid("parts")
    parts = value["parts"]
    if (
        value["image_id"] != image_id
        or value["session_id"] != session_id
        or value["file"] != "archive"
        or value["part_size"] != PART_BYTES
        or not isinstance(parts, list)
        or len(parts) != 1
        or not isinstance(parts[0], dict)
        or set(parts[0]) != {"part_number", "url"}
        or parts[0]["part_number"] != first
        or not _https(parts[0]["url"])
    ):
        raise _invalid("parts")
    return parts[0]["url"]


def items(answer, what: str) -> list:
    """A list answer, ``{"items": [...]}``."""
    if not isinstance(answer, dict) or set(answer) != {"items"} or not isinstance(answer["items"], list):
        raise _invalid(what)
    return answer["items"]


# --- reading the plaintext image -------------------------------------------------------------------


class _Chunks:
    """A read-only file over an iterator of chunks: what is read is hashed (sha256 and size),
    optionally passed to ``copy``, and whether any byte is not zero is noted."""

    def __init__(self, chunks, *, copy: Optional[Callable[[bytes], object]] = None):
        self._chunks = iter(chunks)
        self._buffer, self._position = b"", 0
        self.hash, self.size, self.nonzero = hashlib.sha256(), 0, False
        self._copy = copy

    def read(self, n: int = -1) -> bytes:
        out, want = [], n
        while want != 0:
            if self._position >= len(self._buffer):
                try:
                    self._buffer, self._position = next(self._chunks), 0
                except StopIteration:
                    break
                continue
            available = len(self._buffer) - self._position
            take = available if want < 0 else min(want, available)
            out.append(self._buffer[self._position : self._position + take])
            self._position += take
            if want > 0:
                want -= take
        data = b"".join(out)
        if data:
            self.hash.update(data)
            self.size += len(data)
            if not self.nonzero and data.strip(b"\0"):
                self.nonzero = True
            if self._copy is not None:
                self._copy(data)
        return data

    def drain(self) -> None:
        while self.read(CHUNK):
            pass


class _Hashing:
    """A read-only file over another, hashing what is read."""

    def __init__(self, raw):
        self._raw = raw
        self.hash, self.size, self.nonzero = hashlib.sha256(), 0, False

    def read(self, n: int = -1) -> bytes:
        data = self._raw.read(n)
        if data:
            self.hash.update(data)
            self.size += len(data)
            if not self.nonzero and data.strip(b"\0"):
                self.nonzero = True
        return data

    def drain(self) -> None:
        while self.read(CHUNK):
            pass


class _HashWriter:
    def __init__(self, out):
        self._out = out
        self.hash, self.size = hashlib.sha256(), 0

    def write(self, data) -> int:
        self._out.write(data)
        self.hash.update(data)
        self.size += len(data)
        return len(data)

    def flush(self) -> None:
        self._out.flush()


def _layer_facts(stream, index: int) -> tuple:
    """``(diff_id, uncompressed bytes, tar entries)`` of one uncompressed layer stream, read to
    its end. Entries are what the image builder's footprint scan counts: every tar member. An
    all-zero stream (an empty layer) has none."""
    reader = _Hashing(stream)
    entries = 0
    try:
        with tarfile.open(fileobj=reader, mode="r|") as archive:
            for _member in archive:
                entries += 1
                if entries > MAX_LAYER_ENTRIES:
                    raise ImageRefusal(
                        "bounds", f"layer {index} has more than {MAX_LAYER_ENTRIES} tar entries"
                    )
                archive.members.clear()
        reader.drain()
    except tarfile.ReadError:
        reader.drain()
        if reader.nonzero:
            raise ImageRefusal("unsupported_archive", f"layer {index} is not a tar archive") from None
        entries = 0
    except (EOFError, OSError, zlib.error, tarfile.TarError):
        raise ImageRefusal(
            "unsupported_archive", f"layer {index} cannot be read as a tar layer"
        ) from None
    return "sha256:" + reader.hash.hexdigest(), reader.size, entries


def _plain_layer(scanned, descriptor: dict, index: int, work: Path) -> dict:
    """One plaintext layer copied into the work layout as a gzip blob (an uncompressed layer is
    compressed, mtime 0), with its DiffID, uncompressed size and entries."""
    media_type = descriptor.get("mediaType")
    if descriptor.get("urls"):
        raise ImageRefusal("unsupported_archive", f"layer {index} is a foreign layer")
    if media_type not in GZIP_TYPES + TAR_TYPES:
        raise ImageRefusal(
            "unsupported_archive",
            f"layer {index}'s media type {str(media_type)[:120]} is not an uncompressed or gzip "
            "tar layer (zstd and already-encrypted layers are refused)",
        )
    blobs = work / "blobs" / "sha256"
    staging = blobs / f".layer-{index}.gz"
    with open(staging, "xb") as out:
        writer = _HashWriter(out)
        if media_type in GZIP_TYPES:
            source = _Chunks(scanned.chunks(descriptor["digest"]), copy=writer.write)
            try:
                with gzip.GzipFile(fileobj=source, mode="rb") as plain:
                    facts = _layer_facts(plain, index)
            except (OSError, EOFError, zlib.error):
                raise ImageRefusal("unsupported_archive", f"layer {index} is not valid gzip") from None
            source.drain()
        else:
            with gzip.GzipFile(
                filename="", mode="wb", fileobj=writer, mtime=0, compresslevel=6
            ) as packed:
                source = _Chunks(scanned.chunks(descriptor["digest"]), copy=packed.write)
                facts = _layer_facts(source, index)
                source.drain()
        out.flush()
        os.fsync(out.fileno())
    if "sha256:" + source.hash.hexdigest() != descriptor["digest"]:
        raise ImageRefusal("digest_mismatch", f"layer {index} changed while it was read")
    digest = "sha256:" + writer.hash.hexdigest()
    final = blobs / digest.split(":", 1)[1]
    if final.exists():
        staging.unlink()
    else:
        os.rename(staging, final)
    diff_id, size, entries = facts
    return {
        "path": final,
        "digest": digest,
        "size": writer.size,
        "diff_id": diff_id,
        "uncompressed_bytes": size,
        "entries": entries,
    }


def forge_preflight(state: dict) -> None:
    """The image builder's bundle-layer preconditions on the watched paths (its bundle layer
    writer and ``merge_accounts``), checked here so an image it would refuse is never uploaded."""
    try:
        for path in ("etc", "app", "cache"):
            if path in state and state[path]["type"] != "dir":
                raise rbs.BundleError(f"runtime_bundle_{path}_not_directory")
        if "app/chutes_container_entry.py" in state:
            raise rbs.BundleError("runtime_bundle_app_entry_reserved")
        home_state = state.get("home")
        home = "/home/chutes" if home_state is None or home_state["type"] == "dir" else "/app"
        rbs.merge_accounts(
            rbs._account_text(state, "etc/passwd"),
            rbs._account_text(state, "etc/group"),
            shell=rbs._login_shell(state),
            home=home,
        )
    except rbs.BundleError as exc:
        raise ImageRefusal(
            "base_scan_refused",
            f"the Chutes validator cannot add its runtime layer to this image ({exc})",
        ) from None


def base_scan_document(state: dict) -> dict:
    """``base_scan``: ``scan_base``'s state with each file's bytes as ``data_b64``."""
    result = {}
    for path in sorted(state):
        entry = state[path]
        value = {"type": entry["type"]}
        if "data" in entry:
            value["data_b64"] = base64.b64encode(entry["data"]).decode("ascii")
        if "target" in entry:
            value["target"] = entry["target"]
        result[path] = value
    return result


PINS_PATH = Path(__file__).with_name("runtime_bundle_pins.json")
PINS_SCHEMA = "chutes.runtime-bundle-pins.v1"
PIN_SCHEMA = "chutes.runtime-bundle-layer-pin.v1"
PIN_KEYS = frozenset(
    {
        "schema",
        "bundle_sha256",
        "version",
        "sdk_version",
        "source_date_epoch",
        "layer_digest",
        "layer_size",
        "layer_diff_id",
    }
)
# The accounts layer's bounds (the image builder's own).
ACCOUNTS_MAX_COMPRESSED = 2 * 1024 * 1024
ACCOUNTS_MAX_UNCOMPRESSED = 4 * 1024 * 1024
HOME_DIRECTORY = "/home/chutes"


def strict_json(data: bytes):
    """JSON with duplicate object keys and non-finite numbers refused (``ValueError``)."""

    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                raise ValueError(f"duplicate JSON key {key!r}")
            value[key] = item
        return value

    def constant(name):
        raise ValueError(f"{name} is not JSON")

    return json.loads(data, object_pairs_hook=pairs, parse_constant=constant)


def valid_pin(value) -> bool:
    """A runtime bundle layer pin (``chutes.runtime-bundle-layer-pin.v1``)."""
    return (
        isinstance(value, dict)
        and set(value) == PIN_KEYS
        and value["schema"] == PIN_SCHEMA
        and isinstance(value["bundle_sha256"], str)
        and _HEX64.fullmatch(value["bundle_sha256"]) is not None
        and all(value[name] is None or isinstance(value[name], str) for name in ("version", "sdk_version"))
        and type(value["source_date_epoch"]) is int
        and value["source_date_epoch"] >= 0
        and all(
            isinstance(value[name], str) and _DIGEST.fullmatch(value[name])
            for name in ("layer_digest", "layer_diff_id")
        )
        and type(value["layer_size"]) is int
        and value["layer_size"] > 0
    )


WITHDRAWN_TEXT = "this image was checked under a withdrawn runtime; delete it and upload it again"


def _pin_table(profile: str) -> tuple:
    """``(pin or None, withdrawn)`` for ``profile`` from ``runtime_bundle_pins.json``: the pin
    (``profiles``) and the optional ``withdrawn`` lists (per profile, each entry a
    ``layer_diff_id`` ``sha256:<hex>`` or a bundle sha ``<hex>``). A table, or any ``withdrawn``
    list, that is not exactly that pins nothing (fail closed)."""
    try:
        with open(PINS_PATH, "rb") as stream:
            table = strict_json(stream.read(64 * 1024 + 1))
    except (OSError, ValueError):
        return None, frozenset()
    if (
        not isinstance(table, dict)
        or table.get("schema") != PINS_SCHEMA
        or not isinstance(table.get("profiles"), dict)
        or not isinstance(table.get("withdrawn", {}), dict)
    ):
        return None, frozenset()
    withdrawn = table.get("withdrawn", {})
    for listed in withdrawn.values():
        if not isinstance(listed, list) or any(
            not isinstance(entry, str) or not (_DIGEST.fullmatch(entry) or _HEX64.fullmatch(entry))
            for entry in listed
        ):
            return None, frozenset()
    pin = table["profiles"].get(profile)
    return (dict(pin) if valid_pin(pin) else None), frozenset(withdrawn.get(profile, ()))


def _is_withdrawn(pin: dict, withdrawn: frozenset) -> bool:
    return pin["layer_diff_id"] in withdrawn or pin["bundle_sha256"] in withdrawn


def _site(profile: str) -> str:
    """``the website <profile>`` in a refusal's text."""
    return f"the website {profile}"


def _flag(profile: str) -> str:
    """`` --profile NAME`` in a printed command, or "" when ``profile`` is the installation's
    default (website_auth.profile_flag)."""
    from chutes.entrypoint import website_auth as auth

    return auth.profile_flag(profile)


def runtime_pin(profile: str) -> dict:
    """The runtime bundle layer pinned in this client for ``profile``'s site
    (``runtime_bundle_pins.json``); without one, uploads and unlocks refuse
    (``runtime_bundle_unpinned``: fail closed), and a pin the table also withdraws is refused
    (``runtime_bundle_withdrawn``)."""
    pin, withdrawn = _pin_table(profile)
    if pin is None:
        raise ImageRefusal(
            "runtime_bundle_unpinned",
            f"this client pins no runtime bundle for {_site(profile)}, so it cannot check the "
            "runtime layer Chutes adds before it sends a key: install the program client the "
            "website serves",
        )
    if _is_withdrawn(pin, withdrawn):
        raise ImageRefusal(
            "runtime_bundle_withdrawn",
            f"this client's runtime bundle pin for {_site(profile)} is withdrawn: install the "
            "program client the website serves",
        )
    return pin


def check_not_withdrawn(profile: str, image_id: str, pin) -> None:
    """No key goes to (or is imported for) an image whose checked facts record a runtime bundle
    pin this client's table withdraws (``runtime_bundle_withdrawn``), and an unreadable table
    refuses as an unpinned one."""
    current, withdrawn = _pin_table(profile)
    if current is None:
        runtime_pin(profile)  # raises runtime_bundle_unpinned
    if not valid_pin(pin) or _is_withdrawn(pin, withdrawn):
        raise ImageRefusal("runtime_bundle_withdrawn", f"{WITHDRAWN_TEXT} (image {image_id})")


def _bundle_of(pin: dict) -> dict:
    """The bundle manifest fields ``bundle_config`` reads, from a pin."""
    bundle = {}
    if pin["version"] is not None:
        bundle["bundle_version"] = pin["version"]
    if pin["sdk_version"] is not None:
        bundle["sdk"] = {"version": pin["sdk_version"]}
    return bundle


def expected_final_config(uploaded_config: dict, pin: dict) -> dict:
    """The image builder's final config for the uploaded config (the vendored ``bundle_config``
    transform) with the pinned bundle layer's DiffID appended."""
    return rbs.bundle_config(
        uploaded_config,
        _bundle_of(pin),
        pin["bundle_sha256"],
        {"diff_ids": list(uploaded_config["rootfs"]["diff_ids"]), "diff_id": pin["layer_diff_id"]},
    )


def bundle_descriptor(pin: dict) -> dict:
    return {"mediaType": ocl.GZIP_LAYER, "digest": pin["layer_digest"], "size": pin["layer_size"]}


def accounts_layer(state: dict) -> dict:
    """The accounts layer: an uncompressed PAX tar holding exactly
    ``etc/group`` and ``etc/passwd`` (0644, 0:0), then ``home/chutes`` (0755, 1000:1000) only when
    the merge added user ``chutes`` with home ``/home/chutes``, every mtime 0; the text is
    ``merge_accounts`` on the scanned base with the image builder's shell and home rules. Returns
    its gzip bytes (mtime 0), descriptor, DiffID, uncompressed size and entries."""
    home_state = state.get("home")
    home = HOME_DIRECTORY if home_state is None or home_state["type"] == "dir" else "/app"
    passwd, group, added = rbs.merge_accounts(
        rbs._account_text(state, "etc/passwd"),
        rbs._account_text(state, "etc/group"),
        shell=rbs._login_shell(state),
        home=home,
    )
    raw = io.BytesIO()
    entries = 0
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as layer:
        for name, text in (("etc/group", group), ("etc/passwd", passwd)):
            data = text.encode("utf-8")
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), 0o644, 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            layer.addfile(info, io.BytesIO(data))
            entries += 1
        if "user chutes" in " ".join(added) and home == HOME_DIRECTORY:
            info = tarfile.TarInfo(HOME_DIRECTORY.lstrip("/"))
            info.type, info.mode, info.mtime = tarfile.DIRTYPE, 0o755, 0
            info.uid = info.gid = rbs.RUNTIME_UID
            info.uname = info.gname = ""
            layer.addfile(info)
            entries += 1
    raw_bytes = raw.getvalue()
    packed = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=packed, mtime=0, compresslevel=6) as stream:
        stream.write(raw_bytes)
    data = packed.getvalue()
    if len(raw_bytes) > ACCOUNTS_MAX_UNCOMPRESSED or len(data) > ACCOUNTS_MAX_COMPRESSED:
        raise ImageRefusal("bounds", "the accounts layer (/etc/passwd and /etc/group) is too large")
    return {
        "data": data,
        "descriptor": {
            "mediaType": ocl.GZIP_LAYER,
            "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
            "size": len(data),
        },
        "diff_id": "sha256:" + hashlib.sha256(raw_bytes).hexdigest(),
        "uncompressed_bytes": len(raw_bytes),
        "entries": entries,
    }


def owner_config(config: dict, layer_count: int) -> tuple:
    """The owner's config with ``history`` removed, and its ``diff_ids`` (one per owner layer)."""
    rootfs = config.get("rootfs")
    diff_ids = rootfs.get("diff_ids") if isinstance(rootfs, dict) else None
    if (
        not isinstance(rootfs, dict)
        or rootfs.get("type") != "layers"
        or not isinstance(diff_ids, list)
        or len(diff_ids) != layer_count
        or any(not isinstance(item, str) or not _DIGEST.fullmatch(item) for item in diff_ids)
    ):
        raise ImageRefusal(
            "config_mismatch", "the config's rootfs.diff_ids do not name one DiffID per layer"
        )
    stripped = {key: value for key, value in config.items() if key != "history"}
    return stripped, list(diff_ids)


def uploaded_config(stripped: dict, diff_ids: list) -> tuple:
    """The uploaded config: the owner's, history removed, its ``diff_ids`` the
    owner layers' and the accounts layer's; and its canonical JSON (at most 1 MiB)."""
    document = {**stripped, "rootfs": {**stripped["rootfs"], "diff_ids": list(diff_ids)}}
    data = json.dumps(document, sort_keys=True, separators=(",", ":")).encode("ascii")
    if len(data) > MAX_CONFIG_BYTES:
        raise ImageRefusal("bounds", "the image config is over 1 MiB")
    return document, data


# --- writing the encrypted archive -----------------------------------------------------------------


class _TarWriter:
    """The uploaded archive: a ustar stream of the accepted members only (``oci-layout``,
    ``blobs/``, ``blobs/sha256/``, ``blobs/sha256/<hex>``, ``index.json``), mtime 0, owner 0:0. A
    blob whose digest is known only once it is written gets a placeholder name rewritten in
    place (same length)."""

    PLACEHOLDER = "blobs/sha256/" + "0" * 64

    def __init__(self, path: Path):
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        self.out = os.fdopen(descriptor, "wb")

    @staticmethod
    def _header(name: str, size: int, *, directory: bool = False) -> bytes:
        info = tarfile.TarInfo(name)
        info.type = tarfile.DIRTYPE if directory else tarfile.REGTYPE
        info.size = 0 if directory else size
        info.mode = 0o755 if directory else 0o644
        info.mtime = 0
        info.uid = info.gid = 0
        info.uname = info.gname = ""
        return info.tobuf(format=tarfile.USTAR_FORMAT, encoding="ascii", errors="strict")

    def _pad(self, size: int) -> None:
        if size % 512:
            self.out.write(b"\0" * (512 - size % 512))

    def directory(self, name: str) -> None:
        self.out.write(self._header(name, 0, directory=True))

    def file(self, name: str, data: bytes) -> None:
        self.out.write(self._header(name, len(data)))
        self.out.write(data)
        self._pad(len(data))

    def blob(self, data: bytes) -> dict:
        digest = "sha256:" + hashlib.sha256(data).hexdigest()
        self.file("blobs/sha256/" + digest.split(":", 1)[1], data)
        return {"digest": digest, "size": len(data)}

    def streamed_blob(self, size: int, produce: Callable[[Callable[[bytes], None]], dict]) -> dict:
        """A blob of ``size`` bytes written by ``produce(write)``, which returns its descriptor."""
        start = self.out.tell()
        self.out.write(self._header(self.PLACEHOLDER, size))
        written = [0]

        def write(data: bytes) -> None:
            written[0] += len(data)
            self.out.write(data)

        descriptor = produce(write)
        if written[0] != size or descriptor["size"] != size:
            raise ImageRefusal("image_changed", "a layer changed while it was encrypted")
        self._pad(size)
        end = self.out.tell()
        self.out.seek(start)
        self.out.write(self._header("blobs/sha256/" + descriptor["digest"].split(":", 1)[1], size))
        self.out.seek(end)
        return descriptor

    def close(self) -> None:
        self.out.write(b"\0" * 1024)
        self.out.flush()
        os.fsync(self.out.fileno())
        self.out.close()


def _file_sha256(path: Path) -> tuple:
    digest, size = hashlib.sha256(), 0
    with open(path, "rb") as stream:
        while block := stream.read(CHUNK):
            digest.update(block)
            size += len(block)
    return digest.hexdigest(), size


class _GunzipDigest:
    """sha256 of the decompressed bytes of a gzip stream fed in chunks (members in sequence)."""

    def __init__(self):
        self._inflate = zlib.decompressobj(31)
        self.hash = hashlib.sha256()

    def feed(self, data: bytes) -> None:
        while data:
            self.hash.update(self._inflate.decompress(data))
            if self._inflate.eof:
                data = self._inflate.unused_data
                if data:
                    self._inflate = zlib.decompressobj(31)
            else:
                data = b""

    def finish(self) -> str:
        if not self._inflate.eof:
            raise ImageRefusal(
                "image_self_check_failed", "an encrypted layer does not end its gzip stream"
            )
        return "sha256:" + self.hash.hexdigest()


def verify_upload_archive(path: Path, key, local: dict) -> oci_archive.Scan:
    """The produced archive under the upload rules: the scanner's, one OCI image manifest named
    directly, its digest and the config's the local ones, no history, one DiffID per layer, every
    owner layer encrypted with exactly the two ocicrypt annotations and the last one the
    plaintext accounts layer, the descriptors the local ones; then each owner layer decrypted
    with ``key`` (this client's reader) and every layer decompressed: its DiffID must be the
    config's."""
    try:
        scanned = oci_archive.scan(path)
        image = oci_archive.image(scanned, direct_only=True)
    except oci_archive.ArchiveRefusal as exc:
        raise ImageRefusal(
            "image_self_check_failed", f"the encrypted archive is refused: {exc.text}"
        ) from None
    config = image.config
    if (
        image.manifest_digest != local["manifest_digest"]
        or image.manifest["config"].get("mediaType") != OCI_CONFIG
        or image.manifest["config"]["digest"] != local["owner_config_digest"]
        or config.get("history") not in (None, [])
        or config["rootfs"]["diff_ids"] != local["diff_ids"]
        or image.manifest["layers"] != local["layers"]
        or len(local["layers"]) != len(local["diff_ids"])
    ):
        raise ImageRefusal(
            "image_self_check_failed", "the encrypted archive differs from what was written"
        )
    *owner, accounts = image.manifest["layers"]
    if accounts != {"mediaType": ocl.GZIP_LAYER, "digest": accounts.get("digest"), "size": accounts.get("size")}:
        raise ImageRefusal("image_self_check_failed", "the last layer is not the plaintext accounts layer")
    inflate = _GunzipDigest()
    for chunk in scanned.chunks(accounts["digest"]):
        inflate.feed(chunk)
    if inflate.finish() != local["diff_ids"][-1]:
        raise ImageRefusal("image_self_check_failed", "the accounts layer is not its DiffID")
    for index, descriptor in enumerate(owner):
        annotations = descriptor.get("annotations")
        if (
            descriptor.get("mediaType") != ocl.ENCRYPTED_LAYER
            or not isinstance(annotations, dict)
            or set(annotations) != set(ocl.ANNOTATIONS)
        ):
            raise ImageRefusal("layer_not_encrypted", f"layer {index} is not an encrypted layer")
        inflate = _GunzipDigest()
        try:
            ocl.decrypt(key, descriptor, _Chunks(scanned.chunks(descriptor["digest"])), inflate.feed)
        except (ocl.OcicryptError, zlib.error) as exc:
            raise ImageRefusal(
                "image_self_check_failed", f"layer {index} does not decrypt: {exc}"
            ) from None
        if inflate.finish() != local["diff_ids"][index]:
            raise ImageRefusal(
                "image_self_check_failed", f"layer {index} decrypts to another DiffID"
            )
    return scanned


def build(archive: Path, staging: Path, *, import_id: str, name: str, tag: str, pin: dict,
          echo=typer.echo, work_dir: Optional[Path] = None) -> dict:
    """Steps 1 to 4 of the module docstring into ``staging``: the key (``key.pem``), the encrypted
    archive (``archive.oci.tar``) and the upload state, returned."""
    if not NAME.fullmatch(name) or not TAG.fullmatch(tag):
        raise ImageRefusal(
            "image_name_invalid",
            "--name is 3-64 of a-z 0-9 . _ - starting with a letter or digit, --tag 2-32",
        )
    if not valid_pin(pin):
        raise ImageRefusal("runtime_bundle_unpinned", "the runtime bundle pin is not valid")
    echo(f"Scanning {archive} …")
    try:
        scanned = oci_archive.scan(archive)
        image = oci_archive.image(scanned)
    except oci_archive.ArchiveRefusal as exc:
        raise ImageRefusal(exc.code, exc.text) from None
    layers = image.manifest["layers"]
    if not 1 <= len(layers) <= MAX_LAYERS:
        raise ImageRefusal("bounds", f"an image has 1 to {MAX_LAYERS} layers")
    config, diff_ids = owner_config(image.config, len(layers))
    try:
        container_config = rbs.container_configuration(config)
    except ValueError as exc:
        raise ImageRefusal("config_invalid", str(exc)) from None
    work = Path(tempfile.mkdtemp(prefix=".plain-", dir=str(work_dir or staging)))
    try:
        (work / "blobs" / "sha256").mkdir(parents=True)
        plain = []
        for index, descriptor in enumerate(layers):
            echo(f"Reading layer {index + 1}/{len(layers)} ({descriptor['size']} bytes) …")
            layer = _plain_layer(scanned, descriptor, index, work)
            if layer["diff_id"] != diff_ids[index]:
                raise ImageRefusal(
                    "config_mismatch",
                    f"layer {index}'s content is not the config's DiffID {diff_ids[index]}",
                )
            plain.append(layer)
        if sum(layer["uncompressed_bytes"] for layer in plain) > MAX_UNCOMPRESSED_BYTES:
            raise ImageRefusal("bounds", "the layers are over 8 GiB uncompressed")
        if sum(layer["size"] for layer in plain) + 2 * MAX_CONFIG_BYTES + ACCOUNTS_MAX_COMPRESSED > MAX_ARCHIVE_BYTES:
            raise ImageRefusal("bounds", "the encrypted archive would be over 4 GiB")
        try:
            state = rbs.scan_base(
                work, {"layers": [{"digest": layer["digest"]} for layer in plain if layer["entries"]]}
            )
        except (rbs.BundleError, tarfile.TarError, OSError) as exc:
            raise ImageRefusal("base_scan_refused", f"the layers cannot be scanned ({exc})") from None
        forge_preflight(state)
        accounts = accounts_layer(state)
        all_diff_ids = [*diff_ids, accounts["diff_id"]]
        _, config_bytes = uploaded_config(config, all_diff_ids)
        key = ocl.generate_image_key()
        _write_new(staging / "key.pem", ocl.private_pem(key))
        public = key.public_key()
        echo(f"Encrypting {len(plain)} layer(s) to a new RSA-{ocl.IMAGE_KEY_BITS} image key …")
        path = staging / "archive.oci.tar"
        writer = _TarWriter(path)
        try:
            writer.file("oci-layout", b'{"imageLayoutVersion":"1.0.0"}')
            writer.directory("blobs")
            writer.directory("blobs/sha256")
            descriptors = []
            for layer in plain:

                def produce(write, layer=layer):
                    with open(layer["path"], "rb") as source:
                        result = ocl.encrypt_stream(source, write, public)
                    if result["plain_digest"] != layer["digest"]:
                        raise ImageRefusal("image_changed", "a layer changed while it was encrypted")
                    return result["descriptor"]

                descriptors.append(writer.streamed_blob(layer["size"], produce))
            # The accounts layer goes last, in plaintext.
            writer.blob(accounts["data"])
            descriptors.append(accounts["descriptor"])
            config_blob = writer.blob(config_bytes)
            manifest = {
                "schemaVersion": 2,
                "mediaType": OCI_MANIFEST,
                "config": {"mediaType": OCI_CONFIG, **config_blob},
                "layers": descriptors,
            }
            manifest_blob = writer.blob(json.dumps(manifest, separators=(",", ":")).encode("ascii"))
            index = {
                "schemaVersion": 2,
                "mediaType": OCI_INDEX,
                "manifests": [
                    {"mediaType": OCI_MANIFEST, **manifest_blob, "annotations": {REF_NAME: tag}}
                ],
            }
            writer.file("index.json", json.dumps(index, separators=(",", ":")).encode("ascii"))
        finally:
            writer.close()
    finally:
        shutil.rmtree(work, ignore_errors=True)
    archive_sha256, archive_bytes = _file_sha256(path)
    if archive_bytes > MAX_ARCHIVE_BYTES:
        raise ImageRefusal("bounds", "the encrypted archive is over 4 GiB")
    local = {
        "diff_ids": all_diff_ids,
        "layers": descriptors,
        "manifest_digest": manifest_blob["digest"],
        "owner_config_digest": config_blob["digest"],
        "owner_config_b64": base64.b64encode(config_bytes).decode("ascii"),
        "runtime_bundle_pin": dict(pin),
    }
    echo("Checking the encrypted archive (the upload rules, and every layer decrypted) …")
    if verify_upload_archive(path, key, local).sha256 != archive_sha256:
        raise ImageRefusal("image_changed", "the encrypted archive changed while it was checked")
    body = {
        "name": name,
        "tag": tag,
        "idempotency_key": import_id,
        "archive_bytes": archive_bytes,
        "archive_sha256": archive_sha256,
        "manifest_digest": local["manifest_digest"],
        "owner_config_digest": local["owner_config_digest"],
        "recipient_spki_sha256": ocl.spki_sha256(public),
        "uncompressed_layer_bytes": [
            *(layer["uncompressed_bytes"] for layer in plain), accounts["uncompressed_bytes"]
        ],
        "layer_entries": [*(layer["entries"] for layer in plain), accounts["entries"]],
        "base_scan": base_scan_document(state),
        "container_config": container_config,
    }
    return {
        "schema": STATE_SCHEMA,
        "import_id": import_id,
        "input": {"sha256": scanned.sha256, "bytes": scanned.size},
        "body": body,
        "local": local,
        "image_id": None,
        "request_id": str(uuid.uuid4()),
        "parts": [],
        "created_at": time.time(),
    }


# --- upload state ----------------------------------------------------------------------------------


def _write_state(staging: Path, state: dict) -> None:
    from chutes.entrypoint import vm_upload

    vm_upload.checkpoint(staging / "state.json", state)


def _read_state(staging: Path) -> dict:
    data = _read_private(staging / "state.json", MAX_STATE_BYTES, "image_upload_state")
    try:
        state = json.loads(data)
    except ValueError:
        raise ImageRefusal("image_upload_state", f"{staging}/state.json is not JSON") from None
    if (
        not isinstance(state, dict)
        or state.get("schema") != STATE_SCHEMA
        or not isinstance(state.get("import_id"), str)
        or not _UUID.fullmatch(state["import_id"])
        or not isinstance(state.get("body"), dict)
        or not isinstance(state.get("local"), dict)
        or not isinstance(state["local"].get("owner_config_b64"), str)
        or not isinstance(state["local"].get("diff_ids"), list)
        or not isinstance(state["local"].get("layers"), list)
        or not isinstance(state.get("input"), dict)
        or not isinstance(state.get("parts"), list)
    ):
        raise ImageRefusal("image_upload_state", f"{staging}/state.json is not an upload state")
    return state


def find_staging(profile: str, identifier: str) -> Path:
    """The staging directory of an interrupted upload, by its image id or import id."""
    checked_image_id(identifier)
    root = uploads_dir(profile)
    direct = root / identifier
    if direct.is_dir() and not direct.is_symlink():
        return direct
    for entry in sorted(root.iterdir()):
        if entry.is_dir() and not entry.is_symlink() and (entry / "state.json").exists():
            try:
                if _read_state(entry).get("image_id") == identifier:
                    return entry
            except ImageRefusal:
                continue
    raise ImageRefusal("image_upload_state", f"this computer holds no interrupted upload {identifier}")


class _Lock:
    """One process per staging directory."""

    def __init__(self, staging: Path):
        self.path = staging / "lock"

    def __enter__(self):
        self.descriptor = os.open(self.path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(self.descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(self.descriptor)
            raise ImageRefusal("image_upload_state", "another process is running this upload") from None
        return self

    def __exit__(self, *args):
        os.close(self.descriptor)
        return False


# --- the upload ------------------------------------------------------------------------------------


def register(store: ImageStore, state: dict) -> dict:
    """Register the upload (an exact replay answers the same record); the answer must name what
    was registered and, after the first answer, the same image."""
    body = state["body"]
    record = validate_record(store.call("register", {"import_id": state["import_id"], **body}))
    if "import_id" in record and record["import_id"] != state["import_id"]:
        raise ImageRefusal("image_store_other_image", "the website registered another import")
    check_registered(record, body)
    if state["image_id"] is not None and record["image_id"] != state["image_id"]:
        raise ImageRefusal("image_store_other_image", "the website names another image for this upload")
    return record


def _put(path: Path, url: str, offset: int, size: int) -> str:
    from chutes.entrypoint import vm_upload

    async def run():
        async with vm_upload.store_session() as http:
            return await vm_upload.upload_part(http, url, path, offset, size)

    return asyncio.run(run())


def upload_parts(store: ImageStore, staging: Path, state: dict, *, echo=typer.echo) -> None:
    """The multipart upload of ``archive`` (each part URL requested immediately before its use,
    ETags checkpointed, never URLs), then its completion."""
    from chutes.entrypoint import vm_upload

    image_id, session_id = state["image_id"], state["request_id"]
    size = state["body"]["archive_bytes"]
    path = staging / "archive.oci.tar"
    session = validate_session(
        store.call(
            "upload-session",
            {"image_id": image_id, "request_id": session_id, "sizes": {"archive": size}},
        ),
        image_id,
        session_id,
        size,
    )
    if session["state"] == "completed":
        return
    if session["state"] == "uploading":
        count = -(-size // PART_BYTES)
        done = state["parts"]
        if len(done) > count or any(
            not isinstance(part, dict) or part.get("part_number") != number
            for number, part in enumerate(done, 1)
        ):
            raise ImageRefusal("image_upload_state", "the upload state's part history is not valid")
        for number in range(len(done) + 1, count + 1):
            url = validate_parts(
                store.call(
                    "parts",
                    {
                        "image_id": image_id,
                        "session_id": session_id,
                        "file": "archive",
                        "first": number,
                        "count": 1,
                    },
                ),
                image_id,
                session_id,
                number,
            )
            offset = (number - 1) * PART_BYTES
            try:
                etag = _put(path, url, offset, min(PART_BYTES, size - offset))
            except vm_upload.PartTransferInterrupted:
                raise ImageRefusal("image_upload_interrupted", f"part {number} could not be sent") from None
            except (RuntimeError, ValueError) as exc:
                raise ImageRefusal("image_upload_interrupted", str(exc)) from None
            done.append({"part_number": number, "etag": etag})
            _write_state(staging, state)
            echo(f"Uploaded part {number}/{count}")
    if _file_sha256(path) != (state["body"]["archive_sha256"], size):
        raise ImageRefusal("image_changed", "the encrypted archive changed while it was uploaded")
    answer = store.call(
        "complete",
        {"image_id": image_id, "session_id": session_id, "parts": {"archive": state["parts"]}},
    )
    if isinstance(answer, dict) and "files" in answer:
        if validate_session(answer, image_id, session_id, size)["state"] != "completed":
            raise ImageRefusal("image_upload_state", "the upload did not complete")
    else:
        validate_record(answer, image_id=image_id)


def wait_ready(store: ImageStore, image_id: str, *, echo=typer.echo, sleep=time.sleep,
               monotonic=time.monotonic, limit: float = READY_WAIT_SECONDS) -> dict:
    """``get`` until the image is ``ready`` (with its final documents) or ``failed``."""
    deadline, last = monotonic() + limit, None
    while True:
        view = validate_record(store.call("get", {"image_id": image_id}), image_id=image_id)
        if view["state"] != last:
            echo(f"Image {image_id}: {view['state']}")
            last = view["state"]
        if view["state"] == "ready":
            return view
        if view["state"] in ("failed", "deleted"):
            code = view.get("error_code")
            code = code if isinstance(code, str) and _CODE.fullmatch(code) else "no code"
            raise ImageRefusal(
                "image_failed",
                f"the validator refused the uploaded image ({code}); delete it with chutes image "
                f"delete {image_id}",
            )
        if monotonic() >= deadline:
            raise ImageRefusal("image_not_ready", f"the image is still {view['state']}")
        sleep(READY_POLL_SECONDS)


def _final_document(view: dict, name: str) -> bytes:
    value = view.get(name)
    if not isinstance(value, str) or len(value) > MAX_FINAL_DOCUMENT * 2:
        raise _invalid("ready image")
    try:
        data = base64.b64decode(value, validate=True)
    except (ValueError, TypeError):
        raise _invalid("ready image") from None
    if len(data) > MAX_FINAL_DOCUMENT:
        raise _invalid("ready image")
    return data


def _canonical(value) -> str:
    """Strict JSON text for comparing parsed documents (types kept: 1, 1.0 and true differ)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def check_final(view: dict, local: dict, body: dict) -> dict:
    """Step 6: the image builder's final image is exactly this, else ``final_image_mismatch``: the
    manifest (exact keys, duplicates refused) lists the uploaded encrypted and accounts descriptors
    and the pinned bundle layer, nothing else, and hashes to ``final_manifest_digest``; the final
    config equals the vendored ``bundle_config`` transform of the uploaded config and the pin.
    ``local``: the uploaded descriptors, DiffIDs and config, and the pin. Returns the digests."""
    pin = local.get("runtime_bundle_pin")
    if not valid_pin(pin):
        raise ImageRefusal("runtime_bundle_unpinned", "no runtime bundle pin to check the final image against")
    manifest_bytes = _final_document(view, "final_manifest_b64")
    config_bytes = _final_document(view, "final_config_b64")
    named = view.get("final_manifest_digest")
    if not isinstance(named, str) or "sha256:" + hashlib.sha256(manifest_bytes).hexdigest() != named:
        raise ImageRefusal(
            "final_image_mismatch", "sha256 of the final manifest is not final_manifest_digest"
        )
    try:
        manifest, config = strict_json(manifest_bytes), strict_json(config_bytes)
        uploaded = strict_json(base64.b64decode(local["owner_config_b64"], validate=True))
    except (ValueError, TypeError) as exc:
        raise ImageRefusal(
            "final_image_mismatch", f"the final manifest or config is not strict JSON ({exc})"
        ) from None
    config_digest = "sha256:" + hashlib.sha256(config_bytes).hexdigest()
    encryption = view.get("encryption") if isinstance(view.get("encryption"), dict) else {}
    named_configs = [
        value for value in (view.get("config_digest"), encryption.get("config_digest"))
        if value is not None
    ]
    problems = []
    if not isinstance(manifest, dict) or not isinstance(config, dict) or not isinstance(uploaded, dict):
        raise ImageRefusal("final_image_mismatch", "the final documents are not JSON objects")
    if set(manifest) != {"schemaVersion", "mediaType", "config", "layers"}:
        problems.append("the final manifest carries other keys than an image manifest's")
    if manifest.get("schemaVersion") != 2 or manifest.get("mediaType") != OCI_MANIFEST:
        problems.append("the final manifest is not an OCI image manifest")
    if manifest.get("config") != {"mediaType": OCI_CONFIG, "digest": config_digest, "size": len(config_bytes)}:
        problems.append("the final manifest's config is not sha256(final_config)")
    if any(value != config_digest for value in named_configs):
        problems.append("the validator's config_digest is not sha256(final_config)")
    recipient = encryption.get("recipient_spki_sha256")
    if recipient is not None and recipient != body["recipient_spki_sha256"]:
        problems.append("the validator names another image key")
    layers = manifest.get("layers")
    if not isinstance(layers, list) or _canonical(layers) != _canonical(
        [*local["layers"], bundle_descriptor(pin)]
    ):
        problems.append(
            "the final manifest's layers are not the uploaded encrypted layers, the uploaded "
            "accounts layer and the pinned runtime layer"
        )
    rootfs = config.get("rootfs")
    diff_ids = rootfs.get("diff_ids") if isinstance(rootfs, dict) else None
    uploaded_diff_ids = (uploaded.get("rootfs") or {}).get("diff_ids")
    if uploaded_diff_ids != local["diff_ids"]:
        problems.append("the uploaded config is not the upload's")
    elif diff_ids != [*local["diff_ids"], pin["layer_diff_id"]]:
        problems.append("the final config's diff_ids are not the uploaded ones plus the pinned runtime layer's")
    elif _canonical(config) != _canonical(expected_final_config(uploaded, pin)):
        problems.append(
            "the final config is not the pinned runtime's configuration change to your config"
        )
    if problems:
        raise ImageRefusal("final_image_mismatch", "; ".join(problems))
    return {"final_manifest_digest": named, "config_digest": config_digest}


def _default_name(archive: Path) -> str:
    stem = archive.name
    for suffix in (".tar", ".oci", ".oci-archive"):
        if stem.endswith(suffix):
            stem = stem[: -len(suffix)]
    name = re.sub(r"[^a-z0-9_.-]+", "-", stem.lower()).strip("-._")[:64]
    return name if NAME.fullmatch(name) else ""


def upload(archive: Path, *, profile: str, name: Optional[str] = None, tag: str = "latest",
           resume: Optional[str] = None, work_dir: Optional[Path] = None, gpu: bool = False,
           echo=typer.echo, sleep=time.sleep) -> dict:
    """``chutes image upload``; returns the ready image's summary. ``gpu``: for containers on GPU
    machines (without it for those on CPU machines); a resumed upload keeps what it began with."""
    from chutes.entrypoint import website_auth as auth

    auth._load(profile)
    pin = runtime_pin(profile)  # no pin, no upload (fail closed)
    store = ImageStore(profile, sleep=sleep)
    archive = Path(archive)
    if resume is not None:
        staging = find_staging(profile, resume)
        with _Lock(staging):
            state = _read_state(staging)
            if _file_sha256(archive) != (state["input"].get("sha256"), state["input"].get("bytes")):
                raise ImageRefusal("image_upload_state", f"{archive} is not the archive of upload {resume}")
            if gpu and state["body"].get("compute_type") != "gpu":
                raise ImageRefusal(
                    "image_upload_state",
                    f"upload {resume} began without --gpu, so its image is for CPU machines: upload it "
                    "again with --gpu and another --tag",
                )
            # The final check uses the runtime this client pins now (the accounts layer is
            # independent of it).
            state["local"]["runtime_bundle_pin"] = pin
            _write_state(staging, state)
            return _finish(store, profile, staging, state, echo=echo, sleep=sleep)
    name = name or _default_name(archive)
    if not name:
        raise ImageRefusal("image_name_invalid", "name the image with --name")
    echo(CONFIG_WARNING)
    import_id = str(uuid.uuid4())
    staging = uploads_dir(profile) / import_id
    staging.mkdir(mode=0o700)
    try:
        with _Lock(staging):
            state = build(
                archive, staging, import_id=import_id, name=name, tag=tag, pin=pin, echo=echo,
                work_dir=work_dir,
            )
            if gpu:
                state["body"]["compute_type"] = "gpu"
            _write_state(staging, state)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    with _Lock(staging):
        return _finish(store, profile, staging, state, echo=echo, sleep=sleep)


TERMINAL = ("image_failed", "final_image_mismatch", "image_store_other_image")
# Registration refusals of the name and tag themselves: an upload under them is never accepted.
NAME_TAG_TAKEN = ("image_identity_used", "image_name_conflict")


def _finish(store: ImageStore, profile: str, staging: Path, state: dict, *, echo, sleep) -> dict:
    try:
        record = register(store, state)
        image_id = record["image_id"]
        if state["image_id"] is None:
            state["image_id"] = image_id
            _write_state(staging, state)
        staged_key = staging / "key.pem"
        if os.path.lexists(staged_key):
            pem = _read_private(staged_key, ocl.MAX_KEY_PEM, "image_key_missing")
            store_key(profile, image_id, pem, echo=echo)
            os.unlink(staged_key)
            _fsync_dir(staging)
        if key_spki(profile, image_id) != state["body"]["recipient_spki_sha256"]:
            raise ImageRefusal(
                "image_key_missing",
                f"this computer holds no key for image {image_id} that the upload was encrypted to",
            )
        path = key_path(profile, image_id)
        echo(f"Registered image {image_id}; its key is in {path}.")
        if record["state"] == "uploading":
            upload_parts(store, staging, state, echo=echo)
        elif record["state"] in ("failed", "deleted"):
            raise ImageRefusal("image_failed", f"the image is {record['state']}")
        view = wait_ready(store, image_id, echo=echo, sleep=sleep)
        digests = check_final(view, state["local"], state["body"])
        record_checked(
            profile,
            image_id,
            config_digest=digests["config_digest"],
            final_manifest_digest=digests["final_manifest_digest"],
            recipient_spki_sha256=state["body"]["recipient_spki_sha256"],
            diff_ids=state["local"]["diff_ids"],
            layers=state["local"]["layers"],
            owner_config_b64=state["local"]["owner_config_b64"],
            runtime_bundle_pin=state["local"]["runtime_bundle_pin"],
            checked="upload",
        )
    except ImageRefusal as exc:
        if exc.code == "final_image_mismatch":
            # Never unlocked: no checked facts are kept for it (chutes image unlock refuses).
            exc.text += f". Do not deploy it; delete it with chutes image delete {state['image_id']}"
            exc.args = (f"Image refused ({exc.code}): {exc.text}",)
        if getattr(exc, "store_code", None) in NAME_TAG_TAKEN and state.get("image_id") is None:
            # Nothing was registered, and this name and tag will never be taken (a resume would be
            # refused the same way): the staged archive and its key go; the text says to upload
            # again with a new --tag.
            shutil.rmtree(staging, ignore_errors=True)
        elif exc.code not in TERMINAL:
            # The encrypted archive (and, before registration, its key) stays for a resume.
            identifier = state.get("image_id") or state["import_id"]
            exc.text = (
                f"{exc.text}. Resume with: chutes image upload <archive>{_flag(profile)} "
                f"--resume {identifier}"
            )
            exc.args = (f"Image refused ({exc.code}): {exc.text}",)
        raise
    shutil.rmtree(staging, ignore_errors=True)
    summary = {
        "image_id": image_id,
        "name": state["body"]["name"],
        "tag": state["body"]["tag"],
        "final_manifest_digest": digests["final_manifest_digest"],
        "config_digest": digests["config_digest"],
        "recipient_spki_sha256": state["body"]["recipient_spki_sha256"],
        "key_path": str(path),
    }
    echo(f"Encrypted image ready: {image_id} ({summary['name']}:{summary['tag']})")
    echo(f"  Manifest digest (what a caller verifies): {summary['final_manifest_digest']}")
    echo(f"  Config digest (the image ID once decrypted): {summary['config_digest']}")
    echo(
        f"  Image key: {path}. Back it up with chutes image key export; a lost key means "
        "uploading the image again."
    )
    return summary


# --- list, delete, keys ----------------------------------------------------------------------------


def list_images(profile: str) -> list:
    return [validate_record(item) for item in items(ImageStore(profile).call("list", {}), "list")]


def delete_image(profile: str, image_id: str, *, echo=typer.echo) -> dict:
    """Delete the image from the store; this computer's key and any interrupted upload of it go
    too (the key opens nothing that is kept)."""
    checked_image_id(image_id)
    record = validate_record(ImageStore(profile).call("delete", {"image_id": image_id}), image_id=image_id)
    if record["state"] != "deleted":
        raise ImageRefusal("image_delete_unconfirmed", f"the website answered the image {record['state']}")
    path = key_path(profile, image_id)
    if os.path.lexists(path):
        os.unlink(path)
        echo(f"Removed this computer's key {path}.")
    facts = facts_path(profile, image_id)
    if os.path.lexists(facts):
        os.unlink(facts)
    try:
        staging = find_staging(profile, image_id)
    except ImageRefusal:
        staging = None
    if staging is not None:
        shutil.rmtree(staging, ignore_errors=True)
    return record


def export_key(profile: str, image_id: str, out: Path) -> Path:
    """Write the key with the uploading computer's checked facts to a new mode-0600 file:
    ``chutes.encrypted-image-key-export.v1`` ``{image_id, private_key_pem, facts}``, the facts
    being the config and final manifest digests, the recipient, the upload's DiffIDs,
    descriptors and config, and the runtime bundle pin. A computer that has not checked the
    final image (an unfinished upload) has nothing to export."""
    _, pem = load_key(profile, image_id)
    facts = checked_facts(profile, image_id)
    if facts is None:
        raise ImageRefusal(
            "image_not_checked",
            f"this computer has not checked the final image of {image_id}: finish its upload "
            "(chutes image upload <archive> --resume <image id>) before exporting its key",
        )
    document = {
        "schema": EXPORT_SCHEMA,
        "image_id": image_id,
        "private_key_pem": pem.decode("ascii"),
        "facts": {name: facts[name] for name in EXPORTED_FACTS},
    }
    _write_new(Path(out), json.dumps(document, sort_keys=True, separators=(",", ":")).encode("ascii"))
    return Path(out)


def _read_export(source: Path, image_id: str) -> tuple:
    """``(key, pem, facts)`` of a ``chutes image key export`` file for ``image_id``; anything else
    (a bare PEM, an export without facts) is refused: export again from the uploading computer."""
    with open(source, "rb") as stream:
        data = stream.read(MAX_EXPORT_BYTES + 1)
    try:
        document = json.loads(data) if len(data) <= MAX_EXPORT_BYTES else None
    except (ValueError, UnicodeDecodeError):
        document = None
    if (
        not isinstance(document, dict)
        or set(document) != EXPORT_KEYS
        or document["schema"] != EXPORT_SCHEMA
        or not isinstance(document["facts"], dict)
        or set(document["facts"]) != set(EXPORTED_FACTS)
        or not valid_facts(document["facts"])
        or not isinstance(document["private_key_pem"], str)
    ):
        raise ImageRefusal(
            "image_key_export_invalid",
            f"{source} is not an image key export with the uploading computer's checked facts: "
            + EXPORT_AGAIN,
        )
    if document["image_id"] != image_id:
        raise ImageRefusal("image_key_export_invalid", f"{source} is the key of image {document['image_id']}")
    key, pem = importable_key(document["private_key_pem"], source)
    if ocl.spki_sha256(key.public_key()) != document["facts"]["recipient_spki_sha256"]:
        raise ImageRefusal("image_key_export_invalid", f"{source}'s key is not its facts' recipient: " + EXPORT_AGAIN)
    return key, pem, document["facts"]


def import_key(profile: str, image_id: str, source: Path, *, echo=typer.echo) -> Path:
    """Keep an exported key with the uploading computer's checked facts, after the store's ready
    record names its public key and its final documents pass step 6's check against those facts.
    This client must pin a runtime bundle for the profile, must not withdraw the facts' pin, and
    the key must be one the guest takes (``importable_key``), all before anything is stored."""
    checked_image_id(image_id)
    runtime_pin(profile)  # fail closed without a pinned runtime bundle
    key, pem, facts = _read_export(source, image_id)
    check_not_withdrawn(profile, image_id, facts["runtime_bundle_pin"])
    record = validate_record(ImageStore(profile).call("get", {"image_id": image_id}), image_id=image_id)
    if record["recipient_spki_sha256"] != ocl.spki_sha256(key.public_key()):
        raise ImageRefusal("image_key_mismatch", f"this is not the key image {image_id} was encrypted to")
    if record["state"] != "ready":
        raise ImageRefusal("image_not_ready", f"image {image_id} is {record['state']}, not ready")
    try:
        digests = check_final(record, facts, {"recipient_spki_sha256": facts["recipient_spki_sha256"]})
    except ImageRefusal as exc:
        raise ImageRefusal(
            "image_facts_mismatch",
            f"the store's final image is not the one the uploading computer checked ({exc.text})",
        ) from None
    if any(digests[name] != facts[name] for name in ("config_digest", "final_manifest_digest")):
        raise ImageRefusal(
            "image_facts_mismatch",
            "the store's final image is not the one the uploading computer checked (its digests differ)",
        )
    path = store_key(profile, image_id, pem, echo=echo)
    record_checked(profile, image_id, **facts, checked="import")
    return path


# --- the commands ----------------------------------------------------------------------------------


def _inert(value) -> str:
    from chutes.entrypoint.website_auth import _inert as inert

    return inert(value)


def run(function, *args, **kwargs):
    """``function(...)`` with every refusal printed inert and the agent contract's exit code
    (``cli_contract``)."""
    import httpx
    import requests

    from chutes import cli_contract

    try:
        return function(*args, **kwargs)
    except (typer.Exit, typer.Abort):
        raise
    except (ValueError, OSError, RuntimeError, requests.RequestException, httpx.HTTPError) as exc:
        cli_contract.fail(exc)


PROFILE_HELP = "The website: vms. Default: the site this client was installed for."


def site_profile(profile: Optional[str]) -> str:
    """The command's website: ``--profile`` when given, else the site this client was installed
    for; without either the command refuses (``website_auth.NO_PROFILE``, exit 2), before
    anything is read or sent."""
    from chutes.entrypoint import website_auth as auth

    return run(auth.required_profile, profile)


@image_app.command("upload")
def upload_command(
    archive: Path = typer.Argument(..., help="An OCI image-layout archive (docker save, Docker 25+)."),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
    name: Optional[str] = typer.Option(None, help="Image name (default: from the file name)."),
    tag: str = typer.Option("latest", help="Image tag."),
    resume: Optional[str] = typer.Option(
        None, "--resume", help="Continue an interrupted upload (its image id or import id)."
    ),
    work_dir: Optional[Path] = typer.Option(
        None,
        "--work-dir",
        help="Where the plaintext layers are staged while they are encrypted (default: the "
        "upload's staging directory under ~/.chutes/profiles).",
    ),
    gpu: bool = typer.Option(False, "--gpu", help="The image is for containers on GPU machines."),
):
    """Encrypt an image's layers to a new key on this computer and upload it."""
    from chutes import cli_contract

    profile = site_profile(profile)
    uploaded = run(upload, archive, profile=profile, name=name, tag=tag, resume=resume, work_dir=work_dir, gpu=gpu)
    cli_contract.result(
        "image",
        uploaded.get("image_id") if isinstance(uploaded, dict) else None,
        image=uploaded if isinstance(uploaded, dict) else None,
    )


@image_app.command("list")
def list_command(profile: Optional[str] = typer.Option(None, help=PROFILE_HELP)):
    """List this account's encrypted images and whether this computer holds each key."""
    from chutes import cli_contract

    profile = site_profile(profile)
    views = []
    for record in run(list_images, profile):
        held = key_spki(profile, record["image_id"]) == record["recipient_spki_sha256"]
        label = f"{record.get('name', '?')}:{record.get('tag', '?')}"
        kind = "gpu" if record.get("compute_type") == "gpu" else "cpu"
        typer.echo(
            _inert(
                f"{record['image_id']}  {label}  {kind}  {record['state']}  {record['archive_bytes']} "
                f"bytes  key: {'this computer' if held else 'not on this computer'}"
            )
        )
        views.append({
            "kind": "image", "id": record["image_id"], "name": record.get("name"),
            "tag": record.get("tag"), "compute_type": kind, "state": record["state"],
            "archive_bytes": record["archive_bytes"], "key_on_this_computer": held,
        })
    cli_contract.items("image_list", views)


@image_app.command("delete")
def delete_command(
    image_id: str,
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
    yes: bool = typer.Option(False, "--yes", help="Delete without asking (needed without a terminal)."),
):
    """Delete an encrypted image (refused while a deployment uses it) and this computer's key."""
    from chutes import cli_contract

    profile = site_profile(profile)
    if not cli_contract.confirm(
        f"Delete image {image_id} and its key on this computer?", yes=yes, what="Deleting an image"
    ):
        cli_contract.fail(cli_contract.CliError("declined", "Nothing was deleted."))
    run(delete_image, profile, image_id)
    typer.echo(f"Deleted image {image_id}.")
    cli_contract.result("image", image_id, deleted=True)


@key_app.command("export")
def export_command(
    image_id: str,
    out: Path = typer.Option(..., "--out", help="A new file (mode 0600), e.g. on removable media."),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
):
    """Copy an image key, with this computer's check of its final image, to a new file: whoever
    holds it can decrypt the image."""
    from chutes import cli_contract

    profile = site_profile(profile)
    run(export_key, profile, image_id, out)
    cli_contract.result("image_key", image_id, file=str(out))
    typer.echo(
        f"Wrote the key of image {image_id} and the final image this computer checked to {out}. "
        "Whoever holds it can decrypt the image; import it with chutes image key import."
    )


@key_app.command("import")
def import_command(
    image_id: str,
    file: Path = typer.Argument(..., help="The file chutes image key export wrote on the uploading computer."),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
):
    """Keep an exported image key and the uploading computer's checked final image (both
    checked against the image's record)."""
    from chutes import cli_contract

    profile = site_profile(profile)
    path = run(import_key, profile, image_id, file)
    typer.echo(f"Imported the key of image {image_id}: {path}")
    cli_contract.result("image_key", image_id, path=str(path))


@image_app.command("unlock")
def unlock_command(
    deployment: Optional[str] = typer.Argument(
        None, help="The job id (or name) of a deployment that waits for its image key."
    ),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
    watch: bool = typer.Option(
        False,
        "--watch",
        help="Poll every 30 s and unlock every deployment that waits for a key this computer "
        "holds (keeps running through refusals; Ctrl-C stops).",
    ),
    trust_file: Optional[Path] = typer.Option(
        None, help="The job's trust file (default: the one saved on this computer)."
    ),
    timeout: float = typer.Option(30.0, help="Per-request timeout (seconds)."),
    details: bool = typer.Option(False, "--details", help="Show the verification checks."),
):
    """Verify a deployment's machine, then send it the image or volume key it waits for (the
    alias of chutes container unlock)."""
    from chutes.entrypoint import container_unlock

    profile = site_profile(profile)
    run(container_unlock.unlock, profile, deployment, watch=watch, trust_file=trust_file,
        timeout=timeout, details=details)
