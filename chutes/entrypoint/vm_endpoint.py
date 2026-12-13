"""``chutes endpoint vm``: endpoints that run your own Intel TDX VM image.

``image upload`` reads the GCE image archive (``chutes.endpoint.vm_archive``), signs the proof that
you hold the measurement key (Ed25519 over ``chutes-tdx-measurement-key-proof-v1`` 0x00 your user
id 0x00 the archive's sha256), registers the image and uploads the archive with the signed
multipart protocol (64 MiB parts; ETags checkpointed, URLs never; ``--resume IMPORT_ID``).
``measurements add`` checks a document with the image's key and sha256 before sending it. The
website relays every command for the paired session (``chutes auth login``).
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import shutil
import time
import uuid
from pathlib import Path
from typing import List, Optional

import requests
import typer

vm_app = typer.Typer(
    no_args_is_help=True,
    help="Endpoints that run your own Intel TDX VM image: images, measurements, deploy, status.",
)
image_app = typer.Typer(
    no_args_is_help=True, help="Upload, list and delete your VM endpoint images."
)
measurements_app = typer.Typer(
    no_args_is_help=True, help="Register and list an image's signed measurement documents."
)
vm_app.add_typer(image_app, name="image")
vm_app.add_typer(measurements_app, name="measurements")

PART_BYTES = 64 * 1024 * 1024
# The site's per-image disk cap (the same as chutes.endpoint.vm_archive.DEFAULT_MAX_DISK_GB).
DEFAULT_MAX_DISK_GB = 32
STATE_SCHEMA = "chutes.vm-endpoint-image-upload.v1"
MAX_KEY_FILE = 64 * 1024
MAX_STATE_BYTES = 1024 * 1024
RATE_LIMIT_WAIT_SECONDS = 600
IMAGE_FORMAT = "gce-tdx-archive/v1"
IMAGE_STATES = (
    "registered",
    "uploading",
    "completing",
    "uploaded",
    "verifying",
    "importing",
    "ready",
    "failed",
    "deleting",
    "deleted",
    "aborted",
)
IMAGE_KEYS = frozenset(
    {
        "image_id",
        "name",
        "version_label",
        "state",
        "format",
        "archive_bytes",
        "archive_sha256",
        "disk_size_gb",
        "measurement_key",
        "measurement_key_sha256",
        "part_size",
        "parts",
        "gce_image",
        "failure_code",
        "created_at",
        "upload_expires_at",
        "uploaded_at",
        "ready_at",
        "deleted_at",
    }
)
REGISTERED = (
    "name",
    "version_label",
    "archive_sha256",
    "archive_bytes",
    "disk_size_gb",
    "measurement_key",
)
SESSION_KEYS = frozenset({"image_id", "session_id", "state", "part_size", "files"})
PARTS_KEYS = frozenset({"image_id", "session_id", "file", "part_size", "parts"})
VERSION_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,63}")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_CODE = re.compile(r"[a-z0-9_:]{1,81}")
COARSE_LABEL = "Updated every 5 minutes, times rounded to the hour"
# A lease URL (``--lease-url``): this client's light check; the website and the validator decide.
LEASE_URL_MAX = 2048
LEASE_URL_TEXT = (
    "--lease-url is an https:// URL of at most 2048 printable characters with a host, port 443 "
    "or none, no user name or password and no fragment"
)
PROFILE_HELP = "The website: vms. Default: the site this client was installed for."
# The site validator's refusals with their own sentence; any other code is named.
PROBLEMS = {
    "vm_image_disk_too_large": "the image's disk is larger than the site takes (32 GiB)",
    "vm_measurement_key_invalid": "the measurement key is not an Ed25519 public key",
    "vm_measurement_key_proof_invalid": (
        "the key proof does not verify: it must sign your user id and this archive's sha256 with "
        "the measurement key"
    ),
    "vm_image_limit_reached": "your account holds as many VM endpoint images as it may",
    "vm_image_storage_limit_reached": "your VM endpoint images would exceed your storage",
    "vm_image_disk_limit_reached": "your VM endpoint images' disks would exceed your limit",
    "vm_image_capacity": "the site holds as many VM endpoint images as it takes now",
    "vm_image_in_use": "an endpoint uses this image: delete the endpoint first",
    "vm_image_inactive": "this image is failed, deleting or deleted",
    "vm_measurement_limit": "this image already has 16 measurement documents",
    "vm_endpoint_needs_approval": "this review waits for Chutes to approve its key-service port",
    "cvm_endpoint_not_stopped": "scale the endpoint to 0 replicas and wait for its VMs to be deleted first",
    "cvm_instance_limit": "your account holds as many TDX VMs as it may",
    "cvm_capacity": "the site runs as many TDX VMs as it takes now",
    "beta_tdx_vm_limit": "your account holds as many TDX VMs as it may",
}


class VmEndpointRefusal(ValueError):
    """A refusal with its code: ``VM endpoint refused (<code>): <text>``, exit 2."""

    def __init__(self, code: str, text: str):
        self.code, self.text = code, text
        super().__init__(f"VM endpoint refused ({code}): {text}")


def _archive():
    from chutes.endpoint import vm_archive

    return vm_archive


def _verify():
    from chutes.endpoint import vm_verify

    return vm_verify


def _inert(value) -> str:
    from chutes.entrypoint.website_auth import _inert as inert

    return inert(value)


def _fail(exc, code=None):
    """Stop with ``exc`` under the agent contract (its exit code and error object)."""
    from chutes import cli_contract

    cli_contract.fail(exc)


def _result(kind, id=None, **fields):
    from chutes import cli_contract

    cli_contract.result(kind, id, **fields)


def _profile(profile):
    from chutes.entrypoint import website_auth

    return website_auth.required_profile(profile)


# --- the website ------------------------------------------------------------------------------------


class Store:
    """The website's VM endpoint image operations for the paired session. A rate limit is waited out
    (its Retry-After, at most 600 s in all); an unavailable website (HTTP 502-504), or no answer to
    an idempotent call, is asked again at most three more times."""

    def __init__(self, profile: str, *, sleep=time.sleep):
        self.profile, self.sleep = profile, sleep

    def call(self, operation: str, body: dict, *, idempotent: bool = True):
        from chutes.entrypoint import website_auth as auth

        attempt, waited = 0, 0
        while True:
            try:
                return auth.vm_endpoint_image_request(self.profile, operation, body)
            except auth.BrokerRefusal as exc:
                if exc.status == 429 and (exc.code is None or exc.code.endswith("rate_limited")):
                    wait = max(1, min(exc.retry_after or 2 ** min(attempt + 2, 8), 300))
                    if waited + wait <= RATE_LIMIT_WAIT_SECONDS:
                        waited += wait
                        self.sleep(wait)
                        continue
                if exc.status in (502, 503, 504) and attempt < 3:
                    self.sleep(2**attempt)
                    attempt += 1
                    continue
                raise _store_refusal(operation, exc.status, exc.code) from None
            except requests.RequestException:
                if idempotent and attempt < 3:
                    self.sleep(2**attempt)
                    attempt += 1
                    continue
                raise VmEndpointRefusal(
                    "vm_endpoint_store_unreachable",
                    f"the website did not answer vm-endpoint-images/{operation}",
                ) from None


def _store_refusal(operation, status, code) -> VmEndpointRefusal:
    detail = PROBLEMS.get(code) or (
        "the CLI session ended: sign in again with chutes auth login" if status == 401 else None
    )
    return VmEndpointRefusal(
        "vm_endpoint_store_refused",
        f"the website refused vm-endpoint-images/{operation} (HTTP {status}"
        + (f", {code}" if code else "")
        + ")"
        + (f": {detail}" if detail else ""),
    )


def _invalid(what: str) -> VmEndpointRefusal:
    return VmEndpointRefusal(
        "vm_endpoint_answer_invalid", f"the website's {what} answer is not valid"
    )


def validate_image(value, *, image_id=None, extra=frozenset(), measurements=False) -> dict:
    """An image view as the website relays it: closed (``extra`` adds a key,
    ``import_id`` at registration; ``measurements`` a single read's documents), typed; the
    measurement key fingerprint its key's sha256."""
    keys = IMAGE_KEYS | set(extra) | ({"measurements"} if measurements else set())
    if not isinstance(value, dict) or set(value) != keys:
        raise _invalid("image")
    if not isinstance(value["image_id"], str) or not _UUID.fullmatch(value["image_id"]):
        raise _invalid("image")
    if image_id is not None and value["image_id"] != image_id:
        raise VmEndpointRefusal(
            "vm_endpoint_other_image", "the website's answer names another image"
        )
    key = _verify().b64(value["measurement_key"], 32)
    if (
        not isinstance(value["name"], str)
        or not 1 <= len(value["name"]) <= 128
        or not value["name"].isprintable()
        or not isinstance(value["version_label"], str)
        or not VERSION_LABEL.fullmatch(value["version_label"])
        or value["state"] not in IMAGE_STATES
        or value["format"] != IMAGE_FORMAT
        or type(value["archive_bytes"]) is not int
        or value["archive_bytes"] < 1
        or not isinstance(value["archive_sha256"], str)
        or not _HEX64.fullmatch(value["archive_sha256"])
        or type(value["disk_size_gb"]) is not int
        or not 1 <= value["disk_size_gb"] <= 1024
        or key is None
        or value["measurement_key_sha256"] != hashlib.sha256(key).hexdigest()
        or (
            value["failure_code"] is not None
            and (
                not isinstance(value["failure_code"], str)
                or not _CODE.fullmatch(value["failure_code"])
            )
        )
    ):
        raise _invalid("image")
    if measurements:
        items = value["measurements"]
        if (
            not isinstance(items, list)
            or len(items) > _verify().MAX_DOCUMENTS
            or any(
                not isinstance(item, dict)
                or set(item) != {"document_id", "document_sha256", "created_at"}
                or not isinstance(item["document_sha256"], str)
                or not _HEX64.fullmatch(item["document_sha256"])
                for item in items
            )
        ):
            raise _invalid("image")
    return value


def check_registered(view: dict, body: dict) -> None:
    for name in REGISTERED:
        if view[name] != body[name]:
            raise VmEndpointRefusal(
                "vm_endpoint_other_image", f"the website registered another {name}"
            )


def validate_session(value, image_id: str, session_id: str, size: int) -> dict:
    """An upload session (owner images' protocol with the one file ``archive``)."""
    if not isinstance(value, dict) or set(value) != SESSION_KEYS:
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


def validate_part(value, image_id: str, session_id: str, number: int) -> str:
    """The one signed ``https://`` part URL for part ``number``."""
    from chutes.entrypoint.owner_vm_image import _https

    if not isinstance(value, dict) or set(value) != PARTS_KEYS:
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
        or parts[0]["part_number"] != number
        or not _https(parts[0]["url"])
    ):
        raise _invalid("parts")
    return parts[0]["url"]


def _items(answer, what) -> list:
    if (
        not isinstance(answer, dict)
        or set(answer) != {"items"}
        or not isinstance(answer["items"], list)
    ):
        raise _invalid(what)
    return answer["items"]


# --- the measurement key ----------------------------------------------------------------------------


def load_measurement_key(path: Path):
    """``(private key, public key base64)`` of an Ed25519 PKCS#8 PEM file of yours (mode 0600)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from chutes.entrypoint.container_image import ImageRefusal, _read_private

    try:
        data = _read_private(Path(path), MAX_KEY_FILE, "vm_measurement_key_file")
    except ImageRefusal as exc:
        raise VmEndpointRefusal(exc.code, exc.text) from None
    try:
        key = serialization.load_pem_private_key(data, password=None)
    except (TypeError, ValueError):
        raise VmEndpointRefusal(
            "vm_measurement_key_file", f"{path} is not an unencrypted PEM private key"
        ) from None
    if not isinstance(key, Ed25519PrivateKey):
        raise VmEndpointRefusal("vm_measurement_key_file", f"{path} is not an Ed25519 key")
    public = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return key, base64.b64encode(public).decode("ascii")


def account_user_id(profile: str, given: Optional[str] = None) -> str:
    """The account the key proof names: ``--user-id``, else the paired session's user id."""
    from chutes.entrypoint import owner_trust, website_auth

    value = given if given is not None else website_auth._load(profile).get("owner_id")
    canonical = owner_trust.canonical_uuid(value) if isinstance(value, str) else None
    if canonical is None:
        raise VmEndpointRefusal(
            "vm_endpoint_user_unknown",
            "this computer's pairing names no user id: give --user-id (your Chutes user id)",
        )
    return canonical


# --- the upload --------------------------------------------------------------------------------------


def uploads_dir(profile: str) -> Path:
    from chutes.entrypoint.container_image import _private_dir, profile_dir

    return _private_dir(profile_dir(profile) / "vm-endpoint-uploads")


def _state_path(profile: str, import_id: str, *, create: bool = True) -> Path:
    from chutes.entrypoint.container_image import _private_dir

    if not _UUID.fullmatch(import_id or ""):
        raise VmEndpointRefusal("vm_endpoint_upload_state", "an import id is a lowercase UUID")
    directory = uploads_dir(profile) / import_id
    if not create and not directory.is_dir():
        raise VmEndpointRefusal(
            "vm_endpoint_upload_state", f"this computer holds no interrupted upload {import_id}"
        )
    return _private_dir(directory) / "state.json"


def _read_state(path: Path) -> dict:
    from chutes.entrypoint import vm_upload

    try:
        state = vm_upload.read_checkpoint(path)
    except (OSError, ValueError):
        raise VmEndpointRefusal(
            "vm_endpoint_upload_state",
            f"this computer holds no interrupted upload at {path.parent}",
        ) from None
    if (
        not isinstance(state, dict)
        or state.get("schema") != STATE_SCHEMA
        or not isinstance(state.get("body"), dict)
        or not isinstance(state.get("parts"), list)
        or not isinstance(state.get("request_id"), str)
    ):
        raise VmEndpointRefusal("vm_endpoint_upload_state", f"{path} is not an upload state")
    return state


def _file_facts(path: Path) -> tuple[str, int]:
    digest, size = hashlib.sha256(), 0
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _put(path: Path, url: str, offset: int, size: int) -> str:
    import asyncio

    from chutes.entrypoint import vm_upload

    async def run():
        async with vm_upload.store_session() as http:
            return await vm_upload.upload_part(http, url, path, offset, size)

    return asyncio.run(run())


def registration(
    archive: Path,
    *,
    profile: str,
    name: str,
    version_label: str,
    key_file=None,
    measurement_key=None,
    key_proof_b64=None,
    user_id=None,
    max_disk_gb: Optional[int] = DEFAULT_MAX_DISK_GB,
) -> dict:
    """The registration body for ``archive``: its facts (``_archive().inspect``), the name and
    version label, the measurement key and the proof of possession (signed here with
    ``key_file``, or given with ``measurement_key`` and ``key_proof_b64`` and checked here)."""
    if not isinstance(name, str) or not 1 <= len(name) <= 128 or not name.isprintable():
        raise VmEndpointRefusal("vm_endpoint_bad_name", "--name is 1 to 128 printable characters")
    if not isinstance(version_label, str) or not VERSION_LABEL.fullmatch(version_label):
        raise VmEndpointRefusal(
            "vm_endpoint_bad_version_label",
            "--version-label is 1 to 64 letters, digits, '.', '_', '+' or '-', starting with a "
            "letter or digit",
        )
    if (key_file is None) == (measurement_key is None):
        raise VmEndpointRefusal(
            "vm_measurement_key_required",
            "give --measurement-key-file, or --measurement-key with --key-proof",
        )
    try:
        facts = _archive().inspect(archive, max_disk_gb)
    except _archive().ArchiveRefused as exc:
        raise VmEndpointRefusal(exc.code, exc.text) from None
    user = account_user_id(profile, user_id)
    if key_file is not None:
        if key_proof_b64 is not None:
            raise VmEndpointRefusal(
                "vm_measurement_key_required",
                "--key-proof goes with --measurement-key, not a key file",
            )
        private, public_b64 = load_measurement_key(Path(key_file))
        proof = _verify().key_proof(private, user, facts["archive_sha256"])
    else:
        public_b64, proof = measurement_key, key_proof_b64
        if _verify().b64(public_b64, 32) is None or proof is None:
            raise VmEndpointRefusal(
                "vm_measurement_key_required",
                "--measurement-key is base64 of the 32-byte Ed25519 public key, with --key-proof",
            )
    public = base64.b64decode(public_b64)
    if not _verify().verify_key_proof(public, proof, user, facts["archive_sha256"]):
        raise VmEndpointRefusal(
            "vm_measurement_key_proof_invalid",
            f"the key proof does not verify for user {user} and archive {facts['archive_sha256']}",
        )
    return {
        "name": name,
        "version_label": version_label,
        "archive_sha256": facts["archive_sha256"],
        "archive_bytes": facts["archive_bytes"],
        "disk_size_gb": facts["disk_size_gb"],
        "measurement_key": public_b64,
        "measurement_key_proof": proof,
    }


def upload(
    archive: Path,
    *,
    profile: str,
    body: Optional[dict] = None,
    resume: Optional[str] = None,
    store: Optional[Store] = None,
    echo=typer.echo,
) -> dict:
    """Register (idempotent by the import id) and upload the archive as it is; returns the
    image view after completion. ``resume`` continues an interrupted upload of this archive."""
    from chutes.entrypoint import vm_upload

    store = store or Store(profile)
    archive = Path(archive).resolve()
    if resume is not None:
        path = _state_path(profile, resume, create=False)
        state = _read_state(path)
        if state.get("archive") != str(archive):
            raise VmEndpointRefusal(
                "vm_endpoint_upload_state",
                f"upload {resume} is of {state.get('archive')}, not {archive}",
            )
        if _file_facts(archive) != (
            state["body"]["archive_sha256"],
            state["body"]["archive_bytes"],
        ):
            raise VmEndpointRefusal(
                "vm_endpoint_archive_changed", "the archive changed since its upload began"
            )
    else:
        if body is None:
            raise ValueError("a new upload needs its registration body")
        import_id = str(uuid.uuid4())
        path = _state_path(profile, import_id)
        state = {
            "schema": STATE_SCHEMA,
            "import_id": import_id,
            "archive": str(archive),
            "body": body,
            "image_id": None,
            "request_id": str(uuid.uuid4()),
            "parts": [],
        }
        vm_upload.checkpoint(path, state)
    body, size = state["body"], state["body"]["archive_bytes"]
    view = validate_image(
        store.call("register", {"import_id": state["import_id"], **body}), extra={"import_id"}
    )
    if view["import_id"] != state["import_id"] or (
        state["image_id"] is not None and view["image_id"] != state["image_id"]
    ):
        raise VmEndpointRefusal(
            "vm_endpoint_other_image", "the website names another image for this upload"
        )
    check_registered(view, body)
    if state["image_id"] is None:
        state["image_id"] = view["image_id"]
        vm_upload.checkpoint(path, state)
    image_id, session_id = state["image_id"], state["request_id"]
    echo(
        f"Registered image {image_id} (import {state['import_id']}; resume with --resume {state['import_id']})"
    )
    if view["state"] in ("registered", "uploading", "completing"):
        session = validate_session(
            store.call(
                "upload-session",
                {
                    "image_id": image_id,
                    "request_id": session_id,
                    "sizes": {"archive": size},
                    "part_size": PART_BYTES,
                },
            ),
            image_id,
            session_id,
            size,
        )
        if session["state"] == "uploading":
            count, done = -(-size // PART_BYTES), state["parts"]
            if len(done) > count or any(
                not isinstance(part, dict) or part.get("part_number") != number
                for number, part in enumerate(done, 1)
            ):
                raise VmEndpointRefusal(
                    "vm_endpoint_upload_state", "the upload state's parts are not valid"
                )
            for number in range(len(done) + 1, count + 1):
                url = validate_part(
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
                    etag = _put(archive, url, offset, min(PART_BYTES, size - offset))
                except (vm_upload.PartTransferInterrupted, RuntimeError, ValueError) as exc:
                    raise VmEndpointRefusal(
                        "vm_endpoint_upload_interrupted",
                        f"part {number} could not be sent ({exc}); resume with --resume {state['import_id']}",
                    ) from None
                done.append({"part_number": number, "etag": etag})
                vm_upload.checkpoint(path, state)
                echo(f"Uploaded part {number}/{count}")
        if session["state"] != "completed":
            if _file_facts(archive) != (body["archive_sha256"], size):
                raise VmEndpointRefusal(
                    "vm_endpoint_archive_changed", "the archive changed while it was uploaded"
                )
            answer = store.call(
                "complete",
                {
                    "image_id": image_id,
                    "session_id": session_id,
                    "parts": {"archive": state["parts"]},
                },
            )
            if isinstance(answer, dict) and "files" in answer:
                if validate_session(answer, image_id, session_id, size)["state"] != "completed":
                    raise VmEndpointRefusal(
                        "vm_endpoint_upload_state", "the upload did not complete"
                    )
            else:
                validate_image(answer, image_id=image_id)
    view = validate_image(
        store.call("get", {"image_id": image_id}), image_id=image_id, measurements=True
    )
    check_registered(view, body)
    shutil.rmtree(path.parent, ignore_errors=True)
    return view


def add_measurements(
    profile: str, image_id: str, document: Path, signature: Path, store: Optional[Store] = None
) -> dict:
    """Register a signed measurement document, checked here first (size, signature, shape and
    the image's sha256) with the image's measurement key and sha256 as the website names them."""
    store = store or Store(profile)
    if not _UUID.fullmatch(image_id or ""):
        raise VmEndpointRefusal("vm_endpoint_bad_image", "an image id is a lowercase UUID")
    with Path(document).open("rb") as stream:
        raw = stream.read(_verify().MAX_DOCUMENT_BYTES + 1)
    with Path(signature).open("rb") as stream:
        text = stream.read(1024).decode("ascii", "replace").strip()
    image = validate_image(
        store.call("get", {"image_id": image_id}), image_id=image_id, measurements=True
    )
    try:
        _verify().parse_document(
            raw, text, base64.b64decode(image["measurement_key"]), image["archive_sha256"]
        )
    except _verify().DocumentRefused as exc:
        raise VmEndpointRefusal(
            f"vm_measurement_{exc.code}",
            f"the document does not verify for image {image_id} under its measurement key "
            f"{image['measurement_key_sha256']} ({exc})",
        ) from None
    answer = store.call(
        "measurements-add",
        {
            "image_id": image_id,
            "document_b64": base64.b64encode(raw).decode("ascii"),
            "signature_b64": text,
        },
        idempotent=True,
    )
    if (
        not isinstance(answer, dict)
        or set(answer) != {"document_id", "document_sha256", "created_at"}
        or answer["document_sha256"] != hashlib.sha256(raw).hexdigest()
    ):
        raise _invalid("measurement")
    return answer


# --- endpoints --------------------------------------------------------------------------------------


def _endpoint_request(profile: str, operation: str, body: dict) -> dict:
    from chutes.entrypoint.endpoint import cli_request

    return cli_request(profile, operation, body)


def parse_route(text: str) -> dict:
    """``/v1/generate`` or ``/v1/stream:stream``."""
    from chutes.endpoint import trust as endpoint_trust

    path, _, flag = text.partition(":")
    if flag not in ("", "stream") or not endpoint_trust.valid_route_path(path):
        raise ValueError(f"--route {text!r} is a path such as /v1/generate, optionally :stream")
    return {"path": path, "stream": flag == "stream"}


def check_lease_url(value: str) -> str:
    """``--lease-url`` before the website: an ``https://`` URL of at most 2048 printable ASCII
    characters, with a host, port 443 or none, no user info and no fragment. A light check only:
    the website and the validator decide (the host's addresses, the characters they take)."""
    from urllib.parse import urlsplit

    ok = (
        isinstance(value, str)
        and 0 < len(value) <= LEASE_URL_MAX
        and value.startswith("https://")
        and all("\x21" <= char <= "\x7e" for char in value)
        and "#" not in value
    )
    if ok:
        try:
            parts = urlsplit(value)
            ok = bool(parts.hostname) and "@" not in parts.netloc and parts.port in (None, 443)
        except ValueError:
            ok = False
    if not ok:
        raise ValueError(LEASE_URL_TEXT)
    return value


def review_body(
    *,
    name,
    image_id,
    machine_type,
    region,
    replicas,
    health_path,
    mode,
    routes,
    callers,
    key_target,
    key_deadline_s=None,
    key_max_bytes=None,
    key_max_bytes_to_vm=None,
    key_max_bytes_from_vm=None,
    lease_url=None,
) -> dict:
    """The deploy review body (the website's shape); the website and the validator check it.
    The key window's limits are per direction (``max_bytes_to_vm``, ``max_bytes_from_vm``), each
    unset one the site's default; ``key_max_bytes`` sets both to one value. ``lease_url`` (checked
    by :func:`check_lease_url`) is the body's top-level ``lease_url``, only when given."""
    from chutes.entrypoint import owner_trust

    if mode not in ("owner", "isolated"):
        raise ValueError("--mode is owner or isolated")
    if lease_url is not None:
        check_lease_url(lease_url)
    if key_max_bytes is not None:
        if key_max_bytes_to_vm is not None or key_max_bytes_from_vm is not None:
            raise ValueError(
                "--key-max-bytes sets both directions: use it alone, or "
                "--key-max-bytes-to-vm and --key-max-bytes-from-vm"
            )
        key_max_bytes_to_vm = key_max_bytes_from_vm = key_max_bytes
    window = {"target": key_target}
    if key_deadline_s is not None:
        window["deadline_s"] = key_deadline_s
    if key_max_bytes_to_vm is not None:
        window["max_bytes_to_vm"] = key_max_bytes_to_vm
    if key_max_bytes_from_vm is not None:
        window["max_bytes_from_vm"] = key_max_bytes_from_vm
    canonical = []
    for item in callers:
        value = owner_trust.canonical_uuid(item)
        if value is None:
            raise ValueError(f"--caller {item!r} is not a user id (a UUID)")
        canonical.append(value)
    body = {
        "name": name,
        "image_id": image_id,
        "machine_type": machine_type,
        "region": region,
        "replicas": replicas,
        "health_path": health_path,
        "endpoint": {
            "mode": mode,
            "routes": [parse_route(item) for item in routes],
            "callers": canonical,
        },
        "key_window": window,
    }
    if lease_url is not None:
        body["lease_url"] = lease_url
    return body


def deploy(profile: str, *, body: Optional[dict] = None, review_id: Optional[str] = None) -> dict:
    if (body is None) == (review_id is None):
        raise ValueError("deploy takes a review body or --review-id")
    answer = _endpoint_request(
        profile, "vm-deploy", {"review": body} if body is not None else {"review_id": review_id}
    )
    if not isinstance(answer, dict) or not isinstance(answer.get("review"), dict):
        raise _invalid("deploy")
    return answer


def _time(value) -> str:
    if value is None:
        return "-"
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(value))
    return str(value)


def _size(value) -> str:
    """A byte count: a whole number of its unit (``256 MiB``), else its exact bytes beside
    (``150.0 MiB (157286491 bytes)``)."""
    if type(value) is not int:
        return "-" if value is None else str(value)
    for unit, step in (("GiB", 1 << 30), ("MiB", 1 << 20), ("KiB", 1 << 10)):
        if value >= step:
            if value % step == 0:
                return f"{value // step} {unit}"
            return f"{value / step:.1f} {unit} ({value} bytes)"
    return f"{value} bytes"


def key_window_line(window) -> Optional[str]:
    """A review's key window: its target, time and its limit to and from the VM."""
    if not isinstance(window, dict):
        return None
    deadline = window.get("deadline_s")
    if type(deadline) is not int:
        opens = "-"
    elif deadline % 60 == 0:
        opens = f"{deadline // 60} min"
    else:
        opens = f"{deadline} s"
    return (
        f"Key window: {window.get('target')}, open up to {opens}; at most "
        f"{_size(window.get('max_bytes_to_vm'))} to your VM, "
        f"{_size(window.get('max_bytes_from_vm'))} from it."
    )


def budget_lines(budget: dict) -> list:
    """The key window budget over 24 hours, each direction on its own."""
    lines = [
        f"Key windows in 24 h: {budget.get('windows_24h')}/{budget.get('windows_limit')}",
        "Key traffic in 24 h: to the VM "
        f"{_size(budget.get('window_bytes_to_vm_24h'))} of "
        f"{_size(budget.get('window_bytes_to_vm_limit'))}; from the VM "
        f"{_size(budget.get('window_bytes_from_vm_24h'))} of "
        f"{_size(budget.get('window_bytes_from_vm_limit'))}",
    ]
    reserved_to, reserved_from = (
        budget.get("reserved_bytes_to_vm"),
        budget.get("reserved_bytes_from_vm"),
    )
    if reserved_to or reserved_from:
        lines.append(
            f"Reserved by open windows: to the VM {_size(reserved_to)}, "
            f"from the VM {_size(reserved_from)}"
        )
    deferred = budget.get("deferred")
    if isinstance(deferred, dict):
        lines.append(
            f"New VMs wait for the key window allowance until {_time(deferred.get('until'))}"
        )
    return lines


def _lease_url(*holders) -> Optional[str]:
    for holder in holders:
        value = holder.get("lease_url") if isinstance(holder, dict) else None
        if isinstance(value, str) and value:
            return value
    return None


def deploy_lease_line(answer: dict, given: Optional[str] = None) -> Optional[str]:
    """The deploy's lease: its URL (the review's, else the endpoint's, else the one given) and,
    when the review names them (its ``lease`` block: ``interval_s``, ``fetch_address``, ``path``),
    how often and from where the site fetches it and where it delivers it. None without a URL."""
    review = answer.get("review") if isinstance(answer.get("review"), dict) else {}
    endpoint = answer.get("endpoint") if isinstance(answer.get("endpoint"), dict) else {}
    review_vm = review.get("vm") if isinstance(review.get("vm"), dict) else {}
    endpoint_vm = endpoint.get("vm") if isinstance(endpoint.get("vm"), dict) else {}
    url = _lease_url(review, review_vm, endpoint_vm) or given
    if url is None:
        return None
    block = next(
        (item for item in (review.get("lease"), review_vm.get("lease")) if isinstance(item, dict)),
        {},
    )
    interval, address, path = block.get("interval_s"), block.get("fetch_address"), block.get("path")
    line = f"Lease: {url}"
    if type(interval) is int:
        line += f", fetched every {interval} s"
        if isinstance(address, str) and address:
            line += f" from {address}"
    if isinstance(path, str) and path:
        line += f"; delivered to {path} on each ready VM"
    return line + "."


def lease_status_line(lease: dict) -> str:
    """The endpoint's lease in its status: the URL, the last fetch (when, and ``ok`` with its
    size or the failure's code) and, in the exact view, the deliveries to its VMs (the coarse
    view names none: a VM chooses its own answers)."""
    fetch = lease.get("last_fetch")
    if isinstance(fetch, dict):
        if fetch.get("ok") is True:
            result = "ok"
            if type(fetch.get("bytes")) is int:
                result += f" ({fetch['bytes']} bytes)"
        else:
            result = str(fetch.get("code") or "failed")
        fetched = f"last fetch {_time(fetch.get('at'))} {result}"
    else:
        fetched = "not fetched yet"
    line = f"Lease: {lease.get('url') or '-'} · {fetched}"
    delivered, failed = lease.get("delivered"), lease.get("failed")
    if type(delivered) is int and type(failed) is int:
        line += f" · delivered {delivered}, failed {failed}"
    return line


def instance_lease_line(lease: dict) -> str:
    """An instance's lease deliveries (the exact view only)."""
    line = (
        f"    lease: delivered {_count(lease.get('delivered'))}, "
        f"failed {_count(lease.get('failed'))}"
    )
    if lease.get("last_at") is not None:
        line += f", last {lease.get('last_code') or '-'} at {_time(lease['last_at'])}"
    return line


def _count(value) -> str:
    return str(value) if type(value) is int else "-"


def window_line(window: dict) -> str:
    """An instance's key window: when it opened and closed and its bytes each way."""
    closed = _time(window.get("closed_at"))
    if window.get("close_reason"):
        closed += f" ({window['close_reason']})"
    return (
        f"    key window opened {_time(window.get('opened_at'))}, closed {closed}; "
        f"to the VM {_size(window.get('bytes_in'))}, from the VM {_size(window.get('bytes_out'))}, "
        f"connections {window.get('connections')}"
    )


def status_lines(answer: dict) -> list:
    """The status as text: the exact view, or the coarse snapshot with its label."""
    if not isinstance(answer, dict) or type(answer.get("coarse")) is not bool:
        raise _invalid("status")
    lines = []
    if answer["coarse"]:
        lines.append(f"{COARSE_LABEL} (snapshot {_time(answer.get('snapshot_at'))}).")
        lines.append(
            f"Replicas {answer.get('replicas')} · VMs held {answer.get('held_instances')} · "
            f"instances {answer.get('instance_count')}"
        )
    else:
        lines.append(
            f"Replicas {answer.get('replicas')} · VMs held {answer.get('held_instances')} · "
            f"consecutive failures {answer.get('consecutive_failures')} · backoff level "
            f"{answer.get('backoff_level')} · next create after {_time(answer.get('next_create_after'))}"
        )
    hold = answer.get("hold")
    if isinstance(hold, dict):
        lines.append(
            f"Held: {hold.get('code')} since {_time(hold.get('since'))} (sign a new measurement document)"
        )
    budget = answer.get("budget")
    if isinstance(budget, dict):
        lines.extend(budget_lines(budget))
    lease = answer.get("lease")
    if isinstance(lease, dict):
        lines.append(lease_status_line(lease))
    metered = answer.get("metered")
    if isinstance(metered, dict):
        lines.append(
            f"Metered {metered.get('month')}: {metered.get('instance_hours')} VM hours"
        )
    for item in answer.get("instances") or []:
        if not isinstance(item, dict):
            continue
        line = f"  {item.get('state')} {item.get('zone')}"
        if item.get("gce_id"):
            line += f" instance {item['gce_id']}"
        if item.get("failure_code"):
            line += f" failure {item['failure_code']}"
        line += f" created {_time(item.get('created_at'))}"
        if item.get("ready_at"):
            line += f" ready {_time(item['ready_at'])}"
        lines.append(line)
        observed = item.get("observed")
        if isinstance(observed, dict):
            lines.append(
                "    observed " + ", ".join(f"{k} {observed.get(k)}" for k in sorted(observed))
            )
        window = item.get("window")
        if isinstance(window, dict):
            lines.append(window_line(window))
        lease = item.get("lease")
        if isinstance(lease, dict):
            lines.append(instance_lease_line(lease))
    return lines


# --- commands ---------------------------------------------------------------------------------------


@image_app.command("upload")
def image_upload(
    archive: Path = typer.Argument(
        ..., help="The GCE image archive: disk.tar.gz with one disk.raw."
    ),
    name: Optional[str] = typer.Option(None, help="A name for the image (1 to 128 characters)."),
    version_label: Optional[str] = typer.Option(None, help="Its version label, such as 1.0.0."),
    measurement_key_file: Optional[Path] = typer.Option(
        None, help="Your Ed25519 measurement key (PKCS#8 PEM, mode 0600): signs the key proof here."
    ),
    measurement_key: Optional[str] = typer.Option(
        None, help="The measurement public key (base64 of 32 bytes), with --key-proof (an HSM key)."
    ),
    key_proof: Optional[str] = typer.Option(
        None, help="The key proof (base64) for --measurement-key."
    ),
    print_proof_message: bool = typer.Option(
        False, help="Print the bytes the key proof signs (hex), for a key held in an HSM, and stop."
    ),
    user_id: Optional[str] = typer.Option(
        None, help="Your Chutes user id (default: the paired session's)."
    ),
    resume: Optional[str] = typer.Option(
        None, help="Continue the interrupted upload with this import id."
    ),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
):
    """Upload a VM endpoint image: the archive as it is, its disk size and the proof that you hold
    its measurement key. Chutes then checks and imports it."""
    try:
        name_ = _profile(profile)
        if print_proof_message:
            facts = _archive().inspect(archive)
            message = _verify().key_proof_message(
                account_user_id(name_, user_id), facts["archive_sha256"]
            )
            typer.echo(message.hex())
            _result("key_proof_message", None, message_hex=message.hex(),
                    archive_sha256=facts["archive_sha256"])
            return
        if resume is not None:
            view = upload(archive, profile=name_, resume=resume)
        else:
            if name is None or version_label is None:
                raise ValueError("--name and --version-label are needed")
            body = registration(
                archive,
                profile=name_,
                name=name,
                version_label=version_label,
                key_file=measurement_key_file,
                measurement_key=measurement_key,
                key_proof_b64=key_proof,
                user_id=user_id,
            )
            typer.echo(
                _inert(
                    f"Archive sha256 {body['archive_sha256']}, {body['archive_bytes']} bytes, disk "
                    f"{body['disk_size_gb']} GiB; measurement key sha256 "
                    f"{hashlib.sha256(base64.b64decode(body['measurement_key'])).hexdigest()}"
                )
            )
            view = upload(archive, profile=name_, body=body)
    except (ValueError, OSError, requests.RequestException) as exc:
        _fail(exc)
    typer.echo(
        _inert(
            f"Uploaded image {view['image_id']}: {view['state']}. Chutes now checks the archive and imports it."
        )
    )
    typer.echo(
        _inert(
            f"Next: chutes endpoint vm measurements add {view['image_id']} measurements.json "
            "measurements.json.sig"
        )
    )
    _result("vm_endpoint_image", view["image_id"], state=view["state"])


@image_app.command("list")
def image_list(profile: Optional[str] = typer.Option(None, help=PROFILE_HELP)):
    """List your VM endpoint images."""
    try:
        items = [
            validate_image(item)
            for item in _items(Store(_profile(profile)).call("list", {}), "list")
        ]
    except (ValueError, OSError, requests.RequestException) as exc:
        _fail(exc)
    if not items:
        typer.echo("No VM endpoint images.")
    for item in items:
        typer.echo(
            _inert(
                f"{item['image_id']}  {item['name']} {item['version_label']}  {item['state']}"
                f"{' (' + item['failure_code'] + ')' if item['failure_code'] else ''}  sha256 "
                f"{item['archive_sha256']}  {item['disk_size_gb']} GiB  key {item['measurement_key_sha256']}"
            )
        )
    from chutes import cli_contract

    cli_contract.items(
        "vm_endpoint_image_list",
        ({"kind": "vm_endpoint_image", "id": item["image_id"], **item} for item in items),
    )


@image_app.command("get")
def image_get(
    image_id: str = typer.Argument(..., help="The image id."),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
):
    """Show one VM endpoint image with its measurement documents."""
    try:
        view = validate_image(
            Store(_profile(profile)).call("get", {"image_id": image_id}),
            image_id=image_id,
            measurements=True,
        )
    except (ValueError, OSError, requests.RequestException) as exc:
        _fail(exc)
    typer.echo(json.dumps(view, indent=2, sort_keys=True))
    _result("vm_endpoint_image", image_id, image=view)


@image_app.command("delete")
def image_delete(
    image_id: str = typer.Argument(..., help="The image id."),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
    yes: bool = typer.Option(False, "--yes", help="Delete without asking (needed without a terminal)."),
):
    """Delete a VM endpoint image no endpoint uses."""
    from chutes import cli_contract

    try:
        site = _profile(profile)
        if not cli_contract.confirm(
            f"Delete VM endpoint image {image_id}?", yes=yes, what="Deleting an image"
        ):
            raise cli_contract.CliError("declined", "Nothing was deleted.")
        view = validate_image(
            Store(site).call("delete", {"image_id": image_id}), image_id=image_id
        )
    except (ValueError, OSError, requests.RequestException, cli_contract.CliError) as exc:
        _fail(exc)
    typer.echo(_inert(f"Image {image_id}: {view['state']}."))
    _result("vm_endpoint_image", image_id, state=view["state"])


@measurements_app.command("add")
def measurements_add(
    image_id: str = typer.Argument(..., help="The image id."),
    document: Path = typer.Argument(
        ..., help="The measurement document (chutes.tdx-measurements.v1)."
    ),
    signature: Path = typer.Argument(..., help="Its signature file (base64 of 64 bytes)."),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
):
    """Register a signed measurement document for an image (checked here first)."""
    try:
        answer = add_measurements(_profile(profile), image_id, document, signature)
    except (ValueError, OSError, requests.RequestException) as exc:
        _fail(exc)
    typer.echo(
        _inert(f"Registered document {answer['document_id']} (sha256 {answer['document_sha256']}).")
    )
    _result("measurement_document", answer["document_id"], image_id=image_id,
            document_sha256=answer["document_sha256"])


@measurements_app.command("list")
def measurements_list(
    image_id: str = typer.Argument(..., help="The image id."),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
):
    """List an image's measurement documents."""
    try:
        items = _items(
            Store(_profile(profile)).call("measurements-list", {"image_id": image_id}),
            "measurements",
        )
    except (ValueError, OSError, requests.RequestException) as exc:
        _fail(exc)
    if not items:
        typer.echo("No measurement documents.")
    for item in items:
        if isinstance(item, dict):
            typer.echo(
                _inert(
                    f"{item.get('document_id')}  sha256 {item.get('document_sha256')}  {item.get('created_at')}"
                )
            )
    from chutes import cli_contract

    cli_contract.items(
        "measurement_document_list",
        (
            {"kind": "measurement_document", "id": item.get("document_id"), **item}
            for item in items
            if isinstance(item, dict)
        ),
        image_id=image_id,
    )


@vm_app.command("deploy")
def deploy_command(
    name: Optional[str] = typer.Option(None, help="The endpoint's name on the site."),
    image_id: Optional[str] = typer.Option(None, help="A ready VM endpoint image."),
    machine_type: str = typer.Option("c3-standard-4", help="The machine type."),
    region: Optional[str] = typer.Option(None, help="The region, such as us-central1."),
    replicas: int = typer.Option(
        1, help="How many VMs (at least 1; the site sets the most per endpoint)."
    ),
    health_path: str = typer.Option("/health", help="Your VM's health path on port 8080."),
    mode: Optional[str] = typer.Option(None, help="owner or isolated."),
    route: Optional[List[str]] = typer.Option(
        None, "--route", help="A route, PATH or PATH:stream; repeatable."
    ),
    caller: Optional[List[str]] = typer.Option(
        None, "--caller", help="An isolated endpoint's caller (user id); repeatable."
    ),
    key_target: Optional[str] = typer.Option(
        None, help="Your key service, HOST:PORT (port 443; another port needs Chutes' approval)."
    ),
    key_deadline_s: Optional[int] = typer.Option(
        None, help="The key window's time in seconds (60 to 3600; default 600)."
    ),
    key_max_bytes_to_vm: Optional[int] = typer.Option(
        None, help="The key window's bytes to your VM (default 64 MiB, at most 1 GiB)."
    ),
    key_max_bytes_from_vm: Optional[int] = typer.Option(
        None, help="The key window's bytes from your VM (default 1 MiB, at most 16 MiB)."
    ),
    key_max_bytes: Optional[int] = typer.Option(
        None,
        help="One limit for both directions (at most 16 MiB); not with the two above.",
    ),
    lease_url: Optional[str] = typer.Option(
        None,
        help="Your lease ticket service, an https:// URL (port 443): the site fetches it every "
        "minute and delivers the bytes to /lease on each ready VM. Fixed at deploy.",
    ),
    review_id: Optional[str] = typer.Option(None, help="Launch this approved review instead."),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
):
    """Deploy an endpoint that runs your own TDX VM image (a review created and launched in one
    call). It serves on port 8080."""
    try:
        name_ = _profile(profile)
        if review_id is not None:
            if lease_url is not None:
                raise ValueError(
                    "--lease-url is part of a new review; a reviewed deploy keeps its own"
                )
            answer = deploy(name_, review_id=review_id)
        else:
            if None in (name, image_id, region, mode, key_target) or not route:
                raise ValueError(
                    "--name, --image-id, --region, --mode, --route and --key-target are needed"
                )
            answer = deploy(
                name_,
                body=review_body(
                    name=name,
                    image_id=image_id,
                    machine_type=machine_type,
                    region=region,
                    replicas=replicas,
                    health_path=health_path,
                    mode=mode,
                    routes=route,
                    callers=caller or [],
                    key_target=key_target,
                    key_deadline_s=key_deadline_s,
                    key_max_bytes=key_max_bytes,
                    key_max_bytes_to_vm=key_max_bytes_to_vm,
                    key_max_bytes_from_vm=key_max_bytes_from_vm,
                    lease_url=lease_url,
                ),
            )
    except (ValueError, OSError, requests.RequestException) as exc:
        _fail(exc)
    review, endpoint = answer["review"], answer.get("endpoint")
    _result(
        "vm_endpoint_deploy",
        (endpoint or {}).get("endpoint_id"),
        review_id=review.get("review_id"),
        review_state=review.get("state"),
        needs_approval=bool(review.get("needs_approval")),
        endpoint_id=(endpoint or {}).get("endpoint_id"),
    )
    typer.echo(_inert(f"Review {review.get('review_id')}: {review.get('state')}."))
    window = key_window_line((review.get("vm") or {}).get("key_window"))
    if window is not None:
        typer.echo(_inert(window))
    lease = deploy_lease_line(answer, lease_url)
    if lease is not None:
        typer.echo(_inert(lease))
    if endpoint is None:
        if review.get("needs_approval"):
            typer.echo(
                _inert(
                    "Its key-service port is not 443, so Chutes reviews it first. Once approved, "
                    f"launch it with: chutes endpoint vm deploy --review-id {review.get('review_id')}"
                )
            )
        return
    image = review.get("image") or {}
    typer.echo(_inert(f"Endpoint {endpoint.get('endpoint_id')} created on port 8080."))
    typer.echo(
        _inert(
            f"Its callers save its trust file with: chutes endpoint trust save {endpoint.get('endpoint_id')} "
            f"--measurement-key-sha256 {image.get('measurement_key_sha256')}"
        )
    )


@vm_app.command("replicas")
def replicas_command(
    endpoint: str = typer.Argument(..., help="The endpoint id."),
    replicas: int = typer.Argument(
        ..., help="How many VMs: 0 stops the endpoint (its VMs are deleted)."
    ),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
):
    """Scale a TDX VM endpoint (0 stops it)."""
    from chutes.endpoint import trust as endpoint_trust

    try:
        endpoint_id = endpoint_trust.canonical_endpoint_id(endpoint)
        answer = _endpoint_request(
            _profile(profile), "vm-replicas", {"endpoint_id": endpoint_id, "replicas": replicas}
        )
        vm = answer.get("vm") if isinstance(answer, dict) else None
        if not isinstance(vm, dict) or vm.get("replicas") != replicas:
            raise _invalid("replicas")
    except (ValueError, OSError, requests.RequestException) as exc:
        _fail(exc)
    typer.echo(
        _inert(
            f"Endpoint {endpoint_id}: {replicas} replica(s); VMs held {vm.get('held_instances')}."
        )
    )
    _result("vm_endpoint", endpoint_id, replicas=replicas, held_instances=vm.get("held_instances"),
            lease_url=_lease_url(vm))
    lease = _lease_url(vm)
    if lease is not None:
        typer.echo(_inert(f"Lease: {lease}"))


@vm_app.command("delete")
def delete_command(
    endpoint: str = typer.Argument(..., help="The endpoint id."),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
    yes: bool = typer.Option(False, "--yes", help="Delete without asking (needed without a terminal)."),
):
    """Delete a stopped TDX VM endpoint (scale it to 0 and wait for its VMs to be deleted first)."""
    from chutes import cli_contract
    from chutes.endpoint import trust as endpoint_trust

    try:
        endpoint_id = endpoint_trust.canonical_endpoint_id(endpoint)
        site = _profile(profile)
        if not cli_contract.confirm(
            f"Delete endpoint {endpoint_id}?", yes=yes, what="Deleting an endpoint"
        ):
            raise cli_contract.CliError("declined", "Nothing was deleted.")
        answer = _endpoint_request(site, "vm-delete", {"endpoint_id": endpoint_id})
        if not isinstance(answer, dict) or answer.get("deleted") is not True:
            raise _invalid("delete")
    except (ValueError, OSError, requests.RequestException, cli_contract.CliError) as exc:
        _fail(exc)
    typer.echo(_inert(f"Deleted endpoint {endpoint_id}."))
    _result("vm_endpoint", endpoint_id, deleted=True)


@vm_app.command("status")
def status_command(
    endpoint: str = typer.Argument(..., help="The endpoint id."),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
):
    """A TDX VM endpoint's status: exact for an owner-mode endpoint's owner and staff; for an
    isolated endpoint's owner the coarse view, updated every 5 minutes with times rounded to the
    hour."""
    from chutes.endpoint import trust as endpoint_trust

    try:
        endpoint_id = endpoint_trust.canonical_endpoint_id(endpoint)
        answer = _endpoint_request(_profile(profile), "vm-status", {"endpoint_id": endpoint_id})
        lines = status_lines(answer)
    except (ValueError, OSError, requests.RequestException) as exc:
        _fail(exc)
    for line in lines:
        typer.echo(_inert(line))
    _result("vm_endpoint", endpoint_id, status=answer)
