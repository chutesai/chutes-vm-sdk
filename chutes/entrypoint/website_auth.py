"""Website profiles: pair the CLI with vms.chutes.ai and route connection commands through it.

A profile is kept beside the hotkey configuration and never replaces it."""

from __future__ import annotations

import asyncio
import base64
from contextlib import contextmanager
from contextvars import ContextVar
from functools import wraps
import hashlib
import importlib.metadata
import inspect
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import tempfile
import time
from typing import List, Optional
import webbrowser

import requests
import typer
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

from chutes import cli_contract
from chutes.entrypoint import owner_trust, volume_broker
from chutes.util import rate_limit

auth_app = typer.Typer(
    no_args_is_help=True,
    help="Sign in: a vms API key by device login (or CHUTES_VMS_API_KEY), or a connection-only "
    "pairing.",
)
# The built-in website profiles. Each has its own catalog publisher key, and a site's signed
# catalog names its own origin and profile.
SITES = {"vms": "https://vms.chutes.ai"}
PUBLISHERS = {"vms": "vms-publisher.pem"}
MAX_DOCUMENT = 2 * 1024 * 1024
# Capabilities this client names on every website CLI request (CAPABILITIES_HEADER); the website
# serves a capability's fields, and saves a trust file that depends on one, only to a client
# naming it. owner-vm/v2: claims bind the image source (source_sha256). data-volumes/v1: owner-VM
# data volumes. gcp-firmware-floor/v1: the catalog entry's firmware floor applies.
# gcp-tdx-provenance/v1: Connect checks Google's provenance of a GCP TDX instance.
# encrypted-images/v1: image keys go only to a machine this client verified.
CLIENT_CAPABILITIES = (
    "owner-vm/v2",
    "data-volumes/v1",
    "gcp-firmware-floor/v1",
    "gcp-tdx-provenance/v1",
    "encrypted-images/v1",
    # Endpoints on the owner's own TDX VM (chutes.endpoint.vm_verify).
    "tdx-vm-endpoint/v1",
    # Owner-held container volume keys (volume_unlock).
    "owner-volume-keys/v1",
    # Volume keys held by the attested key service (volumes/approve).
    "key-vault-volumes/v1",
    # Images that record chutes-runtime-events/v1: this client replays their runtime register
    # (runtime_statement_check) and checks the owner's volume key facts the machine states.
    "runtime-events/v1",
    # VMs with GPUs: the trust file keeps the ordered GPUs and holds the signed release to them,
    # NVIDIA verifies them before a key is sent, the OS disk may be as large as they allow, and a VM
    # that ended says why (owner_trust, owner_vm).
    "gpu-vms/v1",
    # The site's ``notice`` on a size with GPUs: shown before the order, and in the price an agent's user confirms.
    "rental-notice/v1",
    # Every `vms vm connect` of a computer shares one connection to the VM, and a refused SSH key is
    # explained (owner_vm_shared): the site tells an older program to update when it orders a VM.
    "vm-connection/v1",
)
CAPABILITIES_HEADER = "X-Chutes-Client-Capabilities"
_active = ContextVar("chutes_website_connection", default=None)
_presentation = ContextVar("chutes_website_connection_presentation", default=None)
_published_manifest = ContextVar("chutes_website_published_manifest", default=None)
# The v2 trust file (owner_trust.OwnerTrust) of the active website connection, if any.
_active_trust = ContextVar("chutes_website_owner_trust", default=None)
# The manifest bytes of the bare-metal trust file's entry selected for this connection.
_active_manifest = ContextVar("chutes_website_owner_trust_manifest", default=None)


def connection_details_enabled():
    """Whether to print the full verification transcript: always for a command without a website
    profile, and for a website connection only with --details."""
    value = _presentation.get()
    return value is None or value["details"]


def _inert(value):
    """``value`` with every non-printable character (ESC, CR, a bidi override, a newline) shown as
    its backslash escape, so text the website, the API or a guest chose never acts on the
    terminal."""
    return "".join(
        char if char.isprintable() else char.encode("unicode_escape").decode("ascii")
        for char in str(value)
    )


# A connection made without a trust file or the owner's own references is checked against the
# catalog entry the website selects: that verifies the machine and its base image, and nothing
# the owner holds names the workload. Its summary says so (``print_connection_summary``).
PUBLISHED_SUMMARY_LINES = (
    "Verified: a genuine confidential VM running a published base image.",
    "Not verified: which workload or launch this machine runs.",
)
PUBLISHED_TRUST_HINTS = {
    "job": "To verify the workload too, connect with the trust file chutes trust save wrote at "
    "review (--trust-file).",
    "vm": "To verify the launch too, connect with your own trust references (--trust-file).",
}


def print_connection_summary(tunnel, iface):
    """Report only connection facts; never retain attestation or credential output. A
    published-catalog connection (``published`` in the presentation) names what was verified and
    what was not, and its workload line says the workload is not verified."""
    value = _presentation.get()
    if value is None:
        return False
    typer.echo("Verified and connected.")
    workload = f"{value['runtime']} {_inert(value['identifier'])}"
    if value.get("published"):
        for line in PUBLISHED_SUMMARY_LINES:
            typer.echo(line)
        typer.echo(PUBLISHED_TRUST_HINTS[value["runtime"]])
        typer.echo(f"Workload (not verified): {workload}")
    else:
        typer.echo(f"Workload: {workload}")
    typer.echo(f"Environment: {_inert(value['profile'])}")
    typer.echo(f"Trust policy: {value['policy']}")
    if tunnel.get("tunnel_file"):
        # The user-space tunnel (vms-tunnel) lives as long as each ssh through it: `chutes ssh`
        # leaves nothing to disconnect; `chutes connect` keeps its file until --down.
        typer.echo(f"Tunnel: in user space → {_inert(tunnel['overlay_server_ip'])}")
        if tunnel.get("persistent"):
            typer.echo(f"Disconnect: chutes connect --iface {_inert(iface)} --down")
    else:
        typer.echo(f"Tunnel: {_inert(iface)} → {_inert(tunnel['overlay_server_ip'])}")
        typer.echo(f"Disconnect: chutes connect --iface {_inert(iface)} --down")
    if not value["details"]:
        typer.echo("Use --details to show verification checks and measurements.")
    return True


class ProfileError(ValueError):
    """A website profile this client cannot use: unknown, ambiguous, or none named (usage)."""


def _profile(name):
    if name not in SITES:
        raise ProfileError(
            "Unknown profile. Use --profile vms (vms.chutes.ai)."
        )
    return {
        "name": name,
        "origin": SITES[name],
        "publisher": Path(__file__).with_name(PUBLISHERS[name]),
    }


# The installation's default website profile: a site marker distribution's one entry point in
# this group names it. Without a marker, website commands need --profile and connect/ssh use the
# Chutes API directly. The marker only selects one of SITES; origins and keys never come from it.
DEFAULT_PROFILE_GROUP = "chutes.website_profile"
# The connection overrides of direct mode (the Chutes API, no website;
# ``with_connection_profile``): a command naming one keeps that mode.
NATIVE_OVERRIDES = ("host", "instance", "provision_token")
NO_PROFILE = (
    "Name the website with --profile vms (vms.chutes.ai): this client has no default website."
)


def _installed_profiles():
    """The names of the ``DEFAULT_PROFILE_GROUP`` entry points of this environment's distributions."""
    return {entry.name for entry in importlib.metadata.entry_points(group=DEFAULT_PROFILE_GROUP)}


def default_profile():
    """The profile this installation uses when a command names none: the one its site marker names,
    else None. More than one marker, or one naming no built-in profile, refuses."""
    names = _installed_profiles()
    if not names:
        return None
    if len(names) != 1 or not names <= set(SITES):
        raise ProfileError(
            "This client's installation names more than one default website, or an unknown one ("
            + ", ".join(sorted(_inert(name) for name in names))
            + "). Install the program client again from its bundle, or name --profile."
        )
    return next(iter(names))


def resolve_profile(profile):
    """The profile a command uses: the ``--profile`` it names (checked), else the installation's
    default, else ``vms`` when ``CHUTES_VMS_API_KEY`` holds a key or ``CHUTES_VMS_GAMMA_WALLET``
    names a hotkey (both are for that site only), else None."""
    if isinstance(profile, str):
        _profile(profile)
        return profile
    name = default_profile()
    if name is None and (
        os.environ.get("CHUTES_VMS_API_KEY", "").strip()
        or os.environ.get("CHUTES_VMS_GAMMA_WALLET", "").strip()
    ):
        return "vms"
    return name


def required_profile(profile):
    """:func:`resolve_profile` for a command that only works through a website (``NO_PROFILE``)."""
    name = resolve_profile(profile)
    if name is None:
        raise ProfileError(NO_PROFILE)
    return name


def profile_flag(profile) -> str:
    """`` --profile NAME`` for a command this client prints, or "" when ``profile`` is the
    installation's default (the printed command then works as shown)."""
    try:
        default = default_profile()
    except ValueError:
        default = None
    return "" if profile == default else f" --profile {profile}"


def _profile_path(name):
    _profile(name)
    directory = Path(os.getenv("CHUTES_PROFILE_DIR", str(Path.home() / ".chutes" / "profiles")))
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = directory.lstat()
    if stat.S_ISLNK(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.getuid():
        raise ValueError("The CLI profile directory must be owned by you with mode 0700.")
    return directory / (name + ".json")


def _bounded(path):
    with Path(path).open("rb") as stream:
        raw = stream.read(MAX_DOCUMENT + 1)
    if len(raw) > MAX_DOCUMENT:
        raise ValueError("Connection reference exceeds 2 MiB.")
    return raw


def profile_ssh_identity(profile):
    """Keep one private owner-access key beside this explicit profile's credential."""
    path = _profile_path(profile).with_suffix(".ssh-ed25519")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        descriptor = os.open(path, flags)
    except FileNotFoundError:
        key = ed25519.Ed25519PrivateKey.generate()
        raw = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.OpenSSH,
            serialization.NoEncryption(),
        )
        fd, temporary = tempfile.mkstemp(prefix=".owner-ssh-", dir=path.parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
            try:
                # Publish only complete mode-0600 bytes, without replacing a concurrent key.
                os.link(temporary, path)
            except FileExistsError:
                pass
        finally:
            os.unlink(temporary)
        descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.getuid():
            raise ValueError("Profile SSH keys require an owned regular file with mode 0600.")
        raw = stream.read(16385)
    if len(raw) > 16384:
        raise ValueError("Invalid profile SSH identity.")
    try:
        key = serialization.load_ssh_private_key(raw, password=None)
    except (ValueError, TypeError, UnsupportedAlgorithm):
        raise ValueError("Invalid profile SSH identity.") from None
    if not isinstance(key, ed25519.Ed25519PrivateKey):
        raise ValueError("The profile SSH identity must be an Ed25519 key.")
    public = (
        key.public_key()
        .public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
        .decode("ascii")
    )
    return public, str(path)


def _save(name, value):
    path = _profile_path(name)
    fd, temporary = tempfile.mkstemp(prefix=".pairing-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(value, stream, separators=(",", ":"))
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


class SessionMissing(ValueError):
    """No usable CLI session for the profile on this computer: never signed in, or it ended
    (the agent contract's exit 3)."""


def _load(name):
    """The credential of ``name``'s website calls: its vms API key (``CHUTES_VMS_API_KEY``), a
    hotkey that signs (``vms auth gamma``), the key ``auth login`` saved, else the paired CLI
    session (``cwc_``). Either way a dict with ``access_token``, ``owner_id``, ``username`` and
    ``expires_at`` (None for a key whose expiry this computer does not know). A hotkey's
    ``access_token`` is ``gamma:<address>``, a stand-in its calls sign for, never a secret."""
    from chutes import vms_api

    key = vms_api.credential(name)
    if key is not None and key.kind == vms_api.GAMMA:
        owner, username = vms_api.owner_of(key)
        return {
            "profile": name,
            "kind": "gamma",
            "access_token": key.token,
            "owner_id": owner,
            "username": username,
            "expires_at": None,
            "key_id": None,
            "hotkey": key.hotkey,
            "source": key.source,
        }
    if key is not None:
        owner, username = vms_api.owner_of(key)
        return {
            "profile": name,
            "kind": "api_key",
            "access_token": key.key,
            "owner_id": owner,
            "username": username,
            "expires_at": key.expires_at,
            "key_id": key.key_id,
            "source": key.source,
        }
    return _load_pairing(name)


def _load_pairing(name):
    """The paired CLI session (``cwc_``) of ``name`` saved on this computer."""
    path = _profile_path(name)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        raise SessionMissing(
            "No vms API key (CHUTES_VMS_API_KEY), and the CLI session ended or was never started. "
            f"Run vms auth login{profile_flag(name)}."
        ) from None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.getuid():
            raise ValueError("CLI credentials require an owned regular file with mode 0600.")
        raw = stream.read(16385)
    if len(raw) > 16384:
        raise ValueError("Invalid CLI profile.")
    value = json.loads(raw)
    if (
        not isinstance(value, dict)
        or value.get("profile") != name
        or not re.fullmatch(r"cwc_[A-Za-z0-9_-]{43}", value.get("access_token", ""))
        or type(value.get("expires_at")) not in {int, float}
        or value["expires_at"] <= time.time()
    ):
        raise SessionMissing(f"The CLI session ended. Run vms auth login{profile_flag(name)}.")
    return value


# The relayed evidence refusals with their own fixed text ({reason}: the HTTP status and code).
_EVIDENCE_PROBLEMS = {
    # A Google Cloud job's machine that is not running or has no server (starting, stopped or
    # retired), or a pool instance that is not live. A validator that sends
    # EVIDENCE_PLACEMENT_STARTING uses that code for a starting machine.
    "EVIDENCE_PLACEMENT_RETIRED": (
        "The machine is not running ({reason}): it may still be starting, or it was stopped or "
        "retired. Connect again once the job shows it is running."
    ),
    # A Google Cloud job's machine that is still starting (409 with Retry-After).
    "EVIDENCE_PLACEMENT_STARTING": (
        "The machine is still starting ({reason}). Connect again in a minute."
    ),
    # Image-key evidence for a job that no longer waits for its key.
    "image_key_not_awaiting": (
        "The machine is not waiting for its image key ({reason}): it applied one already, or its "
        "launch ended."
    ),
}


class RuntimeEvidenceUnavailable(ValueError):
    """The runtime statement could not be fetched through the website (a refusal, no answer, or not
    the answer requested). Its text is fixed; ``status``, ``code`` (a pattern-checked
    ``X-Compute-Problem``) and ``retry_after`` are kept for a website refusal, else None."""

    def __init__(self, reason, code=None, status=None, retry_after=None):
        if isinstance(code, str) and code not in _EVIDENCE_PROBLEMS and code.upper() in _EVIDENCE_PROBLEMS:
            # The vms API (/api/v1) names the validator's codes in lower case.
            code = code.upper()
            reason = reason.replace(code.lower(), code)
        template = _EVIDENCE_PROBLEMS.get(
            code, "The runtime statement is unavailable ({reason}); refusing to connect."
        )
        super().__init__(template.format(reason=reason))
        self.status, self.code, self.retry_after = status, code, retry_after


# A website refusal's machine-readable code (X-Compute-Problem), read only when it matches.
_PROBLEM_CODE = re.compile(r"[A-Za-z0-9_]{1,64}")
# The website's Connect refusals for a Google Cloud job (SEV-SNP or TDX), each with fixed text.
_CONNECT_PROBLEMS = {
    "statement_check_unavailable": (
        "This job's launch record has no runtime statement check. Stop it and deploy again."
    ),
    "statement_client_required": (
        "The website requires a client that checks the runtime statement. Download the current "
        "program client."
    ),
    # A Google Cloud job's Connect checks only the trust file its owner saved at review.
    "trust_file_required": (
        "Connect to this job needs the trust file you saved when you reviewed it: add "
        "--trust-file to the command shown for this job."
    ),
    "trust_file_unavailable": (
        "This job's launch record does not use a trust file saved at review. Stop it and "
        "deploy again."
    ),
    # The validator's refusal of an isolated endpoint's owner (relayed by the website with its
    # code): no shell, tunnel or SSH, and the image key only while the machine waits for it.
    "endpoint_isolated_no_owner_access": (
        "This deployment serves an isolated endpoint: its owner has no access to the running "
        "container (no shell, tunnel or SSH), and its machine takes an image key only while it "
        "waits for one. Its callers reach it through Chutes."
    ),
}
# The website's refusals of `chutes trust save` (POST /api/compute/cli/trust, /trust-saved).
# A Google Cloud job's review and a bare-metal pool job's review both have a trust record.
_TRUST_PROBLEMS = {
    "review_closed": "This review was used or expired. Review the configuration again.",
    "trust_record_not_found": (
        "The website has no trust record for this review. Only Google Cloud and bare-metal pool "
        "job reviews have one. Review the configuration again."
    ),
    # An owner-VM review of a boot-stage release this client cannot unlock (another protocol).
    "owner_vm_client_unsupported": (
        "This client cannot unlock this review's boot stage: it was released for another owner-VM "
        "protocol. Review the VM again, and save its trust file with the program client the "
        "website serves."
    ),
    # A pool review whose answer carries receipt-log rows, refused to a client that does not name
    # POOL_RECEIPT_LOG_CAPABILITY.
    "update_program_client_to_cr7_1_or_later": (
        "This website needs a newer program client to save this review's trust "
        "file: install the program client the website serves, then run the same command again."
    ),
    # An owner-VM review with unlock over SSH: Chutes' gateway saves its trust file.
    "trust_saved_by_chutes": (
        "This VM unlocks over SSH: Chutes saves its trust file, so it needs no trust save here. "
        "Launch it as it is, or review it again with your client unlocking it."
    ),
}
_TRUST_PATHS = ("trust", "trust-saved")
# Capabilities a website network's requests also name: pool-receipt-log/v1 reads a bare-metal pool
# answer's receipt-log rows (owner_trust.POOL_ANSWER_LOG); the vms site requires it.
POOL_RECEIPT_LOG_CAPABILITY = "pool-receipt-log/v1"
# catalog-transparency/v1: the website serves the signed catalog with its public Rekor entry (the
# envelope's ``transparency`` member), and this client then refuses a catalog without a valid one
# (verified_catalog, catalog_transparency). It is named for a site once that site serves the member.
CATALOG_TRANSPARENCY_CAPABILITY = "catalog-transparency/v1"
NETWORK_CAPABILITIES = {"vms": (POOL_RECEIPT_LOG_CAPABILITY,)}


def client_capabilities(profile) -> tuple:
    """What this client names in ``CAPABILITIES_HEADER`` to ``profile``'s website, in order."""
    return CLIENT_CAPABILITIES + NETWORK_CAPABILITIES.get(profile, ())


# Owner VMs: discovery and platform actions of one owner-administered VM through the paired
# session, ``{"op", "vm_id", ...}``.
OWNER_VM_PATH = "owner-vm"
# Owner-VM images: ``owner-vm/images/<operation>``, relayed by the website for a client whose only
# credential is the website pairing.
OWNER_VM_IMAGE_OPERATIONS = (
    "register",
    "upload-session",
    "upload-status",
    "parts",
    "complete",
    "list",
    "get",
    "delete",
    "read-grant",
)
_OWNER_VM_IMAGE_PATHS = tuple(f"{OWNER_VM_PATH}/images/{op}" for op in OWNER_VM_IMAGE_OPERATIONS)
# Owner-VM data volumes: ``owner-vm/volumes/<operation>`` through the paired session;
# ``owner_vm_volume_broker`` holds the request and answer shapes and the refusal texts.
OWNER_VM_VOLUME_OPERATIONS = ("create", "list", "get", "attach", "detach", "delete")
_OWNER_VM_VOLUME_PATHS = tuple(f"{OWNER_VM_PATH}/volumes/{op}" for op in OWNER_VM_VOLUME_OPERATIONS)
# GCP container volumes: ``volumes/<operation>`` through the paired session.
# The operations, request and answer shapes and refusal texts are ``volume_broker``'s.
_VOLUME_PATHS = volume_broker.PATHS
# Encrypted container images (container-images/<operation>); container_image holds the shapes.
CONTAINER_IMAGE_PATH = "container-images"
CONTAINER_IMAGE_OPERATIONS = (
    "register",
    "upload-session",
    "upload-status",
    "parts",
    "complete",
    "list",
    "get",
    "delete",
    "awaiting",
)
_CONTAINER_IMAGE_PATHS = tuple(f"{CONTAINER_IMAGE_PATH}/{op}" for op in CONTAINER_IMAGE_OPERATIONS)
# Endpoints on your own TDX VM (vm-endpoint-images/<operation>); vm_endpoint holds the shapes.
VM_ENDPOINT_IMAGE_PATH = "vm-endpoint-images"
VM_ENDPOINT_IMAGE_OPERATIONS = (
    "register",
    "upload-session",
    "upload-status",
    "parts",
    "complete",
    "list",
    "get",
    "delete",
    "measurements-add",
    "measurements-list",
)
_VM_ENDPOINT_IMAGE_PATHS = tuple(
    f"{VM_ENDPOINT_IMAGE_PATH}/{op}" for op in VM_ENDPOINT_IMAGE_OPERATIONS
)
# The website answers these with a JSON array (``awaiting`` is a list of deployments); every other
# CLI answer is a JSON object.
_ARRAY_ANSWER_PATHS = (f"{CONTAINER_IMAGE_PATH}/awaiting",)
# /connect purposes: image-key and volume-key discover the machine waiting for that key (no
# provisioning token; volume-key with the ssh overlay: the SSH gateway's SSH-only token).
CONNECT_PURPOSES = ("connect", "image-key", "volume-key")


# The website's rate limit on these calls (600 per credential per 10 minutes): transient for the
# client.
OWNER_VM_RATE_LIMITED = "owner_vm_rate_limited"
MAX_RETRY_AFTER_SECONDS = 3600


def _retry_after(response):
    """``Retry-After`` in seconds (a non-negative integer, bounded), else None."""
    value = response.headers.get("Retry-After")
    if isinstance(value, str) and value.strip().isdigit() and len(value.strip()) <= 6:
        return min(int(value.strip()), MAX_RETRY_AFTER_SECONDS)
    return None


# The website answers an ended CLI session with HTTP 401; a refusal on the owner-VM paths names
# signing in again only then (a 409 for a pending volume operation is not about the session).
SESSION_ENDED_STATUS = 401
# Owner-VM refusal codes with their own fixed text.
OWNER_VM_PROBLEMS = {
    "operator_cloud_owner_vm_not_stopped": "the VM is not stopped: stop it first",
    "vm_not_stopped": "the VM is not stopped: stop it first",
    "owner_vm_volume_operation_pending": (
        "a data volume attach or detach of this VM is still in progress; try again once it ends"
    ),
    # Start of a VM with GPUs.
    "gpu_machine_taken": "this VM's GPUs can't be had right now; try again later (vms offers --kind gpu lists what is free)",
    "gpu_availability_unknown": "the site can't tell right now whether a GPU is free; try again in a minute",
    "gpu_rental_open": "your account has as many GPUs as it can have at a time; end a container or VM with GPUs first",
    "gpu_rental_wait": "your last GPUs were given back before they ran, so you have to wait; vms offers --kind gpu says until when",
    "gpu_start_charge_missing": "this VM's GPUs can't be rented right now; try again later",
    "gpu_start_charge_changed": "each start of this VM costs something: vms auth login, then vms vm start ID --ttl 2h, which names it first",
    "gpu_start_charge_unconfirmed": (
        "Chutes didn't confirm the start charge, so nothing was started. If it was taken, you get it back. You can try again"
    ),
    "gpu_vm_closed": "VMs with GPUs are not offered right now",
    "gpu_length_required": "a VM with GPUs starts for a time that you name: vms auth login, then vms vm start ID --ttl 2h",
}


class BrokerRefusal(ValueError):
    """A website refusal of a relayed call (owner VMs, volumes, images): its HTTP status and
    pattern-checked ``X-Compute-Problem`` code (or None), with fixed text naming both;
    ``retry_after`` is the answer's ``Retry-After`` seconds (or None). On the owner-VM paths the
    text names signing in again only for an ended session (HTTP 401) and otherwise a known code's
    own sentence, or the website's for a refused Start (``detail``)."""

    def __init__(self, path, status, code, retry_after=None, detail=None):
        self.path, self.status, self.code, self.retry_after = path, status, code, retry_after
        # The website's own text: of a refused Start, and for the volume codes that show it
        # (volume_broker.SITE_TEXT_CODES).
        self.detail = detail
        head = f"CLI {path} refused (HTTP {status}" + (f", {code}" if code else "") + ")"
        owner_vm = path == OWNER_VM_PATH or path in _OWNER_VM_IMAGE_PATHS or path in _OWNER_VM_VOLUME_PATHS
        if not owner_vm or status == SESSION_ENDED_STATUS:
            text = head + ". Sign in again if the session ended."
        elif code in OWNER_VM_PROBLEMS:
            text = f"{head}: {OWNER_VM_PROBLEMS[code]}."
        elif detail:
            text = f"{head}: {detail}"
        else:
            text = head + "."
        super().__init__(text)


class TrustBrokerRefusal(ValueError):
    """A website refusal of a trust operation: its HTTP status and pattern-checked
    ``X-Compute-Problem`` code (or None), with fixed text."""

    def __init__(self, path, status, code):
        self.path, self.status, self.code = path, status, code
        if code in _TRUST_PROBLEMS:
            text = _TRUST_PROBLEMS[code]
        else:
            text = (
                f"CLI {path} refused (HTTP {status}"
                + (f", {code}" if code else "")
                + "). Sign in again if the session ended."
            )
        super().__init__(text)


def _problem_code(response):
    value = response.headers.get("X-Compute-Problem")
    return value if isinstance(value, str) and _PROBLEM_CODE.fullmatch(value) else None


def _refusal(path, status, code, retry_after=None, detail=None):
    if path == "evidence":
        return RuntimeEvidenceUnavailable(
            f"HTTP {status}" + (f", {code}" if code else ""), code, status, retry_after
        )
    if path in _TRUST_PATHS:
        return TrustBrokerRefusal(path, status, code)
    if path == "connect" and code in _CONNECT_PROBLEMS:
        return ValueError(_CONNECT_PROBLEMS[code])
    if (
        path == OWNER_VM_PATH
        or path in _OWNER_VM_IMAGE_PATHS
        or path in _VOLUME_PATHS
        or path in _OWNER_VM_VOLUME_PATHS
        or path in _CONTAINER_IMAGE_PATHS
        or path in _VM_ENDPOINT_IMAGE_PATHS
    ):
        return BrokerRefusal(path, status, code, retry_after, detail)
    if path == "connect" and code:
        return ValueError(
            f"CLI {path} refused (HTTP {status}, {code}). Sign in again if the session ended."
        )
    return ValueError(f"CLI {path} refused (HTTP {status}). Sign in again if the session ended.")


def _refusal_detail(response):
    """A refusal's text in the website's own words, where it is shown: its JSON ``detail``, or the
    ``error.message`` of the vms API (at most 8 KiB read); None when it carries none this client
    reads."""
    try:
        raw = bytearray()
        for chunk in response.iter_content(8192):
            raw.extend(chunk)
            if len(raw) > 8192:
                return None
        value = json.loads(raw)
    except Exception:  # noqa: BLE001 - no readable text: the fixed one is shown
        return None
    if not isinstance(value, dict):
        return None
    error = value.get("error")
    return volume_broker.site_text(error.get("message") if isinstance(error, dict) else value.get("detail"))


# The CLI operations that only read: a rate-limited one is sent again (``rate_limit``). Any other
# is sent again only when the website says it did nothing.
_READ_PATHS = frozenset(
    {
        "evidence",
        "token",
        *(f"{OWNER_VM_PATH}/images/{op}" for op in ("list", "get", "upload-status")),
        *(f"{OWNER_VM_PATH}/volumes/{op}" for op in ("list", "get")),
        *(volume_broker.PATH_PREFIX + op for op in ("list", "get", "awaiting", "ssh_keys")),
        *(f"{CONTAINER_IMAGE_PATH}/{op}" for op in ("list", "get", "upload-status", "awaiting")),
        *(
            f"{VM_ENDPOINT_IMAGE_PATH}/{op}"
            for op in ("list", "get", "upload-status", "measurements-list")
        ),
    }
)
_OWNER_VM_READS = frozenset({"connection", "status"})


def read_operation(path, body) -> bool:
    """Whether the CLI operation ``path`` (with ``body``) only reads."""
    return path in _READ_PATHS or (
        path == OWNER_VM_PATH and isinstance(body, dict) and body.get("op") in _OWNER_VM_READS
    )


def _rate_notice(text):
    typer.echo(text, err=True)


def token_is_key(token) -> bool:
    """Whether ``token`` is a vms API key (``cvk_``), whose calls go to ``/api/v1``."""
    return isinstance(token, str) and token.startswith("cvk_")


def token_is_gamma(token) -> bool:
    """Whether ``token`` stands for a hotkey that signs its calls (``gamma:<address>``)."""
    from chutes import vms_api

    return isinstance(token, str) and token.startswith(vms_api.GAMMA_TOKEN_PREFIX)


def token_is_v1(token) -> bool:
    """Whether ``token``'s calls go to ``/api/v1`` (a vms API key or a hotkey)."""
    return token_is_key(token) or token_is_gamma(token)


def credential_headers(profile, method, url, data, token) -> dict:
    """The credential headers of one CLI call: ``Authorization`` for a key or a paired session,
    the btauth/1 headers for a hotkey (over ``url`` and ``data`` exactly as sent)."""
    if token_is_gamma(token):
        from chutes import vms_api

        return vms_api.gamma_headers(profile, method, url, data, token)
    return {"Authorization": "Bearer " + token} if token else {}


# The CLI operations of a paired session (``/api/compute/cli/<path>``) and of a vms API key
# (``/api/v1/...``): Connect, the trust routes and the evidence at the top level, the brokers
# under ``/api/v1/cli/``.
_V1_TOP = ("connect", "evidence", "trust", "trust-saved")


def cli_url(profile, path, token) -> str:
    """The URL of the CLI operation ``path`` for ``token``'s kind, on the profile's fixed
    origin."""
    origin = _profile(profile)["origin"]
    if token_is_v1(token):
        return origin + "/api/v1/" + (path if path in _V1_TOP else "cli/" + path)
    return origin + "/api/compute/cli/" + path


# The refusals of the key itself or the API's boundary, answered in the API's words (the vms
# API's error schema) rather than an operation's fixed text.
_KEY_CODES = frozenset(
    {
        "key_invalid", "key_expired", "key_revoked", "key_required", "key_scope_missing",
        "unauthenticated", "session_required", "native_only", "api_key_rate_limited",
        "method_not_allowed",
        # A hotkey's signature (btauth/1) refused, or its account unfunded.
        "gamma_malformed", "gamma_receiver", "gamma_stale", "gamma_signature_invalid",
        "gamma_replayed", "gamma_protected", "gamma_credential_mixed", "gamma_not_enabled",
        "gamma_rate_limited", "gamma_unavailable", "insufficient_balance",
        "key_account_not_admitted",
    }
)


def _key_refusal(response, path):
    """A vms API refusal of the key or the API's boundary (``_KEY_CODES``), with the API's
    message and request id; else None (the operation's own refusal and fixed text)."""
    from chutes import vms_api

    if _problem_code(response) not in _KEY_CODES:
        return None
    try:
        raw = bytearray()
        for chunk in response.iter_content(8192):
            raw.extend(chunk)
            if len(raw) > 8192:
                break
        body = json.loads(raw)
    except Exception:  # noqa: BLE001 - the code and status are enough
        body = None
    return vms_api.error_from(
        response.status_code, response.headers, body, method="POST", path="/" + path
    )


# How long an answer of the website may take, and one for which it asks a machine with GPUs for
# their evidence. The website itself waits 200 seconds for that machine.
ANSWER_SECONDS, GPU_EVIDENCE_ANSWER_SECONDS = 60, 220


def _answer_seconds(path) -> int:
    active = _active.get()
    gpus = path == "evidence" and active is not None and _gpu_connection(active)
    return GPU_EVIDENCE_ANSWER_SECONDS if gpus else ANSWER_SECONDS


def _request(profile, path, body, token=None):
    if path not in {
        "device", "token", "connect", "logout", "evidence", OWNER_VM_PATH,
        *_OWNER_VM_IMAGE_PATHS, *_TRUST_PATHS, *_VOLUME_PATHS, *_OWNER_VM_VOLUME_PATHS,
        *_CONTAINER_IMAGE_PATHS, *_VM_ENDPOINT_IMAGE_PATHS,
    }:
        raise ValueError("Unsupported website CLI operation.")
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        CAPABILITIES_HEADER: ", ".join(client_capabilities(profile)),
    }
    if path in ("device", "token", "logout") and token_is_key(token):
        raise ValueError("A vms API key does not pair; use auth login without --pairing.")
    if path in ("device", "token", "logout") and token_is_gamma(token):
        raise ValueError("A hotkey does not pair; it signs each request (vms auth gamma).")
    # The profile origin is fixed, not a response or credential-file supplied URL.
    url = cli_url(profile, path, token)
    gamma = token_is_gamma(token)
    if not gamma and token:
        headers["Authorization"] = "Bearer " + token
    timeout = (5, _answer_seconds(path))
    # A signed call sends the body bytes it signed; every attempt is signed again.
    data = json.dumps(body, separators=(",", ":")).encode() if gamma else None

    def send(session):
        if gamma:
            return session.post(
                url,
                data=data,
                headers={**headers, **credential_headers(profile, "POST", url, data, token)},
                timeout=timeout,
                allow_redirects=False,
                stream=True,
            )
        return session.post(
            url,
            json=body,
            headers=headers,
            timeout=timeout,
            allow_redirects=False,
            stream=True,
        )

    with requests.Session() as session:
        session.trust_env = False

        def sent():
            return rate_limit.send(
                lambda: send(session),
                read=read_operation(path, body),
                label=f"CLI {path}",
                notice=_rate_notice,
            )

        response = sent()
        with response:
            if response.status_code != 200 and token_is_v1(token):
                key_error = _key_refusal(response, path)
                if key_error is not None:
                    raise key_error
            if response.status_code != 200:
                code = (
                    _problem_code(response)
                    if path in {
                        "connect", "evidence", OWNER_VM_PATH, *_OWNER_VM_IMAGE_PATHS, *_TRUST_PATHS,
                        *_VOLUME_PATHS, *_OWNER_VM_VOLUME_PATHS, *_CONTAINER_IMAGE_PATHS,
                        *_VM_ENDPOINT_IMAGE_PATHS,
                    }
                    else None
                )
                detail = (
                    _refusal_detail(response)
                    if path in _VOLUME_PATHS and code in volume_broker.SITE_TEXT_CODES
                    or path == OWNER_VM_PATH and body.get("op") == "start"
                    else None
                )
                raise _refusal(path, response.status_code, code, _retry_after(response), detail)
            raw = bytearray()
            for chunk in response.iter_content(65536):
                raw.extend(chunk)
                if len(raw) > MAX_DOCUMENT:
                    raise ValueError("The website's CLI answer exceeds 2 MiB.")
            value = json.loads(raw)
            if not isinstance(value, dict) and not (
                path in _ARRAY_ANSWER_PATHS and isinstance(value, list)
            ):
                raise ValueError("Invalid website CLI answer.")
            return value


PROFILE_HELP = "The website: vms. Default: the site this client was installed for."
# The commands with a direct mode: without a default website they use the Chutes API.
NATIVE_PROFILE_HELP = PROFILE_HELP + " Without one, the Chutes API (or --host) is used."


def _pkce():
    verifier = secrets.token_urlsafe(48)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    )
    return verifier, challenge


LOGIN_SCOPES_HELP = (
    "The key's scopes: compute (create and manage machines, volumes, endpoints, images and SSH "
    "keys; includes connect and read), connect (verify and connect only), read (lists, usage and "
    "billing) or sandbox. Repeat for more. Default: compute."
)


@auth_app.command("login")
def login(
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
    device_name: str = typer.Option("", help="Label shown in the browser."),
    browser: bool = typer.Option(
        True, "--browser/--no-browser", help="Open the approval page (only on a terminal)."
    ),
    scope: Optional[List[str]] = typer.Option(None, "--scope", help=LOGIN_SCOPES_HELP),
    expires_days: int = typer.Option(
        30, "--expires-days", min=1, max=90, help="The key's lifetime in days (1 to 90)."
    ),
    label: Optional[str] = typer.Option(
        None, "--label", help="The key's label on the Account page (default: the device name)."
    ),
    chutes_models: bool = typer.Option(
        False,
        "--chutes-models",
        help="With --scope sandbox: hosted runs and agent sandboxes may use Chutes models, billed "
        "to your balance.",
    ),
    budget: Optional[float] = typer.Option(
        None,
        "--budget",
        min=0.01,
        max=100000,
        help="A spending limit in USD for what this key creates (the approval page may lower it).",
    ),
    pairing: bool = typer.Option(
        False,
        "--pairing",
        help="Pair a connection-only session (ends with the approving browser session) instead of "
        "making a vms API key.",
    ),
):
    """Make a vms API key for this computer: approve the code in your signed-in browser (device
    login). The key is saved here (mode 0600) and shown nowhere. Without a terminal, the code and
    page are printed as one JSON object on standard error while the command waits."""
    if pairing:
        return _pair(profile, device_name, browser)
    from chutes import vms_api

    try:
        profile = required_profile(profile)
        scopes = sorted(set(scope or ["compute"]))
        unknown = [name for name in scopes if name not in vms_api.SCOPES]
        if unknown:
            raise cli_contract.InputError(
                "--scope takes " + ", ".join(vms_api.SCOPES) + "; not " + ", ".join(unknown) + "."
            )
        if chutes_models and "sandbox" not in scopes:
            raise cli_contract.InputError("--chutes-models goes with --scope sandbox.")
        verifier, challenge = _pkce()
        name = (device_name or socket.gethostname() or "vms CLI")[:80]
        body = {
            "code_challenge": challenge,
            "device_name": "".join(c for c in name if c.isprintable()) or "vms CLI",
            "scopes": scopes,
            "lifetime_days": expires_days,
            "chutes_models": chutes_models,
        }
        if label:
            body["label"] = label
        if budget is not None:
            vms_api.require_feature(profile, "key_budget", "--budget")
            body["budget_usd"] = round(budget, 2)
        device = vms_api.request(
            profile, "POST", "/auth/device", body=body, authenticated=False
        )
        if not isinstance(device, dict):
            raise ValueError("Invalid device login answer.")
        code = device.get("user_code", "")
        page = _profile(profile)["origin"] + "/account/api-keys/approve/"
        if not re.fullmatch(r"[A-Z2-9]{4}-[A-Z2-9]{4}", str(code)) or device.get(
            "verification_uri"
        ) != page or not re.fullmatch(r"[A-Za-z0-9_-]{43}", str(device.get("device_code", ""))):
            raise ValueError("Invalid device login answer.")
        expires_in = min(600, max(1, int(device.get("expires_in") or 600)))
        interval = min(60, max(5, int(device.get("interval") or 5)))
        if cli_contract.json_mode() or not cli_contract.interactive():
            # One object an unattended caller can read and hand to a person.
            typer.echo(
                json.dumps(
                    {"verification_uri": page, "user_code": code, "expires_in": expires_in},
                    separators=(",", ":"),
                ),
                err=True,
            )
        else:
            typer.echo(f"Open {page} (signed in), check the code and approve it: {code}")
            if browser is True:
                webbrowser.open(page)
        if os.environ.get(vms_api.KEY_ENV, "").strip():
            typer.echo(
                f"{vms_api.KEY_ENV} is set: commands use it before the key saved here.", err=True
            )
        from chutes import vms_gamma

        if os.environ.get(vms_gamma.WALLET_ENV, "").strip() or vms_gamma.config_path(profile).exists():
            typer.echo(
                "A hotkey signs this site's requests (vms auth gamma): commands use it before the "
                "key saved here.",
                err=True,
            )
        deadline = time.monotonic() + expires_in
        while time.monotonic() < deadline:
            time.sleep(interval)
            try:
                answer = vms_api.request(
                    profile,
                    "POST",
                    "/auth/device/token",
                    body={"device_code": device["device_code"], "code_verifier": verifier},
                    authenticated=False,
                    read=True,
                )
            except vms_api.ApiError as exc:
                if exc.code == "authorization_pending":
                    continue
                if exc.code == "slow_down":
                    interval = min(60, interval + 5)
                    continue
                if exc.code == "access_denied":
                    exc.exit_code, exc.retryable = cli_contract.EXIT_FORBIDDEN, False
                    exc.message = "The device login was denied in the browser."
                elif exc.code == "expired_token":
                    exc.exit_code, exc.code = cli_contract.EXIT_TIMEOUT, "login_expired"
                    exc.message = "The device login expired before it was approved. Start again."
                raise
            view = answer.get("key") if isinstance(answer, dict) else None
            if (
                not isinstance(answer, dict)
                or answer.get("status") != "approved"
                or not isinstance(answer.get("api_key"), str)
                or not vms_api.KEY.fullmatch(answer["api_key"])
                or not isinstance(view, dict)
                or view.get("id") != vms_api.KEY.fullmatch(answer["api_key"]).group(1)
            ):
                raise ValueError("The website's answer holds no valid vms API key.")
            path = vms_api.write_key_file(
                profile, answer["api_key"], view, answer.get("user_id"), answer.get("username")
            )
            username = _inert(answer.get("username") or "?")
            typer.echo(
                f"Signed in as {username}: key {view['id']} ({', '.join(view.get('scopes') or [])}), "
                f"expires {_inert(view.get('expires_at'))}, saved in {path}."
            )
            cli_contract.result(
                "api_key",
                view["id"],
                profile=profile,
                username=username,
                user_id=answer.get("user_id"),
                label=view.get("label"),
                scopes=view.get("scopes"),
                chutes_models=view.get("chutes_models"),
                expires_at=view.get("expires_at"),
                budget_usd=view.get("budget_usd"),
                path=path,
            )
            return
        raise cli_contract.CliError(
            "login_expired",
            "The device login expired before it was approved. Start again.",
            exit_code=cli_contract.EXIT_TIMEOUT,
        )
    except (ValueError, OSError, requests.RequestException, cli_contract.CliError) as exc:
        cli_contract.fail(exc)


def _pair(profile, device_name, browser):
    """``auth login --pairing``: a connection-only session (``cwc_``) bound to the approving
    browser session; no site credential is copied to the CLI."""
    try:
        profile = required_profile(profile)
        verifier, challenge = _pkce()
        device = _request(
            profile,
            "device",
            {
                "code_challenge": challenge,
                "device_name": (device_name or socket.gethostname() or "Chutes CLI")[:80],
            },
        )
        code = device.get("user_code", "")
        if not re.fullmatch(r"[A-Z2-9]{4}-[A-Z2-9]{4}", code):
            raise ValueError("Invalid pairing code.")
        url = _profile(profile)["origin"] + "/compute/connect/approve/?code=" + code
        if device.get("verification_uri") != url or not re.fullmatch(
            r"[A-Za-z0-9_-]{43}", device.get("device_code", "")
        ):
            raise ValueError("Invalid pairing destination.")
        typer.echo(f"Approve code {code} at {url}")
        if browser is True:
            webbrowser.open(url)
        deadline = time.monotonic() + min(600, max(1, int(device.get("expires_in", 600))))
        while time.monotonic() < deadline:
            time.sleep(5)
            result = _request(
                profile,
                "token",
                {"device_code": device["device_code"], "code_verifier": verifier},
            )
            if result.get("status") == "pending":
                continue
            if (
                result.get("status") != "approved"
                or result.get("scope") != "connect:owned-compute"
                or not re.fullmatch(r"cwc_[A-Za-z0-9_-]{43}", result.get("access_token", ""))
                or type(result.get("expires_at")) not in {int, float}
                or result["expires_at"] <= time.time()
            ):
                raise ValueError("Invalid connection-only credential.")
            _save(
                profile,
                {
                    "profile": profile,
                    **{
                        key: result[key]
                        for key in (
                            "access_token",
                            "expires_at",
                            "username",
                            "owner_id",
                        )
                    },
                },
            )
            # The username is website-served text: printed inert, like every refusal.
            typer.echo(
                f"Paired with {_inert(result['username'])}. Authority ends with the approving "
                "browser session."
            )
            cli_contract.result(
                "session",
                result["owner_id"] if isinstance(result.get("owner_id"), str) else None,
                profile=profile,
                username=_inert(result["username"]),
                expires_at=result["expires_at"],
            )
            return
        raise cli_contract.CliError(
            "pairing_expired",
            "Pairing expired. Start login again.",
            exit_code=cli_contract.EXIT_TIMEOUT,
        )
    except (ValueError, OSError, requests.RequestException, cli_contract.CliError) as exc:
        cli_contract.fail(exc)


# A key that is already unusable ends with logout as one that is revoked now.
_ENDED_KEY_CODES = frozenset({"key_revoked", "key_expired", "key_invalid"})


def _paired_file(profile) -> bool:
    return _profile_path(profile).exists()


@auth_app.command("logout")
def logout(profile: Optional[str] = typer.Option(None, help=PROFILE_HELP)):
    """Revoke the vms API key saved on this computer and the paired session, and remove them,
    and forget the hotkey vms auth gamma saved (the wallet itself is not touched). A key in
    CHUTES_VMS_API_KEY is not revoked (revoke it on the Account page)."""
    from chutes import vms_api, vms_gamma

    try:
        profile = required_profile(profile)
        revoked = []
        gamma_saved, gamma_removed = None, False
        if vms_gamma.config_path(profile).exists():
            try:
                gamma_saved = vms_gamma.read_config(profile)
            except cli_contract.CliError:
                gamma_saved = None
            gamma_removed = vms_gamma.remove_config(profile)
            hotkey = gamma_saved.ss58 if gamma_saved is not None else None
            revoked.append({"kind": "gamma", "id": hotkey})
            typer.echo(
                f"Hotkey {_inert(hotkey or '?')} forgotten on this computer (its wallet is untouched)."
            )
        gamma_environment = bool(os.environ.get(vms_gamma.WALLET_ENV, "").strip())
        saved = vms_api.read_key_file(profile)
        if saved is not None:
            try:
                vms_api.request(profile, "DELETE", "/keys/current", credential=saved)
            except vms_api.ApiError as exc:
                if exc.code not in _ENDED_KEY_CODES:
                    raise
            vms_api.remove_key_file(profile)
            revoked.append({"kind": "api_key", "id": saved.key_id})
            typer.echo(f"vms API key {saved.key_id} revoked and removed from this computer.")
        elif vms_api.key_path(profile).exists():
            # An expired saved key: nothing to revoke.
            vms_api.remove_key_file(profile)
        environment = bool(os.environ.get(vms_api.KEY_ENV, "").strip())
        if _paired_file(profile) or (
            saved is None and not environment and not gamma_removed and not gamma_environment
        ):
            # The saved key is gone by now: without a key or a hotkey in the environment, _load is
            # the pairing.
            credential = (
                _load_pairing(profile) if environment or gamma_environment else _load(profile)
            )
            _request(profile, "logout", {}, credential["access_token"])
            _profile_path(profile).unlink()
            revoked.append({"kind": "session", "id": None})
            typer.echo("CLI connection authority revoked. Guest leases already issued stay valid until "
                       "they expire.")
        if os.environ.get(vms_api.KEY_ENV, "").strip():
            typer.echo(
                f"{vms_api.KEY_ENV} is set and still works: unset it, or revoke the key on the "
                "Account page.",
                err=True,
            )
        if gamma_environment:
            typer.echo(
                f"{vms_gamma.WALLET_ENV} is set: commands still sign with that hotkey; unset it.",
                err=True,
            )
        cli_contract.result("session", None, profile=profile, revoked=bool(revoked), credentials=revoked)
    except (ValueError, OSError, requests.RequestException, cli_contract.CliError) as exc:
        cli_contract.fail(exc)


GAMMA_WALLET_HELP = "The wallet (coldkey) name whose hotkey signs, as btcli names it."
GAMMA_HOTKEY_HELP = "The hotkey name in that wallet. It must be an unencrypted sr25519 hotkey."
GAMMA_PATH_HELP = "The wallets directory. Default: ~/.bittensor/wallets."


@auth_app.command("gamma")
def gamma(
    wallet: str = typer.Option(..., "--wallet", help=GAMMA_WALLET_HELP),
    hotkey: str = typer.Option(..., "--hotkey", help=GAMMA_HOTKEY_HELP),
    wallet_path: Optional[str] = typer.Option(None, "--wallet-path", help=GAMMA_PATH_HELP),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
):
    """Sign this computer's vms requests with a Bittensor hotkey (btauth/1): the hotkey acts as
    its Chutes account, the one its gamma funded. The hotkey is checked, the site's receiver read
    and a signed whoami made (each request also carries the hotkey's signed GET /users/me for
    api.chutes.ai, which the site relays there once); then where the hotkey is (not the key) is
    saved here, mode 0600. Key management stays with a signed-in browser session."""
    from chutes import vms_api, vms_gamma

    try:
        profile = required_profile(profile)
        if wallet_path is not None:
            wallet_path = os.path.abspath(os.path.expanduser(wallet_path))
        signer = vms_gamma.load_signer(wallet, hotkey, wallet_path)
        site = vms_gamma.discover(profile, fresh=True)
        receiver, whoami = site["receiver"], vms_gamma.site_whoami(site)
        config = vms_gamma.Config(
            profile, signer.wallet, signer.hotkey, wallet_path, "file", ss58=signer.ss58,
            receiver=receiver, whoami=whoami,
        )
        found = vms_api.Credential(
            key="", source="file", profile=profile, kind=vms_api.GAMMA, signer=signer, gamma=config,
        )
        answer = vms_api.request(profile, "GET", "/whoami", credential=found)
        answer = answer if isinstance(answer, dict) else {}
        if answer.get("credential") != "gamma" or not isinstance(answer.get("user_id"), str):
            raise ValueError("The website's whoami answer is not a hotkey's.")
        gamma_view = answer.get("gamma") if isinstance(answer.get("gamma"), dict) else {}
        if gamma_view.get("hotkey") not in (None, signer.ss58):
            raise ValueError("The website's whoami answer names another hotkey.")
        path = vms_gamma.write_config(profile, signer, wallet_path, receiver, whoami)
        username = _inert(answer.get("username") or "?")
        typer.echo(
            f"Hotkey {signer.ss58} signs as {username} ({_inert(answer['user_id'])}); saved in {path}."
        )
        if os.environ.get(vms_api.KEY_ENV, "").strip():
            typer.echo(
                f"{vms_api.KEY_ENV} is set: commands use it before this hotkey.", err=True
            )
        cli_contract.result(
            "gamma",
            signer.ss58,
            profile=profile,
            credential="gamma",
            user_id=answer["user_id"],
            username=username,
            hotkey=signer.ss58,
            wallet=signer.wallet,
            hotkey_name=signer.hotkey,
            receiver=receiver,
            path=path,
        )
    except (ValueError, OSError, requests.RequestException, cli_contract.CliError) as exc:
        cli_contract.fail(exc)


@auth_app.command("status")
def status(profile: Optional[str] = typer.Option(None, help=PROFILE_HELP)):
    """Which credential commands use (the environment's key, the saved key or the paired
    session) and, for a key, the website's view of it (scopes, expiry, account)."""
    from chutes import vms_api

    try:
        profile = required_profile(profile)
        key = vms_api.credential(profile)
        if key is not None and key.kind == vms_api.GAMMA:
            answer = vms_api.request(profile, "GET", "/whoami", credential=key)
            answer = answer if isinstance(answer, dict) else {}
            where = (
                "CHUTES_VMS_GAMMA_WALLET/HOTKEY" if key.source == "environment" else key.path
            )
            typer.echo(
                f"Hotkey {key.hotkey} (wallet {_inert(key.signer.wallet)}, hotkey "
                f"{_inert(key.signer.hotkey)}; {where}) signs as "
                f"{_inert(answer.get('username') or '?')}."
            )
            cli_contract.result(
                "auth_status", key.hotkey, profile=profile, credential="gamma",
                source=key.source, path=key.path, hotkey=key.hotkey, wallet=key.signer.wallet,
                hotkey_name=key.signer.hotkey, username=answer.get("username"),
                user_id=answer.get("user_id"), access=answer.get("access"),
            )
            return
        if key is not None:
            answer = vms_api.request(profile, "GET", "/whoami", credential=key)
            view = answer.get("key") if isinstance(answer, dict) else None
            view = view if isinstance(view, dict) else {}
            fields = {
                "credential": "api_key",
                "source": key.source,
                "path": key.path,
                "username": answer.get("username"),
                "user_id": answer.get("user_id"),
                "scopes": view.get("scopes"),
                "label": view.get("label"),
                "chutes_models": view.get("chutes_models"),
                "expires_at": view.get("expires_at"),
                "access": answer.get("access"),
            }
            typer.echo(
                f"vms API key {key.key_id} ({'CHUTES_VMS_API_KEY' if key.source == 'environment' else key.path}): "
                f"{_inert(answer.get('username') or '?')}, scopes {', '.join(view.get('scopes') or [])}, "
                f"expires {_inert(view.get('expires_at'))}."
            )
            cli_contract.result("auth_status", key.key_id, profile=profile, **fields)
            return
        credential = _load(profile)
        typer.echo(
            f"Paired CLI session of {_inert(credential.get('username') or '?')}: connection only, "
            "until the approving browser session ends."
        )
        cli_contract.result(
            "auth_status", None, profile=profile, credential="session",
            username=_inert(credential.get("username") or ""), expires_at=credential.get("expires_at"),
        )
    except (ValueError, OSError, requests.RequestException, cli_contract.CliError) as exc:
        cli_contract.fail(exc)


def _decode(value):
    if not isinstance(value, str) or len(value) > MAX_DOCUMENT * 2:
        raise ValueError("Invalid signed reference encoding.")
    try:
        raw = base64.b64decode(value, validate=True)
    except ValueError:
        raise ValueError("Invalid signed reference encoding.") from None
    if len(raw) > MAX_DOCUMENT:
        raise ValueError("Signed reference exceeds 2 MiB.")
    return raw


def verify_signature(payload, signature, key_pem):
    key = serialization.load_pem_public_key(key_pem)
    try:
        if isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(signature, payload, ec.ECDSA(hashes.SHA256()))
        elif isinstance(key, rsa.RSAPublicKey):
            key.verify(signature, payload, padding.PKCS1v15(), hashes.SHA256())
        elif isinstance(key, ed25519.Ed25519PublicKey):
            key.verify(signature, payload)
        else:
            raise ValueError("Unsupported publisher key.")
    except InvalidSignature:
        raise ValueError("Published connection reference signature is invalid.") from None


def verify_published_manifest(manifest_path, signature_path, public_key_path):
    """Recheck an exact reference from the profile's signed catalog in-process (no cosign CLI); the
    snapshot also detects changed temporary files.
    """
    expected = _published_manifest.get()
    if expected is None:
        return False
    actual = tuple(_bounded(path) for path in (manifest_path, signature_path, public_key_path))
    if actual != expected:
        raise ValueError("The published manifest reference changed before verification.")
    manifest, signature, key = actual
    verify_signature(manifest, _decode(signature.decode("ascii")), key)
    return True


def catalog_entry(envelope, selector, *, profile, public_key, now=None):
    """Verify the configured publisher before selecting one exact artifact/shape."""
    if not isinstance(selector, dict) or selector.get("runtime") not in {"job", "vm"}:
        raise ValueError("Invalid published workload selector.")
    fields = (
        {"runtime", "tee_type", "image", "image_version"}
        if selector["runtime"] == "job"
        else {"runtime", "tee_type", "artifact_id", "vcpus", "memory_mib"}
    )
    if (
        set(selector) != fields
        or selector.get("tee_type") not in {"sev-snp", "tdx"}
        or any(
            not isinstance(selector.get(key), str) or not selector[key]
            for key in fields - {"vcpus", "memory_mib"}
        )
        or selector["runtime"] == "vm"
        and any(
            type(selector.get(key)) is not int or selector[key] <= 0
            for key in ("vcpus", "memory_mib")
        )
    ):
        raise ValueError("Invalid published workload selector.")
    catalog = verified_catalog(envelope, profile=profile, public_key=public_key, now=now)
    matches = [
        entry
        for entry in catalog["entries"]
        if isinstance(entry, dict) and entry.get("selector") == selector
    ]
    if len(matches) != 1:
        raise ValueError(
            "No unique published reference matches this exact workload image and shape."
        )
    return entry_manifest(matches[0], selector)


def verified_catalog(envelope, *, profile, public_key, now=None):
    """The signed catalog, verified once: the envelope's signature under the configured publisher key,
    then the schema, environment, audience, a lifetime of at most seven days that includes
    ``now``, at most 256 entries, and the catalog itself active; then its public Rekor entry (the
    envelope's ``transparency`` member, :func:`_check_transparency`) when the website serves one,
    and always for a profile this client names ``catalog-transparency/v1`` to. Returns the
    catalog."""
    if not isinstance(envelope, dict) or set(envelope) - {"transparency"} != {"payload", "signature"}:
        raise ValueError("Published connection references are unavailable.")
    raw, signature = _decode(envelope["payload"]), _decode(envelope["signature"])
    verify_signature(raw, signature, public_key)
    catalog = json.loads(raw)
    now = time.time() if now is None else now
    if (
        not isinstance(catalog, dict)
        or catalog.get("schema") != "chutes.connection-trust-catalog.v1"
        or catalog.get("environment") != profile
        or catalog.get("audience") != _profile(profile)["origin"]
        or type(catalog.get("issued_at")) not in {int, float}
        or type(catalog.get("expires_at")) not in {int, float}
        or not catalog["issued_at"] <= now < catalog["expires_at"]
        or catalog["expires_at"] - catalog["issued_at"] > 7 * 86400
        or not isinstance(catalog.get("entries"), list)
        or len(catalog["entries"]) > 256
    ):
        raise ValueError("Published connection references are expired or for another environment.")
    _require_active_reference(catalog)
    if "transparency" in envelope or CATALOG_TRANSPARENCY_CAPABILITY in client_capabilities(profile):
        _check_transparency(envelope.get("transparency"), raw, signature, public_key, catalog)
    return catalog


def _check_transparency(bundle, raw, signature, public_key, catalog):
    """The catalog's entry in the public Rekor log (catalog_transparency.verify): this payload,
    signature and publisher key, logged during the catalog's life. Refuses a catalog without one."""
    from chutes.entrypoint import catalog_transparency

    if bundle is None:
        raise ValueError(
            "This site's catalog came without its public transparency log entry; this client "
            "accepts only a catalog logged in Rekor."
        )
    try:
        catalog_transparency.verify(
            bundle,
            raw,
            signature,
            public_key,
            issued_at=catalog["issued_at"],
            expires_at=catalog["expires_at"],
        )
    except (catalog_transparency.TransparencyError, ValueError, TypeError) as exc:
        raise ValueError(
            f"The catalog's public transparency log entry does not verify: {exc}."
        ) from None


# The selector of the customer-VM platform entry (``chutes.cvm-platform.v1``). Readers that select
# entries by exact selector or by runtime ``job``/``vm`` skip it.
CVM_SELECTOR = {"runtime": "cvm", "tee_type": "tdx", "provider": "gcp"}


def _active_entry(entry) -> bool:
    return (
        entry.get("revoked", False) is False
        and entry.get("status", "active") == "active"
        and entry.get("revoked_at") is None
    )


def cvm_platform_entry(envelope, *, profile, public_key, now=None):
    """The site's customer-VM platform entry of a signed catalog: the catalog verified under
    ``public_key`` (:func:`verified_catalog`), exactly one active entry with the cvm selector, its
    manifest signed by the entry's key, and the manifest a ``chutes.cvm-platform.v1`` document
    (``chutes.endpoint.trust.platform_document``). Returns ``(manifest bytes, signature, key PEM,
    document)``; raises ``ValueError``."""
    from chutes.endpoint.trust import platform_document

    catalog = verified_catalog(envelope, profile=profile, public_key=public_key, now=now)
    active = [
        entry
        for entry in catalog["entries"]
        if isinstance(entry, dict)
        and entry.get("selector") == CVM_SELECTOR
        and _active_entry(entry)
    ]
    if len(active) != 1:
        raise ValueError("No unique active customer-VM platform entry is published.")
    entry = active[0]
    raw = _decode(entry.get("manifest"))
    key = entry.get("manifest_key")
    if not isinstance(key, str) or not 0 < len(key) <= 16384:
        raise ValueError("Invalid manifest publisher key.")
    signature = entry.get("manifest_signature")
    verify_signature(raw, _decode(signature), key.encode())
    return raw, signature, key, platform_document(raw)


def entry_manifest(entry, selector):
    """One entry of a verified catalog for ``selector``: active, its
    manifest signed by the entry's key, and the manifest's image, TEE and (for a job) image
    version the selector's. Returns ``(manifest bytes, signature, key PEM)``."""
    _require_active_reference(entry)
    raw_manifest = _decode(entry.get("manifest"))
    key = entry.get("manifest_key")
    if not isinstance(key, str) or len(key) > 16384:
        raise ValueError("Invalid manifest publisher key.")
    verify_signature(raw_manifest, _decode(entry.get("manifest_signature")), key.encode())
    manifest = json.loads(raw_manifest)
    expected_image = (
        selector.get("artifact_id") if selector.get("runtime") == "vm" else selector.get("image")
    )
    if (
        not isinstance(manifest, dict)
        or manifest.get("image") != expected_image
        or manifest.get("tee_type") != selector.get("tee_type")
        or selector.get("runtime") == "job"
        and manifest.get("image_version") != selector.get("image_version")
    ):
        raise ValueError("Published manifest differs from its artifact selector.")
    return raw_manifest, entry["manifest_signature"], key


def _require_active_reference(value):
    """Revocation metadata is signed alongside its catalog or delegated entry."""
    if (
        value.get("revoked", False) is not False
        or value.get("status", "active") != "active"
        or value.get("revoked_at") is not None
    ):
        raise ValueError("Published connection references are revoked or inactive.")


def _own_references(path, runtime):
    """``--trust-file``, dispatched on its schema (``owner_trust.classify``): a v2 file
    (``chutes.owner-trust.v2``) is loaded with ``owner_trust.load`` (never through a symlink)
    and returned as it is; a v1 file (``chutes.connection-trust.v1``) names reference files by
    relative path, which are resolved and bounded."""
    if isinstance(path, owner_trust.OwnerTrust):
        return path
    trust = owner_trust.classify(path)
    if trust is not None:
        return trust
    path = Path(path).resolve(strict=True)
    value = json.loads(_bounded(path))
    keys = {"manifest", "manifest_signature", "manifest_key", "intent"}
    if (
        not isinstance(value, dict)
        or value.get("schema") != "chutes.connection-trust.v1"
        or set(value) - keys - {"schema"}
    ):
        raise ValueError("Unsupported owner trust file.")
    required = {"manifest", "manifest_signature", "manifest_key"} | (
        {"intent"} if runtime == "vm" else set()
    )
    if not required <= value.keys():
        raise ValueError("The owner trust file is incomplete; no published fallback is allowed.")
    result = {}
    for key in keys & value.keys():
        if not isinstance(value[key], str) or not value[key]:
            raise ValueError("Invalid owner reference path.")
        reference = (path.parent / value[key]).resolve(strict=True)
        _bounded(reference)
        result[key] = str(reference)
    return result


def active_discovery(runtime, identifier):
    value = _active.get()
    if value is None:
        return None
    if runtime == "job":
        if value["runtime"] != "job" or value["workload_id"] != identifier:
            raise ValueError("Job differs from the paired connection request.")
        return value["job"]
    if runtime == "vm":
        if value["runtime"] != "vm" or value["workload_id"] != identifier:
            raise ValueError("VM differs from the paired connection request.")
    elif identifier != value["connection"].get("server_id"):
        raise ValueError("Server differs from the paired workload connection.")
    return dict(value["connection"])


def owner_vm_request(profile, op, body):
    """``POST /api/compute/cli/owner-vm`` ``{"op": op, **body}`` with the paired session (owner
    VMs: ``connection`` answers ``chutes-owner-vm/v1/connection``; ``stop``, ``start``,
    ``delete``, ``status``, ``boot-update`` and ``report`` answer ``chutes-owner-vm/v1/vm``). The
    answer is validated by ``owner_vm``; the evidence, not the website, decides every release."""
    if not isinstance(op, str) or not re.fullmatch(r"[a-z][a-z-]{0,31}", op):
        raise ValueError("Unsupported owner VM operation.")
    credential = _load(profile)
    return _request(profile, OWNER_VM_PATH, {"op": op, **body}, credential["access_token"])


def owner_vm_image_request(profile, operation, body):
    """``POST /api/compute/cli/owner-vm/images/<operation>`` with the paired session (the website
    relays the API's ``/vm-images`` for the paired account). Refusals raise
    :class:`BrokerRefusal` with the status and code; the answer is validated by
    ``owner_vm_image``."""
    if operation not in OWNER_VM_IMAGE_OPERATIONS:
        raise ValueError("Unsupported owner VM image operation.")
    credential = _load(profile)
    return _request(
        profile, f"{OWNER_VM_PATH}/images/{operation}", body, credential["access_token"]
    )


def owner_vm_volume_request(profile, operation, body):
    """``POST /api/compute/cli/owner-vm/volumes/<operation>`` with the paired session (owner-VM data
    volumes, relayed by the website to the API's ``/operator-cloud/owner-vm-volumes``). Refusals
    raise :class:`BrokerRefusal` with the status and code; the answer is validated by
    ``owner_vm_volume_broker``. No volume key ever travels here."""
    if operation not in OWNER_VM_VOLUME_OPERATIONS:
        raise ValueError("Unsupported owner VM volume operation.")
    credential = _load(profile)
    return _request(
        profile, f"{OWNER_VM_PATH}/volumes/{operation}", body, credential["access_token"]
    )


def volume_request(profile, operation, body):
    """``POST /api/compute/cli/volumes/<operation>`` with the paired session (Google Cloud
    container volumes, which the website manages).
    Refusals raise :class:`BrokerRefusal` with the status and code; the answer is validated by
    ``volume_broker``."""
    if operation not in volume_broker.OPERATIONS:
        raise ValueError("Unsupported volume operation.")
    credential = _load(profile)
    return _request(
        profile, volume_broker.PATH_PREFIX + operation, body, credential["access_token"]
    )


def container_image_request(profile, operation, body):
    """``POST /api/compute/cli/container-images/<operation>`` with the paired session (encrypted
    container images: the website relays the validator's ``/images/encrypted-uploads`` and names
    the account's deployments that wait for their image key). Refusals raise
    :class:`BrokerRefusal` with the status and code; the answer is validated by
    ``container_image``. No image key ever travels here."""
    if operation not in CONTAINER_IMAGE_OPERATIONS:
        raise ValueError("Unsupported container image operation.")
    credential = _load(profile)
    return _request(
        profile, f"{CONTAINER_IMAGE_PATH}/{operation}", body, credential["access_token"]
    )


def vm_endpoint_image_request(profile, operation, body):
    """``POST /api/compute/cli/vm-endpoint-images/<operation>`` with the paired session (your own
    TDX VM endpoints: the website relays the validator's ``/vm-endpoint-images``). Refusals raise
    :class:`BrokerRefusal` with the status and code; the answer is validated by
    ``chutes.entrypoint.vm_endpoint``."""
    if operation not in VM_ENDPOINT_IMAGE_OPERATIONS:
        raise ValueError("Unsupported VM endpoint image operation.")
    credential = _load(profile)
    return _request(
        profile, f"{VM_ENDPOINT_IMAGE_PATH}/{operation}", body, credential["access_token"]
    )


def statement_expectations():
    """The active website connection's validated ``statement_expectations`` (the launch
    record of a Google Cloud job on SEV-SNP or TDX, or of a bare-metal pool job), or None (no
    website connection, or a job without a launch record)."""
    value = _active.get()
    return None if value is None else value.get("statement_expectations")


def statement_check_answer():
    """What the runtime statement check reads from the active website connection (one made with a
    v2 trust file; else None): the profile, the paired owner, the answer's ``expected_placement``,
    the trust file's pins, mode and receipt block, and the website's own launch record
    (``website_record``). The check runs whatever the website sends."""
    trust, presentation = _active_trust.get(), _presentation.get()
    if trust is None or presentation is None:
        return None
    value = _active.get()
    return {
        "profile": presentation["profile"],
        "owner": value["owner_id"],
        "expected_placement": value.get("expected_placement"),
        "owner_trust": owner_trust.pins(trust, _active_manifest.get()),
        "website_record": {
            "review_id": value.get("review_id"),
            "statement_expectations": value.get("statement_expectations"),
        },
        "mode": trust.mode,
        "receipt": owner_trust.receipt_context(trust) if trust.bare_metal else None,
    }


def connection_firmware_floor(trust_floor):
    """The firmware floor that applies to this connection: with a v2 Google Cloud trust file, the
    file's floor raised by the site's current signed catalog entry (None when that entry has none);
    without one, the verified manifest's own floor. An unreadable current catalog refuses
    (``firmware_floor_catalog_unavailable``)."""
    from chutes.entrypoint import container_firmware

    trust, presentation, value = _active_trust.get(), _presentation.get(), _active.get()
    if trust is None or presentation is None or value is None:
        return trust_floor
    if trust.bare_metal or trust.owner_vm:
        raise container_firmware.ContainerFirmwareRefusal(
            "firmware_floor_invalid", "a firmware floor applies only to a Google Cloud trust file"
        )
    profile = presentation["profile"]
    current = container_firmware.current_floor(
        value.get("trust_catalog"),
        trust.value["manifest"]["selector"],
        profile=profile,
        public_key=_bounded(_profile(profile)["publisher"]),
    )
    return container_firmware.effective_floor(trust_floor, current)


def fetch_runtime_evidence(job_id, nonce, purpose=None):
    """``POST /api/compute/cli/evidence`` for the job and nonce: the validator's fresh runtime
    statement bundle, relayed verbatim by the website, which verifies nothing in it. The answer
    must echo the runtime, job and nonce sent. Every failure is ``RuntimeEvidenceUnavailable``.
    ``purpose`` ``"image-key"``: the statement of the job's launch that waits
    for its image key (the validator's ``/jobs/{job_id}/image-key-evidence``)."""
    if purpose not in (None, *CONNECT_PURPOSES):
        raise RuntimeEvidenceUnavailable("the evidence purpose is not one this client asks for")
    presentation = _presentation.get()
    if presentation is None:
        raise RuntimeEvidenceUnavailable("no website connection is active")
    profile = presentation["profile"]
    try:
        credential = _load(profile)
    except (ValueError, OSError):
        raise RuntimeEvidenceUnavailable(
            "the CLI session ended; sign in again", "not_signed_in"
        ) from None
    try:
        response = _request(
            profile,
            "evidence",
            {
                "runtime": "job",
                "workload_id": job_id,
                "nonce": nonce,
                **({"purpose": purpose} if purpose == "image-key" else {}),
            },
            credential["access_token"],
        )
    except RuntimeEvidenceUnavailable:
        raise
    except requests.RequestException:
        raise RuntimeEvidenceUnavailable("the website did not answer", "site_unreachable") from None
    except ValueError:
        raise RuntimeEvidenceUnavailable("the website's answer is invalid") from None
    if (
        response.get("runtime") != "job"
        or response.get("workload_id") != job_id
        or response.get("nonce") != nonce
    ):
        raise RuntimeEvidenceUnavailable("the website's answer names another request")
    evidence = response.get("evidence")
    if not isinstance(evidence, dict):
        raise RuntimeEvidenceUnavailable("the website's answer is invalid")
    return evidence


def _deploy_selection(selector):
    """A published-catalog selection naming a ``+deploy`` image (a Google Cloud base image for
    Deploy). A heuristic only: a Deploy offer whose catalog entry names no ``+deploy`` image does
    not match it."""
    return isinstance(selector, dict) and any(
        "+deploy" in value
        for value in (selector.get("image"), selector.get("image_version"))
        if isinstance(value, str)
    )


def _review_id_answer(value):
    """The Connect answer's ``review_id`` (the review a Google Cloud job was launched from): null or
    printable text; the runtime statement check compares it with the trust file's."""
    if value is not None and (
        not isinstance(value, str) or not 1 <= len(value) <= 128 or not value.isprintable()
    ):
        raise ValueError("The website connection names an invalid review id.")
    return value


@contextmanager
def _file_manifest(trust, entry=None):
    """The v2 trust file's signed manifest (for a bare-metal file, the selected ``entry`` from
    ``OwnerTrust.manifest_for``), signature and key as private files, and the in-process snapshot
    ``verify_published_manifest`` checks them against (no cosign)."""
    if entry is None:
        manifest = trust.manifest_bytes
        signature = trust.manifest_signature.encode("ascii")
        key = trust.manifest_key.encode()
    else:
        _, manifest, signature, key = entry
        signature, key = signature.encode("ascii"), key.encode()
    with tempfile.TemporaryDirectory(prefix="chutes-trust-") as directory:
        paths = {}
        for name, data in {
            "manifest": manifest,
            "manifest_signature": signature,
            "manifest_key": key,
        }.items():
            file = Path(directory) / name
            file.write_bytes(data)
            paths[name] = str(file)
        reference = _published_manifest.set((manifest, signature, key))
        try:
            yield paths
        finally:
            _published_manifest.reset(reference)


@contextmanager
def connection_references(
    profile, runtime, identifier, trust_file=None, explicit=False, trust_file_v1=False,
    purpose=None,
    overlay=None,
):
    """The trust references of one website connection (or, without a profile, of a v1 file).

    With a v2 trust file the machine is checked against the file's manifest and the runtime
    statement against its pins; the website's catalog and selector are never read. Without one, a
    Google Cloud launch record or a published job selection whose manifest is not GCP's is refused
    (``trust_file_required``); a GPU TDX job is checked against its published GPU manifest.
    ``purpose="image-key"`` discovers a job's machine for its image key (no provisioning token)."""
    if not profile:
        reference_scope = _published_manifest.set(None)
        try:
            references = _own_references(trust_file, runtime)
            if isinstance(references, owner_trust.OwnerTrust):
                raise _needs_profile(references)
            yield references, None
        finally:
            _published_manifest.reset(reference_scope)
        return
    if purpose not in (None, *CONNECT_PURPOSES):
        raise ValueError("Unsupported connection purpose.")
    image_key = purpose == "image-key"
    volume_key = purpose == "volume-key"
    if image_key and (runtime != "job" or not isinstance(trust_file, owner_trust.OwnerTrust)):
        raise ValueError("An image-key connection is a job's, made with its v2 trust file.")
    if volume_key and runtime != "job":
        raise ValueError("A volume-key connection is a job's.")
    if overlay is not None and overlay != "ssh":
        raise ValueError("--overlay takes ssh")
    credential = _load(profile)
    body = {
        "runtime": runtime,
        "workload_id": identifier,
        "trust_mode": "owner" if trust_file or explicit else "published",
    }
    if image_key:
        body["purpose"] = "image-key"
    if volume_key:
        body["purpose"] = "volume-key"
    if runtime == "job":
        # This client checks a job's runtime statement against the owner's trust file (Google Cloud
        # SEV-SNP and TDX, and bare metal); the website refuses Connect without these flags.
        body["statement_check"] = True
        body["statement_check_tdx"] = True
        body["owner_trust"] = True
        body["statement_check_bare_metal"] = True
        if overlay is not None:
            # An SSH-only gateway peer; the answer must say the website granted it.
            body["overlay"] = overlay
    response = _request(profile, "connect", body, credential["access_token"])
    connection = response.get("connection")
    if (
        response.get("runtime") != runtime
        or response.get("workload_id") != identifier
        or response.get("owner_id") != credential["owner_id"]
        or not isinstance(connection, dict)
        or connection.get("compute_type") not in ("cpu", "gpu")
        # GPU TDX: a job on a 1-GPU TD, with its placement binding (whose 7-key shape
        # confidential._placement_binding_kind checks before any connection).
        or connection["compute_type"] == "gpu"
        and (runtime != "job" or not isinstance(connection.get("placement_binding"), dict))
    ):
        raise ValueError("The website returned a different workload identity.")
    if image_key and connection.get("provision_token") is not None:
        raise ValueError(
            "The website's image-key connection carries a provisioning token; refusing to use it."
        )
    if volume_key and overlay is None and connection.get("provision_token") is not None:
        raise ValueError(
            "The website's volume-key connection carries a provisioning token; refusing to use it."
        )
    if overlay is not None and connection.get("overlay") != overlay:
        raise ValueError(f"The website did not grant an SSH-only ({overlay}) connection.")
    if response.get("expected_gcp_identity") is not None:
        response = {
            **response,
            "expected_gcp_identity": validate_gcp_identity(response["expected_gcp_identity"]),
        }
    if response.get("statement_expectations") is not None:
        from chutes.entrypoint.runtime_statement_check import (
            validate_pool_expectations,
            validate_statement_expectations,
        )

        named = response["statement_expectations"]
        # A pool job's record has its own schema and validator.
        validator = (
            validate_pool_expectations
            if _pool_record(named)
            else validate_statement_expectations
        )
        try:
            expectations = validator(named)
        except ValueError as exc:
            raise ValueError(
                f"The website connection names invalid statement expectations ({exc})."
            ) from None
        response = {**response, "statement_expectations": expectations}
    response = {**response, "review_id": _review_id_answer(response.get("review_id"))}
    record = response.get("statement_expectations")
    pool = _pool_record(record)
    token = _active.set(response)
    trust_scope = _active_trust.set(None)
    manifest_scope = _active_manifest.set(None)
    reference_scope = _published_manifest.set(None)
    try:
        references = _own_references(trust_file, runtime) if trust_file else None
        if isinstance(references, owner_trust.OwnerTrust) and trust_file_v1:
            raise owner_trust.TrustFileRefusal(
                "trust_file_invalid",
                f"The trust file {trust_file} changed while connecting. Connect again.",
            )
        if isinstance(references, owner_trust.OwnerTrust):
            if runtime != "job":
                raise _needs_profile(references)
            if references.bare_metal:
                # The file entry the website's selector names; its pins and receipt only.
                if record is not None and not pool:
                    raise _other_platform(
                        "This trust file is for a bare-metal job, but the website names "
                        "a Google Cloud launch record for this job."
                    )
                entry = references.manifest_for(response.get("selector"))
                if entry is None:
                    raise _other_platform(
                        "The website selects a base image this bare-metal trust file has no "
                        f"entry for ({_selector_text(response.get('selector'))})."
                    )
                if _gpu_connection(response):
                    if not _gpu_manifest(entry[1]):
                        raise ValueError(NO_TRUSTED_GPU)
                    _check_gpu_count(response, entry[1])
                _active_trust.set(references)
                _active_manifest.set(entry[1])
                with _file_manifest(references, entry) as paths:
                    yield paths, response
            else:
                if pool:
                    raise _other_platform(
                        "This trust file is for a Google Cloud job, but the website names a "
                        "bare-metal pool launch record for this job."
                    )
                # The file's manifest and pins only, whatever the website sends.
                _active_trust.set(references)
                with _file_manifest(references) as paths:
                    yield paths, response
        elif references is not None:
            if pool:
                raise owner_trust.TrustFileRefusal(
                    "trust_file_v1",
                    "This is a bare-metal job: a chutes.connection-trust.v1 file cannot "
                    "check it. Connect with the trust file chutes trust save wrote when you "
                    "reviewed it.",
                )
            if record is not None:
                raise owner_trust.TrustFileRefusal(
                    "trust_file_v1",
                    "This is a Google Cloud job: a chutes.connection-trust.v1 file cannot check it. "
                    "Connect with the trust file chutes trust save wrote when you reviewed it.",
                )
            yield references, response
        elif pool:
            raise owner_trust.TrustFileRefusal(
                "trust_file_required",
                "The website names a bare-metal pool launch record for this job; Connect checks "
                "it only against the trust file you saved when you reviewed it (--trust-file). "
                "There is no fallback to the website's expectations.",
            )
        elif record is not None:
            raise owner_trust.TrustFileRefusal(
                "trust_file_required",
                "The website names a Google Cloud launch record for this job; Connect checks it "
                "only against the trust file you saved when you reviewed it (--trust-file). There "
                "is no fallback to the website's expectations.",
            )
        elif explicit:
            yield {}, response
        else:
            if runtime == "job" and _deploy_selection(response.get("selector")):
                raise owner_trust.TrustFileRefusal(
                    "trust_file_required",
                    "The website selects a Google Cloud base image from the published catalog; "
                    "Connect to a Google Cloud job needs the trust file you saved when you "
                    "reviewed it (--trust-file).",
                )
            manifest, signature, key = catalog_entry(
                response.get("trust_catalog"),
                response.get("selector"),
                profile=profile,
                public_key=_bounded(_profile(profile)["publisher"]),
            )
            if runtime == "job" and _gpu_connection(response):
                # GPU TDX: the published GPU manifest is the job's trust (catalog-manifest mode;
                # confidential verifies the TD and its GPU against it), so the GCP-only rule does
                # not apply. A GPU connection selecting anything else is refused before any contact.
                if not _gpu_manifest(manifest):
                    raise ValueError(NO_PUBLISHED_GPU)
                _check_gpu_count(response, manifest)
            elif runtime == "job" and not _gcp_manifest(manifest):
                # There is no published bare-metal base image for a job: refuse before any
                # contact with the instance.
                raise owner_trust.TrustFileRefusal("trust_file_required", NO_PUBLISHED_BARE_METAL)
            with tempfile.TemporaryDirectory(prefix="chutes-trust-") as directory:
                paths = {}
                for name, data in {
                    "manifest": manifest,
                    "manifest_signature": signature.encode(),
                    "manifest_key": key.encode(),
                }.items():
                    file = Path(directory) / name
                    file.write_bytes(data)
                    paths[name] = str(file)
                if runtime == "vm":
                    from chutes.entrypoint.vm import verify_vm_intent

                    intent = response.get("intent")
                    verify_vm_intent(intent, intent, identifier)
                    if intent["owner_user_id"] != credential["owner_id"] or intent[
                        "artifact_id"
                    ] != response["selector"].get("artifact_id"):
                        raise ValueError(
                            "The VM launch intent differs from the selected artifact/owner."
                        )
                    file = Path(directory) / "intent"
                    file.write_text(json.dumps(intent))
                    paths["intent"] = str(file)
                reference = _published_manifest.set((manifest, signature.encode(), key.encode()))
                try:
                    yield paths, response
                finally:
                    _published_manifest.reset(reference)
    finally:
        _published_manifest.reset(reference_scope)
        _active_manifest.reset(manifest_scope)
        _active_trust.reset(trust_scope)
        _active.reset(token)


@contextmanager
def volume_key_connection(profile, job_id, trust=None, *, details=False):
    """A volume-key connection to ``job_id`` (``chutes container unlock`` for an owner-held
    volume): :func:`connection_references` with ``purpose="volume-key"`` (the job's trust file
    when this computer has one, else the site's published catalog). Yields ``(paths,
    response)``."""
    with connection_references(profile, "job", job_id, trust, purpose="volume-key") as (
        paths,
        response,
    ):
        presentation = _presentation.set(
            {
                "profile": profile,
                "runtime": "job",
                "identifier": job_id,
                "policy": (
                    "Your trust file saved at review"
                    if trust is not None
                    else "This site's published trust catalog"
                ),
                "details": details is True,
            }
        )
        try:
            yield paths, response
        finally:
            _presentation.reset(presentation)


@contextmanager
def image_key_connection(profile, job_id, trust, *, details=False):
    """An image-key connection to ``job_id`` (``chutes image unlock``, Connect's key delivery):
    :func:`connection_references` with ``purpose="image-key"`` and the job's loaded v2 trust file,
    and the presentation a website connection command has, so the runtime statement check reads
    the file's pins exactly as Connect does. Yields ``(paths, response)``."""
    with connection_references(profile, "job", job_id, trust, purpose="image-key") as (
        paths,
        response,
    ):
        presentation = _presentation.set(
            {
                "profile": profile,
                "runtime": "job",
                "identifier": job_id,
                "policy": "Your trust file saved at review",
                "details": details is True,
            }
        )
        try:
            yield paths, response
        finally:
            _presentation.reset(presentation)


# The refusal of a published job selection whose verified manifest is not GCP's.
NO_PUBLISHED_BARE_METAL = (
    "The website selects a bare-metal base image for this job: Connect to a bare-metal "
    "job checks it only against the trust file you saved when you reviewed it (--trust-file). "
    "There is no fallback to the published base image."
)


def _pool_record(record) -> bool:
    """A Connect answer's ``statement_expectations`` naming a bare-metal pool job."""
    from chutes.entrypoint.runtime_statement_check import POOL_EXPECTATIONS_SCHEMA

    return isinstance(record, dict) and record.get("schema") == POOL_EXPECTATIONS_SCHEMA


# GPU TDX: the refusal of a GPU connection whose published selection is not a GPU TDX manifest.
NO_PUBLISHED_GPU = (
    "The website names a GPU TDX job, but the published reference it selects is not a bare-metal "
    "Intel TDX GPU manifest; refusing to connect."
)


NO_TRUSTED_GPU = (
    "The website names a machine with GPUs, but the reference your trust file holds for it is for one "
    "without. Nothing was sent to the machine."
)


def _gpu_connection(response) -> bool:
    """A Connect answer naming a GPU TDX job (``connection.compute_type`` ``"gpu"``)."""
    connection = response.get("connection") if isinstance(response, dict) else None
    return isinstance(connection, dict) and connection.get("compute_type") == "gpu"


def _gpu_manifest(raw_manifest) -> bool:
    """GPU TDX: the verified published manifest is a bare-metal Intel TDX manifest of a GPU image
    with a ``gpu`` block (chutes-attest then requires the owner's GPU evidence and NVIDIA's
    verdict, ``_verify_owner_gpu``). Exact strings, as in ``_gcp_manifest``."""
    try:
        document = json.loads(raw_manifest)
    except ValueError:
        return False
    return (
        isinstance(document, dict)
        and isinstance(document.get("gpu"), dict)
        and document.get("provider") == "bare-metal"
        and document.get("tee_type") == "tdx"
        and isinstance(document.get("image"), str)
        and document["image"].startswith("chutes-gpu-")
    )


def _check_gpu_count(response, raw_manifest) -> None:
    """The GPUs the job was ordered with (the connection's ``gpu_count``, and ``gpu_identifier``
    from a site that rents more than one kind) against the ones its signed manifest names, before
    any contact with the machine."""
    ordered = response["connection"].get("gpu_count")
    if type(ordered) is not int or not 1 <= ordered <= 64:
        raise ValueError(
            "The website does not say how many GPUs this container was ordered with, so your client "
            "cannot check them. Nothing was sent to the machine."
        )
    gpu = json.loads(raw_manifest)["gpu"]
    signed = gpu.get("count")
    if signed != ordered:
        raise ValueError(
            f"This container was ordered with {ordered} GPU{'s' if ordered > 1 else ''}, but the "
            f"website names the reference of a machine with {signed}. Nothing was sent to the machine."
        )
    # A site that doesn't say which GPU rents the H200 only.
    if gpu.get("identifiers") != [response["connection"].get("gpu_identifier", "h200")]:
        raise ValueError(
            "The website names the reference of a machine with another GPU than this container was "
            "ordered with. Nothing was sent to the machine."
        )


def _gcp_manifest(raw_manifest) -> bool:
    """The verified published manifest's ``provider`` is exactly the string ``"gcp"`` (no
    strip, no case folding; chutes-attest treats any other spelling as non-GCP)."""
    try:
        document = json.loads(raw_manifest)
    except ValueError:
        return False
    provider = document.get("provider") if isinstance(document, dict) else None
    return isinstance(provider, str) and provider == "gcp"


def _selector_text(selector) -> str:
    if isinstance(selector, dict) and all(
        isinstance(selector.get(key), str) for key in ("image", "image_version")
    ):
        return f"{selector['image']} {selector['image_version']}"
    return "no valid selector"


def _other_platform(text):
    return owner_trust.TrustFileRefusal(
        "trust_file_other_platform",
        f"{text} Connect with the trust file you saved when you reviewed this job.",
    )


def _file_kind(trust) -> str:
    """The v2 trust file's kind as the refusals name it (its mode)."""
    if getattr(trust, "owner_vm", False):
        return "An owner-VM trust file"
    return "A bare-metal trust file" if trust.bare_metal else "A Google Cloud trust file"


def _needs_profile(trust):
    return owner_trust.TrustFileRefusal(
        "trust_file_needs_profile",
        f"{_file_kind(trust)} connects a job through the website: use --job <job id> with "
        "--profile vms.",
    )


def _local_trust_checks(runtime, profile, trust_file, identifier, arguments):
    """Trust-file checks before any request (connect and ssh, not --down). A v2 ``--trust-file`` is
    loaded and returned; it needs a profile and a job, the file's profile and origin, no receipt
    mode, ``--job`` equal to its job id and the paired owner. Otherwise a ``--job`` whose trust file
    is in this computer's trust directory refuses (``trust_file_required``), so a saved job never
    reaches ``/connect``, discovery or the guest without its file."""
    trust = owner_trust.classify(trust_file) if trust_file else None
    if trust is not None and trust.owner_vm:
        # Owner VMs: chutes vm connect/unlock read the owner state; no job path reads this file.
        raise owner_trust.TrustFileRefusal(
            "trust_file_other_platform",
            f"This trust file is for the owner-administered VM {trust.job_id}: use vms vm "
            f"connect {trust.job_id}.",
        )
    if trust is not None:
        if not profile or runtime != "job":
            raise _needs_profile(trust)
        origin = _profile(profile)["origin"]
        problem = owner_trust.profile_problem(trust, profile, origin)
        if problem is not None:
            saved = trust.value["saved"]["profile"]
            raise owner_trust.TrustFileRefusal(
                "trust_file_other_profile",
                f"This trust file was {problem}: it holds the references of the website it was "
                f"saved from. Connect with --profile {saved}, or save this job's trust file under "
                f"--profile {profile} (chutes trust save --profile {profile} --review <review id>) "
                "and connect with that file.",
            )
        if _receipt_mode(arguments):
            raise owner_trust.TrustFileRefusal(
                "trust_file_receipt_mode",
                f"{_file_kind(trust)} checks the runtime statement; it is not used with "
                "--require-receipt or any receipt flag.",
            )
        if identifier != trust.job_id:
            same = owner_trust.canonical_uuid(identifier) == trust.job_id
            raise owner_trust.TrustFileRefusal(
                "trust_file_other_job",
                f"Use the job id exactly as saved in the trust file: {trust.job_id}."
                if same
                else f"This trust file is for job {trust.job_id}, not {identifier}.",
            )
        if _load(profile).get("owner_id") != trust.owner:
            raise owner_trust.TrustFileRefusal(
                "trust_file_other_owner",
                "This trust file was saved for another account than the paired CLI session's.",
            )
        return trust
    if runtime == "job":
        path = owner_trust.local_file(identifier)
        if path is not None:
            canonical = owner_trust.canonical_uuid(identifier)
            raise owner_trust.TrustFileRefusal(
                "trust_file_required",
                f"This job's trust file is on this computer: {path}. Connect with --job "
                f"{canonical} --trust-file {path}.",
            )
    return None


def validate_gcp_identity(value):
    """The GCE instance identity a website connection names, checked with exactly the rules of
    ``confidential._load_gcp_identity`` (chutes-attest's intent grammar): the three required
    names, only the two optional ones besides, positive integer ids and nonempty strings. The
    connection only names this identity; the verifier compares it with the Google-signed AK
    certificate."""
    from chutes.entrypoint.confidential import _GCP_IDENTITY_OPTIONAL, _GCP_IDENTITY_REQUIRED

    problem = None
    if not isinstance(value, dict):
        problem = "expected a JSON object"
    elif not _GCP_IDENTITY_REQUIRED <= set(value) or (
        set(value) - _GCP_IDENTITY_REQUIRED - _GCP_IDENTITY_OPTIONAL
    ):
        problem = "it must name expected_project_id, expected_zone and expected_instance_id"
    else:
        for name, item in value.items():
            if name in ("expected_instance_id", "expected_project_number"):
                if type(item) is not int or item < 1:
                    problem = f"{name} must be a positive integer"
                    break
            elif not isinstance(item, str) or not item:
                problem = f"{name} must be a nonempty string"
                break
    if problem is not None:
        raise ValueError(
            f"The website connection names an invalid GCE instance identity: {problem}."
        )
    return dict(value)


_RECEIPT_KEYS = (
    "receipt",
    "intent",
    "receipt_key",
    "provenance_key",
    "l0_publisher_keys",
    "transparency_checkpoint",
    "transparency_entries",
    "evidence_url",
)


def _receipt_mode(arguments):
    """The connection commands' own receipt-mode rule (``instance_connect``/``instance_ssh``)."""
    return arguments.get("require_receipt") is True or any(
        isinstance(arguments.get(key), str) for key in _RECEIPT_KEYS
    )


@contextmanager
def _gcp_identity_argument(arguments, parameters, discovered):
    """Hand the website connection's GCE identity to the command as its ``--gcp-identity`` file,
    checked by the command's own rule. An explicit ``--gcp-identity`` overrides discovery and must
    equal it when both are present; it is read once, and the command gets a private copy of what was
    compared, never the user's path. Receipt mode uses the intent's identity; a command with no
    identity check refuses one."""
    if discovered is None:
        yield
        return
    if "gcp_identity" not in parameters:
        raise ValueError(
            "This command cannot check the GCE instance identity the website connection names; "
            "refusing to connect."
        )
    if _receipt_mode(arguments):
        yield
        return
    explicit = arguments.get("gcp_identity")
    if isinstance(explicit, str):
        from chutes.entrypoint.confidential import _load_gcp_identity

        if _load_gcp_identity(explicit) != discovered:
            raise ValueError(
                "--gcp-identity differs from the GCE instance identity the website connection "
                "names; refusing to connect."
            )
    # The identity the command verifies with, discovery's or the equal explicit snapshot, in a
    # private mode-0600 file under a fresh mode-0700 directory.
    with tempfile.TemporaryDirectory(prefix="chutes-gcp-identity-") as directory:
        path = Path(directory) / "gcp-identity.json"
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w") as stream:
            json.dump(discovered, stream)
        arguments["gcp_identity"] = str(path)
        yield


# A GCP SEV-SNP guest's /vtpm/quote can answer 404 for a while after a reset, or 503 with
# Retry-After while its quoter fails: retried every 10 s (at least Retry-After) for at most 120 s.
VTPM_QUOTE_RETRY_INTERVAL_SECONDS = 10
VTPM_QUOTE_RETRY_WINDOW_SECONDS = 120
# The verifier's own row for a failed /vtpm/quote fetch (chutes-attest verifier._verify_gcp_vtpm)
# carrying httpx's status text for a 404 or a 503.
_VTPM_QUOTE_RETRYABLE = re.compile(
    r"could not fetch/parse GCE vTPM quote: (?:Client error '404 |Server error '503 )"
)
# The retry's clock and sleep (module names, so a test can drive the window without waiting).
_monotonic = time.monotonic
_sleep = asyncio.sleep


def _runs_vtpm(manifest):
    """A GCP SEV-SNP manifest: the verifier's vTPM step runs (``_gcp_identity_split``'s rule)."""
    from chutes.entrypoint.confidential import _SNP_TEE_TYPES

    tee_type = (getattr(manifest, "tee_type", "tdx") or "tdx").strip().lower()
    snp = getattr(manifest, "snp", None)
    return tee_type in _SNP_TEE_TYPES and snp is not None and bool(getattr(snp, "vtpm_pcrs", None))


def vtpm_quote_retryable(result):
    """True only when the sole failed check is the verifier's /vtpm/quote fetch answering 404 or
    503."""
    if getattr(result, "passed", True) is not False:
        return False
    failed = [
        check
        for check in getattr(result, "checks", None) or []
        if getattr(check, "passed", None) is not True
    ]
    return (
        len(failed) == 1
        and getattr(failed[0], "name", None) == "vtpm_quote"
        and _VTPM_QUOTE_RETRYABLE.match(str(getattr(failed[0], "detail", ""))) is not None
    )


async def verify_with_vtpm_quote_retry(verify, manifest):
    """Run ``verify()`` (one full chutes-attest verification) and return its result. Only in a
    website-profile connection to a GCP SEV-SNP guest is a result whose sole failure is a
    /vtpm/quote 404 or 503 retried, with a fresh verification every 10 s within 120 s of the first
    one's start; a late verdict is never used, and the last 404 or 503 result is returned as it is
    (a refusal)."""
    if _active.get() is None or not _runs_vtpm(manifest):
        return await verify()
    deadline = _monotonic() + VTPM_QUOTE_RETRY_WINDOW_SECONDS
    result = await verify()
    while vtpm_quote_retryable(result):
        if _monotonic() + VTPM_QUOTE_RETRY_INTERVAL_SECONDS >= deadline:
            return result
        typer.echo(
            "The guest's GCE vTPM quote is unavailable (HTTP 404 or 503); verifying again in "
            f"{VTPM_QUOTE_RETRY_INTERVAL_SECONDS} s.",
            err=True,
        )
        await _sleep(VTPM_QUOTE_RETRY_INTERVAL_SECONDS)
        remaining = deadline - _monotonic()
        if remaining <= 0:
            return result
        retry = asyncio.ensure_future(verify())
        done, _ = await asyncio.wait({retry}, timeout=remaining)
        if retry not in done or _monotonic() > deadline:
            # Still running at the deadline, or answered after it: cancel and discard.
            retry.cancel()
            await asyncio.gather(retry, return_exceptions=True)
            typer.echo(
                "The retry window for the guest's GCE vTPM quote closed before a verdict "
                f"({VTPM_QUOTE_RETRY_WINDOW_SECONDS} s); refusing with the HTTP 404 or 503 "
                "recorded.",
                err=True,
            )
            return result
        # A verifier error during a retry propagates exactly as from the first verification.
        result = retry.result()
    return result


def with_connection_profile(runtime):
    """Scope the website's connection discovery to one existing connection command, preserving
    its checks."""

    def decorate(function):
        signature = inspect.signature(function)

        @wraps(function)
        def wrapped(*args, **kwargs):
            bound = signature.bind(*args, **kwargs)
            profile, trust_file = bound.arguments.get("profile"), bound.arguments.get("trust_file")
            profile = profile if isinstance(profile, str) else None
            trust_file = trust_file if isinstance(trust_file, (str, Path)) else None
            if bound.arguments.get("down") is True:
                return function(*args, **kwargs)
            if profile is None and not any(bound.arguments.get(key) for key in NATIVE_OVERRIDES):
                # The installation's default website (none without a site marker: direct mode).
                # A direct-mode override (--host, --instance, --provision-token) keeps direct mode.
                try:
                    profile = default_profile()
                except ValueError as exc:
                    cli_contract.fail(exc, exit_code=cli_contract.EXIT_USAGE)
                if profile is not None:
                    bound.arguments["profile"] = profile
            identifier = bound.arguments.get("vm_id" if runtime == "vm" else "job")
            explicit_keys = {
                "manifest",
                "manifest_signature",
                "manifest_key",
                "manifest_bundle",
                "manifest_identity",
                "manifest_oidc_issuer",
                "receipt",
                "intent",
                "receipt_key",
                "provenance_key",
                "l0_publisher_keys",
                "transparency_checkpoint",
                "transparency_entries",
                "evidence_url",
            }
            explicit = any(
                isinstance(bound.arguments.get(key), (str, Path)) for key in explicit_keys
            )
            if trust_file and explicit:
                raise typer.BadParameter("Choose --trust-file or individual trust flags, not both.")
            try:
                # The v2 file's checks and the local binding, before any request.
                trust = _local_trust_checks(
                    runtime, profile, trust_file, identifier, bound.arguments
                )
            except (ValueError, OSError) as exc:
                cli_contract.fail(exc)
            if not profile and not trust_file:
                return function(*args, **kwargs)
            if profile and (
                not identifier
                or bound.arguments.get("host")
                or bound.arguments.get("instance")
                or bound.arguments.get("provision_token")
            ):
                raise typer.BadParameter(
                    "Website profiles connect an exact --job or VM ID without host/token overrides."
                )
            if (
                profile
                and isinstance(trust, owner_trust.OwnerTrust)
                and owner_trust.image_encryption(trust) is not None
            ):
                # Encrypted images: a job that waits for its image key gets it first, from this
                # computer, after the image-key verification (``image_unlock``); Connect then
                # requires the statement's key state ``applied``.
                from chutes.entrypoint import image_unlock

                try:
                    image_unlock.deliver_before_connect(
                        profile, trust, details=bound.arguments.get("details") is True
                    )
                except (typer.Exit, typer.Abort):
                    raise  # the verifier printed its refusal (click's Exit is a RuntimeError)
                except (ValueError, OSError, RuntimeError, requests.RequestException) as exc:
                    cli_contract.fail(exc)
            try:
                with (
                    connection_references(
                        profile,
                        runtime,
                        identifier,
                        trust if trust is not None else trust_file,
                        explicit=explicit,
                        trust_file_v1=trust is None and trust_file is not None,
                        # Only a command given --overlay passes it on.
                        **(
                            {"overlay": bound.arguments["overlay"]}
                            if isinstance(bound.arguments.get("overlay"), str)
                            else {}
                        ),
                        # Owner-held volume keys: the gateway's unlock hop (--volume-key-wait).
                        **(
                            {"purpose": "volume-key"}
                            if bound.arguments.get("volume_key_wait") is True
                            else {}
                        ),
                    ) as (paths, response),
                    _gcp_identity_argument(
                        bound.arguments,
                        signature.parameters,
                        (response or {}).get("expected_gcp_identity"),
                    ),
                ):
                    bound.arguments.update(paths)
                    presentation = _presentation.set(
                        {
                            "profile": profile,
                            "runtime": runtime,
                            "identifier": identifier,
                            "policy": (
                                "Your trust file saved at review"
                                if trust is not None
                                else "Owner-supplied trust references"
                                if trust_file or explicit
                                else "This site's published trust catalog"
                            ),
                            # connection_references' trust_mode "published".
                            "published": trust is None and not trust_file and not explicit,
                            "details": bound.arguments.get("details") is True,
                        }
                        if profile
                        else None
                    )
                    try:
                        return function(*bound.args, **bound.kwargs)
                    finally:
                        _presentation.reset(presentation)
            except (ValueError, OSError, requests.RequestException) as exc:
                cli_contract.fail(exc)

        return wrapped

    return decorate
