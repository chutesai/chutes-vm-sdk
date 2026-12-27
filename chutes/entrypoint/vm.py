"""Owner VM commands. Discovery locates guests; customer trust verifies them.

Owner-administered VMs add ``unlock``, ``start``, ``key-backup``, ``key-restore``,
``boot-update``, ``firmware-index refresh``, ``image import|list|delete`` and ``volume``; and
``connect``, ``stop`` and ``delete`` act on an owner VM when this computer holds its owner state
(``~/.chutes/owner-vm/<vm_id>.json``). Every other VM uses the BYOVM commands."""
from __future__ import annotations

import asyncio
import contextlib
import functools
import hashlib
import inspect
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Annotated, List, Optional
from uuid import UUID

import typer

from chutes import cli_contract
from chutes.config import get_config
from chutes.util.api import api_session
from chutes.util.auth import sign_request
from chutes.entrypoint.website_auth import (
    with_connection_profile, active_discovery, print_connection_summary, profile_ssh_identity,
    _retry_after, NATIVE_PROFILE_HELP, profile_flag, required_profile, resolve_profile,
)

vm_app = typer.Typer(no_args_is_help=True)
MAX_DOCUMENT = 2 * 1024 * 1024


_OWNER_PROFILE_HELP = (
    "Owner VM: the website its owner state was saved under (vms). Optional: the state "
    "names it, and another is refused."
)


def read_document(path: Path):
    with path.open("rb") as stream:
        data = stream.read(MAX_DOCUMENT + 1)
    if len(data) > MAX_DOCUMENT:
        raise ValueError("document exceeds 2 MiB")
    return json.loads(data)


def _id(value: str) -> str:
    if str(UUID(value)) != value:
        raise typer.BadParameter("expected a canonical UUID")
    return value


class ApiRefusal(RuntimeError):
    """An API answer outside 2xx. It keeps the HTTP ``status``, the body's ``detail.code``
    (pattern-checked, or None) and the ``Retry-After`` seconds (or None) for a caller that acts
    on one (the owner-VM image store's retries)."""

    def __init__(self, text, status, code=None, retry_after=None):
        super().__init__(text)
        self.status, self.code, self.retry_after = status, code, retry_after


def _api_code(data) -> Optional[str]:
    try:
        detail = json.loads(data).get("detail")
    except (ValueError, AttributeError):
        return None
    code = detail.get("code") if isinstance(detail, dict) else None
    return code if isinstance(code, str) and re.fullmatch(r"[a-z0-9_]{1,64}", code) else None


async def _request_async(method: str, path: str, payload=None):
    headers, body = sign_request(payload=payload, method=method, path=path)
    async with api_session(get_config()) as session:
        async with session.request(method, path, data=body, headers=headers) as response:
            data = bytearray()
            async for part in response.content.iter_chunked(65536):
                data.extend(part)
                if len(data) > MAX_DOCUMENT:
                    raise RuntimeError("API response exceeds 2 MiB")
            if not 200 <= response.status < 300:
                # Responses cannot include submitted owner secrets: those never enter this API.
                raise ApiRefusal(
                    f"{method} {path}: HTTP {response.status}: {data.decode(errors='replace')[:4096]}",
                    response.status, _api_code(data), _retry_after(response),
                )
            return json.loads(data) if data else {}


def request(method, path, payload=None):
    try:
        return asyncio.run(_request_async(method, path, payload))
    except (ValueError, RuntimeError, OSError) as exc:
        cli_contract.fail(exc)


def _print(value, kind="vm_api", id=None):
    """An API answer: printed as JSON, and with ``--json`` the result object's ``data``."""
    typer.echo(json.dumps(value, indent=2, sort_keys=True))
    cli_contract.result(kind, id, data=value)


YES_HELP = "Do it without asking (needed without a terminal)."
PASSPHRASE_FILE_HELP = "Read the passphrase from this file (- for standard input) instead of asking."
PASSPHRASE_FD_HELP = "Read the passphrase from this open file descriptor instead of asking."


def _destructive(prompt: str, yes: bool, what: str) -> None:
    """A destructive command's confirmation: ``--yes`` (or ``CHUTES_VMS_YES=1``), else asked on a
    terminal; refused without one (``confirmation_required``, exit 2)."""
    if not cli_contract.confirm(prompt, yes=yes, what=what):
        cli_contract.fail(cli_contract.CliError("declined", "Nothing was changed."))


@vm_app.command("register")
def register(name: str, artifact_version: str, provenance: Path, signature: Path, public_key: Path):
    """Register customer-signed provenance; no owner-controlled download URLs."""
    _print(request("POST", "/vm/artifacts", {
        "name": name, "artifact_version": artifact_version,
        "provenance": read_document(provenance),
        "provenance_signature": signature.read_text().strip(),
        "provenance_public_key_pem": public_key.read_text(),
    }))


@vm_app.command("upload-session")
def upload_session(artifact_id: str):
    """Request platform-owned upload targets for a draft artifact."""
    _print(request("POST", f"/vm/artifacts/{_id(artifact_id)}/upload-session", {}))


@vm_app.command("publish")
def publish(artifact_id: str):
    _print(request("POST", f"/vm/artifacts/{_id(artifact_id)}/publish", {}))


@vm_app.command("list")
def list_artifacts(
    profile: Optional[str] = typer.Option(None, help="The website: vms. Default: the site this client was installed for."),
    label: Optional[List[str]] = typer.Option(None, "--label", help="Owner VMs with this label: k=v or k (repeat)."),
):
    """Your owner VMs on the website (with a website profile); without one, the Chutes API's VM
    artifacts."""
    site = None
    try:
        site = resolve_profile(profile)
    except ValueError as exc:
        cli_contract.fail(exc, exit_code=cli_contract.EXIT_USAGE)
    if site is not None:
        from chutes.entrypoint import vms_vms

        return vms_vms.list_vms(profile=site, labels=label)
    _print(request("GET", "/vm/artifacts"))


@vm_app.command("platform-contracts")
def platform_contracts(
    channel: str = "stable",
    allow_development_platform: Annotated[bool, typer.Option(
        "--allow-development-platform",
        help="Explicitly request development platform contracts; qualification is still reported.",
    )] = False,
    compute_type: str = "cpu",
):
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", channel):
        raise typer.BadParameter("invalid release channel")
    path = f"/vm/platform-contracts?channel={channel}"
    if compute_type not in {"cpu", "gpu"}:
        raise typer.BadParameter("expected CPU or GPU compute type")
    if compute_type == "gpu":
        path += "&compute_type=gpu"
    if allow_development_platform:
        path += "&allow_development_platform=true"
    _print(request("GET", path))


@vm_app.command("inspect-artifact")
def inspect_artifact(artifact_id: str):
    _print(request("GET", f"/vm/artifacts/{_id(artifact_id)}"))


@vm_app.command("revoke")
def revoke(artifact_id: str, yes: bool = typer.Option(False, "--yes", help=YES_HELP)):
    _destructive(f"Revoke VM artifact {artifact_id}?", yes, "Revoking an artifact")
    _print(request("DELETE", f"/vm/artifacts/{_id(artifact_id)}"))


@vm_app.command("launch")
def launch(artifact_id: str, name: str, tee_type: str, vcpus: int, memory_mib: int,
           scratch_gb: int = 10, mounts: Optional[Path] = None,
           allow_external_egress: bool = False, compute_type: str = "cpu",
           gpu_profile_id: Optional[str] = None, gpu_shape_id: Optional[str] = None):
    if tee_type not in {"tdx", "sev-snp"}:
        raise typer.BadParameter("VMs require TDX or SEV-SNP on bare metal")
    selection = _compute_selection(compute_type, tee_type, gpu_profile_id, gpu_shape_id)
    declarations = read_document(mounts) if mounts else []
    if not isinstance(declarations, list):
        raise typer.BadParameter("mount document must be an array")
    _print(request("POST", "/vm/workloads", {
        "artifact_id": _id(artifact_id), "name": name, "tee_type": tee_type,
        "vcpus": vcpus, "memory_mib": memory_mib, "scratch_gb": scratch_gb,
        "mounts": declarations, "allow_external_egress": allow_external_egress,
        **selection,
    }))


def _compute_selection(compute_type, tee_type, profile_id, shape_id):
    """GPU selection names one signed physical profile and shape, never just CPU/RAM."""
    if compute_type == "cpu" and profile_id is None and shape_id is None:
        return {}
    if (compute_type != "gpu" or tee_type != "tdx"
            or not all(isinstance(value, str) and re.fullmatch(
                r"[a-z0-9][a-z0-9-]{0,63}", value
            ) for value in (profile_id, shape_id))):
        raise typer.BadParameter("GPU VMs require TDX and exact --gpu-profile-id/--gpu-shape-id")
    return {"compute_type": "gpu", "gpu_profile_id": profile_id, "gpu_shape_id": shape_id}


def _gpu_artifact_selector(profile_id, shape_id):
    encoded = json.dumps({"profile_id": profile_id, "shape_id": shape_id},
                         sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return "gpu-" + hashlib.sha256(encoded).hexdigest()


@vm_app.command("list-workloads")
def list_workloads():
    _print(request("GET", "/vm/workloads"))


@vm_app.command("inspect")
def inspect_vm(
    vm_id: str,
    profile: Optional[str] = typer.Option(
        None,
        help="The website of an owner-administered VM (vms). Default: its owner state's website, "
        "else the site this client was installed for; without either, the Chutes API.",
    ),
):
    """Show a VM. An owner-administered VM is read through the website it was saved under (its
    owner state on this computer names it) or, without that state, through this client's default
    website or --profile: the platform's status of the VM. Otherwise the Chutes API's record."""
    from chutes.entrypoint import owner_vm, owner_vm_state

    if _owner_vm(vm_id):
        with _owner_errors():
            state = _owner_state(vm_id, profile)
            _print(owner_vm.BrokerPlatform(state["profile"]).act(state, "status"), "vm", state["vm_id"])
        return
    with _owner_errors():
        site = resolve_profile(profile)
        if site is not None:
            canonical = owner_vm_state.canonical_uuid(vm_id)
            if canonical is None:
                raise owner_vm.OwnerVmRefusal("vm_id_invalid", "a VM id is a UUID")
            _print(owner_vm.BrokerPlatform(site).act({"vm_id": canonical}, "status"), "vm", canonical)
            return
    _print(request("GET", f"/vm/workloads/{_id(vm_id)}"))


def _native_vm(profile):
    """A VM without owner state on this computer is the Chutes API's: no --profile there."""
    if isinstance(profile, str):
        raise typer.BadParameter(
            "--profile is for an owner-administered VM whose owner state is on this computer"
        )


def _site_vm(vm_id, profile):
    """A VM this computer holds no owner state for, on the website this client uses (one that
    unlocks over SSH, or whose keys another computer holds): ``(site, VM id)``; None without a
    website (the Chutes API's VM)."""
    from chutes.entrypoint import owner_vm, owner_vm_state

    site = resolve_profile(profile)
    if site is None:
        return None
    canonical = owner_vm_state.canonical_uuid(vm_id)
    if canonical is None:
        raise owner_vm.OwnerVmRefusal("vm_id_invalid", "a VM id is a UUID")
    return site, canonical


def _site_action(site, vm_id, op):
    """Stop, Start or Delete of a website VM without owner state here: the website's own action
    for the account that launched it; no key leaves or is forgotten on this computer."""
    from chutes.entrypoint import owner_vm

    answer = owner_vm.BrokerPlatform(site).act({"vm_id": vm_id}, op)
    if op == "delete":
        answer = owner_vm.BrokerPlatform(site).act({"vm_id": vm_id}, "status")
    cli_contract.result("vm", vm_id, state=answer["state"], vm=answer)
    typer.echo(f"{op}: the VM is {answer['state']}")
    if op == "stop":
        _say_disk(site, vm_id)
    line = owner_vm.stop_line(answer)
    if line:
        typer.echo(line)
    return answer


def _say_disk(site, vm_id):
    """After a Stop of a VM with GPUs: how long its disk is kept, which only such a VM loses."""
    from chutes.entrypoint import vms_gpus, vms_vms

    current = vms_vms.with_gpus(site, vm_id)
    line = vms_gpus.kept_line(current) if current is not None else None
    if line:
        typer.echo(line)


@vm_app.command("stop")
def stop(vm_id: str, profile: Optional[str] = typer.Option(None, help=_OWNER_PROFILE_HELP)):
    """Stop a VM (an owner-administered VM keeps its OS volume)."""
    if _owner_vm(vm_id):
        return _owner_action(vm_id, "stop", profile)
    with _owner_errors():
        found = _site_vm(vm_id, profile)
        if found is not None:
            return _site_action(*found, "stop")
    _native_vm(profile)
    _print(request("POST", f"/vm/workloads/{_id(vm_id)}/stop", {}))


@vm_app.command("relaunch")
def relaunch(vm_id: str):
    _print(request("POST", f"/vm/workloads/{_id(vm_id)}/relaunch", {}))


@vm_app.command("delete")
def delete(
    vm_id: str,
    profile: Optional[str] = typer.Option(None, help=_OWNER_PROFILE_HELP),
    yes: bool = typer.Option(False, "--yes", help=YES_HELP),
    forget_keys: Optional[bool] = typer.Option(
        None, "--forget-keys/--keep-keys",
        help="Owner VM whose host is unreachable (its disk is erased when the host returns): forget "
        "its keys on this computer now, or keep them. Default: ask on a terminal, else keep them.",
    ),
):
    """Request durable teardown; history and unresolved custody remain retained. An
    owner-administered VM (stopped only) is deleted with its OS volume, then this computer's state
    for it is removed after the read-back."""
    prompt = f"Delete VM {vm_id}? Its OS volume and what it holds are erased."
    if _owner_vm(vm_id):
        with _owner_errors():
            _owner_state(vm_id, profile)  # this computer's state and its website, before asking
        _destructive(prompt, yes, "Deleting a VM")
        return _owner_delete(vm_id, profile, forget_keys=forget_keys)
    with _owner_errors():
        found = _site_vm(vm_id, profile)
    if found is not None:
        _destructive(prompt, yes, "Deleting a VM")
        with _owner_errors():
            return _site_action(*found, "delete")
    _native_vm(profile)
    _destructive(prompt, yes, "Deleting a VM")
    _print(request("DELETE", f"/vm/workloads/{_id(vm_id)}"))


def _discover_vm(vm_id: str):
    result = active_discovery("vm", vm_id)
    if result is None:
        result = request("GET", f"/vm/workloads/{_id(vm_id)}/connection")
    # Omission is an explicit lack of capability, never the CPU job default 2202.
    result.setdefault("ssh_port", None)
    return result


def manifest_from_vm_artifact(artifact: dict, profile_id: str) -> dict:
    """Pure projection; signature and customer approval are separate requirements."""
    provenance = artifact.get("provenance", artifact)
    gpu_artifact = (provenance.get("schema") == "chutes.vm-artifact-provenance.v2"
                    and provenance.get("version") == 2
                    and provenance.get("compute_type") == "gpu"
                    and provenance.get("tee_type") == "tdx")
    if not gpu_artifact and (
        provenance.get("schema") != "chutes.vm-artifact-provenance.v1"
        or provenance.get("compute_type", "cpu") != "cpu"
    ):
        raise ValueError("unsupported VM provenance")
    rows = [row for row in artifact["measurements"] if row["profile_id"] == profile_id]
    if len(rows) != 1:
        raise ValueError("one exact measured VM profile is required")
    values = rows[0]["values"]
    result = {"schema_version": 1, "image": artifact.get("artifact_id", provenance["artifact_name"]),
              "image_version": artifact["artifact_version"], "provider": "bare-metal",
              "tee_type": provenance["tee_type"]}
    if result["tee_type"] == "tdx":
        runtime = values.get("runtime_rtmrs")
        result["measurements"] = {"mrtd": values["mrtd"], **(
            {f"rtmr{i}": runtime[f"RTMR{i}"] for i in range(4)} if runtime else
            {"rtmr0": values["rtmr0"], "rtmr1": values["rtmr1"],
             "rtmr2": values["rtmr2"], "rtmr3": values["runtime_rtmr3"]})}
    elif result["tee_type"] == "sev-snp":
        result["snp"] = {key: values[key] for key in (
            "measurement", "policy", "processor_model", "min_tcb", "expected_vmpl")}
    else:
        raise ValueError("unsupported VM TEE")
    if gpu_artifact:
        gpu = rows[0].get("gpu")
        if (not isinstance(gpu, dict)
                or set(gpu) != {"count", "identifiers", "profile_id", "profile_contract_sha256",
                                "shape_id", "guest_pci_slots", "management_mode", "trust_mode"}
                or gpu["management_mode"] != "platform" or gpu["trust_mode"] != "td-native"
                or profile_id != _gpu_artifact_selector(gpu["profile_id"], gpu["shape_id"])):
            raise ValueError("one exact platform-managed GPU policy is required")
        _compute_selection("gpu", "tdx", gpu["profile_id"], gpu["shape_id"])
        result["gpu"] = dict(gpu)
    return result


@vm_app.command("manifest")
def project_manifest(provenance: Path, profile_id: str, output: Path):
    """Project a profile locally. Sign the resulting manifest before connecting."""
    data = manifest_from_vm_artifact(read_document(provenance), profile_id)
    with output.open("x") as stream:
        json.dump(data, stream, sort_keys=True, separators=(",", ":"))


def verify_vm_intent(expected, observed, vm_id):
    fields = {"vm_id", "artifact_id", "owner_user_id", "launch_generation", "mount_declarations_sha256"}
    if not isinstance(expected, dict) or set(expected) != fields or expected["vm_id"] != vm_id:
        raise ValueError("VM intent must contain the exact owner-approved placement fields")
    if type(expected["launch_generation"]) is not int or expected["launch_generation"] < 1:
        raise ValueError("VM intent requires a positive launch generation")
    if not re.fullmatch(r"[a-f0-9]{64}", expected["mount_declarations_sha256"]):
        raise ValueError("VM intent requires the approved mount digest")
    if not isinstance(observed, dict) or any(observed.get(field) != value for field, value in expected.items()):
        raise ValueError("attested VM does not match customer-approved launch intent")


def _verified(vm_id, manifest, signature, public_key, timeout, intent):
    from chutes.entrypoint import confidential as c
    if not all(isinstance(value, (str, Path)) and str(value) for value in (manifest, signature, public_key, intent)):
        raise typer.BadParameter("customer-approved --manifest, --manifest-signature and --manifest-key are required")
    target = c._resolve_target(vm_id, None, 8443, 8444, None, None, str(manifest),
                               discover=_discover_vm)
    # The discovery token is sent (Bearer) on the pinned /vm/identity read of EVERY owner VM and,
    # for a GPU owner VM, on its owner-evidence request; the API's answer is unvalidated, so its
    # shape is checked here, before any connection (fixed text, never echoed).
    if not c._owner_token_shape_ok(target.get("token")):
        c.err_console.print("[red]the placement owner's token is missing or not a compact JWS "
                            "of at most 8192 bytes[/red]")
        raise c._refused()
    expected = read_document(Path(intent))
    verify_vm_intent(expected, expected, vm_id)
    binding = target.get("placement_binding")
    if binding is not None and binding.get("schema") == "chutes.vm-placement.v1":
        if binding["vm_id"] != vm_id or binding["launch_generation"] != expected["launch_generation"]:
            raise ValueError("VM provisioning target differs from customer-approved launch intent")
    elif binding is not None and binding.get("schema") == "chutes.vm-placement.v2":
        if any(binding[field] != expected[field] for field in (
            "vm_id", "artifact_id", "launch_generation", "mount_declarations_sha256"
        )):
            raise ValueError("VM provisioning target differs from customer-approved launch intent")
    gpu_target = target.get("compute_type") == "gpu"
    result = c._verify_or_exit(target["host"], target["attest_port"], str(manifest),
                               None, False, timeout, str(signature), str(public_key),
                               expected_gpu_binding=binding if gpu_target else None,
                               require_gpu=gpu_target,
                               owner_token=target["token"] if gpu_target else None)
    _, _, pinned_ssl_context, _, _ = c._require_verifier()
    import httpx
    context = pinned_ssl_context(result.pinned_cert_pem)
    # Only after the whole verification passed; pinned, no redirect, no proxy settings.
    with httpx.Client(verify=context, timeout=timeout, follow_redirects=False,
                      trust_env=False) as client:
        with client.stream("GET", f"https://{target['host']}:{target['attest_port']}/vm/identity",
                           headers={"Authorization": f"Bearer {target['token']}"}) as response:
            if response.status_code != 200:
                raise ValueError("attested VM identity is unavailable")
            raw = bytearray()
            for chunk in response.iter_bytes():
                raw.extend(chunk)
                if len(raw) > 65536:
                    raise ValueError("attested VM identity exceeds limit")
            verify_vm_intent(expected, json.loads(raw), vm_id)
    return target, context


_REINITIALISE_HELP = (
    "Owner VM: if its disk is blank although its first unlock completed (or may have, after a "
    "restore), initialise it again. This replaces whatever the VM held."
)
_BACKUP_DIR_HELP = (
    "Owner VM: write the key backups this unlock needs into this directory (new files, one passphrase) "
    "instead of refusing until you make them: the VM's key backup before its first unlock, the keyring "
    "of a data volume before its first use, and both again after the first unlock. Keep the directory "
    "offline, e.g. on removable media."
)
_REINITIALISE_PROMPT = (
    "--accept-reinitialise: if this VM's disk turns out blank although its first unlock completed "
    "(or may have completed after your backup), your client will initialise that blank disk again "
    "with a fresh system. Whatever the VM held is replaced and cannot be recovered by this client: "
    "a blank disk where your data should be means it was lost or swapped, and your client cannot "
    "tell which. Continue?"
)


_WITHOUT_VOLUMES_HELP = (
    "Owner VM: unlock without its data volumes: no volume key is sent and they stay closed (on Intel "
    "TDX an attached volume still counts for the measured boot)."
)
_ACCEPT_VOLUME_HELP = (
    "Owner VM: confirm this data volume (its id, or its name on this computer) for this VM and the "
    "mount path the platform lists, without a prompt; repeatable."
)
_ACCEPT_COUNTERS_HELP = (
    "Owner VM: accept this data volume's filesystem counters once (after a repair from a backup "
    "superblock); repeatable."
)
_ACCEPT_REINITIALISE_VOLUME_HELP = (
    "Owner VM: format this data volume again although it may have been used after your keyring "
    "backup (its disk reads blank); whatever it held is replaced; repeatable."
)
_REINITIALISE_VOLUME_PROMPT = (
    "--accept-reinitialise-volume {name}: if this data volume's disk turns out blank although it may "
    "have been used after your keyring backup, your client formats it again. Whatever it held is "
    "replaced and cannot be recovered by this client. Continue?"
)


def _interactive() -> bool:
    """Whether a binding confirmation can be asked (a terminal on stdin)."""
    return sys.stdin is not None and sys.stdin.isatty()


def _volume_confirm(prompt: str) -> bool:
    from chutes.entrypoint.website_auth import _inert

    return typer.confirm(_inert(prompt), default=False)


def _volume_options(without, accept, counters, reinitialise, yes=False):
    """The data-volume flags, each volume an id or a name of this computer's volume states
    (never a name the API reports)."""
    from chutes.entrypoint import owner_vm_volumes as vol

    def ids(values):
        return frozenset(vol.resolve_ref(value) for value in values or ())

    reinitialised = ids(reinitialise)
    for volume_id in sorted(reinitialised):
        local = vol.load_optional(volume_id)
        name = f"{local['name']} ({volume_id})" if local is not None else volume_id
        if not cli_contract.confirm(
            _REINITIALISE_VOLUME_PROMPT.format(name=name), yes=yes,
            what="--accept-reinitialise-volume",
        ):
            cli_contract.fail(cli_contract.CliError("declined", "Nothing was changed."))
    return vol.Options(without=without is True, accept=ids(accept), accept_counters=ids(counters),
                       accept_reinitialise=reinitialised)


def _confirm_reinitialise(accept: bool, yes: bool = False) -> bool:
    if accept and not cli_contract.confirm(
        _REINITIALISE_PROMPT, yes=yes, what="--accept-reinitialise"
    ):
        cli_contract.fail(cli_contract.CliError("declined", "Nothing was changed."))
    return accept


def _owner_vm(vm_id) -> bool:
    from chutes.entrypoint import owner_vm_state

    return owner_vm_state.exists(vm_id)


def _keys_elsewhere(vm_id, profile) -> None:
    """Refuse (``state_missing``) an owner VM of this account whose keys another computer has, as the
    website lists it. Any other VM, or no answer, is for the path that follows."""
    from chutes import vms_api
    from chutes.entrypoint import owner_vm_state

    canonical = owner_vm_state.canonical_uuid(vm_id)
    if canonical is None or resolve_profile(profile) != "vms":
        return
    try:
        vms_api.request("vms", "GET", f"/vms/{canonical}")
    except (ValueError, OSError, cli_contract.CliError):  # a requests error is an OSError
        return
    _owner_state(canonical, profile)


def _owner_vm_dispatch(function):
    """``chutes vm connect`` of an owner-administered VM (this computer holds its owner state):
    unlock if locked, then WireGuard and SSH as root. Every other VM keeps the BYOVM path; the
    owner-only arguments are refused there."""
    signature = inspect.signature(function)

    @functools.wraps(function)
    def wrapped(*args, **kwargs):
        bound = signature.bind(*args, **kwargs)
        arguments = bound.arguments
        volume_flags = (arguments.get("without_volumes"), arguments.get("accept_volume"),
                        arguments.get("accept_volume_counters"), arguments.get("accept_reinitialise_volume"))
        backup_dir = arguments.get("backup_dir")
        passphrase_file, passphrase_fd = arguments.get("passphrase_file"), arguments.get("passphrase_fd")
        passphrase_file = passphrase_file if isinstance(passphrase_file, (str, Path)) else None
        passphrase_fd = passphrase_fd if type(passphrase_fd) is int else None
        if _owner_vm(arguments.get("vm_id")):
            # The VM's owner state names its website; a --profile must be that one.
            return _owner_connect(
                arguments["vm_id"], arguments.get("command"), arguments.get("tunnel_only") is True,
                arguments.get("sudo", True) is not False, arguments.get("timeout", 30),
                arguments.get("accept_reinitialise") is True, volume_flags,
                profile=arguments.get("profile"),
                backup_dir=backup_dir if isinstance(backup_dir, (str, Path)) else None,
                yes=arguments.get("yes") is True,
                passphrase=(passphrase_file, passphrase_fd),
                identity=arguments.get("identity") if isinstance(arguments.get("identity"), (str, Path)) else None,
                wg_quick=arguments.get("wg_quick") is True,
                take_over=arguments.get("take_over") is True,
            )
        if not any(arguments.get(name) for name in ("manifest", "manifest_signature", "manifest_key", "intent", "trust_file")):
            with _owner_errors():
                _keys_elsewhere(arguments.get("vm_id"), arguments.get("profile"))
        if (arguments.get("command") or arguments.get("tunnel_only") is True
                or arguments.get("accept_reinitialise") is True or volume_flags[0] is True
                or any(volume_flags[1:]) or isinstance(backup_dir, (str, Path))
                or passphrase_file is not None or passphrase_fd is not None):
            raise typer.BadParameter(
                "-- <command>, --tunnel-only, --accept-reinitialise, --backup-dir, the passphrase and the "
                "data-volume options are for owner-administered VMs whose owner state is on this computer"
            )
        return function(*args, **kwargs)

    return wrapped


@vm_app.command("connect")
@_owner_vm_dispatch
@with_connection_profile("vm")
def connect(vm_id: str, manifest: Optional[Path] = typer.Option(None),
            manifest_signature: Optional[Path] = typer.Option(None), manifest_key: Optional[Path] = typer.Option(None),
            intent: Optional[Path] = typer.Option(None, help="Customer-approved VM identity and mount digest."),
            iface: str = "chutesvm0", sudo: bool = True, timeout: float = 30,
            profile: Optional[str] = typer.Option(None, help=NATIVE_PROFILE_HELP),
            trust_file: Optional[Path] = typer.Option(None, help="Your local trust file; no published fallback."),
            details: bool = typer.Option(False, "--details", help="Show verification checks and measurements for a website profile."),
            command: Optional[List[str]] = typer.Argument(
                None, help="Owner VM: the command to run as root (after --)."),
            tunnel_only: bool = typer.Option(
                False, "--tunnel-only", help="Owner VM: bring the WireGuard tunnel up without SSH."),
            accept_reinitialise: bool = typer.Option(
                False, "--accept-reinitialise", help=_REINITIALISE_HELP),
            without_volumes: bool = typer.Option(False, "--without-volumes", help=_WITHOUT_VOLUMES_HELP),
            accept_volume: Optional[List[str]] = typer.Option(None, "--accept-volume", help=_ACCEPT_VOLUME_HELP),
            accept_volume_counters: Optional[List[str]] = typer.Option(
                None, "--accept-volume-counters", help=_ACCEPT_COUNTERS_HELP),
            accept_reinitialise_volume: Optional[List[str]] = typer.Option(
                None, "--accept-reinitialise-volume", help=_ACCEPT_REINITIALISE_VOLUME_HELP),
            backup_dir: Optional[Path] = typer.Option(None, "--backup-dir", help=_BACKUP_DIR_HELP),
            yes: bool = typer.Option(
                False, "--yes", help="Owner VM: confirm --accept-reinitialise(-volume) without asking."),
            passphrase_file: Optional[Path] = typer.Option(
                None, "--passphrase-file", help="Owner VM, --backup-dir: " + PASSPHRASE_FILE_HELP),
            passphrase_fd: Optional[int] = typer.Option(
                None, "--passphrase-fd", help="Owner VM, --backup-dir: " + PASSPHRASE_FD_HELP),
            identity: Optional[Path] = typer.Option(
                None, "--identity", "-i", help="Owner VM: root's SSH private key (default: your ssh keys)."),
            wg_quick: bool = typer.Option(
                False, "--wg-quick",
                help="Owner VM: bring the tunnel up as a network interface with wg-quick (root for the "
                "tun) instead of the client's tunnel in user space (vms-tunnel), which needs no root."),
            take_over: bool = typer.Option(
                False, "--take-over", help="Owner VM: end this computer's other connections to the VM first, with what runs in them.")):
    """Owner VM: unlock it if it waits locked, then SSH as root through the client's tunnel in user
    space (no root), pinned to the host key its boot stage reported. Every shell and command of this
    computer shares one connection, so several run at once. --wg-quick (root) brings the tunnel up as an interface instead. Other VMs: verify, then bring the tunnel up (wg-quick)."""
    from chutes.entrypoint import confidential as c
    target, context = _verified(vm_id, manifest, manifest_signature, manifest_key, timeout, intent)
    tunnel = c._establish_wg_tunnel(target["host"], target["provision_port"], target["token"],
                                  context, target["wg_port"], iface, sudo, timeout)
    if not print_connection_summary(tunnel, iface):
        _print({"overlay_server_ip": tunnel["overlay_server_ip"], "interface": iface}, "vm_tunnel", vm_id)
    else:
        cli_contract.result("vm_tunnel", vm_id, verified=True, interface=iface,
                            overlay_server_ip=tunnel["overlay_server_ip"])


@vm_app.command("ssh")
@with_connection_profile("vm")
def ssh(vm_id: str, manifest: Optional[Path] = typer.Option(None),
        manifest_signature: Optional[Path] = typer.Option(None), manifest_key: Optional[Path] = typer.Option(None),
        intent: Optional[Path] = typer.Option(None, help="Customer-approved VM identity and mount digest."),
        identity: Optional[str] = None, ssh_user: str = "chutes-vm-app", iface: str = "chutesvm0",
        sudo: bool = True, timeout: float = 30, command: Optional[str] = None,
        profile: Optional[str] = typer.Option(None, help=NATIVE_PROFILE_HELP),
        trust_file: Optional[Path] = typer.Option(None, help="Your local trust file; no published fallback."),
        details: bool = typer.Option(False, "--details", help="Show verification checks and measurements for a website profile.")):
    from chutes.entrypoint import confidential as c
    target, context = _verified(vm_id, manifest, manifest_signature, manifest_key, timeout, intent)
    port = target["ssh_port"]
    if port is None:
        raise typer.BadParameter("this artifact exposes no owner SSH; use vms vm connect")
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", ssh_user):
        raise typer.BadParameter("invalid SSH user")
    pubkey, identity_path = (
        profile_ssh_identity(profile)
        if isinstance(profile, str) and identity is None
        else c._read_user_pubkey(identity)
    )
    keys = c._provision_and_get_host_keys(context, target["host"], target["provision_port"], target["token"], pubkey)
    if not keys or not all(k.get("public_key") and "\n" not in k["public_key"] for k in keys):
        raise typer.BadParameter("no valid attested SSH host keys; refusing unpinned SSH")
    tunnel = c._establish_wg_tunnel(target["host"], target["provision_port"], target["token"],
                                  context, target["wg_port"], iface, sudo, timeout)
    print_connection_summary(tunnel, iface)
    host = tunnel["overlay_server_ip"]
    fd, path = tempfile.mkstemp(prefix="chutes_vm_known_hosts_")
    try:
        with os.fdopen(fd, "w") as stream:
            stream.write("".join(f"{c._known_hosts_spec(host, port)} {k['public_key']}\n" for k in keys))
        argv = ["ssh", "-o", f"UserKnownHostsFile={path}", "-o", "StrictHostKeyChecking=yes",
                "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ConnectTimeout=15", "-p", str(port)]
        if identity_path:
            argv.extend(["-o", "IdentitiesOnly=yes", "-i", identity_path])
        argv.append(f"{ssh_user}@{host}")
        if command:
            argv.append(command)
        raise typer.Exit(subprocess.run(argv, check=False).returncode)
    finally:
        os.unlink(path)


@vm_app.command("provision-keys")
def provision_keys(vm_id: str, keys: Path, manifest: Path = typer.Option(...),
                   manifest_signature: Path = typer.Option(...), manifest_key: Path = typer.Option(...),
                   intent: Path = typer.Option(..., help="Customer-approved VM identity and mount digest."),
                   timeout: float = 30,
                   ssh_public_key: Annotated[Optional[Path], typer.Option(
                       "--ssh-public-key",
                       help="Include this OpenSSH public key in the same one-shot setup as the disk keys.",
                   )] = None):
    """Send owner mount keys directly to the attested guest, never through Chutes."""
    import httpx
    payload = {}
    if ssh_public_key is not None:
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives.serialization import load_ssh_public_key

        try:
            with ssh_public_key.open("rb") as stream:
                raw = stream.read(16385)
            if len(raw) > 16384:
                raise ValueError("key exceeds limit")
            line = raw.decode("utf-8").strip()
            if any(character in line for character in "\n\r\x00"):
                raise ValueError("key must be one line")
            canonical = " ".join(line.split()[:2])
            load_ssh_public_key(canonical.encode("ascii"))
        except (OSError, ValueError, UnicodeError, UnsupportedAlgorithm):
            raise typer.BadParameter(
                "--ssh-public-key must contain one supported OpenSSH public key of at most 16 KiB"
            ) from None
        payload["ssh_authorized_key"] = canonical
    target, context = _verified(vm_id, manifest, manifest_signature, manifest_key, timeout, intent)
    if ssh_public_key is not None and target.get("ssh_port") is None:
        raise typer.BadParameter("this artifact exposes no owner SSH")
    # Do not load private keys into traceback locals before attestation succeeds.
    try:
        value = read_document(keys)
    except (OSError, ValueError, UnicodeError):
        raise typer.BadParameter("cannot read the bounded mount-keys JSON document") from None
    if not isinstance(value, dict) or not 1 <= len(value) <= 16 or any(
        not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", name) or not isinstance(key, str)
        or not 1 <= len(key.encode()) <= 4096 for name, key in value.items()
    ):
        raise typer.BadParameter("keys must map up to 16 mount names to bounded passphrases")
    payload["mount_keys"] = value
    try:
        with httpx.Client(verify=context, timeout=timeout, follow_redirects=False) as client:
            response = client.post(f"https://{target['host']}:{target['provision_port']}/provision",
                                   headers={"Authorization": f"Bearer {target['token']}"},
                                   json=payload)
    except httpx.HTTPError:
        # Transport errors must not expose request bodies through rich traceback locals.
        raise typer.BadParameter("attested guest key delivery did not return a confirmed result") from None
    if response.status_code != 200:
        # Never echo a response which might reflect secret material.
        raise typer.BadParameter(f"attested guest rejected mount keys (HTTP {response.status_code})")
    typer.echo(
        "Mount keys and SSH public key delivered to the attested guest."
        if ssh_public_key is not None else "Mount keys delivered to the attested guest."
    )


@vm_app.command("sign")
def sign(document: Path, private_key: Path, signature: Path):
    executable = shutil.which("cosign")
    if not executable:
        raise typer.BadParameter("cosign is required; no dependency is installed automatically")
    subprocess.run([executable, "sign-blob", "--yes", "--tlog-upload=false", "--key", str(private_key),
                    "--output-signature", str(signature), str(document)], check=True)


@vm_app.command("measure")
def measure(artifact_dir: Path, platform_contract: Path, tee_type: str, shapes: str,
            receipt_key: Annotated[Path, typer.Option(
                "--receipt-key",
                help="The validator's Ed25519 release-receipt public key (PEM), obtained out of "
                     "band; the platform contract is verified against it before any plan.",
            )],
            tools_dir: Optional[Path] = None, execute: bool = False,
            allow_development_platform: Annotated[bool, typer.Option(
                "--allow-development-platform",
                help="Allow the measurement helper to consume a development platform contract.",
            )] = False, compute_type: str = "cpu",
            gpu_profile_id: Optional[str] = None, gpu_shape_id: Optional[str] = None,
            provenance_key: Annotated[Optional[Path], typer.Option(
                "--provenance-key",
                help="Platform provenance public key; required for a hardware-qualified contract.",
            )] = None,
            cosign: Annotated[Optional[str], typer.Option(
                "--cosign", metavar="PATH", help="cosign binary the helper runs offline.",
            )] = None,
            l0_publisher_keys: Annotated[Optional[Path], typer.Option(
                "--l0-publisher-keys",
                help="Your approved chutes.l0-publisher-keys registry (full verification).",
            )] = None,
            transparency_checkpoint: Annotated[Optional[Path], typer.Option(
                "--transparency-checkpoint",
                help="A receipt-log checkpoint you saved earlier (chain mode).",
            )] = None,
            transparency_entries: Annotated[Optional[Path], typer.Option(
                "--transparency-entries",
                help="The combined pages of GET /releases/receipts/log (chain mode).",
            )] = None,
            allow_receipt_without_transparency: Annotated[bool, typer.Option(
                "--allow-receipt-without-transparency",
                help="Accept a receipt whose transparency cannot be verified (mode none).",
            )] = False):
    """Verify the platform contract, then preview pinned measurement commands; --execute runs
    the installed predictors."""
    if tee_type not in {"tdx", "sev-snp"}:
        raise typer.BadParameter("expected tdx or sev-snp")
    selection = _compute_selection(compute_type, tee_type, gpu_profile_id, gpu_shape_id)
    tool = "vm-artifact-measure.py"
    executable = str(tools_dir / tool) if tools_dir else shutil.which(tool)
    argv = [executable or tool, "--tee-type", tee_type, "--artifact-dir", str(artifact_dir),
            "--platform-contract", str(platform_contract), "--shapes", shapes,
            "--receipt-key", str(receipt_key)]
    # The owner's trust inputs are forwarded 1:1 and only when given; the helper decides.
    for option, value in (("--provenance-key", provenance_key), ("--cosign", cosign),
                          ("--l0-publisher-keys", l0_publisher_keys),
                          ("--transparency-checkpoint", transparency_checkpoint),
                          ("--transparency-entries", transparency_entries)):
        if value is not None:
            argv.extend([option, str(value)])
    if allow_receipt_without_transparency:
        argv.append("--allow-receipt-without-transparency")
    if selection:
        argv.extend(["--compute-type", "gpu", "--gpu-profile-id", gpu_profile_id,
                     "--gpu-shape-id", gpu_shape_id])
    if allow_development_platform:
        argv.append("--allow-development-platform")
    if execute:
        argv.append("--execute")
    if not executable:
        typer.echo(shlex.join(argv))
        raise typer.Exit(2)
    # The SDK's own interpreter carries `cryptography` (and an installed chutes-attest).
    subprocess.run([sys.executable, *argv], check=True)


@vm_app.command("intent")
def write_intent(vm_id: str, artifact_id: str, launch_generation: int,
                 mount_declarations_sha256: str, output: Path):
    """Record the exact owner-approved VM placement before releasing guest keys."""
    from chutes.entrypoint.custody import write_private
    if launch_generation < 1 or not re.fullmatch(r"[a-f0-9]{64}", mount_declarations_sha256):
        raise typer.BadParameter("intent requires a positive generation and approved mount digest")
    expected = {"vm_id": _id(vm_id), "artifact_id": _id(artifact_id),
                "owner_user_id": get_config().auth.user_id, "launch_generation": launch_generation,
                "mount_declarations_sha256": mount_declarations_sha256}
    write_private(output, json.dumps(expected, sort_keys=True, separators=(",", ":")).encode())


from chutes.entrypoint.vm_upload import upload as upload_artifact  # noqa: E402
vm_app.command("upload")(upload_artifact)


# --- owner-administered VMs -----------------------------------------------------------------------

image_app = typer.Typer(no_args_is_help=True, help="Encrypted customer images for owner VMs.")
firmware_app = typer.Typer(no_args_is_help=True, help="Your Google firmware index (GCP SEV-SNP and TDX).")
vm_app.add_typer(image_app, name="image")
vm_app.add_typer(firmware_app, name="firmware-index")


@contextlib.contextmanager
def _owner_errors():
    """Every owner-VM refusal prints its code and fixed text (inert) and exits with the agent
    contract's code (``cli_contract``)."""
    try:
        yield
    except (typer.Exit, typer.Abort):
        raise
    except (ValueError, OSError, RuntimeError, cli_contract.CliError) as exc:
        cli_contract.fail(exc)


def _check_owner_profile(state_profile, profile, vm_id):
    """An owner VM's commands use the website its owner state was saved under (its keys,
    trust and pairing are that website's); a ``--profile`` naming another is refused
    (``state_other_profile``), never followed."""
    from chutes.entrypoint import owner_vm_state, website_auth

    if not isinstance(profile, str):
        return
    website_auth._profile(profile)
    if state_profile != profile:
        raise owner_vm_state.StateError(
            "state_other_profile",
            f"This computer's owner state for VM {vm_id} was saved under --profile {state_profile}, not "
            f"--profile {profile}: its keys and trust are that website's. Run the command without --profile, "
            f"or with --profile {state_profile}.",
        )


def _owner_state(vm_id, profile=None):
    from chutes.entrypoint import owner_vm_state

    canonical = owner_vm_state.canonical_uuid(vm_id)
    if canonical is None or not owner_vm_state.exists(canonical):
        raise owner_vm_state.StateError(
            "state_missing",
            "This computer doesn't have that VM's keys. Use the computer that made the VM, or restore its key backup "
            "here (vms vm key-restore). For a VM reviewed on the website, save its trust file first (vms trust save). "
            "A VM with Easy connect is reached with plain ssh, as its page on the website shows.",
        )
    state = owner_vm_state.load(canonical)
    _check_owner_profile(state["profile"], profile, canonical)
    return state


def _describe_outcome(outcome, err=False):
    texts = {
        "unlocked": "Unlocked: stage 0 handed over to your OS.",
        "rescue": "Rescue: a root shell in the boot stage, outside your OS, is starting.",
        "already_unlocked": "Already unlocked by this client (its own completion).",
        "rescue_running": "Rescue is running (this client's own rescue claim).",
    }
    typer.echo(texts.get(outcome.kind, outcome.kind), err=err)
    if outcome.state.get("profile"):
        from chutes.entrypoint import vms_orders

        vms_orders.settled(outcome.state["profile"], outcome.state["vm_id"])


def _backup_current_or_refuse(state, *, after_unlock):
    """``connect`` refuses while the key backup cannot restore access (taken before the
    first unlock completed, or before a recovery re-pinned the volume)."""
    from chutes.entrypoint import owner_vm, owner_vm_state

    if not owner_vm_state.backup_current(state):
        raise owner_vm.OwnerVmRefusal(
            "key_backup_stale", owner_vm.backup_stale_text(state["vm_id"], after_unlock=after_unlock)
        )


def _warn_volume_backups(outcome, options):
    from chutes.entrypoint import owner_vm_volumes as vol

    if options.without:
        return
    stale = vol.stale_bound(outcome.state["vm_id"], outcome.connection)
    if stale:
        typer.echo("Warning: " + vol.stale_text(stale, after_unlock=True), err=True)


def _warn_backup(state):
    from chutes.entrypoint import owner_vm, owner_vm_state

    if not owner_vm_state.backup_current(state):
        typer.echo("Warning: " + owner_vm.backup_stale_text(state["vm_id"], after_unlock=False), err=True)


def _volumes_current_or_refuse(outcome, options):
    """After the session, before the tunnel: a listed volume bound to this VM and pinned
    (initialised) whose keyring backup is not current refuses ``key_backup_stale``."""
    from chutes.entrypoint import owner_vm, owner_vm_volumes as vol

    if options.without:
        return
    stale = vol.stale_bound(outcome.state["vm_id"], outcome.connection)
    if stale:
        raise owner_vm.OwnerVmRefusal("key_backup_stale", vol.stale_text(stale, after_unlock=True))


def _first_unlock(state):
    """Asks the site for the VM, for what is said about its first unlock: how long it takes and whether it is charged."""
    from chutes.entrypoint import vms_vms

    return lambda: vms_vms.shown_by_site(state["profile"], state["vm_id"])


def _guided_backups(directory, passphrase=(None, None)):
    """``--backup-dir`` as the client's ``GuidedBackups`` (None without it). The passphrase
    (``--passphrase-file``/``--passphrase-fd``, else asked on a terminal, once and confirmed) is read
    only when a backup is due, for every file of the run. Without a terminal and without either
    flag the command stops before it starts."""
    from chutes.entrypoint import owner_vm

    if directory is None:
        return None
    file, fd = passphrase
    if file is None and fd is None:
        cli_contract.require_terminal(
            "The --backup-dir passphrase", "--passphrase-file FILE (- for standard input) or --passphrase-fd N"
        )
    return owner_vm.GuidedBackups(
        directory,
        lambda: cli_contract.secret(
            "Backup passphrase (for every backup this run writes)", file=file, fd=fd,
            confirm_prompt=True,
        ),
        echo=typer.echo,
    )


def _guided_after_unlock(backups, outcome, options):
    """After the commit and before the tunnel: the backups ``key_backup_stale`` would refuse for
    (the VM's, and the keyring of each listed bound volume not current), written now; the refusal
    checks then run on the new records."""
    from chutes.entrypoint import owner_vm, owner_vm_state, owner_vm_volumes as vol

    wrote = False
    if not owner_vm_state.backup_current(outcome.state):
        outcome.state["backup"] = backups.vm(outcome.state["vm_id"])["backup"]
        wrote = True
    if not options.without:
        stale = vol.stale_bound(outcome.state["vm_id"], outcome.connection)
        for profile in sorted({item["profile"] for item in stale}):
            backups.keyring(profile)
            wrote = True
    if wrote:
        typer.echo(owner_vm.GUIDED_SUPERSEDED)


def _default_root_identity(state) -> Optional[str]:
    """This computer's profile key when the VM's owner state names it as root's key (vms vm create
    gives a VM that key unless told another): ssh then offers it alone. When root's key is another:
    the one named at the order, or the one in ``~/.ssh`` that the VM has (``owner_vm.find_identity``).
    None when this computer has none of them (no key is made here)."""
    from chutes.entrypoint import owner_vm, website_auth

    profile = state.get("profile")
    if isinstance(profile, str):
        with contextlib.suppress(OSError, ValueError):
            if website_auth._profile_path(profile).with_suffix(".ssh-ed25519").exists():
                public, private = website_auth.profile_ssh_identity(profile)
                if owner_vm.key_words(public) in {owner_vm.key_words(line) for line in state["ssh"]["authorized_keys"]["root"]}:
                    return private
    found = owner_vm.find_identity(state)
    return None if found is None else str(found)


CONNECT_WAIT_SECONDS = 600


def _run_unless_busy(client, accept_reinitialise, status):
    """The unlock (or its check) that a connection starts with. While ``vms vm unlock --watch`` looks at the VM or
    unlocks it on this computer, wait for it."""
    from chutes.entrypoint import owner_vm

    deadline, said = time.monotonic() + CONNECT_WAIT_SECONDS, False
    while True:
        try:
            return client.run(accept_reinitialise=accept_reinitialise)
        except owner_vm.OwnerVmRefusal as exc:
            if exc.code != "unlock_in_progress" or time.monotonic() > deadline:
                raise
        if not said:
            status("An unlock of this VM is running on this computer: waiting for it.")
            said = True
        time.sleep(2)


def _owner_connect(vm_id, command, tunnel_only, sudo, timeout, accept_reinitialise=False, volume_flags=None,
                   profile=None, backup_dir=None, yes=False, passphrase=(None, None), identity=None,
                   wg_quick=False, take_over=False):
    from chutes.entrypoint import owner_vm, owner_vm_shared, owner_vm_state

    if cli_contract.json_mode() and not command and not tunnel_only:
        raise typer.BadParameter("--json runs one command (-- COMMAND) or --tunnel-only, not a shell")
    _confirm_reinitialise(accept_reinitialise, yes)
    # The tunnel in user space (vms-tunnel: no root), unless --wg-quick or a client installed
    # without it; decided before anything is sent to the VM.
    helper = None
    if not wg_quick:
        from chutes.entrypoint import confidential as c

        helper = c.userspace_tunnel_helper()
    with _owner_errors():
        options = _volume_options(*(volume_flags or (False, None, None, None)), yes=yes)
        state = _owner_state(vm_id, profile)
        named = identity is not None
        identity = str(identity) if named else _default_root_identity(state)
        backups = _guided_backups(backup_dir, passphrase)
        # With -- COMMAND, standard output is the command's: the client's own lines go to stderr.
        status_err = bool(command)

        def status(text):
            typer.echo(text, err=status_err)

        def notice(text):
            typer.echo(text, err=True)

        if take_over:
            owner_vm.take_over(state, interface=helper is None, use_sudo=sudo)
        elif helper is not None:
            owner_vm.refuse_beside_interface(state)
        if state["volume"]["state"] == "initialised":
            if backups is not None and not owner_vm_state.backup_current(state):
                state["backup"] = backups.vm(state["vm_id"])["backup"]
            _backup_current_or_refuse(state, after_unlock=False)
        client = owner_vm.OwnerVmClient(state["vm_id"], echo=status, timeout=timeout, volumes=options,
                                        confirm=_volume_confirm if _interactive() else None, backups=backups,
                                        first_unlock=_first_unlock(state))
        captured: dict = {}
        remote = " ".join(command) if command else None
        runner = {"run": cli_contract.capture_run(captured)} if cli_contract.json_mode() else {}

        def unlocked(outcome=None):
            """The VM unlocked, and everything that has to be current before anybody is let in."""
            outcome = outcome or _run_unless_busy(client, accept_reinitialise, status)
            _describe_outcome(outcome, err=status_err)
            if backups is not None:
                _guided_after_unlock(backups, outcome, options)
            _backup_current_or_refuse(outcome.state, after_unlock=True)
            _volumes_current_or_refuse(outcome, options)
            return outcome

        def look_again(outcome):
            # A boot unlocked before may be over: a reboot from inside waits for its unlock.
            return {"look_again": client.look_again} if outcome.kind in ("already_unlocked", "rescue_running") else {}

        def done(kind, state, tunnel_file, **more):
            mode = {"interface": owner_vm.WG_IFACE, "mode": "interface"} if tunnel_file is None else {
                "interface": None, "mode": "userspace", "tunnel_file": str(tunnel_file)}
            cli_contract.result("vm_session", state["vm_id"], outcome=kind, **mode, overlay_server_ip=state["boot"]["overlay_server_ip"], **more)

        if helper is not None and owner_vm_shared.possible():
            # A choice for the unlock or its backups needs a look at the VM, also while a connection is open.
            look = backups is not None or accept_reinitialise or any(volume_flags or ())

            def ready():
                current = owner_vm_state.load(state["vm_id"])
                at = None if look or tunnel_only else owner_vm_shared.running(current, notice)
                return None if at is None else ("already_unlocked", current, at)

            code, again, losses = None, None, 0
            while code is None:
                with owner_vm_shared.turn(state["vm_id"], status, ready) as made:
                    if made is None:
                        outcome = unlocked(again)
                        tunnel_file = owner_vm.userspace_tunnel(outcome.state, outcome.connection)
                        status(f"Tunnel: in user space -> {outcome.state['boot']['overlay_server_ip']} (vms-tunnel, no root)")
                        if tunnel_only:
                            line = owner_vm_shared.ssh_line(outcome.state, tunnel_file, identity)
                            typer.echo(line)
                            return done(outcome.kind, outcome.state, tunnel_file, ssh=line)
                        look, again = False, None
                        try:
                            at = owner_vm_shared.start(outcome.state, tunnel_file, identity, status=notice, **look_again(outcome))
                        except owner_vm.UnlockedAgain as unlock:
                            again = unlock.outcome
                            status("The VM had restarted and waited for its unlock.")
                            continue
                        made = (outcome.kind, outcome.state, at)
                    else:
                        status("Through this computer's open connection to the VM"
                               + (" (made with its first key: --identity counts for a new connection)." if named else "."))
                kind, current, at = made
                code = owner_vm_shared.session(current, at, remote, notice=notice, **runner)
                losses += 1
                if code is None and losses == 3:
                    raise owner_vm.OwnerVmRefusal("ssh_unreachable", "the connection to the VM was lost three times before the command began; nothing was run")
            done(kind, current, owner_vm.userspace_tunnel_paths(current["vm_id"])[0], exit_code=code, **captured)
        else:
            with owner_vm.only_connection(state["vm_id"]):
                outcome = unlocked()
                while True:
                    tunnel_file, overlay = None, outcome.state["boot"]["overlay_server_ip"]
                    if helper is not None:
                        tunnel_file = owner_vm.userspace_tunnel(outcome.state, outcome.connection)
                        status(f"Tunnel: in user space -> {overlay} (vms-tunnel, no root)")
                    else:
                        owner_vm.tunnel_up(outcome.state, outcome.connection, use_sudo=sudo)
                        status(f"Tunnel: {owner_vm.WG_IFACE} -> {overlay}")
                    if tunnel_only:
                        line = f"ssh -o HostKeyAlgorithms=ssh-ed25519 root@{overlay}" if tunnel_file is None else \
                            owner_vm_shared.ssh_line(outcome.state, tunnel_file, identity)
                        typer.echo(line)
                        return done(outcome.kind, outcome.state, tunnel_file, ssh=line)
                    try:
                        # The command runs at most once: only the wait for the VM's sshd is retried.
                        code = owner_vm.ssh_run(
                            outcome.state, remote, identity, notice=notice,
                            **runner, **({"tunnel": tunnel_file} if tunnel_file is not None else {}), **look_again(outcome),
                        )
                        break
                    except owner_vm.UnlockedAgain as unlock:
                        status("The VM had restarted and waited for its unlock.")
                        outcome = unlocked(unlock.outcome)
                done(outcome.kind, outcome.state, tunnel_file, exit_code=code, **captured)
    raise typer.Exit(code)


@vm_app.command("ssh-unlock", hidden=True)
def ssh_unlock(
    vm_id: str,
    out: Path = typer.Option(..., "--out", help="Where the session document is written (a new file)."),
    profile: Optional[str] = typer.Option(None, help=_OWNER_PROFILE_HELP),
    timeout: float = 30,
):
    """Unlock over SSH: the SSH gateway's check of this VM's stage 0, then its ssh-unlock call."""
    from chutes.entrypoint import owner_vm, owner_vm_ssh_unlock

    with _owner_errors():
        state = _owner_state(vm_id, profile)
        client = owner_vm.OwnerVmClient(state["vm_id"], echo=lambda text: typer.echo(text, err=True),
                                        timeout=timeout)
        document = owner_vm_ssh_unlock.run(state["vm_id"], client=client)
        owner_vm_ssh_unlock.write(out, document)


@vm_app.command("unlock")
def unlock(
    vm_id: str,
    watch: bool = typer.Option(False, "--watch", help=(
        "Poll every 15 s and unlock after every cold boot; waits through transient refusals (an "
        "unreachable or stopped VM; a rate limit, with back-off up to 600 s) and stops on any other.")),
    rescue: bool = typer.Option(False, "--rescue", help="Unlock into a root shell in the boot stage to repair your OS."),
    accept_reinitialise: bool = typer.Option(False, "--accept-reinitialise", help=_REINITIALISE_HELP),
    timeout: float = 30,
    without_volumes: bool = typer.Option(False, "--without-volumes", help=_WITHOUT_VOLUMES_HELP),
    accept_volume: Optional[List[str]] = typer.Option(None, "--accept-volume", help=_ACCEPT_VOLUME_HELP),
    accept_volume_counters: Optional[List[str]] = typer.Option(
        None, "--accept-volume-counters", help=_ACCEPT_COUNTERS_HELP),
    accept_reinitialise_volume: Optional[List[str]] = typer.Option(
        None, "--accept-reinitialise-volume", help=_ACCEPT_REINITIALISE_VOLUME_HELP),
    profile: Optional[str] = typer.Option(None, help=_OWNER_PROFILE_HELP),
    backup_dir: Optional[Path] = typer.Option(None, "--backup-dir", help=_BACKUP_DIR_HELP),
    yes: bool = typer.Option(False, "--yes", help="Confirm --accept-reinitialise(-volume) without asking."),
    passphrase_file: Optional[Path] = typer.Option(
        None, "--passphrase-file", help="--backup-dir: " + PASSPHRASE_FILE_HELP),
    passphrase_fd: Optional[int] = typer.Option(None, "--passphrase-fd", help="--backup-dir: " + PASSPHRASE_FD_HELP),
):
    """Release this owner VM's keys to its attested boot stage (unlock only: no tunnel or SSH)."""
    from chutes.entrypoint import owner_vm

    if watch and (rescue or accept_reinitialise or accept_volume or accept_volume_counters
                  or accept_reinitialise_volume or backup_dir is not None):
        raise typer.BadParameter(
            "--watch runs unattended: --rescue, --accept-reinitialise, --backup-dir and the --accept-volume "
            "options are separate runs"
        )
    _confirm_reinitialise(accept_reinitialise, yes)
    with _owner_errors():
        options = _volume_options(without_volumes, accept_volume, accept_volume_counters, accept_reinitialise_volume,
                                  yes=yes)
        state = _owner_state(vm_id, profile)
        backups = _guided_backups(backup_dir, (passphrase_file, passphrase_fd))
        # --watch never asks: a volume that needs the owner's confirmation stops it (refused).
        client = owner_vm.OwnerVmClient(state["vm_id"], echo=typer.echo, timeout=timeout, volumes=options,
                                        confirm=_volume_confirm if (not watch and _interactive()) else None,
                                        backups=backups, first_unlock=_first_unlock(state))
        if not watch:
            outcome = client.run(rescue=rescue, accept_reinitialise=accept_reinitialise)
            _describe_outcome(outcome)
            if backups is not None:
                _guided_after_unlock(backups, outcome, options)
            _warn_backup(outcome.state)
            _warn_volume_backups(outcome, options)
            from chutes.entrypoint import owner_vm_state

            cli_contract.result(
                "vm_unlock", outcome.state["vm_id"], outcome=outcome.kind,
                backup_current=owner_vm_state.backup_current(outcome.state),
            )
            return
        last, streak = None, 0
        while True:
            delay = owner_vm.WATCH_INTERVAL_SECONDS
            try:
                outcome = client.run()
                if outcome.kind != last:
                    _describe_outcome(outcome)
                    _warn_backup(outcome.state)
                    _warn_volume_backups(outcome, options)
                last, streak = outcome.kind, 0
            except owner_vm.OwnerVmRefusal as exc:
                if exc.code not in owner_vm.TRANSIENT:
                    raise
                delay = owner_vm.watch_delay(exc, streak)
                streak += 1
                if last != exc.code:
                    typer.echo(f"Waiting: {exc.code}" + (f" (next try in {int(delay)} s)"
                                                         if exc.code == owner_vm.RATE_LIMITED else ""))
                last = exc.code
            time.sleep(delay)


def _owner_action(vm_id, op, profile=None, **body):
    from chutes.entrypoint import owner_vm

    with _owner_errors():
        state = _owner_state(vm_id, profile)
        answer = owner_vm.BrokerPlatform(state["profile"]).act(state, op, **body)
        cli_contract.result("vm", state["vm_id"], state=answer["state"], vm=answer)
        typer.echo(f"{op}: the VM is {answer['state']}")
        if op == "stop":
            _say_disk(state["profile"], state["vm_id"])
        # Why the platform stopped it, when the answer says (start_failed with its code, e.g. a
        # data volume's re-seat).
        line = owner_vm.stop_line(answer)
        if line:
            typer.echo(line)
        return answer


def _start_with_gpus(vm_id, profile, ttl) -> bool:
    """``start`` of a VM with GPUs: over the vms API, which takes how long it runs and whose refusal
    says why, e.g. until about when every GPU is taken."""
    from chutes.entrypoint import vms_gpus, vms_vms

    with _owner_errors():
        site = _owner_state(vm_id, profile)["profile"] if _owner_vm(vm_id) else resolve_profile(profile)
        started = vms_vms.start_with_gpus(site, vm_id, ttl) if site is not None else None
        if started is None:
            return False
        cli_contract.result("vm", started["id"], state=started["state"], vm=started)
        typer.echo(f"start: the VM is {started['state']}")
        for line in vms_gpus.vm_lines(started):
            typer.echo(line)
        typer.echo(vms_gpus.unlock_line(started))
        return True


@vm_app.command("start")
def start(
    vm_id: str,
    profile: Optional[str] = typer.Option(None, help=_OWNER_PROFILE_HELP),
    ttl: Optional[str] = typer.Option(
        None, "--ttl", help="A VM with GPUs: stop it this long after its charge starts, 1h to 24h (default 24h)."
    ),
):
    """Start a stopped owner-administered VM (it then waits for your unlock). One with GPUs starts when
    one is free, for a time of its own (--ttl)."""
    if _start_with_gpus(vm_id, profile, ttl):
        return
    if not _owner_vm(vm_id):
        with _owner_errors():
            found = _site_vm(vm_id, profile)
            if found is not None:
                return _site_action(*found, "start")
        raise typer.BadParameter("start is for owner-administered VMs; a BYOVM uses relaunch")
    _owner_action(vm_id, "start", profile)


def _owner_delete(vm_id, profile=None, forget_keys=None):
    from chutes.entrypoint import owner_vm

    with _owner_errors():
        state = _owner_state(vm_id, profile)
        platform = owner_vm.BrokerPlatform(state["profile"])
        platform.act(state, "delete")
        answer = platform.act(state, "status")
        # The validator records a Delete whose Stop cannot complete (the host is unreachable) as
        # "lost", erasing when the host returns; the website shows it as delete_waiting_host.
        erase_pending = ("delete_waiting_host", "lost")
        if answer["state"] not in ("deleting", "deleted", "delete_waiting_host") and answer["state"] not in erase_pending:
            raise owner_vm.OwnerVmRefusal(
                "delete_not_confirmed", f"the read-back shows the VM {answer['state']}; state kept"
            )
        if answer["state"] in erase_pending:
            typer.echo(
                "Delete accepted: the VM's host is unreachable, so its disk is erased when the host "
                "returns. Until then it stays encrypted with your key, which Chutes never held."
            )
            if forget_keys is None and cli_contract.interactive():
                forget_keys = typer.confirm(
                    "Forget this VM's keys on this computer now? Once the host erases the disk its data "
                    "cannot come back, and without these keys (or your backup) it is unreadable even before.",
                    default=False,
                )
            if not forget_keys:
                typer.echo(
                    f"Kept this computer's keys and state for {state['vm_id']}. Run vms vm delete "
                    f"{state['vm_id']} --forget-keys again to remove them."
                )
                cli_contract.result("vm", state["vm_id"], state=answer["state"], keys_forgotten=False)
                return
        removed = owner_vm.forget(state)
        cli_contract.result("vm", state["vm_id"], state=answer["state"], keys_forgotten=True,
                            removed=[str(path) for path in removed])
        typer.echo(f"Deleted ({answer['state']}). This computer's files for the VM are removed:")
        for path in removed:
            typer.echo(f"  {path}")
        typer.echo(owner_vm.backup_reminder(state))
        if owner_vm.wireguard_config_path() in removed:
            # Its tunnel interface (--wg-quick); the tunnel in user space ends with each ssh.
            from chutes.entrypoint import confidential

            copy = confidential.WG_QUICK_FOLDERS[0] / f"{owner_vm.WG_IFACE}.conf"
            typer.echo(f"If its tunnel is still up, remove it with: sudo ip link delete {owner_vm.WG_IFACE}" + (
                f"; sudo rm -f {copy} (a copy of its key)" if confidential.wgquick_name(copy) != str(copy) else ""))


def _backup_status_lines(state):
    from datetime import datetime, timezone

    from chutes.entrypoint import owner_vm_state

    def when(value):
        return datetime.fromtimestamp(value, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC") if value else "-"

    backup, volume = state["backup"], state["volume"]
    current = owner_vm_state.backup_current(state)
    if backup["verified_at"] is None:
        verdict = "none: make one before the first unlock"
    elif current:
        verdict = "current: it restores access to this VM"
    else:
        verdict = "stale: taken before the first unlock (or a recovery); it cannot restore access"
    return current, [
        f"Key backup: {verdict}",
        f"  exported {when(backup['exported_at'])}, verified {when(backup['verified_at'])}, "
        f"file sha256 {backup['file_sha256'] or '-'}",
        f"  holds: volume header {backup['header_sha256'] or 'none (taken before the first unlock)'}, "
        f"generation floor {backup['generation_floor']}, launch generation {backup['launch_generation']}",
        f"  this computer: volume {volume['state']}, header {volume['header_sha256'] or '-'}, "
        f"generation floor {volume['generation_floor']}",
    ]


@vm_app.command("key-backup")
def key_backup(
    vm_id: str,
    out: Optional[Path] = typer.Option(None, "--out", help="A new file, e.g. on removable media."),
    status: bool = typer.Option(False, "--status", help="Show whether your backup restores access (exit 1 if not)."),
    profile: Optional[str] = typer.Option(None, help=_OWNER_PROFILE_HELP),
    passphrase_file: Optional[Path] = typer.Option(None, "--passphrase-file", help=PASSPHRASE_FILE_HELP),
    passphrase_fd: Optional[int] = typer.Option(None, "--passphrase-fd", help=PASSPHRASE_FD_HELP),
):
    """Write the offline key backup (scrypt + AES-256-GCM) and verify it by decrypting it once.
    The first unlock refuses until a backup is verified; after the first unlock, make it again (it
    then holds the volume's pins) or connect refuses."""
    from chutes.entrypoint import owner_vm

    if (out is None) == (not status):
        raise typer.BadParameter("use --out <file> to write a backup, or --status")
    with _owner_errors():
        state = _owner_state(vm_id, profile)
        if status:
            current, lines = _backup_status_lines(state)
            for line in lines:
                typer.echo(line)
            cli_contract.result("vm_key_backup", state["vm_id"], current=current, backup=state["backup"])
            raise typer.Exit(0 if current else 1)
        passphrase = cli_contract.secret(
            "Backup passphrase", file=passphrase_file, fd=passphrase_fd, confirm_prompt=True
        )
        state = owner_vm.key_backup(state["vm_id"], out, passphrase)
        cli_contract.result("vm_key_backup", state["vm_id"], file=str(out), current=True,
                            backup=state["backup"])
        held = (
            "the volume's pins, header digest, generation floor and launch generation"
            if state["volume"]["state"] == "initialised"
            else "the keys and the source (make it again after the first unlock: it then holds the volume's pins)"
        )
        typer.echo(f"backup verified: {out}. It holds {held}. Keep it offline; Chutes cannot recover it.")


@vm_app.command("key-restore")
def key_restore(
    backup: Path,
    read_only: bool = typer.Option(
        False, "--read-only", help="Bare-metal SEV-SNP: keep this copy read-only (another copy releases)."),
    profile: Optional[str] = typer.Option(
        None, help="The website the backup was made under (vms). Optional: the backup names it, "
        "and another is refused."),
    passphrase_file: Optional[Path] = typer.Option(None, "--passphrase-file", help=PASSPHRASE_FILE_HELP),
    passphrase_fd: Optional[int] = typer.Option(None, "--passphrase-fd", help=PASSPHRASE_FD_HELP),
):
    """Restore (or merge) an owner VM's state from its key backup; never lowers the floor."""
    from chutes.entrypoint import owner_vm

    with _owner_errors():
        passphrase = cli_contract.secret("Backup passphrase", file=passphrase_file, fd=passphrase_fd)
        cli_contract.result("vm_key_restore", None, file=str(backup))
        owner_vm.key_restore(
            backup, passphrase, echo=typer.echo, read_only=read_only,
            check=lambda content: _check_owner_profile(content["profile"], profile, content["vm_id"]),
        )


@vm_app.command("boot-update")
def boot_update(
    vm_id: str,
    release: Optional[str] = typer.Option(None, "--release", help="Choose a release explicitly (also one that does not supersede yours)."),
    cancel: bool = typer.Option(
        False, "--cancel",
        help="Drop a pending boot update: only until the platform starts applying it (shortly after the approval)."),
    yes: bool = typer.Option(False, "--yes", help="Approve without the confirmation prompt (needed without a terminal)."),
    profile: Optional[str] = typer.Option(None, help=_OWNER_PROFILE_HELP),
):
    """Approve a new stage-0 release or platform variant while the VM is stopped. This computer's
    owner state changes only after the platform accepts the approval or the cancel."""
    from chutes.entrypoint import owner_vm, owner_vm_release, owner_vm_state

    with _owner_errors():
        state = _owner_state(vm_id, profile)
        platform = owner_vm.BrokerPlatform(state["profile"])
        connection = platform.connection(state)
        if connection["state"] not in ("stopped", "platform_update_required"):
            raise owner_vm.OwnerVmRefusal("boot_update_needs_stopped", "stop the VM first")
        fresh = owner_vm_release.fresh_entries(connection["trust_catalog"], profile=state["profile"])
        plan = owner_vm_release.plan_boot_update(
            state, connection["selector"], fresh, release=release, cancel=cancel
        )
        for line in plan.lines:
            typer.echo(line)
        if not cli_contract.confirm("Approve?", yes=yes, what="Approving a boot update"):
            raise cli_contract.CliError("declined", "Nothing was approved.")
        if plan.kind == "cancel":
            current = state["stage0"]["approved"][0]["entry"]
            target = {"release": current["owner_vm"]["release"],
                      "artifact_id": current["selector"]["artifact_id"], "approval_only": False}
        else:
            target = {"release": plan.target.release, "artifact_id": plan.target.selector["artifact_id"],
                      "approval_only": plan.kind == "variant"}
        # The platform answers first. Any refusal leaves the owner state as it was, so it never
        # disagrees with what the VM boots; only a valid answer is recorded (atomically).
        try:
            answer = platform.act(state, "boot-update", **target)
        except owner_vm.BrokerRefused as exc:
            if plan.kind == "cancel" and exc.status == 409 and exc.problem == owner_vm.BOOT_UPDATE_IN_PROGRESS:
                pending = state["stage0"]["next_boot"]["entry"]["owner_vm"]["release"]
                raise owner_vm.OwnerVmRefusal(
                    "boot_update_in_progress",
                    f"the boot update to {pending} has already started and can no longer be cancelled; "
                    f"it stays approved on this computer and the VM boots {pending} at the next Start",
                ) from None
            raise
        owner_vm_state.update(state["vm_id"], lambda value: value.update(stage0=plan.stage0))
        cli_contract.result("vm_boot_update", state["vm_id"], plan=plan.kind, state=answer["state"],
                            release=target["release"])
        if plan.kind == "cancel":
            typer.echo(f"Cancelled the pending release {state['stage0']['next_boot']['entry']['owner_vm']['release']}.")
        typer.echo(f"boot-update: the VM is {answer['state']}; it boots the approved stage 0 at the next Start.")


@firmware_app.command("refresh")
def firmware_refresh(
    measurement: List[str] = typer.Option([], "--measurement", help="An SEV-SNP MEASUREMENT (96 hex) to fetch Google's endorsement for."),
    mrtd: List[str] = typer.Option([], "--mrtd", help="A TDX MRTD (96 hex) to fetch Google's endorsement and firmware binary for."),
):
    """Fetch and verify Google's launch endorsements under Google's root (no Chutes input)."""
    import datetime as dt

    from chutes.entrypoint import owner_vm_firmware

    with _owner_errors():
        now = dt.datetime.now(dt.timezone.utc)
        index, lines = owner_vm_firmware.refresh(measurement, mrtds=mrtd, now=now)
        cli_contract.result(
            "firmware_index", None,
            builds=[build.uefi_sha384 for build in index.builds],
            tdx_builds=[build.uefi_sha384 for build in index.tdx_builds],
        )
        for line in lines:
            typer.echo(line)
        for build in index.builds:
            typer.echo(
                f"Google firmware {build.uefi_sha384}, endorsed {build.endorsed_at.strftime('%Y-%m-%d')}, "
                f"SVN {build.svn}, vCPUs {', '.join(str(v) for v, _ in build.measurements)}"
            )
        for build in index.tdx_builds:
            typer.echo(
                f"Google firmware {build.uefi_sha384}, endorsed {build.endorsed_at.strftime('%Y-%m-%d')}, "
                f"SVN {build.svn}, TDX MRTD {', '.join(value[:16] + '…' for _, value in build.mrtds)}, "
                + ("CFV " + build.cfv_sha384[:16] + "…" if build.cfv_sha384 else "no binary")
            )


_IMAGE_PROFILE_HELP = (
    "Your website pairing (vms): the website relays the image store. Default: the site "
    "this client was installed for; without one, this computer's Chutes API account is used."
)


@image_app.command("import")
def image_import(
    disk: Path,
    name: Optional[str] = typer.Option(None, help="A label for the image."),
    profile: Optional[str] = typer.Option(None, help=_IMAGE_PROFILE_HELP),
):
    """Convert, check, encrypt (your image key) and upload a disk image's root filesystem."""
    from chutes.entrypoint import owner_vm_image

    with _owner_errors():
        imported = owner_vm_image.import_image(disk, name=name, echo=typer.echo, profile=resolve_profile(profile))
        cli_contract.result("vm_image", imported.get("image_id") if isinstance(imported, dict) else None,
                            image=imported if isinstance(imported, dict) else None)


@image_app.command("list")
def image_list(profile: Optional[str] = typer.Option(None, help=_IMAGE_PROFILE_HELP)):
    """Your images in the store, and whether this computer holds each one's key."""
    from chutes.entrypoint import owner_vm_image

    with _owner_errors():
        items = owner_vm_image.list_images(resolve_profile(profile))
    views = []
    for item in items:
        try:
            owner_vm_image.load_record(item["image_id"])
            local = "key on this computer"
        except (ValueError, OSError):
            local = "no key here"
        typer.echo(f"{item['image_id']} {item['state']} {item['name']} {item['os']} ({local})")
        views.append({"kind": "vm_image", "id": item["image_id"], "state": item["state"], "name": item["name"],
                      "os": item["os"], "key_on_this_computer": local == "key on this computer"})
    cli_contract.items("vm_image_list", views)


@image_app.command("delete")
def image_delete(
    image_id: str,
    profile: Optional[str] = typer.Option(None, help=_IMAGE_PROFILE_HELP),
    yes: bool = typer.Option(False, "--yes", help=YES_HELP),
):
    """Delete an image from the store (every object version), its local key and its upload
    checkpoint."""
    from chutes.entrypoint import owner_vm_image, owner_vm_state

    with _owner_errors():
        site = resolve_profile(profile)
        _destructive(f"Delete VM image {image_id} and its key on this computer?", yes, "Deleting an image")
        record = owner_vm_image.delete_image(_id(image_id), site)
        cli_contract.result("vm_image", image_id, state=record["state"], deleted=True)
        typer.echo(f"Image {image_id} is {record['state']} in the store.")
        owner_vm_state.shred(owner_vm_image.record_path(image_id))
        # The checkpoint holds ids, digests and part ETags, no secret.
        owner_vm_image.checkpoint_path(image_id).unlink(missing_ok=True)
        typer.echo(f"Removed the local key and upload checkpoint of image {image_id}.")


# --- owner-VM data volumes ------------------------------------------------------------------------

volume_app = typer.Typer(
    no_args_is_help=True,
    help="Data volumes for owner VMs: encrypted with keys your client makes and holds (Chutes never does).",
)
vm_app.add_typer(volume_app, name="volume")
_VOLUME_PROFILE_HELP = (
    "Your website pairing (vms): the website relays the platform's volumes. Default: the site "
    "this client was installed for."
)
# The delete's wait for the platform's erase (two reads a controller tick apart).
DELETE_WAIT_SECONDS = 180
DELETE_POLL_SECONDS = 5
_sleep = time.sleep
_monotonic = time.monotonic


def _volume_line(record, local, index):
    """One volume: the platform's record (``owner_vm_volume_broker``, or None) and this computer's
    state (or None), printed inert."""
    from chutes.entrypoint import owner_vm_volume_broker as broker
    from chutes.entrypoint import owner_vm_volumes as vol
    from chutes.entrypoint.website_auth import _inert

    where = ""
    if record is not None:
        attachment = record["attachment"]
        where = f" {record['state']}" + (f"/{attachment['phase']}" if attachment and attachment["phase"] else "")
        if attachment is not None:
            where += f" on VM {attachment['vm_id']} at {attachment['mount_path']}"
        if record["message"]:
            where += f" ({broker.message_text(record['message'])})"
        if record["failure_code"]:
            where += f" (failed: {record['failure_code']})"
    if local is None:
        mine = "no key on this computer (its first unlock on a VM makes one)"
    else:
        backup = "backup current" if vol.backup_current(local, index) else (
            "no keyring backup" if local["backup"] is None else "backup stale")
        bound = local["binding"]
        binding = f"bound to VM {bound['vm_id']} at {bound['mount_path']}" if bound["vm_id"] else "not bound"
        mine = f"key here, {local['state']}, floor {local['generation_floor']}, {binding}, {backup}"
        if local["platform_deleted_at"]:
            mine += f", deleted on the platform {local['platform_deleted_at']} (key kept until list --prune)"
    name = record["name"] if record is not None else local["name"]
    size = record["size_gb"] if record is not None else local["size_gb"]
    zone = record["zone"] if record is not None else local["gcp"]["zone"]
    volume_id = record["volume_id"] if record is not None else local["volume_id"]
    return _inert(f"{volume_id} {name} {size} GiB {zone}{where}: {mine}")


@volume_app.command("create")
def volume_create(
    name: str,
    size: int = typer.Option(..., "--size", help="GiB, 10-1024, fixed at create."),
    zone: str = typer.Option(..., "--zone", help="An owner-VM zone such as us-central1-a."),
    profile: Optional[str] = typer.Option(None, help=_VOLUME_PROFILE_HELP),
):
    """Create a data volume for owner VMs (no key yet: your client makes it at the first unlock)."""
    from chutes.entrypoint import owner_vm_volume_broker as broker, owner_vm_volumes as vol

    with _owner_errors():
        profile = required_profile(profile)
        view = broker.create(profile, name=name, size_gb=size, zone=zone)
        cli_contract.result("vm_volume", view["volume_id"], volume=view)
        typer.echo(_volume_line(view, None, vol.load_index()))
        typer.echo("Attach it to a stopped VM (vms vm volume attach VM VOLUME); at that VM's next unlock your "
                   "client confirms it, makes its key and asks you for a keyring backup before its first use.")


@volume_app.command("list")
def volume_list(
    profile: Optional[str] = typer.Option(None, help=_VOLUME_PROFILE_HELP),
    prune: bool = typer.Option(
        False, "--prune",
        help="Forget the keys of volumes the platform reports deleted (only on your confirmation, this flag)."),
):
    """Your VM volumes on the platform and on this computer. A volume the platform reports deleted
    keeps its key here until you confirm with --prune."""
    from chutes.entrypoint import owner_vm_volume_broker as broker, owner_vm_volumes as vol
    from chutes.entrypoint.website_auth import _inert

    with _owner_errors():
        profile = required_profile(profile)
        listing = broker.list_volumes(profile)
        views = listing["items"]
        if not listing["enabled"]:
            typer.echo("VM data volumes are not open for new volumes or attaches right now; reads, detach and "
                       "delete keep working.")
        states, problems = vol.list_states()
        for problem in problems:
            typer.echo(f"Warning: unreadable volume state {_inert(problem)}", err=True)
        local = {item["volume_id"]: item for item in states if item["profile"] == profile}
        index = vol.load_index()
        cli_contract.items(
            "vm_volume_list",
            ({"kind": "vm_volume", "id": view["volume_id"], "volume": view,
              "key_on_this_computer": view["volume_id"] in local} for view in views),
            enabled=listing["enabled"],
        )
        # Volumes this computer holds a key for that the platform is still erasing.
        erasing = [view for view in views if view["state"] == "deleting" and view["volume_id"] in local]
        for view in views:
            typer.echo(_volume_line(view, local.get(view["volume_id"]), index))
        listed = {view["volume_id"] for view in views}
        for volume_id, item in sorted(local.items()):
            if volume_id in listed:
                continue
            if item["platform_deleted_at"] is None:
                try:
                    view = broker.get(profile, volume_id)
                except vol.VolumeRefusal as exc:
                    typer.echo(_volume_line(None, item, index) + f" [the platform does not describe it: {exc.code}]")
                    continue
                if view["state"] == "deleted":
                    item = vol.mark_platform_deleted(volume_id, None)
                else:
                    if view["state"] == "deleting":
                        erasing.append(view)
                    typer.echo(_volume_line(view, item, index))
                    continue
            typer.echo(_volume_line(None, item, index))
        for view in erasing:
            typer.echo(f"Volume {local[view['volume_id']]['name']} ({view['volume_id']}) is erasing on the platform: "
                       f"run vms vm volume list{profile_flag(profile)} --prune again once it reads deleted. Its key "
                       "stays on this computer until then, and a keyring backup made now still holds it.")
        marked = sorted(volume_id for volume_id in local if (vol.load_optional(volume_id) or {}).get("platform_deleted_at"))
        # A volume the platform lists again contradicts its tombstone: never pruned on that word.
        deleted = [volume_id for volume_id in marked if volume_id not in listed]
        for volume_id in sorted(set(marked) - set(deleted)):
            typer.echo(f"Volume {volume_id}: the platform reported it deleted but lists it again; its key is kept "
                       "(confirm it at an unlock or with vms vm volume attach).")
        if not prune:
            if deleted:
                typer.echo("The platform reports deleted: " + ", ".join(deleted) + ". Their keys stay on this "
                           f"computer until you confirm: vms vm volume list{profile_flag(profile)} --prune")
            return
        if erasing:
            typer.echo(("Nothing was pruned yet" if not deleted else "Not pruned yet") + ": "
                       + ", ".join(view["volume_id"] for view in erasing) + " still erasing on the platform.")
        files = []
        for volume_id in deleted:
            outcome = vol.forget(volume_id)
            typer.echo(f"Forgot the key of volume {volume_id} ({outcome.path}).")
            files += [item for item in outcome.destroy if item not in files]
        if deleted:
            _destroy_report(files, profile)


def _destroy_report(files, profile):
    """The older keyrings listed for destruction now, and, while a rewrite stays pending for the
    profile, that its volumes read stale until a new keyring is written."""
    from chutes.entrypoint import owner_vm_volumes as vol

    for line in vol.destroy_lines(files):
        typer.echo(line)
    if vol.rewrite_pending(vol.load_index(), profile):
        typer.echo(
            f"Every remaining volume of profile {profile} now reads stale: its keyring backups also hold the "
            f"deleted key. Make a new one (vms vm volume key-backup{profile_flag(profile)} --out FILE); then the "
            "older keyring files that held the deleted key are listed for you to destroy. " + vol.CRYPTO_ERASE_TEXT
        )


@volume_app.command("get")
def volume_get(volume: str, profile: Optional[str] = typer.Option(None, help=_VOLUME_PROFILE_HELP)):
    """One volume: the platform's view (deleted ones too) and this computer's state."""
    from chutes.entrypoint import owner_vm_volume_broker as broker, owner_vm_volumes as vol

    with _owner_errors():
        profile = required_profile(profile)
        volume_id = vol.resolve_ref(volume, profile=profile)
        view = broker.get(profile, volume_id)
        local = vol.load_optional(volume_id)
        cli_contract.result("vm_volume", volume_id, volume=view, key_on_this_computer=local is not None)
        typer.echo(_volume_line(view, local, vol.load_index()))


def _attach_owner_check(vm_id, local, profile):
    """The owner's own attach pins a key's binding only for a volume of this profile and of the
    VM's owner (when this computer holds the VM's owner state), before anything is asked of the
    website."""
    from chutes.entrypoint import owner_vm_state, owner_vm_volumes as vol

    if local is None:
        return
    owner = owner_vm_state.load(vm_id)["owner"] if owner_vm_state.exists(vm_id) else local["owner"]
    if (local["profile"], local["owner"]) != (profile, owner):
        raise vol.VolumeRefusal(
            "volume_owner_mismatch",
            f"volume {local['name']} ({local['volume_id']}) belongs on this computer to owner {local['owner']} under "
            f"profile {local['profile']}, not to this VM's owner {owner} under profile {profile}",
        )


@volume_app.command("attach")
def volume_attach(
    vm: str,
    volume: str,
    path: str = typer.Option(None, "--path", help="The mount path in the VM (default /data)."),
    profile: Optional[str] = typer.Option(None, help=_VOLUME_PROFILE_HELP),
):
    """Attach a volume to a stopped owner VM at a mount path; your client pins that binding."""
    from chutes.entrypoint import owner_vm_volume_broker as broker, owner_vm_volumes as vol

    with _owner_errors():
        profile = required_profile(profile)
        vm_id = vol.canonical_id(vm)
        if vm_id is None:
            raise vol.VolumeRefusal("volume_unknown", "a VM id is a UUID")
        volume_id = vol.resolve_ref(volume, profile=profile)
        mount_path = vol.check_mount_path(path or vol.DEFAULT_MOUNT_PATH)
        _attach_owner_check(vm_id, vol.load_optional(volume_id), profile)
        answer = broker.attach(profile, vm_id=vm_id, volume_id=volume_id, mount_path=mount_path)
        cli_contract.result("vm_volume", volume_id, vm_id=vm_id, mount_path=mount_path, volume=answer)
        typer.echo(f"Attached volume {volume_id} to VM {vm_id} at {mount_path} ({answer['attachment']['phase']}); it "
                   "applies when the VM starts.")
        typer.echo(vol.EXPOSURE_TEXT)
        if vol.exists(volume_id):

            def pin(value):
                value["binding"] = {"vm_id": vm_id, "mount_path": mount_path, "confirmed_at": vol.now_text()}
                value["platform_deleted_at"] = None

            vol.update(volume_id, pin)
            typer.echo("Your client releases its key to this VM at this path at the next unlock.")
        else:
            typer.echo("This computer holds no key for it yet: at the VM's next unlock your client confirms it, "
                       "makes its key and asks you for a keyring backup before its first use formats it.")


@volume_app.command("detach")
def volume_detach(vm: str, volume: str, profile: Optional[str] = typer.Option(None, help=_VOLUME_PROFILE_HELP)):
    """Detach a volume from a stopped owner VM; your client clears that binding."""
    from chutes.entrypoint import owner_vm_volume_broker as broker, owner_vm_volumes as vol

    with _owner_errors():
        profile = required_profile(profile)
        vm_id = vol.canonical_id(vm)
        if vm_id is None:
            raise vol.VolumeRefusal("volume_unknown", "a VM id is a UUID")
        volume_id = vol.resolve_ref(volume, profile=profile)

        def unbind():
            local = vol.load_optional(volume_id)
            if local is not None and local["binding"]["vm_id"] == vm_id:
                vol.update(volume_id, lambda value: value.update(
                    binding={"vm_id": None, "mount_path": None, "confirmed_at": None}))

        try:
            answer = broker.detach(profile, vm_id=vm_id, volume_id=volume_id)
        except vol.VolumeRefusal as exc:
            if exc.code != "volume_not_available":
                raise
            # Not attached to this VM (a retried detach after a lost answer, say). The platform's
            # record decides whether the client still binds it here.
            record = broker.get(profile, volume_id)
            held = record["attachment"]
            if held is not None and held["vm_id"] == vm_id:
                raise
            unbind()
            cli_contract.result("vm_volume", volume_id, vm_id=vm_id, detached=True, volume=record)
            where = f"attached to VM {held['vm_id']}" if held is not None else record["state"]
            typer.echo(f"Volume {volume_id} is not attached to VM {vm_id} on the platform (it reads {where}); your "
                       "client no longer releases its key to that VM.")
            return
        unbind()
        cli_contract.result("vm_volume", volume_id, vm_id=vm_id, detached=answer["attachment"] is None,
                            volume=answer)
        done = "detached" if answer["attachment"] is None else f"detach accepted ({answer['attachment']['phase']})"
        typer.echo(f"Volume {volume_id} on VM {vm_id}: {done}; your client no longer releases its key to that VM.")


@volume_app.command("delete")
def volume_delete(
    volume: str,
    new_backup: Optional[Path] = typer.Option(
        None, "--new-backup", help="Write and verify a new keyring without this volume at once (a new file)."),
    profile: Optional[str] = typer.Option(None, help=_VOLUME_PROFILE_HELP),
    yes: bool = typer.Option(False, "--yes", help=YES_HELP),
    passphrase_file: Optional[Path] = typer.Option(
        None, "--passphrase-file", help="--new-backup: " + PASSPHRASE_FILE_HELP),
    passphrase_fd: Optional[int] = typer.Option(None, "--passphrase-fd", help="--new-backup: " + PASSPHRASE_FD_HELP),
):
    """Delete a detached volume: the platform erases its disk; once it reads deleted this computer
    shreds its key, and the older keyring backups that held the key are listed for you to destroy
    (after a new keyring without it exists)."""
    from chutes.entrypoint import owner_vm_volume_broker as broker, owner_vm_volumes as vol

    with _owner_errors():
        profile = required_profile(profile)
        volume_id = vol.resolve_ref(volume, profile=profile)
        _destructive(f"Delete VM volume {volume}? Its disk is erased.", yes, "Deleting a volume")
        local = vol.load_optional(volume_id)
        passphrase = None
        if new_backup is not None:
            if os.path.lexists(new_backup):
                raise vol.VolumeRefusal("backup_exists", f"{new_backup} exists: a keyring backup is a new file")
            passphrase = vol.check_passphrase(cli_contract.secret(
                "Keyring passphrase", file=passphrase_file, fd=passphrase_fd, confirm_prompt=True))
        view = broker.delete(profile, volume_id)
        deadline = _monotonic() + DELETE_WAIT_SECONDS
        while view["state"] != "deleted" and _monotonic() < deadline:
            _sleep(DELETE_POLL_SECONDS)
            view = broker.get(profile, volume_id)
        cli_contract.result("vm_volume", volume_id, state=view["state"], deleted=view["state"] == "deleted")
        if view["state"] != "deleted":
            typer.echo(f"Erasing volume {volume_id} ({view['state']}). Its key stays on this computer until the "
                       "platform reads it deleted: run this command again to finish.")
            return
        typer.echo(f"The platform erased volume {volume_id}.")
        if local is None:
            typer.echo("This computer held no key for it.")
            return
        forgotten = vol.forget(volume_id)
        files = list(forgotten.destroy)
        typer.echo(f"Shredded its key on this computer ({forgotten.path}).")
        if new_backup is not None:
            others = [item for item in vol.list_states()[0] if item["profile"] == profile]
            if others:
                outcome = vol.key_backup(profile, new_backup, passphrase)
                typer.echo(f"New keyring backup verified: {new_backup} (sha256 {outcome.file_sha256}), "
                           f"{len(outcome.volume_ids)} volume key(s).")
                files += [item for item in outcome.destroy if item not in files]
            else:
                typer.echo("No other volume key of this profile remains on this computer: no new keyring is needed.")
        _destroy_report(files, profile)


@volume_app.command("forget")
def volume_forget(
    volume: str,
    profile: Optional[str] = typer.Option(None, help=_VOLUME_PROFILE_HELP),
    yes: bool = typer.Option(
        False, "--yes",
        help="No typed confirmation (needed without a terminal): VOLUME must then be the volume's id."),
):
    """Forget a volume's key on this computer only, as a delete does (its older keyrings then need a
    rewrite). For a volume the website can no longer show you, e.g. after your access to it was
    revoked, so list --prune never sees its deletion. Refused while the platform lists the volume
    as live."""
    from chutes.entrypoint import owner_vm_volume_broker as broker, owner_vm_volumes as vol
    from chutes.entrypoint.website_auth import _inert

    with _owner_errors():
        profile = required_profile(profile)
        if yes and vol.canonical_id(volume) is None:
            raise vol.VolumeRefusal("volume_unknown", "with --yes, name the volume by its id")
        volume_id = vol.resolve_ref(volume, profile=profile)
        local = vol.load_optional(volume_id)
        if local is None or local["profile"] != profile:
            raise vol.VolumeRefusal("volume_unknown", f"this computer holds no key for volume {volume_id} under "
                                    f"profile {profile}")
        try:
            record = broker.get(profile, volume_id)
            seen = f"the platform reads it {record['state']}"
        except vol.VolumeRefusal as exc:
            if exc.code == "broker_unavailable":
                raise vol.VolumeRefusal(
                    "volume_platform_unanswered",
                    "the website did not answer, so it may still list the volume as live: nothing was forgotten; run "
                    "this again once the website answers") from None
            record, seen = None, f"the website does not show it to this account ({exc.code})"
        except ValueError:  # the pairing ended (e.g. access revoked): the platform cannot be asked
            record, seen = None, "the website cannot be asked (your sign-in to it ended)"
        if record is not None and record["state"] != "deleted":
            raise vol.VolumeRefusal(
                "volume_live",
                f"the platform still lists volume {local['name']} ({volume_id}) as {record['state']}: delete it with "
                f"vms vm volume delete {volume_id}{profile_flag(profile)}; forget is only for a volume the platform no "
                "longer shows")
        typer.echo(_inert(f"Volume {local['name']} ({volume_id}, {local['size_gb']} GiB): {seen}. Forgetting removes "
                          "its key from this computer for good; only an older keyring backup can bring it back."))
        if not cli_contract.assume_yes(yes):
            cli_contract.require_confirmation("Forgetting a volume's key")
            typed = typer.prompt(f"Type the volume's name ({local['name']}) to forget its key")
            if typed != local["name"]:
                raise vol.VolumeRefusal("volume_forget_unconfirmed", "the typed name does not match: nothing was "
                                        "forgotten")
        outcome = vol.forget(volume_id)
        cli_contract.result("vm_volume_key", volume_id, forgotten=True, path=str(outcome.path))
        typer.echo(f"Forgot the key of volume {volume_id} on this computer ({outcome.path}). The platform was not "
                   "asked to change anything.")
        _destroy_report(list(outcome.destroy), profile)


@volume_app.command("key-backup")
def volume_key_backup(
    out: Path = typer.Option(..., "--out", help="A new file, e.g. on removable media."),
    profile: Optional[str] = typer.Option(None, help=_VOLUME_PROFILE_HELP),
    passphrase_file: Optional[Path] = typer.Option(None, "--passphrase-file", help=PASSPHRASE_FILE_HELP),
    passphrase_fd: Optional[int] = typer.Option(None, "--passphrase-fd", help=PASSPHRASE_FD_HELP),
):
    """Write the keyring backup of every VM-volume key the profile's owner holds here (scrypt +
    AES-256-GCM) and verify it by decrypting it once. A first use waits for it; after a first use
    or a recovery make it again, or connect refuses."""
    from chutes.entrypoint import owner_vm_volumes as vol

    with _owner_errors():
        profile = required_profile(profile)
        if os.path.lexists(out):
            raise vol.VolumeRefusal("backup_exists", f"{out} exists: a keyring backup is a new file")
        passphrase = cli_contract.secret(
            "Keyring passphrase", file=passphrase_file, fd=passphrase_fd, confirm_prompt=True
        )
        outcome = vol.key_backup(profile, out, passphrase)
        cli_contract.result("vm_volume_keyring", None, file=str(out), sha256=outcome.file_sha256,
                            volume_ids=list(outcome.volume_ids))
        typer.echo(f"Keyring backup verified: {out} (sha256 {outcome.file_sha256}). It holds {len(outcome.volume_ids)} "
                   "volume key(s) with their pins and floors. Keep it offline; Chutes cannot recover it.")
        for line in vol.destroy_lines(outcome.destroy):
            typer.echo(line)


@volume_app.command("key-restore")
def volume_key_restore(
    backup: Path,
    volume: Optional[str] = typer.Option(None, "--volume", help="Restore only this volume (its id)."),
    profile: Optional[str] = typer.Option(
        None, help="The website the keyring was made under (vms). Optional: the keyring names it, "
        "and another is refused."),
    passphrase_file: Optional[Path] = typer.Option(None, "--passphrase-file", help=PASSPHRASE_FILE_HELP),
    passphrase_fd: Optional[int] = typer.Option(None, "--passphrase-fd", help=PASSPHRASE_FD_HELP),
):
    """Restore VM-volume keys from a keyring backup: never lowers a floor; a volume without pins is
    restored as unknown (its next unlock proves ownership and never formats)."""
    from chutes.entrypoint import owner_vm_volumes as vol

    with _owner_errors():
        selected = None
        if volume is not None:
            selected = vol.canonical_id(volume)
            if selected is None:
                raise vol.VolumeRefusal("volume_unknown", "--volume takes a volume id")
        with backup.open("rb") as stream:
            raw = stream.read(vol.MAX_KEYRING_BYTES + 1)
        passphrase = cli_contract.secret("Keyring passphrase", file=passphrase_file, fd=passphrase_fd)
        outcome = vol.key_restore(raw, passphrase, volume=selected, profile=profile)
        cli_contract.result("vm_volume_keyring", None, file=str(backup),
                            restored=[{"volume_id": volume_id, "state": state} for volume_id, state in outcome.restored])
        for volume_id, state in outcome.restored:
            typer.echo(f"Restored volume {volume_id}: {state}.")
            if state == "unknown":
                typer.echo("  It holds no pins: if its disk is in use, the next unlock proves ownership (your key "
                           "must open it; nothing is formatted) and pins it again. A blank disk is refused unless "
                           f"you pass --accept-reinitialise-volume {volume_id}.")
        typer.echo("The restored keyring is recorded as these volumes' backup; a volume pinned again later reads "
                   "stale until your next vms vm volume key-backup.")
