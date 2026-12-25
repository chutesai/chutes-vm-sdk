"""Owner VMs from the command line, over the vms API (``/api/v1``) with the vms API key.

``vms vm create`` does what the site's Deploy page and ``chutes trust save`` do together, then the
first unlock: it reviews the VM, saves the review's trust file (which makes the VM's keys on this
computer), writes and verifies the key backup into ``--backup-dir`` with the passphrase from a
file or file descriptor, launches, waits until the VM's boot stage waits for its owner, and unlocks
it (the new backup the first unlock asks for goes into the same directory). It never asks."""

from __future__ import annotations

import re
import time
import uuid
from pathlib import Path
from typing import List, Optional

import typer

from chutes import cli_contract, vms_api
from chutes.entrypoint import vms_account
from chutes.entrypoint.vms_containers import (
    IDEMPOTENCY_HELP, LABEL_HELP, TIMEOUT_HELP, TTL_HELP, duration, label_selectors, labels_match, launch_body,
)
from chutes.entrypoint.website_auth import PROFILE_HELP, _inert, required_profile

ERRORS = vms_account.ERRORS
POLL_SECONDS = 10
NAME = re.compile(r"[a-z][a-z0-9-]{2,63}")
VM_FAILED = frozenset({"failed", "deleted", "deleting", "delete_waiting_host", "platform_update_required"})
VM_STOPPED = frozenset({"stopped", "deleted", "failed", "platform_update_required"})
_sleep = time.sleep
_monotonic = time.monotonic


def _echo(text) -> None:
    typer.echo(_inert(text), err=True)


def vm_view(raw) -> dict:
    raw = raw.get("vm") if isinstance(raw, dict) and isinstance(raw.get("vm"), dict) else raw
    raw = raw if isinstance(raw, dict) else {}
    return {
        "kind": "vm",
        "id": raw.get("vm_id"),
        "name": raw.get("name"),
        "where": "cloud" if raw.get("backend") == "gcp" else "bare-metal",
        "state": raw.get("state"),
        "tee": raw.get("tee_type"),
        "vcpus": raw.get("vcpus"),
        "memory_mib": raw.get("memory_mib"),
        "os_volume_gb": raw.get("os_volume_gb"),
        "release": raw.get("release"),
        "zone": raw.get("zone"),
        "source": raw.get("source"),
        "unlocked_at": raw.get("unlocked_at"),
        "failure_code": raw.get("failure_code"),
        "stop_cause": raw.get("stop_cause"),
        "created_at": raw.get("created_at"),
        "actions": raw.get("actions") or [],
        "volumes": raw.get("volumes") or [],
        "ttl": raw.get("ttl"),
        "labels": raw.get("labels") if isinstance(raw.get("labels"), dict) else {},
        **({"gpu": raw["gpu"]} if isinstance(raw.get("gpu"), dict) else {}),
    }


def read_vm(profile: str, vm_id: str) -> dict:
    try:
        canonical = str(uuid.UUID(str(vm_id)))
    except ValueError:
        raise cli_contract.CliError("vm_id_invalid", "A VM id is a UUID (vms vm list).",
                                    exit_code=cli_contract.EXIT_USAGE) from None
    return vm_view(vms_api.request(profile, "GET", f"/vms/{canonical}"))


def wait_vm(profile: str, vm_id: str, want: tuple, timeout: int, *, key=None) -> dict:
    """Read the VM until its state is one of ``want``; a VM that fails or is deleted first is
    exit 1, also a VM with GPUs that was stopped before it got there; the deadline is exit 8 with the
    last state in the details."""
    from chutes.entrypoint.owner_vm import GPU_FAILURES, stop_line

    deadline = _monotonic() + timeout
    last, current = None, None
    while True:
        try:
            current = read_vm(profile, vm_id)
        except vms_api.ApiError as exc:
            if exc.http_status == 404 and "deleted" in want:
                return {"kind": "vm", "id": vm_id, "state": "deleted"}
            if not exc.retryable:
                raise
        if current is not None:
            if current["state"] != last:
                _echo(f"VM {current['id']}: {current['state']}")
                last = current["state"]
            if current["state"] in want:
                return current
            ended = current["state"] == "stopped" and current.get("failure_code") in GPU_FAILURES
            if current["state"] in VM_FAILED or ended:
                why = stop_line(current)
                raise cli_contract.CliError(
                    current.get("failure_code") or "vm_failed",
                    f"VM {current['id']} is {current['state']}." + (f" {why}" if why else ""),
                    exit_code=cli_contract.EXIT_ERROR,
                    details={"resource": current, **({"idempotency_key": key} if key else {})},
                )
        if _monotonic() + POLL_SECONDS > deadline:
            raise cli_contract.CliError(
                "wait_timeout",
                f"VM {vm_id} is not {' or '.join(want)} after {timeout} s; it still exists.",
                exit_code=cli_contract.EXIT_TIMEOUT,
                hint="Wait again (vms vm wait ID) or remove it (vms vm delete ID --yes).",
                details={"resource": current, **({"idempotency_key": key} if key else {})},
            )
        _sleep(POLL_SECONDS)


def _ssh_line(path: Optional[Path], profile: str) -> tuple:
    """``(public key line, private key path or None)``: the file given, else this computer's
    profile key (made at first use)."""
    from chutes.entrypoint.website_auth import profile_ssh_identity

    if path is not None:
        text = Path(path).read_text().strip()
        if not text.startswith(("ssh-ed25519 ", "ecdsa-sha2-", "ssh-rsa ")) or "\n" in text:
            raise cli_contract.InputError("--ssh-public-key takes a public key file (one ssh-ed25519, ecdsa or rsa line).")
        return text, None
    public, private = profile_ssh_identity(profile)
    return public, private


def choose_size(catalog, pricing, *, where, tee, size_id, os_name) -> dict:
    items, notes = vms_account.vm_offers(catalog, pricing)
    wanted_os = re.sub(r"[^a-z0-9.]+", "-", os_name.lower()) if os_name else None
    matches = [
        item for item in vms_account.filtered(items, where=where, tee=tee)
        if (size_id is None or item["id"] == size_id)
        and (wanted_os is None or str(item.get("os") or "").lower() == wanted_os)
    ]
    if not matches:
        raise cli_contract.CliError(
            "capacity_unavailable",
            "No owner-VM size matches this choice now (vms offers --kind vm lists them)."
            + (" " + " ".join(notes) if notes else ""),
            exit_code=cli_contract.EXIT_CAPACITY,
        )
    return matches[0]


def create_vm(
    profile: str,
    *,
    name=None,
    where=None,
    tee=None,
    size_id=None,
    os_name=None,
    image_id=None,
    os_volume_gb=None,
    ssh_public_key=None,
    backup_dir=None,
    passphrase=(None, None),
    wait=True,
    unlock=True,
    timeout=1800,
    key=None,
    policy=None,
    ttl=None,
    labels=None,
) -> dict:
    from chutes.entrypoint import owner_trust, owner_vm, owner_vm_state
    from chutes.entrypoint import owner_vm_release as rel
    from chutes.entrypoint import owner_vm_volumes as vol
    from chutes.entrypoint.vm import _guided_after_unlock, _guided_backups

    deadline = _monotonic() + timeout
    key = vms_api.idempotency_key(key)
    where, tee = vms_account.where_choice(where), vms_account.tee_choice(tee)
    if backup_dir is None:
        raise cli_contract.InputError(
            "--backup-dir DIR is needed: the VM's keys are backed up there before the first unlock "
            "(and again after it). Keep the directory off this computer's own state."
        )
    if name is not None and not NAME.fullmatch(name):
        raise cli_contract.InputError("--name is 3-64 lowercase letters, digits and hyphens, starting with a letter.")
    # Checked before anything is made: the directory and the passphrase's source.
    backups = _guided_backups(backup_dir, passphrase)
    vms_api.require(profile)
    options = launch_body(profile, "vm", ttl, labels)
    catalog = vms_api.request(profile, "GET", "/offers")
    pricing = vms_api.request(profile, "GET", "/pricing")
    size = choose_size(catalog, pricing, where=where, tee=tee, size_id=size_id,
                       os_name=None if image_id else os_name)
    if policy is not None and size["where"] == "cloud" and size.get("policy_sha256") != policy:
        raise cli_contract.CliError(
            "capacity_unavailable", f"Offer {size['id']} does not have policy {policy}.",
            exit_code=cli_contract.EXIT_CAPACITY,
        )
    gpu = size.get("gpu")
    most = rel.os_volume_max_gb(None if gpu is None else rel.validate_ordered_gpus(gpu))
    if os_volume_gb is not None and os_volume_gb > most:
        raise cli_contract.InputError(f"--os-volume goes up to {most} GiB for this size.")
    ssh_line, identity = _ssh_line(ssh_public_key, profile)
    volume_block = (catalog.get("owner_vm") or {}).get("os_volume_gb") or {}
    body = {
        "name": name or "vm-" + vms_api.derived_uuid(key, "vm-name")[:8],
        "backend": "gcp" if size["where"] == "cloud" else "bare-metal",
        "release": size["release"],
        "tee_type": size["tee"],
        "vcpus": size["vcpus"],
        "memory_mib": size["memory_mib"],
        "os_volume_gb": os_volume_gb or volume_block.get("min") or 20,
        "source": {"type": "image", "image_id": image_id} if image_id else {"type": "seed"},
        "ssh_public_key": ssh_line,
        "access": "client",
    }
    if size["where"] == "cloud":
        body.update(offer_id=size["id"], accepted_policy_sha256=size["policy_sha256"])
    elif size.get("artifact_id"):
        body["artifact_id"] = size["artifact_id"]
    review = vms_api.request(
        profile, "POST", "/vms/reviews", body=body, idempotency=vms_api.derived_uuid(key, "vm-review")
    )
    if not isinstance(review, dict) or not review.get("review_id") or not review.get("vm_id"):
        raise ValueError("The website's VM review answer names no review or VM.")
    review_id, vm_id = review["review_id"], review["vm_id"]
    _echo(f"Reviewed VM {vm_id} ({review.get('name')}), {size['vcpus']} vCPU, "
          f"{size['memory_mib'] // 1024} GiB, {size['where']}"
          + (f", about ${size['hourly_usd']:.3f}/hr" if isinstance(size.get("hourly_usd"), float) else ""))
    trust, existed = owner_trust.ensure_saved(profile, review_id)
    saved = owner_trust.saved_result(trust, existed)
    state = owner_vm_state.load(vm_id)
    if not owner_vm_state.backup_current(state):
        state = backups.vm(vm_id)
    launch = vms_api.request(
        profile, "POST", f"/vms/reviews/{review_id}/launch", body=options,
        idempotency=vms_api.derived_uuid(key, "vm-launch"),
    )
    current = vm_view(launch)
    result = {
        "kind": "vm",
        "id": vm_id,
        "name": review.get("name") or body["name"],
        "where": size["where"],
        "tee": size["tee"],
        "vcpus": size["vcpus"],
        "memory_mib": size["memory_mib"],
        "os_volume_gb": body["os_volume_gb"],
        "release": size["release"],
        "review_id": review_id,
        "idempotency_key": key,
        "price": {"hourly_usd": size.get("hourly_usd"), "currency": "USD"},
        "policy": {"accepted": True, "offer_id": size["id"], "policy_sha256": saved.get("policy_sha256"),
                   "trust_mode": saved.get("mode"), "base_image": saved.get("base_image")},
        "trust_file": saved.get("path"),
        "ssh_identity": identity,
        "ttl_seconds": (options or {}).get("ttl_seconds"),
        "labels": (options or {}).get("labels") or {},
        "state": current.get("state"),
        "unlocked": False,
        "outcome": None,
        "backups": [],
    }
    if wait or unlock:
        remaining = max(1, int(deadline - _monotonic()))
        current = wait_vm(profile, vm_id, ("waiting_for_unlock", "running"), remaining, key=key)
        result["state"] = current["state"]
    if unlock:
        client = owner_vm.OwnerVmClient(vm_id, echo=_echo, timeout=30.0, backups=backups)
        delay = POLL_SECONDS
        while True:
            try:
                outcome = client.run()
                break
            except owner_vm.OwnerVmRefusal as exc:
                if exc.code not in owner_vm.TRANSIENT or _monotonic() + delay > deadline:
                    raise
                _echo(f"Waiting to unlock: {exc.code}")
                _sleep(delay)
        _guided_after_unlock(backups, outcome, vol.Options())
        result.update(unlocked=True, outcome=outcome.kind, state="running")
    result["backups"] = [{"kind": kind, "path": str(path), "sha256": digest}
                         for kind, path, digest in backups.written]
    return result


def create(
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
    name: Optional[str] = typer.Option(None, "--name", help="Its name (3-64 lowercase letters, digits and hyphens)."),
    where: Optional[str] = typer.Option(None, "--where", help="bare-metal or cloud (default: the cheapest offered now)."),
    tee: Optional[str] = typer.Option(None, "--tee", help="tdx or snp (default: any)."),
    size: Optional[str] = typer.Option(None, "--size", help="A size id from vms offers --kind vm."),
    os_name: Optional[str] = typer.Option(None, "--os", help="The seed OS, e.g. ubuntu-26.04 (default: the size's)."),
    image: Optional[str] = typer.Option(None, "--image", help="Your own VM image id (vms vm image list) instead of the seed OS."),
    os_volume: Optional[int] = typer.Option(None, "--os-volume", min=20, max=4096, help="The OS disk in GiB, up to 512, with one GPU up to 1024 and with eight up to 4096 (default: the smallest)."),
    ssh_public_key: Optional[Path] = typer.Option(
        None, "--ssh-public-key", help="Root's SSH public key file (default: this computer's profile key, made at first use)."
    ),
    backup_dir: Optional[Path] = typer.Option(
        None, "--backup-dir", help="Where the key backups are written (before and after the first unlock): an existing directory."
    ),
    passphrase_file: Optional[Path] = typer.Option(None, "--passphrase-file", help="The backups' passphrase, from this file (- for standard input)."),
    passphrase_fd: Optional[int] = typer.Option(None, "--passphrase-fd", help="The backups' passphrase, from this open file descriptor."),
    policy_sha256: Optional[str] = typer.Option(None, "--policy-sha256", help="Traditional Cloud: only an offer with this exact policy."),
    ttl: Optional[str] = typer.Option(None, "--ttl", help=TTL_HELP),
    label: Optional[List[str]] = typer.Option(None, "--label", help=LABEL_HELP),
    wait: bool = typer.Option(True, "--wait/--no-wait", help="Wait until the VM waits for its unlock (default)."),
    unlock: bool = typer.Option(True, "--unlock/--no-unlock", help="Unlock it once it waits (default)."),
    timeout: str = typer.Option("30m", "--timeout", help=TIMEOUT_HELP.replace("10m", "30m")),
    idempotency_key: Optional[str] = typer.Option(None, "--idempotency-key", help=IDEMPOTENCY_HELP),
):
    """Create an owner VM and unlock it: review, save its trust file (its keys are made here),
    back up the keys, launch, wait and unlock, without prompts. You hold its keys; keep the backup
    directory's files offline."""
    try:
        site = required_profile(profile)
        result = create_vm(
            site, name=name, where=where, tee=tee, size_id=size, os_name=os_name, image_id=image,
            os_volume_gb=os_volume, ssh_public_key=ssh_public_key, backup_dir=backup_dir,
            passphrase=(passphrase_file, passphrase_fd), wait=wait, unlock=unlock,
            timeout=duration(timeout), key=idempotency_key, policy=policy_sha256, ttl=ttl, labels=label,
        )
    except ERRORS as exc:
        cli_contract.fail(exc)
    typer.echo(f"VM {result['id']} ({result['name']}): {result['state']}")
    for item in result["backups"]:
        typer.echo(f"Key backup: {item['path']}")
    if result["ssh_identity"]:
        typer.echo(f"Root's SSH key: {result['ssh_identity']} (vms vm connect {result['id']} --identity {result['ssh_identity']})")
    cli_contract.result(**result)


def list_vms(profile: Optional[str] = typer.Option(None, help=PROFILE_HELP), labels=None):
    """Your owner VMs (the website's list); ``labels``: only those whose labels match."""
    try:
        site = required_profile(profile)
        selectors = label_selectors(labels)
        params = None
        if selectors:
            vms_api.require_feature(site, "vm_label_filter", "--label")
            params = {"label": [key if value is None else f"{key}={value}" for key, value in selectors]}
        answer = vms_api.request(site, "GET", "/vms", params=params)
    except ERRORS as exc:
        cli_contract.fail(exc)
    items = [vm_view(item) for item in (answer or {}).get("items") or () if isinstance(item, dict)]
    if selectors:
        items = [item for item in items if labels_match(item["labels"], selectors)]
    for item in items:
        typer.echo(_inert(f"{item['id']}  {item['name']}  {item['where']}  {item['state']}  {item['tee']}"))
    if not items:
        typer.echo("No VMs.")
    cli_contract.items("vm_list", items, unavailable=(answer or {}).get("unavailable"))


def get(vm_id: str = typer.Argument(..., metavar="ID"), profile: Optional[str] = typer.Option(None, help=PROFILE_HELP)):
    """One owner VM, as the website shows it."""
    from chutes.entrypoint.owner_vm import stop_line

    try:
        current = read_vm(required_profile(profile), vm_id)
    except ERRORS as exc:
        cli_contract.fail(exc)
    typer.echo(_inert(f"{current['id']}  {current['name']}  {current['where']}  {current['state']}"))
    if current.get("gpu") is not None and (why := stop_line(current)):
        typer.echo(why)
    cli_contract.result(**current)


def wait(
    vm_id: str = typer.Argument(..., metavar="ID"),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
    for_: str = typer.Option("running", "--for", help="running, locked (waiting for its unlock), stopped or deleted."),
    timeout: str = typer.Option("30m", "--timeout", help=TIMEOUT_HELP),
):
    """Wait until the VM is running (or waiting for its unlock, stopped, deleted). Exit 8 when
    the deadline passes."""
    states = {
        "running": ("running",),
        "locked": ("waiting_for_unlock",),
        "stopped": tuple(VM_STOPPED),
        "deleted": ("deleted",),
    }
    try:
        if for_ not in states:
            raise cli_contract.InputError("--for takes running, locked, stopped or deleted.")
        current = wait_vm(required_profile(profile), vm_id, states[for_], duration(timeout))
    except ERRORS as exc:
        cli_contract.fail(exc)
    typer.echo(_inert(f"{current['id']}  {current.get('state')}"))
    cli_contract.result(**current)
