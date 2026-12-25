"""Owner VMs from the command line, over the vms API (``/api/v1``) with the vms API key.

``vms vm create`` does what the site's Deploy page and ``chutes trust save`` do together, then the
first unlock: it reviews the VM, saves the review's trust file (which makes the VM's keys on this
computer), writes and verifies the key backup into ``--backup-dir`` with the passphrase from a
file or file descriptor, launches, waits until the VM's boot stage waits for its owner, and unlocks
it (the new backup the first unlock asks for goes into the same directory). It never asks. With
``--gpu`` the VM is one with GPUs by the hour (``vms_gpus``)."""

from __future__ import annotations

import contextlib
import re
import time
import uuid
from pathlib import Path
from typing import List, Optional

import requests
import typer

from chutes import cli_contract, vms_api
from chutes.entrypoint import vms_account, vms_gpus
from chutes.entrypoint.vms_containers import (
    IDEMPOTENCY_HELP, LABEL_HELP, TIMEOUT_HELP, TTL_ARGUMENT_HELP, TTL_HELP, change_ttl, duration, label_selectors,
    labels_match, launch_body, ttl_seconds,
)
from chutes.entrypoint.website_auth import PROFILE_HELP, _inert, required_profile

ERRORS = vms_account.ERRORS
POLL_SECONDS = 10
DEFAULT_TIMEOUT = 1800
CREATE_TIMEOUT_HELP = (
    "How long to wait: seconds, or 90s, 10m, 1h (default 30m; with GPUs 30m, with eight 70m, and longer for a "
    "large disk)."
)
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
        **({"gpu": vms_gpus.vm_gpu(raw), "rental": vms_gpus.vm_rental(raw)} if isinstance(raw.get("gpu"), dict) else {}),
    }


def ended_line(current: dict) -> Optional[str]:
    """Why a VM stopped or failed: for one with GPUs the site's own sentence, which also says whether
    it was charged; else this client's for the platform's code."""
    from chutes.entrypoint.owner_vm import stop_line

    run = (current.get("rental") or {}).get("run") or {}
    if run.get("ended_at") is not None and run.get("message"):
        return _inert(run["message"])
    return stop_line(current)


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
    from chutes.entrypoint.owner_vm import GPU_FAILURES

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
        except requests.RequestException:
            # The site was out of reach for a moment; a VM that waits for its unlock still needs one.
            pass
        if current is not None:
            if current["state"] != last:
                _echo(f"VM {current['id']}: {current['state']}")
                last = current["state"]
            if current["state"] in want:
                return current
            ended = current["state"] == "stopped" and current.get("failure_code") in GPU_FAILURES
            if current["state"] in VM_FAILED or ended:
                why = ended_line(current)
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
                hint="Wait again (vms vm wait ID) or remove it (vms vm delete ID --yes)."
                + (" Once it waits for its unlock, it stops after an hour, and that hour is charged."
                   if (current or {}).get("gpu") else ""),
                details={"resource": current, **({"idempotency_key": key} if key else {})},
            )
        _sleep(POLL_SECONDS)


def with_gpus(profile: str, vm_id: str) -> Optional[dict]:
    """The VM ``vm_id`` when it has GPUs, else None; None too when this computer has no vms API key or
    the site doesn't answer: its Start and Stop then go the way of every other VM."""
    try:
        if vms_api.credential(profile) is None:
            return None
        current = read_vm(profile, vm_id)
    except ERRORS:
        return None
    return current if current.get("gpu") is not None else None


def start_with_gpus(profile: str, vm_id: str, ttl: Optional[str]) -> Optional[dict]:
    """Start a stopped VM with GPUs for ``ttl`` (without it for as long as the site allows); None for
    any other VM, which starts through the website's broker."""
    seconds = ttl_seconds(ttl)
    current = with_gpus(profile, vm_id)
    if current is None:
        if seconds is not None:
            vms_api.require(profile)
            read_vm(profile, vm_id)
            raise cli_contract.InputError("--ttl is for a VM with GPUs. Another one takes vms vm ttl ID DURATION.")
        return None
    rental = current.get("rental") or vms_gpus.vm_rental({"rental": {}})
    vms_gpus.check_seconds(seconds, rental)
    _echo(vms_gpus.cost_line(rental["hourly_usd"], seconds or rental["seconds"]["default"]))
    return vm_view(
        vms_api.request(
            profile, "POST", f"/vms/{uuid.UUID(vm_id)}/start", body={"ttl_seconds": seconds} if seconds else None,
            idempotency=vms_api.idempotency_key(),
        )
    )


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
    """The cheapest size without GPUs that matches the choice."""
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
    gpu=None,
) -> dict:
    from chutes.entrypoint import owner_trust, owner_vm, owner_vm_state
    from chutes.entrypoint import owner_vm_release as rel
    from chutes.entrypoint import owner_vm_volumes as vol
    from chutes.entrypoint.vm import _guided_after_unlock, _guided_backups

    began, repeat = _monotonic(), vms_api.may_repeat(key)
    key = vms_api.idempotency_key(key)
    where, tee = vms_account.where_choice(where), vms_account.tee_choice(tee)
    wanted = vms_gpus.asked(gpu, size_id, "--size")
    if wanted is not None and (where == "cloud" or tee == "sev-snp" or policy is not None):
        raise cli_contract.InputError(
            "A VM with GPUs runs on bare metal with Intel TDX: leave out --where, --tee and --policy-sha256."
        )
    if backup_dir is None:
        raise cli_contract.InputError(
            "--backup-dir DIR is needed: the VM's keys are backed up there before the first unlock "
            "(and again after it). Keep the directory off this computer's own state."
        )
    if name is not None and not NAME.fullmatch(name):
        raise cli_contract.InputError("--name is 3-64 lowercase letters, digits and hyphens, starting with a letter.")
    # Checked before anything is made: the size, its disk and its time with GPUs, the directory and the
    # passphrase's source.
    backups = _guided_backups(backup_dir, passphrase)
    vms_api.require(profile)
    options = launch_body(profile, "vm", ttl, labels)
    catalog = vms_api.request(profile, "GET", "/offers")
    if wanted is not None:
        size = vms_gpus.choose(vms_gpus.vm_offers(catalog)[0], wanted, "vm", repeat=repeat)
        vms_gpus.check_seconds(ttl_seconds(ttl), size)
        if os_name is not None and image_id is None and not same_os(os_name, size["os"]):
            raise cli_contract.CliError(
                "capacity_unavailable", f"A VM with GPUs starts with {_inert(size['os'])} or your own image (--image).",
                exit_code=cli_contract.EXIT_CAPACITY,
            )
        disk = vms_gpus.choose_disk(os_volume_gb, size, "--os-volume")
        timeout = timeout or vms_gpus.wait_seconds(size, disk)
    else:
        pricing = vms_api.request(profile, "GET", "/pricing")
        size = choose_size(catalog, pricing, where=where, tee=tee, size_id=size_id,
                           os_name=None if image_id else os_name)
        disk = os_volume_gb or ((catalog.get("owner_vm") or {}).get("os_volume_gb") or {}).get("min") or 20
        timeout = timeout or DEFAULT_TIMEOUT
    deadline = began + timeout
    if policy is not None and size["where"] == "cloud" and size.get("policy_sha256") != policy:
        raise cli_contract.CliError(
            "capacity_unavailable", f"Offer {size['id']} does not have policy {policy}.",
            exit_code=cli_contract.EXIT_CAPACITY,
        )
    ordered = None if wanted is None else {name: size["gpu"][name] for name in ("identifier", "count")}
    most = rel.os_volume_max_gb(None if ordered is None else rel.validate_ordered_gpus(ordered))
    if disk > most:
        raise cli_contract.InputError(f"--os-volume goes up to {most} GiB for this size.")
    ssh_line, identity = _ssh_line(ssh_public_key, profile)
    body = {
        "name": name or "vm-" + vms_api.derived_uuid(key, "vm-name")[:8],
        "backend": "gcp" if size["where"] == "cloud" else "bare-metal",
        "release": size["release"],
        "tee_type": size["tee"],
        "vcpus": size["vcpus"],
        "memory_mib": size["memory_mib"],
        "os_volume_gb": disk,
        "source": {"type": "image", "image_id": image_id} if image_id else {"type": "seed"},
        "ssh_public_key": ssh_line,
        "access": "client",
    }
    if ordered is not None:
        # The site chooses the part of the machine, and its boot stage with it.
        body["gpu_count"] = ordered["count"]
    elif size["where"] == "cloud":
        body.update(offer_id=size["id"], accepted_policy_sha256=size["policy_sha256"])
    elif size.get("artifact_id"):
        body["artifact_id"] = size["artifact_id"]
    review = vms_api.request(
        profile, "POST", "/vms/reviews", body=body, idempotency=vms_api.derived_uuid(key, "vm-review")
    )
    if not isinstance(review, dict) or not review.get("review_id") or not review.get("vm_id"):
        raise ValueError("The website's VM review answer names no review or VM.")
    review_id, vm_id = review["review_id"], review["vm_id"]
    if ordered is not None:
        reviewed = vms_gpus._number(((review.get("rental") or {}).get("price") or {}).get("hourly"))
        size = {**size, "hourly_usd": reviewed if reviewed is not None else size["hourly_usd"]}
    _echo(f"Reviewed VM {vm_id} ({review.get('name')}), "
          + (f"{vms_gpus.gpus_text(size['gpu'])}, " if ordered is not None else "")
          + f"{size['vcpus']} vCPU, {size['memory_mib'] // 1024} GiB, {size['where']}"
          + (f", {vms_gpus.hourly_text(size['hourly_usd'])}" if ordered is not None
             else f", about ${size['hourly_usd']:.3f}/hr" if isinstance(size.get("hourly_usd"), float) else ""))
    if ordered is not None:
        length = (options or {}).get("ttl_seconds") or size["seconds"]["default"]
        for line in (*vms_gpus.review_lines(review.get("rental"), length), vms_gpus.cost_line(size["hourly_usd"], length)):
            _echo(line)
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
    if ordered is not None:
        result["gpu"], result["rental"] = size["gpu"], current.get("rental")
        result["ttl_seconds"] = length
        result["price"].update(
            at_most_usd=vms_gpus.at_most(size["hourly_usd"], length),
            per_gpu_hourly_usd=size["per_gpu_hourly_usd"], full_day_usd=size["full_day_usd"],
            disk_day_usd=vms_gpus._number((review.get("rental") or {}).get("disk_day")),
        )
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
        if ordered is not None:
            # Read again: its charge has begun, and its end counts from there.
            with contextlib.suppress(*ERRORS):
                result["rental"] = read_vm(profile, vm_id).get("rental")
    elif ordered is not None:
        _echo(vms_gpus.unlock_line(result))
    result["backups"] = [{"kind": kind, "path": str(path), "sha256": digest}
                         for kind, path, digest in backups.written]
    return result


def same_os(name: str, offered) -> bool:
    return re.sub(r"[^a-z0-9.]+", "-", name.lower()) == str(offered or "").lower()


def create(
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
    name: Optional[str] = typer.Option(None, "--name", help="Its name (3-64 lowercase letters, digits and hyphens)."),
    where: Optional[str] = typer.Option(None, "--where", help="bare-metal or cloud (default: the cheapest offered now)."),
    tee: Optional[str] = typer.Option(None, "--tee", help="tdx or snp (default: any)."),
    size: Optional[str] = typer.Option(None, "--size", help="A size id from vms offers --kind vm."),
    gpu: Optional[str] = typer.Option(None, "--gpu", help=vms_gpus.GPU_HELP),
    os_name: Optional[str] = typer.Option(None, "--os", help="The seed OS, e.g. ubuntu-26.04 (default: the size's)."),
    image: Optional[str] = typer.Option(None, "--image", help="Your own VM image id (vms vm image list) instead of the seed OS."),
    os_volume: Optional[int] = typer.Option(None, "--os-volume", min=20, max=4096, help="The OS disk in GiB, up to 512, with one GPU up to 1024 and with eight up to 4096 (default: the smallest; with GPUs 100)."),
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
    timeout: Optional[str] = typer.Option(None, "--timeout", help=CREATE_TIMEOUT_HELP),
    idempotency_key: Optional[str] = typer.Option(None, "--idempotency-key", help=IDEMPOTENCY_HELP),
):
    """Create an owner VM and unlock it: review, save its trust file (its keys are made here),
    back up the keys, launch, wait and unlock, without prompts. You hold its keys; keep the backup
    directory's files offline. With --gpu it has GPUs by the hour, for --ttl (1h to 24h; 24h without
    it), and its first unlock also prepares the whole disk."""
    try:
        site = required_profile(profile)
        result = create_vm(
            site, name=name, where=where, tee=tee, size_id=size, os_name=os_name, image_id=image,
            os_volume_gb=os_volume, ssh_public_key=ssh_public_key, backup_dir=backup_dir,
            passphrase=(passphrase_file, passphrase_fd), wait=wait, unlock=unlock,
            timeout=None if timeout is None else duration(timeout), key=idempotency_key, policy=policy_sha256, ttl=ttl,
            labels=label, gpu=gpu,
        )
    except ERRORS as exc:
        cli_contract.fail(exc)
    typer.echo(f"VM {result['id']} ({result['name']}): {result['state']}")
    for item in result["backups"]:
        typer.echo(f"Key backup: {item['path']}")
    if result["ssh_identity"]:
        typer.echo(f"Root's SSH key: {result['ssh_identity']} (vms vm connect {result['id']} --identity {result['ssh_identity']})")
    for line in vms_gpus.vm_lines(result):
        typer.echo(line)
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
        gpus = f"  {vms_gpus.gpus_text(item['gpu'])}" if item.get("gpu") else ""
        typer.echo(_inert(f"{item['id']}  {item['name']}  {item['where']}  {item['state']}  {item['tee']}{gpus}"))
    if not items:
        typer.echo("No VMs.")
    cli_contract.items("vm_list", items, unavailable=(answer or {}).get("unavailable"))


def get(vm_id: str = typer.Argument(..., metavar="ID"), profile: Optional[str] = typer.Option(None, help=PROFILE_HELP)):
    """One owner VM, as the website shows it."""
    try:
        current = read_vm(required_profile(profile), vm_id)
    except ERRORS as exc:
        cli_contract.fail(exc)
    typer.echo(_inert(f"{current['id']}  {current['name']}  {current['where']}  {current['state']}"))
    if current.get("gpu") is not None:
        lines = vms_gpus.vm_lines(current)
        why = ended_line(current)
        for line in lines if why is None or why in lines else [why, *lines]:
            typer.echo(line)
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


def ttl(
    vm_id: str = typer.Argument(..., metavar="ID"),
    length: str = typer.Argument(..., metavar="DURATION", help=TTL_ARGUMENT_HELP),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
):
    """End a VM this long from now, instead of when it would (a VM without GPUs is deleted then; one
    with GPUs is stopped, at most 24 hours after its charge started)."""
    try:
        site = required_profile(profile)
        current = read_vm(site, vm_id)
        answer = change_ttl(site, f"/vms/{current['id']}/ttl", length)
    except ERRORS as exc:
        cli_contract.fail(exc)
    typer.echo(_inert(f"{current['id']} ends at {answer['expires_at']}."))
    cli_contract.result("ttl", current["id"], resource="vm", ttl=answer)
