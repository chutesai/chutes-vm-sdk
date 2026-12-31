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
import shlex
import time
import uuid
from pathlib import Path
from typing import List, Optional

import requests
import typer

from chutes import cli_contract, vms_api
from chutes.entrypoint import vms_account, vms_gpus, vms_orders
from chutes.entrypoint.vms_containers import (
    IDEMPOTENCY_HELP, LABEL_HELP, TIMEOUT_HELP, TTL_ARGUMENT_HELP, TTL_HELP, after_order, change_ttl, duration,
    go_on, label_selectors, labels_match, launch_body, ordering, parse_labels, send_order, ttl_seconds,
)
from chutes.entrypoint.website_auth import PROFILE_HELP, _inert, required_profile

ERRORS = vms_account.ERRORS
POLL_SECONDS = 10
READ_TRIES = 4
ASIDE_SECONDS = 5
DEFAULT_TIMEOUT = 1800
CREATE_TIMEOUT_HELP = (
    "How long to wait: seconds, or 90s, 10m, 1h (default 30m; longer with eight GPUs and, with GPUs, for a "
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
        "access": raw.get("access"),
        "unlocked_at": raw.get("unlocked_at"),
        "failure_code": raw.get("failure_code"),
        "stop_cause": raw.get("stop_cause"),
        "created_at": raw.get("created_at"),
        "actions": raw.get("actions") or [],
        "volumes": raw.get("volumes") or [],
        "ttl": raw.get("ttl"),
        "labels": raw.get("labels") if isinstance(raw.get("labels"), dict) else {},
        # Why a machine didn't start it, in the site's words, until it starts again.
        **({"host_refusal": raw["host_refusal"]} if isinstance(raw.get("host_refusal"), dict) else {}),
        **({"gpu": vms_gpus.vm_gpu(raw), "rental": vms_gpus.vm_rental(raw)} if isinstance(raw.get("gpu"), dict) else {}),
    }


def refused_line(current: dict) -> Optional[str]:
    """Why a machine didn't start the VM, as the site says it."""
    text = (current.get("host_refusal") or {}).get("text")
    return _inert(text) if isinstance(text, str) and text else None


def ended_line(current: dict) -> Optional[str]:
    """Why a VM stopped or failed: for one with GPUs the site's own sentence, which also says whether
    it was charged; else this client's for the platform's code."""
    from chutes.entrypoint.owner_vm import stop_line

    run = (current.get("rental") or {}).get("run") or {}
    if run.get("ended_at") is not None and run.get("message"):
        return _inert(run["message"])
    return stop_line(current)


def _run(current: dict) -> dict:
    """The last run of a VM with GPUs, from a Start to the stop."""
    return (current.get("rental") or {}).get("run") or {}


def gave_up(current: dict, seen) -> bool:
    """Whether a VM with GPUs that is stopped, or being stopped (with eight GPUs that takes many minutes), won't get to what
    is waited for: its run failed, or it ended while this was waiting
    (``seen``: ``launched_at`` of the run that was still going on). One that its owner, its time or its balance ended before that
    may be started from elsewhere, so the wait for it goes on. Told by the run's own end: the VM's ``failure_code`` can be left
    from before its owner's Stop, and a refused Start shows the run before it again."""
    from chutes.entrypoint.owner_vm import GPU_FAILURES

    run = _run(current)
    if current["state"] not in ("stopped", "stopping"):
        return False
    if not run:
        return current.get("failure_code") in GPU_FAILURES
    return run["ended_at"] is not None and (run["end_reason"] not in vms_gpus.ORDINARY_ENDS or run["launched_at"] == seen is not None)


def read_vm(profile: str, vm_id: str) -> dict:
    try:
        canonical = str(uuid.UUID(str(vm_id)))
    except ValueError:
        raise cli_contract.CliError("vm_id_invalid", "A VM id is a UUID (vms vm list).",
                                    exit_code=cli_contract.EXIT_USAGE) from None
    return vm_view(vms_api.request(profile, "GET", f"/vms/{canonical}"))


def shown_by_site(profile: Optional[str], vm_id: str) -> Optional[dict]:
    """The VM as the site shows it, for what is said about its first unlock (:mod:`first_unlock`); None when this computer
    has no vms API key or the site doesn't answer soon: it only goes into a sentence, so it is asked a single time."""
    with contextlib.suppress(*ERRORS):
        if vms_api.credential(profile) is not None:
            raw = vms_api.request(profile, "GET", f"/vms/{vm_id}", once=ASIDE_SECONDS)
            raw = raw.get("vm") if isinstance(raw, dict) and isinstance(raw.get("vm"), dict) else raw
            return raw if isinstance(raw, dict) else None
    return None


def wait_vm(profile: str, vm_id: str, want: tuple, timeout: int, *, key=None, gpus: bool = False) -> dict:
    """Read the VM until its state is one of ``want``; a VM that fails or is deleted first is
    exit 1, also a VM with GPUs whose run ended before it got there (:func:`gave_up`); the deadline is exit 8 with the
    last state in the details. ``gpus``: a VM with GPUs, also once a read has shown it: its wait goes on
    while the site is out of reach, because without its unlock it costs an hour and stops."""
    deadline = _monotonic() + timeout
    last, current, seen = None, None, None
    while True:
        try:
            current = read_vm(profile, vm_id)
        except vms_api.ApiError as exc:
            if exc.http_status == 404 and "deleted" in want:
                return {"kind": "vm", "id": vm_id, "state": "deleted"}
            if not exc.retryable:
                raise
        except requests.RequestException:
            if not gpus:
                raise
        if current is not None:
            gpus = gpus or current.get("gpu") is not None
            if current["state"] != last:
                _echo(f"VM {current['id']}: {current['state']}")
                last = current["state"]
            if current["state"] in want:
                return current
            run = _run(current)
            if run and run["ended_at"] is None:
                seen = run["launched_at"]
            # On its way to what is waited for. A stopped VM can still be deleted.
            deleting = "deleted" in want and current["state"] in ("deleting", "delete_waiting_host")
            if (current["state"] in VM_FAILED and not deleting) or ("deleted" not in want and gave_up(current, seen)):
                why, reason = ended_line(current), run.get("end_reason") if run.get("ended_at") else None
                raise cli_contract.CliError(
                    "vm_stopped" if reason in vms_gpus.ORDINARY_ENDS else current.get("failure_code") or "vm_failed",
                    f"VM {current['id']} is {current['state']}." + (f" {why}" if why else ""),
                    exit_code=cli_contract.EXIT_ERROR,
                    hint=f"Once vms offers --kind gpu lists the size as free, start it again: vms vm start {current['id']} --ttl LENGTH."
                    if reason in vms_gpus.AGAIN and "start" in current["actions"] else None,
                    details={"resource": current, **({"idempotency_key": key} if key else {})},
                )
        if _monotonic() + POLL_SECONDS > deadline:
            raise cli_contract.CliError(
                "wait_timeout",
                f"VM {vm_id} is not {' or '.join(want)} after {timeout} s; it still exists."
                + (f" {why}" if (why := refused_line(current or {})) else ""),
                exit_code=cli_contract.EXIT_TIMEOUT,
                hint="Wait again (vms vm wait ID) or remove it (vms vm delete ID --yes)."
                + (" Once it waits for its unlock, it stops after an hour, and that hour is charged."
                   if (current or {}).get("gpu") else ""),
                details={"resource": current, **({"idempotency_key": key} if key else {})},
            )
        _sleep(POLL_SECONDS)


def gpus_here(vm_id: str) -> Optional[bool]:
    """Whether the VM has GPUs, by the releases this computer approved for it; None when it keeps no
    state of the VM."""
    from chutes.entrypoint import owner_vm_state

    if not owner_vm_state.exists(vm_id):
        return None
    approvals = owner_vm_state.load(vm_id)["stage0"]["approved"]
    return any(values.get("gpu") is not None for item in approvals for values in item["variants"])


def read_again(profile: str, vm_id: str) -> dict:
    """The VM as the site shows it, asked a few times when the answer gets lost."""
    for attempt in range(READ_TRIES):
        try:
            return read_vm(profile, vm_id)
        except (requests.RequestException, vms_api.ApiError) as exc:
            if attempt == READ_TRIES - 1 or isinstance(exc, vms_api.ApiError) and not exc.retryable:
                raise
        _sleep(POLL_SECONDS / 2)


def with_gpus(profile: str, vm_id: str) -> Optional[dict]:
    """The VM ``vm_id`` when it has GPUs, else None; None too when this computer has no vms API key or
    the site doesn't answer. For what a Stop says afterwards, never for a Start."""
    try:
        if vms_api.credential(profile) is None:
            return None
        current = read_vm(profile, vm_id)
    except ERRORS:
        return None
    return current if current.get("gpu") is not None else None


def quote_end(profile: str, vm_id: str, length: str) -> Optional[dict]:
    """What a VM with GPUs costs more when it ends ``length`` from now; None when it doesn't end later
    than it would, or has none."""
    current = read_vm(profile, vm_id)
    run = (current.get("rental") or {}).get("run")
    if not run or run["ended_at"] is not None:
        return None
    return vms_gpus.quote_later(run, ttl_seconds(length), current["id"])


def start_with_gpus(profile: str, vm_id: str, ttl: Optional[str]) -> Optional[dict]:
    """Start a stopped VM with GPUs for ``ttl`` (without it for as long as the site allows); None for
    any other VM, which starts through the website's broker."""
    seconds, here = ttl_seconds(ttl), gpus_here(vm_id)
    without = cli_contract.InputError("--ttl is for a VM with GPUs. Another one takes vms vm ttl ID DURATION.")
    if here is False:
        if seconds is not None:
            raise without
        return None
    if here or seconds is not None or vms_gpus.over_mcp():
        vms_api.require(profile)
    elif vms_api.credential(profile) is None:
        _echo(
            "This computer keeps nothing of this VM, and without a vms API key it can't see whether the VM has GPUs. One with "
            "GPUs needs its length: vms auth login, then vms vm start VM_ID --ttl 4h."
        )
        return None
    try:
        # Never guessed: a Start through the broker would run the GPUs for a whole day, unannounced.
        current = read_again(profile, vm_id)
    except vms_api.ApiError as exc:
        if exc.http_status == 404 and not here and seconds is None:
            return None
        raise
    if current.get("gpu") is None:
        if seconds is not None:
            raise without
        return None
    rental = current.get("rental") or vms_gpus.vm_rental({"rental": {}})
    vms_gpus.check_seconds(seconds, rental)
    vms_gpus.ask(profile, "vm_start", current["id"], seconds, lambda: vms_gpus.quote(
        f"VM {current['id']} with {vms_gpus.gpus_of(current)}", rental["hourly_usd"], seconds,
        (rental["run"] or {}).get("start_seconds") or 0, vm=True, notice=rental["notice"], start=rental["start_charge"],
        place=rental.get("place"),
    ))
    # The length that is shown is the one that is sent.
    seconds = seconds or rental["seconds"]["default"]
    if rental["notice"]:
        _echo(vms_gpus.notice_line(rental["notice"]))
    if rental.get("place"):
        _echo(f"It starts at {rental['place']['label']}, where its disk is.")
    _echo(vms_gpus.cost_line(rental["hourly_usd"], seconds, vm=True, start=rental["start_charge"]))
    body = {"ttl_seconds": seconds} if seconds else {}
    if "place" in rental and rental["hourly_usd"] is not None:
        # The one that was shown, so that the site refuses a Start at any other. A site that says nothing of places doesn't take it.
        body["hourly_usd"] = rental["hourly_usd"]
    if rental["start_charge"] is not None:
        # The one that was shown, so that the site can refuse a dearer one.
        body["start_charge_usd"] = rental["start_charge"]["amount_usd"]
    key = vms_api.idempotency_key()

    def started():
        now = read_vm(profile, vm_id)
        return now if now["state"] not in VM_STOPPED else None

    answer = send_order(
        lambda: vms_api.request(
            profile, "POST", f"/vms/{uuid.UUID(vm_id)}/start", body=body or None,
            idempotency=key,
        ),
        started, vms_orders.unkept(key, "vm", current["id"]),
        advice=f"Look first: vms vm get {current['id']}. If it is stopped, start it again.",
    )
    return vm_view(answer) if answer is not None else read_again(profile, vm_id)


def _ssh_line(path: Optional[Path], profile: str) -> tuple:
    """``(public key line, private key path or None)``: the file given and the private key beside it
    (None when it isn't there), else this computer's profile key (made at first use)."""
    from chutes.entrypoint import owner_vm
    from chutes.entrypoint.website_auth import profile_ssh_identity

    if path is not None:
        text = Path(path).read_text().strip()
        if not text.startswith(("ssh-ed25519 ", "ecdsa-sha2-", "ssh-rsa ")) or "\n" in text:
            raise cli_contract.InputError("--ssh-public-key takes a public key file (one ssh-ed25519, ecdsa or rsa line).")
        private = owner_vm.private_key_of(path)
        if private is None:
            _echo(f"The private key of {_inert(path)} isn't beside it on this computer. This VM takes only that key: "
                  "to connect, name the private key with --identity.")
        return text, None if private is None else str(private)
    public, private = profile_ssh_identity(profile)
    return public, private


def choose_size(catalog, pricing, *, where, tee, size_id, os_name, disk_gb=None) -> dict:
    """The cheapest size without GPUs that matches the choice, at a location that takes a disk of ``disk_gb``. When none does,
    or ``size_id`` names one, the site's refusal says how large a disk can be there."""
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
    return next((item for item in matches if disk_gb is None or disk_gb <= (_most_gb(item) or disk_gb)), matches[0])


def _most_gb(size: dict) -> Optional[int]:
    """The largest OS disk that a size's location takes; None when the site doesn't say it."""
    most = (size.get("os_volume_gb") or {}).get("max")
    return most if type(most) is int else None


def create_vm(
    profile: str, *, key: Optional[str] = None, wait=True, unlock=True, timeout=None, backup_dir=None, passphrase=(None, None),
    name=None, where=None, tee=None, size_id=None, gpu=None, place=None, policy=None, ttl=None, **given
) -> dict:
    """Create a VM: order it (:func:`_order_vm`), or go on with the one that the same command ordered
    before and didn't finish (``vms_orders``); wait for it, and unlock it."""
    from chutes.entrypoint.vm import _guided_backups

    vms_api.require(profile)
    began, seconds = _monotonic(), ttl_seconds(ttl)
    where, tee = vms_account.where_choice(where), vms_account.tee_choice(tee)
    wanted = vms_gpus.asked(gpu, size_id, "--size")
    place = vms_gpus.asked_place(place, wanted)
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
    # Checked before anything is made: the directory and the passphrase's source.
    backups = _guided_backups(backup_dir, passphrase)
    given = {
        **given, "name": name, "where": where, "tee": tee, "size_id": None if wanted else size_id, "wanted": wanted,
        "policy": policy, "ttl": seconds,
    }
    # A place is only told where one is named: clients before 0.7.1-vms.21 kept their orders without it.
    told = {**given, "labels": parse_labels(given.get("labels")), **({"place": place} if place else {})}

    def goes_on(order) -> bool:
        return go_on(
            order, look=lambda: read_vm(profile, order.record["id"]), send=lambda: _send(profile, order.key, order.record),
            over=lambda now: now["state"] in VM_STOPPED or now["state"] in ("stopping", "deleting"),
            ask=lambda earlier: vms_gpus.ask_to_go_on("vm_create", vms_gpus.order_name(wanted, place), seconds, earlier),
        )

    with ordering(profile, "vm", told, key, goes_on, gpus=wanted is not None) as order:
        if order.found:
            deadline = began + (timeout or order.record["wait_seconds"])
            with contextlib.suppress(*ERRORS):
                now = read_vm(profile, order.record["id"])
                order.record["result"].update(state=now["state"], **({"rental": now.get("rental")} if wanted else {}))
        else:
            deadline = _order_vm(
                profile, order, repeat=order.named, began=began, timeout=timeout, backups=backups, place=place, **given
            )
        return _finish_vm(profile, order, wait=wait, unlock=unlock, deadline=deadline, backups=backups)


def _send(profile: str, key: str, record: dict):
    return vms_api.request(
        profile, "POST", f"/vms/reviews/{record['review_id']}/launch", body=record["options"],
        idempotency=vms_api.derived_uuid(key, "vm-launch"),
    )


def _order_vm(
    profile: str,
    order,
    *,
    repeat,
    began,
    timeout,
    backups,
    wanted,
    place=None,
    name=None,
    where=None,
    tee=None,
    size_id=None,
    os_name=None,
    image_id=None,
    os_volume_gb=None,
    ssh_public_key=None,
    policy=None,
    ttl=None,
    labels=None,
) -> float:
    """Review the VM, save its trust file (its keys are made here), back its keys up and launch it. Returns
    when the command stops waiting."""
    from chutes.entrypoint import first_unlock, owner_trust, owner_vm, owner_vm_state, vms_tunnel
    from chutes.entrypoint import owner_vm_release as rel

    key = order.key
    options = launch_body(profile, "vm", ttl, labels)
    catalog = vms_api.request(profile, "GET", "/offers")
    if wanted is not None:
        size = vms_gpus.choose(vms_gpus.vm_offers(catalog), wanted, "vm", place=place, repeat=repeat)
        vms_gpus.check_seconds(ttl, size)
        if os_name is not None and image_id is None and not same_os(os_name, size["os"]):
            raise cli_contract.CliError(
                "capacity_unavailable", f"A VM with GPUs starts with {_inert(size['os'])}.",
                exit_code=cli_contract.EXIT_CAPACITY,
            )
        disk = vms_gpus.choose_disk(os_volume_gb, size, "--os-volume", default=vms_gpus.VM_DISK_GB, repeat=repeat)
        vms_gpus.require_verifier()
        vms_gpus.ask(profile, "vm_create", vms_gpus.order_name(wanted, place), ttl, lambda: vms_gpus.quote(
            f"{vms_gpus.gpus_at(size['gpu'], size['place'])} in a VM", size["hourly_usd"], ttl,
            # With a start charge its time counts from when the machine is up, else from when its new disk is ready.
            (size["start_seconds"] or 0) + (0 if size["start_charge"] else vms_gpus.prepare_seconds(size, disk)), vm=True,
            notice=size["notice"], start=size["start_charge"], place=size["place"],
        ))
        wait_seconds = vms_gpus.wait_seconds(size, disk)
    else:
        pricing = vms_api.request(profile, "GET", "/pricing")
        size = choose_size(catalog, pricing, where=where, tee=tee, size_id=size_id,
                           os_name=None if image_id else os_name, disk_gb=os_volume_gb)
        disk = os_volume_gb or ((catalog.get("owner_vm") or {}).get("os_volume_gb") or {}).get("min") or 20
        wait_seconds = DEFAULT_TIMEOUT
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
        sent = vms_gpus.place_order(size, place, repeat=repeat)
        body.update(**vms_gpus.vm_order(size), **sent)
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
        size = vms_gpus.reviewed_at(size, review, sent)
        reviewed = vms_gpus._number(((review.get("rental") or {}).get("price") or {}).get("hourly"))
        start = vms_gpus.reviewed_start(review, size)
        vms_gpus.check_price(size, reviewed, start)
        size = {**size, "hourly_usd": reviewed if reviewed is not None else size["hourly_usd"]}
    _echo(f"Reviewed VM {vm_id} ({review.get('name')}), "
          + (f"{vms_gpus.gpus_at(size['gpu'], size['place'])}, " if ordered is not None else "")
          + f"{size['vcpus']} vCPU, {size['memory_mib'] // 1024} GiB, {size['where']}"
          + (f", {vms_gpus.hourly_text(size['hourly_usd'])}" if ordered is not None
             else f", about ${size['hourly_usd']:.3f}/hr" if isinstance(size.get("hourly_usd"), float) else ""))
    if ordered is not None:
        length = (options or {}).get("ttl_seconds") or size["seconds"]["default"]
        notice = vms_gpus.with_start(vms_gpus.notice(review.get("rental"), size), (review.get("rental") or {}).get("start_charge"))
        if notice:
            _echo(vms_gpus.notice_line(notice))
        prepares = first_unlock.before_gpu_order(review.get("rental"), disk, ordered["count"])
        if prepares:
            _echo(prepares)
        for line in (*vms_gpus.review_lines(review.get("rental"), length, own_image=image_id is not None),
                     vms_gpus.cost_line(size["hourly_usd"], length, vm=True, start=start)):
            _echo(line)
    else:
        _echo(first_unlock.before_order(size, catalog.get("owner_vm"), disk, image=image_id is not None))
    trust, existed = owner_trust.ensure_saved(profile, review_id, ordered_here=True)
    saved = owner_trust.saved_result(trust, existed)
    if ordered is not None:
        vms_gpus.check_review(ordered, review, saved)
    state = owner_vm_state.load(vm_id)
    if ssh_public_key is not None and identity is not None:
        # `vms vm connect` finds it again, wherever it is and whatever its name.
        with contextlib.suppress(OSError):
            vms_tunnel.write_private(owner_vm.identity_note(vm_id), identity + "\n")
    if not owner_vm_state.backup_current(state):
        state = backups.vm(vm_id)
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
        "state": None,
        "unlocked": False,
        "outcome": None,
        "backups": [],
    }
    if ordered is not None:
        result.update(gpu=size["gpu"], place=size["place"], rental=None, notice=notice)
        # What is said about the time after its unlock depends on them.
        result["source"], result["access"] = body["source"], body["access"]
        result["ttl_seconds"] = length
        result["price"].update(
            start_charge=start, at_most_usd=vms_gpus.at_most(size["hourly_usd"], length, start),
            per_gpu_hourly_usd=size["per_gpu_hourly_usd"], full_day_usd=size["full_day_usd"],
            disk_day_usd=vms_gpus._number((review.get("rental") or {}).get("disk_day")),
        )
    record = {"kind": "vm", "id": vm_id, "review_id": review_id, "options": options, "result": result, "wait_seconds": wait_seconds}
    order.sending(**record)
    launch = send_order(lambda: _send(profile, key, record), lambda: read_vm(profile, vm_id), order)
    current = vm_view(launch) if launch is not None else read_again(profile, vm_id)
    result["state"] = current.get("state")
    if ordered is not None:
        result["rental"] = current.get("rental")
    return began + (timeout or wait_seconds)


def _finish_vm(profile: str, order, *, wait: bool, unlock: bool, deadline: float, backups) -> dict:
    """Wait until the ordered VM waits for its unlock, and unlock it: the command's result."""
    from chutes.entrypoint import owner_vm
    from chutes.entrypoint import owner_vm_volumes as vol
    from chutes.entrypoint.vm import _guided_after_unlock

    result, key = order.record["result"], order.key
    vm_id, gpus = result["id"], result.get("gpu") is not None
    costs = vms_gpus.goes_on("vm", vm_id, result["price"]["hourly_usd"]) if gpus else None
    if wait or unlock:
        remaining = max(1, int(deadline - _monotonic()))
        with after_order(order, costs=costs):
            current = wait_vm(profile, vm_id, ("waiting_for_unlock", "running"), remaining, key=key, gpus=gpus)
        result["state"] = current["state"]
    if unlock:
        with after_order(order, costs=costs):
            client = owner_vm.OwnerVmClient(vm_id, echo=_echo, timeout=30.0, backups=backups,
                                            first_unlock=lambda: shown_by_site(profile, vm_id))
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
        if gpus:
            # Read again: its charge has begun, and its end counts from there.
            with contextlib.suppress(*ERRORS):
                result["rental"] = read_vm(profile, vm_id).get("rental")
    elif gpus:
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
    place: Optional[str] = typer.Option(None, "--place", metavar="ID", help=vms_gpus.PLACE_HELP),
    os_name: Optional[str] = typer.Option(None, "--os", help="The seed OS, e.g. ubuntu-26.04 (default: the size's)."),
    image: Optional[str] = typer.Option(None, "--image", help="Your own VM image id (vms vm image list) instead of the seed OS."),
    os_volume: Optional[int] = typer.Option(None, "--os-volume", min=20, max=4096, help="The OS disk in GiB: up to 512, less at some locations (vms offers --kind vm; default: the smallest); with GPUs up to disk_gb in vms offers --kind gpu --json (default: 100)."),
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
            labels=label, gpu=gpu, place=place,
        )
    except ERRORS as exc:
        cli_contract.fail(exc)
    typer.echo(f"VM {result['id']} ({result['name']}): {result['state']}")
    for item in result["backups"]:
        typer.echo(f"Key backup: {item['path']}")
    typer.echo(f"Connect: {connect_line(result)}")
    for line in vms_gpus.vm_lines(result):
        typer.echo(line)
    cli_contract.result(**result)


def connect_line(result: dict) -> str:
    """The command that opens a shell on a new VM, with root's key."""
    return f"vms vm connect {result['id']} --identity " + shlex.quote(result.get("ssh_identity") or "PRIVATE_KEY_FILE")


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
        gpus = f"  {vms_gpus.gpus_of(item)}" if item.get("gpu") else ""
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
    where = f"  {vms_gpus.gpus_of(current)}" if (current.get("rental") or {}).get("place") else ""
    typer.echo(_inert(f"{current['id']}  {current['name']}  {current['where']}  {current['state']}{where}"))
    if current.get("gpu") is not None:
        lines = vms_gpus.vm_lines(current)
        why = ended_line(current)
        for line in lines if why is None or why in lines else [why, *lines]:
            typer.echo(line)
    if refused := refused_line(current):
        typer.echo(refused)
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
        site = required_profile(profile)
        current = wait_vm(site, vm_id, states[for_], duration(timeout))
    except ERRORS as exc:
        cli_contract.fail(exc)
    if for_ == "running":
        vms_orders.settled(site, current["id"])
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
