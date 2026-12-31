"""GPUs by the hour, for a container or an owner VM: the sizes the site offers this account
(``GET /offers``: ``gpu_rental`` for containers, ``owner_vm.gpu`` for VMs; the GPUs beside the H200 in
``gpu_rental_more`` and ``owner_vm.gpu_more``), the choice of one, and what a rental's page says, for
``vms get`` and ``vms vm get``.

A size is named by its GPU and their number, ``h200:1``, ``h200:8`` or ``pro_6000:1``, the same for containers and
VMs; ``--gpu h200`` means one. Nothing here is chosen without being named: a command without ``--gpu``
never takes a machine with GPUs, and a list without ``--kind gpu`` names none. The price, the limits, what is free and
why not are the site's own, and so are its sentences.

What a start costs is the site's too (``start_charge``), and a rental keeps the terms that it was ordered with. With a start
charge the hourly price begins when the machine is up, and the site's sentences say so before an order; without one it begins
later, and what comes before costs nothing.

A site can rent the same size at several places (``place``), each at its own price: the list has the size once for each,
and ``--place`` names one. An order without it is for the cheapest, and for no other when that one is taken."""

from __future__ import annotations

import contextlib
import math
import re
import threading
import time
from contextvars import ContextVar
from datetime import datetime, timezone
from typing import Optional

from chutes import cli_contract
from chutes.entrypoint.website_auth import _inert

HOUR = 3600
# The ready-made GPU image, as IMAGE of `vms run --gpu`, where the site gives it no short name (`alias`).
READY_IMAGE = "pytorch"
# A plain container on GPUs is checked against Chutes' published reference: its review names this
# mode, and there is no trust file to save.
PUBLISHED = "catalog-manifest"
NOT_OFFERED = "GPU machines are not offered on this site now."
LISTED = "GPUs by the hour: vms offers --kind gpu."
# A new VM's disk when none is named. The site's own default shrinks with the room on the machine, and
# the same command must ask for the same disk again.
VM_DISK_GB = 100
GPU_HELP = (
    "GPUs by the hour, a size of vms offers --kind gpu: h200:8 is all eight of a machine, h200 one GPU, pro_6000 one RTX PRO 6000. "
    "Without it, never a machine with GPUs."
)
PLACE_HELP = (
    "With --gpu: where, by the place's id in vms offers --kind gpu. Each place has its own price. Without it, the cheapest one, "
    "and no other when that one is taken."
)
SIZE_ID = re.compile(r"([a-z][a-z0-9_-]{0,31}):([1-9][0-9]?)")
# The GPUs by the name in their sizes' ids, and what a machine's signed reference calls each. Kept here and not read from the
# site: so a size named h200 is never another GPU, whatever the site says of it.
SIGNED = {"h200": "h200", "pro_6000": "rtxpro6000"}
UNKNOWN = (
    "The site also rents GPUs that this version of the program doesn't know. Install the newest version: "
    "curl -fsSL https://vms.chutes.ai/install.sh | sh"
)
# The refusal of a size that isn't free, by the site's own state of it; its text says why. A state that isn't here, or no
# state at all, is gpu_size_unavailable.
STATE_CODES = {
    "in_use": "gpu_machine_taken",
    "restarting": "gpu_machine_freeing",
    "freeing": "gpu_machine_freeing",
    "unknown": "gpu_availability_unknown",
    "yours": "gpu_rental_open",
    "wait": "gpu_rental_wait",
}
# The same command makes sense again in a minute or a few; for the others it doesn't, or not before the time in the text.
SOON = ("restarting", "freeing", "unknown")
# Why a rental ended (``end_reason``), where ordering or starting it again makes sense once the size is free: our machine
# failed before it ran, a VM got no GPU, or what is offered at its place changed while it waited.
MACHINE_NOT_READY = "machine_not_ready"
AGAIN = (MACHINE_NOT_READY, "no_gpu", "other_size", "place_changed")
# The ends of a VM's run that its owner, its time or its balance made. Any other one is a failure.
ORDINARY_ENDS = ("stopped", "time_up", "shut_down", "stopped_by_chutes", "balance_used_up")
RUN_KEYS = (
    "phase", "launched_at", "charged_from", "charged_now", "ends_at", "ends_at_estimated", "latest_end",
    "ended_at", "wait_until", "free_until", "seconds", "start_seconds", "hourly", "low_balance", "balance_until", "new_disk",
    "end_reason", "message",
)
RENTAL_KEYS = (
    "launched_at", "running_at", "ends_at", "ends_at_estimated", "latest_end", "seconds", "hourly",
    "low_balance", "balance_until", "machine_unreachable", "early_end_wait_seconds", "end_reason", "message",
)
# What became of a rental's start charge.
CHARGE_KEYS = ("outcome", "returned", "returned_at", "back_at", "back_in_time", "has_machine", "text")


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _number(value) -> Optional[float]:
    return float(value) if type(value) in (int, float) else None


def _whole(value) -> Optional[int]:
    return value if type(value) is int else None


def _text(value) -> Optional[str]:
    return value if isinstance(value, str) and value else None


def notice(*answers) -> Optional[str]:
    """What the site wants its customers to know before they order: the first ``notice`` among these answers
    of the site (a review's ``rental``, a VM's, an offer or its block)."""
    return next((_inert(text) for text in (_text(_dict(answer).get("notice")) for answer in answers) if text), None)


def start_charge(value) -> Optional[dict]:
    """What a start costs and after how many paid hours that comes back, by the ``start_charge`` of a size, a review or a
    rental (of a rental also what became of it). None where a start costs nothing."""
    value = _dict(value)
    amount = _number(value.get("amount"))
    if amount is None:
        return None
    return {
        "amount_usd": amount, "back_hours": _whole(value.get("back_hours")), **{name: value[name] for name in CHARGE_KEYS if name in value},
    }


def with_start(said: Optional[str], value) -> Optional[str]:
    """``said``, and the site's sentences on what a start costs (``lines``) where they aren't in it."""
    lines = _dict(value).get("lines")
    lines = [_inert(line) for line in lines if _text(line)] if isinstance(lines, list) else []
    return " ".join([*([said] if said else []), *(line for line in lines if line not in (said or ""))]) or None


def usd(value: float) -> str:
    return f"${value:,.2f}"


def _lengths(limits: dict) -> dict:
    """How long a rental may last, and lasts when no length is named, in seconds."""
    return {name: _whole(limits.get(f"{name}_seconds")) for name in ("min", "max", "default")}


def wait_after(seconds) -> Optional[str]:
    """How long the account can't rent GPUs after it stopped an order before that ran, in words. None for 0, with which the
    site says that it doesn't have to wait; an hour where it says nothing (``early_end_wait_seconds``)."""
    found = _whole(seconds)
    return hours(HOUR if found is None else found) if found is None or found > 0 else None


def gpus_text(gpu) -> str:
    """``1 × NVIDIA H200``."""
    gpu = _dict(gpu)
    name = _text(gpu.get("model")) or (_text(gpu.get("identifier")) or "GPU").upper()
    return _inert(f"{gpu.get('count')} × {name}")


def place_of(value) -> Optional[dict]:
    """Where rented GPUs are, by the ``place`` of a size, a review or a rental: its ``id``, which orders name, and its
    ``label``, for people. None where the site names no place."""
    value = _dict(value)
    name = _text(value.get("id"))
    return {"id": name, "label": _text(value.get("label")) or name} if name else None


def gpus_at(gpu, place: Optional[dict]) -> str:
    """``1 × NVIDIA H200 at Lyon``; without a place as :func:`gpus_text`."""
    return gpus_text(gpu) + (_inert(f" at {place['label']}") if place else "")


# --- the sizes the site offers ------------------------------------------------------------------


def _item(workload: str, size: dict, name: str, count: int, model: dict, block: dict) -> dict:
    """One size of the site's ``block`` as ``vms offers`` lists it: the fields every offer has, and a rental's own. ``name``: the
    GPU's, a key of :data:`SIGNED`."""
    price, free = _dict(size.get("price")), size.get("availability")
    free = free if isinstance(free, dict) else None
    start = _dict(size.get("start_charge"))
    # A container's size names those of both workloads.
    start = start.get(workload) if workload in start else start
    return {
        "kind": "offer",
        "id": f"{name}:{count}",
        "workload": workload,
        "where": "bare-metal",
        "tee": size.get("tee_type"),
        "family": None,
        "location": None,
        "zone": None,
        "region": None,
        "machine_type": None,
        "policy_sha256": None,
        "gpu": {
            "identifier": SIGNED[name],
            "count": count,
            "model": _text(model.get("model")),
            "vram_gb": _whole(model.get("vram_gb")),
        },
        "place": place_of(size.get("place")),
        "hourly_usd": _number(price.get("hourly")),
        "per_gpu_hourly_usd": _number(price.get("per_gpu_hour")),
        "full_day_usd": _number(price.get("full_day")),
        "start_charge": start_charge(start),
        "balance_needed_usd": _number(size.get("balance_needed")),
        "seconds": _lengths(_dict(block.get("limits"))),
        "notice": with_start(notice(size, block), start),
        "start_seconds": _whole(size.get("start_seconds")),
        "disk_gb": {name: _whole(_dict(size.get("disk_gb")).get(name)) for name in ("min", "max", "default")}
        if isinstance(size.get("disk_gb"), dict)
        else None,
        "available": free is not None and free.get("available") is True,
        "availability": {name: free.get(name) for name in ("state", "free", "until", "text")} if free else None,
    }


def _blocks(value: dict, name: str) -> list:
    """The site's blocks of rented GPUs: the H200's as ``name``, and the others' in ``name_more``."""
    more = value.get(f"{name}_more")
    return [block for block in (value.get(name), *(more if isinstance(more, list) else ())) if isinstance(block, dict)]


def _name(destination) -> str:
    """A GPU's name in a size's id, by the site's id of it (``gpu_pro_6000``: ``pro_6000``)."""
    return str(destination or "").removeprefix("gpu_")


def destination(size: dict) -> str:
    """The site's id of a size's GPU, which an order names."""
    return "gpu_" + size["id"].partition(":")[0]


def _all(blocks: list, read) -> tuple:
    found = [read(block) for block in blocks]
    return [item for items, _ in found for item in items], list(dict.fromkeys(note for _, notes in found for note in notes))


def container_offers(catalog) -> tuple:
    """``(items, notes)``: the sizes for containers, also those that aren't free now (their
    ``availability`` says until about when)."""
    return _all(_blocks(_dict(catalog), "gpu_rental"), _container_offers)


def _container_offers(block: dict) -> tuple:
    from chutes.entrypoint import vms_account

    name = _name(block.get("id"))
    if name not in SIGNED:
        return [], [UNKNOWN] if block.get("sizes") else []
    limits = _dict(block.get("limits"))
    ready = next(
        (item for item in block.get("images") or () if isinstance(item, dict) and item.get("ready_made") is True), None
    )
    items = []
    for size in block.get("sizes") or ():
        count = size.get("gpu_count") if isinstance(size, dict) else None
        if type(count) is not int or SIZE_ID.fullmatch(f"{name}:{count}") is None:
            continue
        item = _item("container", size, name, count, _dict(size.get("gpu")), block)
        machine = _dict(size.get("machine"))
        memory = _whole(machine.get("memory_gib"))
        item.update(
            vcpus=_whole(machine.get("vcpus")),
            memory_mib=memory * 1024 if memory is not None else None,
            cache_gib=_whole(machine.get("cache_gib")),
            account_gpus=_whole(limits.get("account_gpus")),
            defaults=vms_account.defaults(block),
            images={
                "ready_made": {"name": _text(ready.get("alias")) or READY_IMAGE, "id": ready.get("id"), "title": ready.get("title")} if ready else None,
                "os": [name for name in block.get("os_templates") or () if isinstance(name, str)],
            },
            reason=None if item["available"] else _reason(item, block.get("reason")),
        )
        items.append(item)
    # Why nothing is offered at all; what is only taken now, each size says itself.
    closed = items and not any(item["availability"] and item["availability"]["text"] in str(block.get("reason")) for item in items)
    return items, [f"GPUs: {_inert(block['reason'])}"] if closed and block.get("reason") and not block.get("available") else []


def vm_offers(catalog) -> tuple:
    """``(items, notes)``: the sizes for VMs, also those that aren't free now. A size has the same id as a container's
    with these GPUs. Its ``gpu`` has the name of the signed boot stage, which the review and the trust file are compared
    with (``check_review``)."""
    return _all(_blocks(_dict(_dict(catalog).get("owner_vm")), "gpu"), _vm_offers)


def _vm_offers(block: dict) -> tuple:
    items, notes, name = [], [], _name(block.get("destination"))
    for size in block.get("sizes") or ():
        gpu = _dict(size.get("gpu")) if isinstance(size, dict) else {}
        identifier, count = gpu.get("identifier"), gpu.get("count")
        # A site that names no destination has the H200 only.
        here = name or "h200"
        if here not in SIGNED:
            notes = [UNKNOWN]
            continue
        # A size whose GPU isn't the one of its name is no offer.
        if identifier != SIGNED[here] or type(count) is not int or SIZE_ID.fullmatch(f"{here}:{count}") is None:
            continue
        item = _item("vm", size, here, count, _dict(size.get("model")), block)
        item["available"] = item["available"] and size.get("available") is True
        item.update(
            vcpus=_whole(size.get("vcpus")),
            memory_mib=_whole(size.get("memory_mib")),
            release=size.get("release"),
            os=size.get("os"),
            account_gpus=_whole(block.get("account_gpus")),
            disk_keep_hours=_whole(size.get("disk_keep_hours")),
            disk_day_per_100_gb_usd=_number(block.get("disk_day_per_100_gb")),
            format_seconds_per_gb=_number(block.get("format_seconds_per_gb")),
            first_unlock=size.get("first_unlock") if isinstance(size.get("first_unlock"), dict) else None,
            reason=None if item["available"] else _reason(item, size.get("reason"), own=True),
        )
        items.append(item)
    return items, notes


def _reason(item: dict, otherwise, *, own: bool = False) -> str:
    """The site's sentence on a size that can't be ordered now: what it says about its GPUs, else ``otherwise``. ``own``:
    ``otherwise`` is this size's own reason, which waiting for the GPUs doesn't change; only while the site can't tell
    whether they are free, it may just not know."""
    free = item["availability"]
    if own and _text(otherwise) and _dict(free).get("state") != "unknown":
        return _text(otherwise)
    if free and free.get("state") not in ("free", "after_handover") and _text(free.get("text")):
        return free["text"]
    return _text(otherwise) or "Not available right now."


def offer_line(item: dict) -> str:
    """One size on the terminal: what it is, its price and whether it is free."""
    machine = f"{item['vcpus']} vCPU {item['memory_mib'] // 1024} GiB  " if item["vcpus"] and item["memory_mib"] else ""
    state = item["reason"] or _dict(item["availability"]).get("text") or ""
    start = f" and {usd(item['start_charge']['amount_usd'])} a start" if item["start_charge"] else ""
    where = f" (--place {item['place']['id']})" if item["place"] else ""
    return _inert(f"{item['id']}  {item['workload']}  {gpus_at(item['gpu'], item['place'])}{where}  {machine}"
                  f"{hourly_text(item['hourly_usd'])}{start}  {state}")


def terms(items) -> list:
    """What holds for the sizes, once below the list; what differs between them, for each."""
    lines, lengths = [], {}
    for item in items:
        if item["seconds"]["min"] and item["seconds"]["max"]:
            lengths.setdefault((item["seconds"]["min"], item["seconds"]["max"]), []).append(item)
    for (low, high), same in lengths.items():
        kinds = {entry["workload"] for entry in same}
        commands = [name for kind, name in (("container", "vms run IMAGE"), ("vm", "vms vm create")) if kind in kinds]
        what = "GPUs are" if len(lengths) == 1 else f"{_ids(same)}:"
        lines.append(
            f"{what} by the hour, for {low // HOUR} to {high // HOUR} hours at a time (--ttl; {high // HOUR} without "
            f"it): {' or '.join(commands)} with --gpu {same[0]['id']}."
        )
    if len({(item["workload"], item["id"]) for item in items}) < len(items):
        lines.append(
            "Each place has its own price, and --place ID orders there. Without --place, an order is for the cheapest place of its "
            "size, and for no other when that one is taken."
        )
    notices = {}
    for item in items:
        if item["notice"]:
            at = f" at {item['place']['label']}" if item["place"] else ""
            notices.setdefault(item["notice"], []).append(_inert(f"{item['workload']} {item['id']}{at}"))
    for text, sizes in notices.items():
        lines.append(notice_line(text, "" if len(notices) == 1 else " and ".join(sizes)))
    listed = {}
    for item in items:
        images = item.get("images") or {"ready_made": None, "os": []}
        names = ([f"{_inert(images['ready_made']['name'])} ({_inert(images['ready_made']['title'] or 'the ready-made image')})"]
                 if images["ready_made"] else []) + [_inert(name) for name in images["os"]]
        if names:
            listed.setdefault(", ".join(names), []).append(item)
    for names, same in listed.items():
        lines.append(f"Images for a container on {'GPUs' if len(listed) == 1 else _ids(same)}: {names}.")
    return lines


def _ids(items: list) -> str:
    """``h200:1 and h200:8``."""
    return " and ".join(dict.fromkeys(item["id"] for item in items))


def notice_line(text: str, sizes: str = "") -> str:
    return f"Please note{f' for {sizes}' if sizes else ''}: {text}"


def hours(seconds: int) -> str:
    """``3 hours``, ``1.5 hours``, ``50 minutes``."""
    if seconds >= HOUR and seconds % (HOUR // 4) == 0:
        return f"{seconds / HOUR:g} hour{'' if seconds == HOUR else 's'}"
    return f"{seconds // 60} minutes" if seconds % 60 == 0 else f"{seconds} seconds"


# --- the choice ------------------------------------------------------------------------------------


def asked(gpu: Optional[str], other: Optional[str], flag: str) -> Optional[str]:
    """The size ``--gpu`` names, as an id (``h200:8``); None without it. A size's id as ``flag``
    (``--offer`` or ``--size``) alone orders nothing: a script that takes the first offer of a list never
    gets GPUs."""
    named = SIZE_ID.fullmatch(other) if isinstance(other, str) else None
    if gpu is None:
        if named:
            raise cli_contract.InputError(f"{other} is a size with GPUs: name it with --gpu {other}.")
        return None
    text = gpu.strip().lower()
    found = SIZE_ID.fullmatch(text if ":" in text else f"{text}:1")
    if found is None:
        raise cli_contract.InputError("--gpu takes a size of vms offers --kind gpu, e.g. h200:8 (h200 is one GPU).")
    if other is not None and (named is None or named.group(0) != found.group(0)):
        raise cli_contract.InputError(f"--gpu {gpu} and {flag} {_inert(other)} name different sizes: give one of them.")
    return found.group(0)


def asked_place(place: Optional[str], wanted: Optional[str]) -> Optional[str]:
    """The place ``--place`` names, as an id, for the size ``wanted``; None without it."""
    if place is None:
        return None
    if wanted is None:
        raise cli_contract.InputError("--place says where the GPUs are: name their size with --gpu too.")
    if not place.strip():
        raise cli_contract.InputError("--place takes the id of a place in vms offers --kind gpu.")
    return place.strip().lower()


def order_name(wanted: Optional[str], place: Optional[str]) -> Optional[str]:
    """What an order asks for, to tell one that was confirmed from another."""
    return wanted if place is None else f"{wanted}@{place}"


def _an_hour(item: dict) -> str:
    price = _number(item["hourly_usd"])
    return f"{usd(price)} an hour" if price is not None else hourly_text(price)


def _others(items: list) -> str:
    """The sizes there are instead of one that isn't offered: how to name each, its price, and why it can't be ordered now
    if so. Never ordered by itself: another size, or another place, has another price."""
    def named(item):
        where = f" --place {item['place']['id']}" if item["place"] else ""
        return _inert(f"--gpu {item['id']}{where} ({gpus_at(item['gpu'], item['place'])}), {_an_hour(item)}")

    free = [named(item) for item in items if item["available"]]
    taken = [f"{named(item)}, can't be ordered now: {_inert(item['reason'])}" for item in items if not item["available"]]
    return "".join([f" Use {', or '.join(free)}."] * bool(free) + [f" {text}" for text in taken])


def _cost(item: dict) -> tuple:
    """What a size costs an hour, then what its start does: the cheapest place is the one with the least of it."""
    hourly = _number(item["hourly_usd"])
    return hourly is None, hourly or 0, _dict(item["start_charge"]).get("amount_usd") or 0


def _at_place(items: list, wanted: str, what: str, place: Optional[str]) -> dict:
    """The one of ``items``, a size at each of its places, that an order is for: the one at ``place``, else the cheapest; of
    several that cost the same, one that is free. Never a dearer one because the cheapest is taken."""
    if place is None:
        least = min(map(_cost, items))
        items = [item for item in items if _cost(item) == least]
        return next((item for item in items if item["available"]), items[0])
    found = next((item for item in items if _dict(item["place"]).get("id") == place), None)
    if found is not None:
        return found
    if any(item["place"] for item in items):
        text, hint = f"The site rents no {wanted} for a {what} at {_inert(place)} now.{_others(items)}", cli_contract._CODE_HINTS["gpu_place_unknown"]
    else:
        text, hint = f"The site rents {wanted} without a choice of the place: leave out --place.", None
    raise cli_contract.CliError("gpu_place_unknown", text, exit_code=cli_contract.EXIT_CAPACITY, hint=hint)


def choose(offered: tuple, wanted: str, workload: str, *, place: Optional[str] = None, repeat: bool = False) -> dict:
    """The size ``wanted`` among ``offered`` (``(items, notes)`` of a workload), at ``place`` or at its cheapest one, free now; else a refusal in the site's own
    words, before anything is sent. ``repeat``: the command may have ordered these very GPUs before
    (``vms_api.may_repeat``), so whether they are free is the site's to say, which answers the first
    result again."""
    items, notes = offered
    what = "VM" if workload == "vm" else "container"
    same = [entry for entry in items if entry["id"] == wanted]
    if not same and UNKNOWN in notes and wanted.partition(":")[0] not in SIGNED:
        # Perhaps the site does offer it: this program can't tell.
        raise cli_contract.CliError(
            "gpu_size_unavailable", f"This version of the program doesn't know the GPU {_inert(wanted.partition(':')[0])}. {UNKNOWN}",
            exit_code=cli_contract.EXIT_CAPACITY,
        )
    if not same:
        raise cli_contract.CliError(
            "gpu_size_unavailable", f"The site offers no {wanted} for a {what} now.{_others(items)}",
            exit_code=cli_contract.EXIT_CAPACITY,
            hint="An agent asks its user before it orders another size: it has another price." if items
            else cli_contract._CODE_HINTS["gpu_machine_taken"],
        )
    item = _at_place(same, wanted, what, place)
    if not item["available"] and not repeat:
        others = "".join(
            _inert(f" It is free at {entry['place']['label']} for {_an_hour(entry)}: --place {entry['place']['id']}.")
            for entry in same if entry["available"] and entry["place"]
        )
        free = _dict(item["availability"])
        # Their state only counts for the sentence that says it: a size can be closed for a reason of its own.
        state = free.get("state") if free.get("text") == item["reason"] else None
        code = STATE_CODES.get(state if isinstance(state, str) else None, "gpu_size_unavailable")
        exit_code = cli_contract._code_exit(code) or cli_contract.EXIT_CONFLICT
        raise cli_contract.CliError(
            code, f"{gpus_at(item['gpu'], item['place'])} for a {what}: {_inert(item['reason'])}{others}", exit_code=exit_code,
            retryable=state in SOON, hint="An agent asks its user before it orders at another place: it has a price of its own."
            if others else cli_contract._CODE_HINTS.get(code),
        )
    return item


def place_order(size: dict, place: Optional[str], *, repeat: bool) -> dict:
    """What an order tells the site of its place: the one of the chosen ``size``, whose price was read, so that the site takes
    no other. With ``repeat`` only the ``place`` that the command names, because the same key has to send the same
    order again; the site then takes the cheapest itself, and its review says which."""
    name = place if repeat else _dict(size["place"]).get("id")
    return {"gpu_place": name} if name else {}


def vm_order(size: dict) -> dict:
    """Which GPUs a VM's order is for. The H200 is not named: a site from before the other GPUs knows no name."""
    named = destination(size)
    return {"gpu_count": size["gpu"]["count"], **({} if named == "gpu_h200" else {"destination": named})}


def check_reviewed(size: dict, sent: dict, reviewed: dict) -> None:
    """A container's review is for the GPUs that were ordered; else nothing is launched."""
    if reviewed.get("gpu_count") != size["gpu"]["count"]:
        raise count_mismatch(size["gpu"], reviewed.get("gpu_count"))
    if reviewed.get("destination") != sent["destination"]:
        raise gpu_mismatch(size["gpu"], _name(reviewed.get("destination")))


def reviewed_at(size: dict, review: dict, sent: dict) -> dict:
    """``size`` at the place that the review names, where the launch puts it. Another one than was ``sent`` launches
    nothing."""
    found = place_of(_dict(review.get("destination")).get("place")) or place_of(_dict(review.get("rental")).get("place"))
    if "gpu_place" in sent and _dict(found).get("id") != sent["gpu_place"]:
        raise cli_contract.CliError(
            "gpu_place_mismatch",
            f"You ordered {gpus_at(size['gpu'], size['place'])}, and the site's review names "
            f"{_inert(found['label']) if found else 'no place'}. Nothing was launched.",
            exit_code=cli_contract.EXIT_CONFLICT,
        )
    return {**size, "place": found or size["place"]}


def require_verifier() -> None:
    """Before an order: this computer can check the machine's GPUs. Found out only afterwards, they
    would go on costing."""
    from chutes.entrypoint import confidential

    confidential._require_verifier()
    problem = confidential.gpu_verifier_problem()
    if problem is not None:
        raise cli_contract.CliError(
            "verifier_unsupported", f"{problem}. Nothing was ordered.", exit_code=cli_contract.EXIT_ERROR,
            hint="vms doctor says what this computer lacks.",
        )


def _named(signed) -> str:
    """The GPUs of a signed reference by their names in it."""
    return _inert(" and ".join(map(str, signed))) if isinstance(signed, list) and signed else "no GPU"


def check_count(gpu, verification: dict, resource: dict) -> None:
    """The verified machine has as many GPUs as ``gpu`` names, and the same ones where it says which (the size of an order
    does; the site's own word on a container that is there already doesn't)."""
    count, kind, signed = _dict(gpu).get("count"), _text(_dict(gpu).get("identifier")), verification.get("gpu_identifiers")
    counted = count is None or verification.get("gpu_count") == count
    if not counted or kind is not None and signed != [kind]:
        raise cli_contract.CliError(
            "verification_failed",
            f"You ordered {gpus_text(gpu)}, and the verified machine's signed reference names "
            f"{_named(signed) if counted else verification.get('gpu_count') or 'none'}.",
            exit_code=cli_contract.EXIT_VERIFICATION, details={"resource": resource},
        )


def check_seconds(seconds: Optional[int], item: dict) -> None:
    """``--ttl`` within the limits of ``item`` (a size, or a VM's rental), before anything is made (the
    site refuses it only at the launch)."""
    low, high = item["seconds"]["min"] or HOUR, item["seconds"]["max"] or 24 * HOUR
    if seconds is not None and not low <= seconds <= high:
        raise cli_contract.CliError(
            "gpu_rental_too_long",
            f"These GPUs are rented for {low // HOUR} to {high // HOUR} hours, counted from when they are running: "
            f"--ttl takes {low // HOUR}h to {high // HOUR}h with GPUs.",
            exit_code=cli_contract.EXIT_USAGE,
        )


def check_price(size: dict, hourly: Optional[float], start: Optional[dict]) -> None:
    """Over MCP: the review of an order asks no more than the price of ``size``, which the user has confirmed."""
    amounts = [_dict(charge).get("amount_usd") or 0 for charge in (start, size["start_charge"])]
    if over_mcp() and ((hourly or 0) > (size["hourly_usd"] or 0) or amounts[0] > amounts[1]):
        raise cli_contract.CliError(
            "gpu_price_changed", "The price of these GPUs has just changed. Nothing was ordered.", exit_code=cli_contract.EXIT_CONFLICT,
            hint="Call again without confirm, and tell the user the new price.",
        )


def reviewed_start(review: dict, size: dict) -> Optional[dict]:
    """The start charge of a reviewed order: the review's own, else the one of its ``size``."""
    rental = _dict(review.get("rental"))
    return start_charge(rental["start_charge"]) if "start_charge" in rental else size["start_charge"]


def _back(start: dict, seconds: int) -> Optional[bool]:
    """Whether a rental of this length has its start charge back at its end; None where the site doesn't say when."""
    return None if not start["back_hours"] else seconds >= start["back_hours"] * HOUR


def at_most(hourly: Optional[float], seconds: Optional[int], start: Optional[dict] = None) -> Optional[float]:
    """The most a rental of this length can cost, in dollars, rounded up to the cent. ``start``: its start charge, which
    stays when the rental is stopped before it comes back."""
    if hourly is None or not seconds:
        return None
    most = hourly * seconds / HOUR
    if start is not None:
        kept = start["back_hours"] * HOUR if _back(start, seconds) else seconds
        most = max(most, hourly * kept / HOUR + start["amount_usd"])
    return math.ceil(round(most * 100, 6)) / 100


def cost_line(hourly: Optional[float], seconds: Optional[int], *, vm: bool = False, start: Optional[dict] = None) -> str:
    """Before an order is sent: its price, its length and the most it can cost. A VM's disk costs on
    its own after the stop."""
    most = at_most(hourly, seconds, start)
    if most is None:
        return f"{hourly_text(hourly)}."
    disk = ", and its disk after the stop" if vm else ""
    charge = short = ""
    if start is not None:
        back = _back(start, seconds)
        charge = f" and {usd(start['amount_usd'])} for the start" + (f", which you get back after {hours(start['back_hours'] * HOUR)}" if back else "")
        if back is False:
            short = (f" You chose {hours(seconds)}, so you don't get the start charge back unless you extend the rental to "
                     f"{hours(start['back_hours'] * HOUR)} or more.")
    return f"{hourly_text(hourly)} for {hours(seconds)}{charge}: {usd(most)} at most{disk}. If you stop it earlier, you pay until then.{short}"


def first_unlock(identifier: str) -> str:
    """The command for a new VM's first unlock, with the backup after it: only that one opens the disk again,
    and ``vm connect`` refuses without it."""
    return f"vms vm unlock {identifier} --backup-dir DIR --passphrase-file FILE"


def goes_on(kind: str, identifier: str, hourly: Optional[float], start: Optional[dict] = None) -> str:
    """After a command that ordered GPUs failed: that they exist and cost, and what ends them. With a ``start`` charge a
    container costs its hourly price before it runs too."""
    if kind == "vm":
        return (
            f"VM {identifier} still exists and costs {hourly_text(hourly)}, also while it waits for its unlock (after an "
            f"hour without one it stops). {first_unlock(identifier)} unlocks it, vms vm stop "
            f"{identifier} ends it."
        )
    during = "while it runs" if start is None else "until it ends"
    return f"Container {identifier} still exists and costs {hourly_text(hourly)} {during}. vms rm {identifier} --yes ends it."


def length_required() -> cli_contract.CliError:
    """An agent's order of GPUs names its length: without one the site runs them for a whole day."""
    return cli_contract.CliError(
        "gpu_length_required",
        "Name how long the GPUs are needed: ttl, 1h to 24h. Nothing was ordered.",
        exit_code=cli_contract.EXIT_USAGE,
        hint="Tell the user the price for that time first (offers with kind gpu: hourly_usd times the hours, and start_charge "
        "unless it is null).",
    )


def count_mismatch(ordered: dict, reviewed, where: str = "review") -> cli_contract.CliError:
    return cli_contract.CliError(
        "gpu_count_mismatch",
        f"You ordered {gpus_text(ordered)}, and the site's {where} names {reviewed or 'none'}. Nothing was launched.",
        exit_code=cli_contract.EXIT_CONFLICT,
    )


def gpu_mismatch(ordered: dict, named: str, where: str = "review") -> cli_contract.CliError:
    return cli_contract.CliError(
        "gpu_mismatch",
        f"You ordered {gpus_text(ordered)}, and the site's {where} is for another GPU{f' ({_inert(named)})' if named else ''}. "
        "Nothing was launched.",
        exit_code=cli_contract.EXIT_CONFLICT,
    )


def check_review(ordered: dict, review: dict, saved: dict) -> None:
    """A VM's review and its trust file name the GPUs that were ordered; else nothing is launched."""
    reviewed = _dict(_dict(review.get("rental")).get("gpu")).get("count")
    if reviewed != ordered["count"]:
        raise count_mismatch(ordered, reviewed)
    found = _dict(saved.get("gpu"))
    if found.get("count") == ordered["count"] and found.get("identifier") != ordered["identifier"]:
        raise gpu_mismatch(ordered, _text(found.get("identifier")) or "", "trust file for this VM")
    if saved.get("gpu") != ordered:
        raise count_mismatch(ordered, gpus_text(saved["gpu"]) if saved.get("gpu") else None, "trust file for this VM")


def choose_disk(value: Optional[int], item: dict, flag: str, *, default: Optional[int] = None, repeat: bool = False) -> int:
    """The disk asked for, else ``default``, else the size's own; outside what the machine has now, a
    refusal. ``repeat``: the first order may have taken that room, so the site judges it."""
    disk = item["disk_gb"] or {}
    if value is None:
        value = default if default is not None else disk.get("default")
        if value is None:
            raise cli_contract.InputError(f"The site states no disk for this size now: name one with {flag}.")
    if repeat:
        return value
    low, high = disk.get("min"), disk.get("max")
    if (low is not None and value < low) or (high is not None and value > high):
        raise cli_contract.InputError(f"{flag} is {low} to {high} GiB for {gpus_text(item['gpu'])} now.")
    return value


def prepare_seconds(item: dict, disk_gb: int) -> float:
    """How long the first unlock usually prepares a new disk of a VM: by the size's own numbers (``first_unlock``), else by
    the one that a site names for all sizes."""
    own = _dict(item.get("first_unlock"))
    base, per_gb = _number(own.get("base_seconds")), _number(own.get("seconds_per_gb"))
    if base is None or per_gb is None:
        return disk_gb * (item.get("format_seconds_per_gb") or 0)
    return round(base + disk_gb * per_gb)


def wait_seconds(item: dict, disk_gb: int = 0) -> int:
    """How long a command waits without ``--timeout``: twice the usual start (and a new VM disk's
    preparation) and 20 minutes."""
    return int(min(1200 + 2 * (item["start_seconds"] or 0) + 2 * prepare_seconds(item, disk_gb), 24 * HOUR))


# --- the price before an agent's order ---------------------------------------------------------------


def _iso(at: float) -> str:
    return datetime.fromtimestamp(at, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _at(value) -> Optional[float]:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def quote(what: str, hourly: Optional[float], seconds: int, start_seconds: float, *, vm: bool = False,
          notice: Optional[str] = None, access: Optional[dict] = None, access_text: str = "", start: Optional[dict] = None,
          place: Optional[dict] = None) -> dict:
    """What an order would cost and when it would end if it were sent now, with its ``start`` charge, the site's ``notice``,
    the ``place`` and a container's root and internet ``access``: ``quote`` for the agent and ``text`` for the user."""
    ends = _iso(math.ceil((time.time() + start_seconds + seconds) / 300) * 300)
    return {
        "text": f"{what}: {cost_line(hourly, seconds, vm=vm, start=start)} It would end about {ends}. "
                + (f"{access_text} " if access_text else "") + (f"{notice_line(notice)} " if notice else "") + "This call ordered nothing and reserves nothing.",
        "quote": {
            "what": what, "seconds": seconds, "place": place, "hourly_usd": hourly, "start_charge": start,
            "at_most_usd": at_most(hourly, seconds, start), "ends_at": ends, "notice": notice, **(access or {}),
        },
    }


def quote_later(rental: dict, seconds: int, identifier: str) -> Optional[dict]:
    """The same for an end that is moved to ``seconds`` from now; None unless that is later. Before a
    rental runs its length counts from its start."""
    if rental["ends_at_estimated"]:
        extra, ends = seconds - (rental["seconds"] or 0), None
    else:
        now, latest = time.time(), _at(rental["latest_end"])
        extra, ends = now + seconds - (_at(rental["ends_at"]) or now), _iso(now + seconds)
        if latest is not None and now + seconds > latest + 120:
            raise cli_contract.CliError(
                "gpu_rental_too_long",
                f"It ends at {_inert(rental['latest_end'])} at the latest, 24 hours after it started running.",
                exit_code=cli_contract.EXIT_USAGE,
            )
    if extra < 60:
        return None
    most = at_most(rental["hourly"], extra)
    until = f"at {ends} instead of {_inert(rental['ends_at'])}" if ends else f"{hours(seconds)} after its start"
    return {
        "text": f"It would end {until}, which costs up to ${most or 0:,.2f} more at {hourly_text(rental['hourly'])}. This "
                "call changed nothing.",
        "quote": {
            "what": identifier, "seconds": seconds, "hourly_usd": rental["hourly"], "more_usd": most, "ends_at": ends,
            "ends_at_now": rental["ends_at"],
        },
    }


class Quotes:
    """The prices one MCP server has told its agent. Each counts for one order, of the same size and length
    at the same place with the same access at the same price and with the same notice, and for an hour; the same call with its
    idempotency key goes out again while price and notice are still the same: where its GPUs are, the first one has settled."""

    TOLD_SECONDS, SENT_SECONDS = HOUR, 23 * HOUR
    AGREED = ("hourly_usd", "start_charge", "ends_at_now", "notice", "root", "egress")

    def __init__(self):
        self.told, self.sent, self.lock = {}, {}, threading.Lock()

    @staticmethod
    def _same(told: Optional[dict], quote: dict, names: tuple) -> bool:
        return told is not None and all(
            told["quote"].get(name) == quote["quote"].get(name)
            for name in names
        )

    def agreed(self, order: tuple, quote: dict, confirm: bool, key: Optional[str]) -> Optional[dict]:
        """The price that was told for ``order`` (its tool, its size or its container or VM, its length),
        when this call confirms it; else None. Only a call without ``confirm`` tells one: ``quote``."""
        now = time.time()
        with self.lock:
            if not confirm:
                self.told[order] = (now, quote)
                return None
            at, sent = self.sent.get((order, key), (0, None)) if key is not None else (0, None)
            if now - at < self.SENT_SECONDS and self._same(sent, quote, self.AGREED):
                return quote
            at, told = self.told.get(order, (0, None))
            if now - at >= self.TOLD_SECONDS or not self._same(told, quote, (*self.AGREED, "place")):
                return None
            del self.told[order]
            if key is not None:
                self.sent[order, key] = (now, told)
            return told

    def used(self, order: tuple) -> None:
        """The confirmation went to an order that was there already."""
        with self.lock:
            self.told.pop(order, None)


# Over MCP: ``(quotes, confirm, key)`` of the tool call that runs now. A command line's text is there for
# its user to read before anything is sent; an agent has to be told to ask.
_CALL: ContextVar[Optional[tuple]] = ContextVar("chutes_gpu_call", default=None)


@contextlib.contextmanager
def tool_call(quotes: Quotes, confirm: bool, key: Optional[str] = None):
    token = _CALL.set((quotes, confirm, key))
    try:
        yield
    finally:
        _CALL.reset(token)


def over_mcp() -> bool:
    return _CALL.get() is not None


def ask(profile: Optional[str], tool: str, which: str, seconds: Optional[int], find) -> Optional[dict]:
    """Over MCP: go on with an order of GPUs, or an end moved to later, only once its price (``find``; None
    for what has none) was told and confirmed, and return that price. ``profile``: name what runs already."""
    call = _CALL.get()
    if call is None:
        return None
    if seconds is None:
        raise length_required()
    quotes, confirm, key = call
    found = find()
    if found is None:
        return None
    told = quotes.agreed((tool, which, seconds), found, confirm, key)
    if told is not None:
        return told
    raise cli_contract.CliError(
        "confirmation_required",
        found["text"] + (running(profile) if profile is not None else ""),
        exit_code=cli_contract.EXIT_USAGE,
        hint="This price was not told before, so confirm did not count. Call without confirm, tell the user the price, the "
        "end and any notice, and call with confirm: true once they agree." if confirm else
        "Tell the user this price and end" + (", and the notice in full" if found["quote"].get("notice") else "")
        + ". Once they agree, call again with confirm: true and the same values. It counts for one order, of this size, "
        "length and price.",
        details={"quote": found["quote"]},
    )


def ask_to_go_on(tool: str, which: Optional[str], seconds: Optional[int], earlier: str) -> None:
    """Over MCP: go on with an earlier order of GPUs only in a confirmed call, which then counts for that
    order and for no other."""
    call = _CALL.get()
    if call is None or which is None:
        return
    quotes, confirm, _key = call
    if not confirm:
        raise cli_contract.CliError(
            "confirmation_required", f"{earlier} This call ordered nothing.", exit_code=cli_contract.EXIT_USAGE,
            hint="Tell the user. Call again with confirm: true and the same values to go on with that order; it makes no "
            "second one.",
        )
    quotes.used((tool, which, seconds))


def agreed_seconds(tool: str, which: str, seconds: int, find) -> int:
    """Over MCP: how long from now an end is moved to: to the end that was told, however long ago that
    was."""
    told = ask(None, tool, which, seconds, find)
    ends = _at(told["quote"]["ends_at"]) if told is not None else None
    return seconds if ends is None else math.ceil(ends - time.time())


def running(profile: str) -> str:
    """What the account has on GPUs now, beside the price of one more."""
    from chutes import vms_api
    from chutes.entrypoint import vms_containers, vms_vms

    def listed(path):
        answer = vms_api.request(profile, "GET", path)
        return [item for item in _dict(answer).get("items") or () if _dict(item).get("gpu")]

    try:
        found = [
            f"container {item['id']} ({item['name']}, {gpus_of(item)}, {item['phase']})"
            for item in (vms_containers.view(raw, "job") for raw in listed("/containers"))
            if item["phase"] not in vms_containers.STOPPED_PHASES
        ] + [
            f"VM {item['id']} ({item['name']}, {gpus_of(item)}, {item['state']})"
            for item in (vms_vms.vm_view(raw) for raw in listed("/vms")) if item["state"] not in vms_vms.VM_STOPPED
        ]
    except vms_containers.ERRORS:
        return " What the account has on GPUs already could not be read."
    return _inert(" The account has on GPUs already: " + ", ".join(found) + ".") if found else ""


# --- what a rental says of itself --------------------------------------------------------------------


def _where(rental: dict) -> dict:
    """The place of a rental (:func:`place_of`), only from a site that says something of places."""
    return {"place": place_of(rental["place"])} if "place" in rental else {}


def gpus_of(resource: dict) -> str:
    """The GPUs of a container or VM, and where they are."""
    return gpus_at(resource["gpu"], _dict(resource.get("rental")).get("place"))


def container_rental(raw: dict) -> Optional[dict]:
    """A container's ``rental``: its time, its price and how it ended. ``step``: where its start is."""
    rental = raw.get("rental")
    if not isinstance(rental, dict):
        return None
    return {
        **_where(rental), **{name: rental.get(name) for name in RENTAL_KEYS}, "start_charge": start_charge(rental.get("start_charge")),
        "step": raw.get("phase_label"),
    }


def vm_gpu(raw: dict) -> dict:
    """A VM's ordered GPUs, with their name when its rental says it."""
    model = _dict(_dict(raw.get("rental")).get("gpu")).get("model")
    return {**raw["gpu"], **({"model": model} if _text(model) else {})}


def vm_rental(raw: dict) -> Optional[dict]:
    """A VM's ``rental``: the place and the price of its next start, its disk and its last run (from a Start to the
    stop)."""
    rental = raw.get("rental")
    if not isinstance(rental, dict):
        return None
    run = rental.get("run")
    return {
        **_where(rental),
        "hourly_usd": _number(_dict(rental.get("price")).get("hourly")),
        "seconds": _lengths(_dict(rental.get("limits"))),
        "start_charge": start_charge(rental.get("start_charge")),
        "balance_needed_usd": _number(rental.get("balance_needed")),
        "early_end_wait_seconds": _whole(_dict(rental.get("limits")).get("early_end_wait_seconds")),
        "disk": rental.get("disk") if isinstance(rental.get("disk"), dict) else None,
        "notice": with_start(notice(rental), rental.get("start_charge")),
        "run": {**{name: run.get(name) for name in RUN_KEYS}, "start_charge": start_charge(run.get("start_charge"))}
        if isinstance(run, dict) else None,
    }


def hourly_text(value) -> str:
    return f"${value:.2f}/hr" if _number(value) is not None else "price not published"


def ends_text(rental: dict) -> str:
    """``at 2026-12-26T14:00:00Z``; "about" that until the site has seen it run, within a minute."""
    return f"{'about' if rental['ends_at_estimated'] else 'at'} {_inert(rental['ends_at'])}"


PAID = "You pay the hourly price for this time."


def starts(rental: dict, charged: bool) -> str:
    """While a container or VM with a start charge has not started: what is paid by now, and what a stop means."""
    amount = usd(rental["start_charge"]["amount_usd"])
    if charged:
        return PAID
    if not rental["start_charge"].get("has_machine"):
        return f"You get the {amount} start charge back if you stop it before a machine starts for it."
    return f"You paid the {amount} start charge. The hourly price begins when the machine is up."


def comes_back(rental: dict) -> list:
    """While the hourly price runs: when the start charge comes back, or that it did."""
    start = _dict(rental.get("start_charge"))
    if _text(start.get("text")):
        return [_inert(start["text"])]
    if not start.get("back_at"):
        return []
    amount, at = usd(start["amount_usd"]), _inert(start["back_at"])
    if start.get("back_in_time") is False:
        return [f"It ends before {at}, when you would get the {amount} start charge back."]
    return [f"You get the {amount} start charge back at {at} if it runs until then."]


def balance_line(rental: dict) -> list:
    if not rental["low_balance"]:
        return []
    if rental.get("balance_until"):
        return [f"Your balance lasts until about {_inert(rental['balance_until'])}. Add credits before then, or the rental ends."]
    return ["Your balance covers less than one more hour."]


def early_stop(rental: dict) -> str:
    """While a container on GPUs starts: what that costs, and what a stop before it runs means."""
    if rental.get("start_charge") is not None:
        return starts(rental, rental["running_at"] is not None)
    wait = wait_after(rental["early_end_wait_seconds"])
    return "Starting is free." + (f" If you stop it before it runs, you can't rent GPUs again for {wait}." if wait else "")


def container_lines(resource: dict) -> list:
    """What the owner of a container on GPUs has to know now, a sentence each."""
    rental = resource.get("rental")
    if not rental:
        return []
    if rental["end_reason"] is not None:
        lines = [_inert(rental["message"])] if rental["message"] else []
        if rental["end_reason"] == "stopped" and rental["running_at"] is None and rental.get("start_charge") is None:
            wait = wait_after(rental["early_end_wait_seconds"])
            lines.append("It had not run yet, so you pay nothing" + (f", and you can't rent GPUs again for {wait}." if wait else "."))
        return lines
    lines, since = [], f" since {_inert(rental['running_at'])}" if rental["running_at"] else ""
    if resource.get("phase") == "starting":
        lines.append(f"{_inert(rental['step'] or 'Starting')}. {early_stop(rental)}")
        if rental["ends_at"]:
            begins = " once it runs" if rental.get("start_charge") is None else since or " from when the machine is up"
            lines.append(f"{hourly_text(rental['hourly'])}{begins}. It ends {ends_text(rental)}.")
    elif resource.get("phase") == "running":
        lines.append(
            f"{hourly_text(rental['hourly'])}{since}. It ends {ends_text(rental)}, and everything on it is erased then."
        )
    lines += comes_back(rental)
    if rental["machine_unreachable"]:
        lines.append("The site can't reach its machine right now.")
    return lines + balance_line(rental)


NEEDS_GPU = "Starting it before that keeps both, but needs a free GPU."


def gone(when: str) -> str:
    """What becomes of a VM with GPUs that stays stopped."""
    return f"{when}, the VM and everything on its disk are deleted for good."


def until(day: Optional[float]) -> str:
    return f" Until then the disk costs ${day:.2f} a day." if day is not None else ""


# Without a start charge: an own image is written after the disk is ready, when the charge has begun.
OWN_IMAGE = "With your own image, you also pay while the image is written to the disk."


def _own_image(resource: dict) -> bool:
    return _dict(resource.get("source")).get("type") == "image"


def review_lines(rental, seconds: Optional[int], *, own_image: bool = False) -> list:
    """What the owner of a VM with GPUs has to know before its launch, a sentence each, from the
    review's ``rental``; ``seconds``: how long it runs. With a start charge the site's ``notice`` says what the start, the
    disk and the wait cost."""
    rental = _dict(rental)
    keep, day = _whole(rental.get("disk_keep_hours")), _number(rental.get("disk_day"))
    cost = f" and costs ${day:.2f} a day" if day is not None else ""
    kept = (
        f"Its disk is kept until you delete the VM{cost}." if keep == 0
        else f"{gone(f'{keep} hours after it stops' if keep else 'A while after it stops')}{until(day)} {NEEDS_GPU}"
    )
    length = hours(seconds or _whole(_dict(rental.get("limits")).get("default_seconds")) or 24 * HOUR)
    if start_charge(rental.get("start_charge")) is not None:
        return [
            "If nobody unlocks the VM within an hour, it stops, and you pay until then.",
            f"It stops {length} after the machine is up. {kept}",
        ]
    wait = wait_after(_dict(rental.get("limits")).get("early_end_wait_seconds"))
    return [
        "The charge starts when the new disk is ready. The start, the first unlock and preparing the disk cost nothing."
        + (f" {OWN_IMAGE}" if own_image else ""),
        "Only after five starts in 24 hours that ended before their disk was ready, it starts as soon as the VM waits for your unlock.",
        "If nobody unlocks the VM within an hour, it stops, and that hour is charged.",
        f"It stops {length} after the charge started. {kept}",
        *([f"If you stop it before the charge begins, you can't rent GPUs again for {wait}."] if wait else []),
    ]


def unlock_line(resource: dict) -> str:
    """After a Start of a VM with GPUs: what its owner has to do, and from when it is charged."""
    run = (resource.get("rental") or {}).get("run") or {}
    if run.get("start_charge") is not None:
        return (
            f"Unlock it as soon as it waits: {_unlock(resource, run)}. You pay the hourly price from when the machine is up; if nobody "
            "unlocks it within an hour, it stops."
        )
    charged = (
        "The charge starts when its new disk is ready (only after five starts in 24 hours that ended before that, as soon as it waits)"
        if run.get("new_disk") else "The charge starts then"
    )
    return (
        f"Unlock it as soon as it waits: {_unlock(resource, run)}. {charged}; if nobody unlocks it within an "
        "hour, it stops, and that hour is charged."
    )


def _unlock(resource: dict, run: dict) -> str:
    """The command that unlocks a VM with GPUs now."""
    return first_unlock(resource.get("id")) if run.get("new_disk") else f"vms vm unlock {resource.get('id')}"


def kept_line(resource: dict) -> Optional[str]:
    """What becomes of a VM with GPUs that was just stopped."""
    disk, run = ((resource.get("rental") or {}).get(name) or {} for name in ("disk", "run"))
    keep, day = _whole(disk.get("keep_hours")), _number(disk.get("day"))
    if not keep:
        return None
    if run.get("new_disk"):
        return f"Nothing is on its disk yet, so the disk costs nothing. The VM is deleted {keep} hours after the stop if it isn't started before."
    return f"{gone(f'{keep} hours after the stop')}{until(day)} {NEEDS_GPU} vms vm get {resource.get('id')} says when."


WHOLE_RESTART = "With eight GPUs the whole machine restarts, which takes longer."


def _unlock_wait(run: dict) -> str:
    """The wait for the owner's unlock, and what it costs. After a restart the rental can end first: then its end, which
    stands beside the price, is the only one."""
    wait, end = _at(run["wait_until"]), _at(run["ends_at"])
    if run["charged_from"] or run.get("start_charge") is not None:
        text = "You are charged while it waits." if run["charged_now"] or not run["charged_from"] else (
            "You pay again from when it waits for your unlock, so unlock it soon.")
        stops = f" If nobody unlocks it by {_inert(run['wait_until'])}, it stops." if wait is not None and end is not None and wait < end else ""
        return f"It waits for your unlock. {text}{stops}"
    waited = f"by {_inert(run['wait_until'])}, it stops, and the time it waited" if wait is not None else "within an hour, it stops, and that hour"
    text = f"If nobody unlocks it {waited} is charged."
    if run["new_disk"]:
        return f"It waits for your unlock. {text} If you unlock it before then, the wait is free."
    return f"It waits for your unlock. You pay from when it waits, so unlock it soon. {text}"


def _leave_open(resource: dict, run: dict, when: str, nothing: str = "") -> str:
    """After the unlock, whose last step is this program's: the command has to go on until the VM runs. Not for a VM that
    Chutes' gateway unlocks over SSH."""
    if resource.get("access") == "ssh":
        return " You don't have to do anything." if nothing else ""
    return (
        f" Leave the terminal open in which you unlocked it.{nothing} If you closed it, run {_unlock(resource, run)} again, on the same "
        f"computer. Otherwise the VM stops {when}, and that hour is charged."
    )


def vm_lines(resource: dict) -> list:
    """What the owner of a VM with GPUs has to know now: its charge, its end, how it ended and its
    disk, a sentence each."""
    rental = resource.get("rental")
    if not rental:
        return []
    run, disk, lines = rental["run"], rental["disk"] or {}, []
    if run is not None and run["ended_at"] is None:
        # The command that unlocked it knows that it runs before the site has seen it.
        phase = "running" if resource.get("unlocked") is True else run["phase"]
        restarting = phase == "restarting"
        paid = run.get("start_charge") is not None
        if phase == "waiting_for_gpu":
            waits = _inert(run["wait_until"] or "an hour after the start")
            lines.append(f"It waits for a free GPU until {waits}. {starts(run, False) if paid else 'Waiting costs nothing.'}")
        elif phase == "starting" and paid:
            lines.append(f"It is starting. {starts(run, bool(run['charged_from']))}")
        elif phase == "waiting_for_unlock":
            lines.append(_unlock_wait(run))
        elif restarting:
            count = _dict(resource.get("gpu")).get("count")
            gpus, whole = "the GPU" if count == 1 else "the GPUs", f" {WHOLE_RESTART}" if count == 8 else ""
            cost = f". {PAID}" if paid and run["charged_now"] else ", and you are not charged until it is back."
            lines.append(f"It is restarting. It gets {gpus} back{cost}{whole} Then unlock it again.")
        elif phase == "preparing_disk":
            # Without a start charge it has begun before the disk is ready after five starts in a day whose disk never was, and
            # when the free time ended first.
            if run["charged_from"] or paid:
                text = "Its new disk is being prepared." + (" You are charged for this time." if run["charged_now"] else "")
            else:
                text = "Its new disk is being prepared, which costs nothing." + (f" {OWN_IMAGE}" if _own_image(resource) else "")
            lines.append(text + _leave_open(resource, run, "an hour after the disk is ready"))
        elif phase == "unlocked":
            now = "It is unlocked and starts." if not run["new_disk"] else (
                f"{'Your image' if _own_image(resource) else 'The system'} is being written to the disk.")
            lines.append(now + (" You are charged for this time." if run["charged_now"] else "")
                         + _leave_open(resource, run, "after an hour", " You don't have to do anything else."))
        if run["charged_from"]:
            since = f"{hourly_text(run['hourly'])} since {_inert(run['charged_from'])}. It stops"
            stays = restarting or phase == "waiting_for_unlock" and not run["charged_now"]
            lines.append(f"{'Its end stays:' if stays else since} {ends_text(run)}.")
        elif run["ends_at"]:
            begins = "the machine is up" if paid else "its new disk is ready" if run["new_disk"] else "it waits for your unlock"
            lines.append(f"{hourly_text(run['hourly'])} from when {begins}. It stops {ends_text(run)}.")
        lines += comes_back(run) + balance_line(run)
    elif run is not None and run["message"]:
        lines.append(_inert(run["message"]))
        wait = wait_after(rental.get("early_end_wait_seconds"))
        if run["end_reason"] == "stopped" and run["charged_from"] is None and run.get("start_charge") is None and wait:
            lines.append(f"You can't rent GPUs again for {wait} after such a stop.")
    if run is not None and run["ended_at"] is not None and run["new_disk"]:
        ends = f" The VM is deleted at {_inert(disk['erased_at'])} if it isn't started before." if disk.get("erased_at") else ""
        lines.append(f"Nothing is on its disk yet, so the disk costs nothing.{ends}")
    elif disk.get("erased_at"):
        # The site offers no Start of a VM whose machine was lost.
        start = "start" in (resource.get("actions") or ()) or (run or {}).get("phase") == "platform_update_required"
        lines.append(gone(_inert("At " + disk["erased_at"])) + until(_number(disk.get("day"))) + (f" {NEEDS_GPU}" if start else ""))
    return lines
