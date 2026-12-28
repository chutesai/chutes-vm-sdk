"""How long the first unlock of a VM's new disk takes, and whether that time is charged, in the site's numbers and words.

The first unlock writes the whole disk once. The site measures how long that takes and names it as ``first_unlock``
of a VM and of a VM size: ``{"base_seconds", "seconds_per_gb", "measured_gb"}``, or null where nothing reliable is
measured. The site's pages make the same words of it: the nearest whole minute and never less than two; a disk above
``measured_gb`` gets no number of its own, because it takes much longer than a small one.

Whether the time costs anything is the site's setting, which may change at any time: ``free_preparation`` of its VM
offers, for the account that asks, and ``free_until`` of a VM. Null there means that it is charged. A site that names
neither says nothing about it, and neither does this client.
"""

from __future__ import annotations

import math
from datetime import datetime, timezone
from typing import Optional

LEAST_MINUTES = 2
MOST = 1_000_000  # above it, a number of the site's is no answer
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
CHARGED = "You are charged for this time too."


def _number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and 0 <= value <= MOST


def _minutes(seconds: float) -> int:
    return max(LEAST_MINUTES, math.floor(seconds / 60 + 0.5))


def length(value, disk_gb: int) -> Optional[str]:
    """How long a new disk of ``disk_gb`` takes, or None where the site names no usable number."""
    numbers = [value.get(name) for name in ("base_seconds", "seconds_per_gb", "measured_gb")] if isinstance(value, dict) else [None]
    if not all(map(_number, numbers)) or numbers[2] <= 0 or numbers[0] + numbers[1] <= 0:
        return None
    base, per_gb, measured = numbers
    minutes = _minutes(base + per_gb * min(disk_gb, measured))
    if disk_gb <= measured:
        return f"about {minutes} minutes for {disk_gb} GiB"
    return f"more than {minutes} minutes for {disk_gb} GiB ({measured:g} GiB take about {minutes}, and it grows with the size)"


def _prepares(which: str, value, disk_gb: int, image: bool) -> str:
    takes = length(value, disk_gb)
    return (
        f"{which} first unlock prepares the whole new disk{'. It takes minutes, and it grows with the size.' if takes is None else f': {takes}.'}"
        + (" Writing your image comes on top." if image else "")
    )


def before_order(size: dict, block, disk_gb: int, *, image: bool = False) -> str:
    """The line before the order of a VM without GPUs. ``size``: its offer; ``block``: the site's ``owner_vm`` offers."""
    free, charge = block.get("free_preparation", "") if isinstance(block, dict) else "", ""
    if free is None:
        charge = " You are charged from when the VM waits for your unlock, so for this time too."
    elif isinstance(free, dict) and all(_number(free.get(name)) and free[name] >= 1 for name in ("minutes", "hours", "starts")):
        minutes, hours, starts = (int(free[name]) for name in ("minutes", "hours", "starts"))
        limit = "an hour" if minutes == 60 else f"{minutes // 60} hours" if minutes % 60 == 0 else f"{minutes} minutes"
        charge = (f" Until the disk is ready you pay nothing, for up to {limit}, and up to {hours} hour{'s' if hours > 1 else ''} in 24 hours "
                  f"for all VMs of your account. After {starts} start{'s' if starts > 1 else ''} in 24 hours whose disk was never ready, "
                  "the wait is charged.")
    return _prepares("Its", size.get("first_unlock"), disk_gb, image) + charge


def before_gpu_order(rental, disk_gb: int, count: int) -> Optional[str]:
    """The line before the order of a VM with GPUs; None where its ``rental`` names no usable time for this disk, or has a
    start charge: then the site's ``notice`` says how long it takes and what that costs.
    Beside a VM with all eight GPUs of a machine there is no other."""
    seconds = rental.get("format_seconds") if isinstance(rental, dict) else None
    if not _number(seconds) or rental.get("start_charge") is not None:
        return None
    others = "" if count == 8 else ", longer when other VMs prepare theirs at the same time"
    return (f"The first unlock prepares the whole disk: about {_minutes(seconds)} minutes for {disk_gb} GiB{others}. "
            "A larger disk takes longer, and this time is free.")


def charge(record) -> Optional[str]:
    """What the VM's own record says about the time until its disk is ready; None when it says nothing. A VM with GPUs has
    its own rule and texts (``vms_gpus``)."""
    if not isinstance(record, dict) or record.get("gpu") is not None or "free_until" not in record:
        return None
    if record["free_until"] is None:
        return CHARGED
    try:
        until = datetime.fromisoformat(record["free_until"].replace("Z", "+00:00")).astimezone(timezone.utc)
    except (AttributeError, TypeError, ValueError, OverflowError):
        return None
    return (f"This is free until the disk is ready, at the latest until {MONTHS[until.month - 1]} {until.day}, "
            f"{until:%H:%M} UTC. Then you are charged.")


def sentence(record, disk_gb: int, *, image: bool = False) -> str:
    """What is said before the first unlock's wait. ``record``: the VM as the site shows it, or None."""
    said = charge(record)
    return (
        _prepares("This", record.get("first_unlock") if isinstance(record, dict) else None, disk_gb, image)
        + (f" {said}" if said else "") + " Leave this command running."
    )
