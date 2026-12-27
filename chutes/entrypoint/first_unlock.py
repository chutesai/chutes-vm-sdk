"""How long the first unlock of a VM's new disk takes, in the site's numbers and words.

The first unlock writes the whole disk once. The site measures how long that takes and names it as ``first_unlock``
of a VM and of a VM size: ``{"base_seconds", "seconds_per_gb", "measured_gb"}``, or null where nothing reliable is
measured. The site's pages make the same words of it: the nearest whole minute and never less than two; a disk above
``measured_gb`` gets no number of its own, because it takes much longer than a small one.
"""

from __future__ import annotations

import math
from typing import Optional

LEAST_MINUTES = 2


def _numbers(value) -> Optional[tuple]:
    """``(base_seconds, seconds_per_gb, measured_gb)``, or None for anything else than three usable numbers."""
    if not isinstance(value, dict):
        return None
    found = tuple(value.get(name) for name in ("base_seconds", "seconds_per_gb", "measured_gb"))
    if any(isinstance(number, bool) or not isinstance(number, (int, float)) or not math.isfinite(number) or number < 0 for number in found):
        return None
    return found if found[2] > 0 and found[0] + found[1] > 0 else None


def _minutes(seconds: float) -> int:
    return max(LEAST_MINUTES, math.floor(seconds / 60 + 0.5))


def length(value, disk_gb: int) -> Optional[str]:
    """How long a new disk of ``disk_gb`` takes, or None where the site names no number."""
    numbers = _numbers(value)
    if numbers is None:
        return None
    base, per_gb, measured = numbers
    minutes = _minutes(base + per_gb * min(disk_gb, measured))
    if disk_gb <= measured:
        return f"about {minutes} minutes for {disk_gb} GiB"
    return f"more than {minutes} minutes for {disk_gb} GiB ({measured:g} GiB take about {minutes}, and it grows with the size)"


def sentence(value, disk_gb: int, *, image: bool = False) -> str:
    """What is said before the first unlock's wait."""
    takes = length(value, disk_gb)
    return (
        f"This first unlock prepares the whole new disk{'. It takes minutes, and it grows with the size.' if takes is None else f': {takes}.'}"
        + (" Writing your image comes on top." if image else "")
        + " Leave this command running."
    )
