"""Bounded retries of the website's HTTP 429 answers.

A rate-limited request is sent again only when that is safe: a read (the caller says so), or an
answer in which the website says it did nothing (``X-Compute-Submitted: false``, or one of its own
rate-limit codes, which it answers before the request acts). The wait is the answer's
``Retry-After`` when it names one, else an exponential backoff with jitter; at most
``MAX_ATTEMPTS`` sends, and no more than ``CHUTES_VMS_RETRY_WAIT`` seconds of waiting in all
(default 300; 0 turns retries off). A wait that would pass that budget is not started: the 429 is
returned to the caller as it is."""

from __future__ import annotations

import math
import os
import random
import time
from typing import Callable, Optional

MAX_ATTEMPTS = 5
WAIT_ENV = "CHUTES_VMS_RETRY_WAIT"
DEFAULT_MAX_WAIT_SECONDS = 300
MAX_RETRY_AFTER_SECONDS = 3600
MAX_BACKOFF_SECONDS = 60
SUBMITTED_HEADER = "X-Compute-Submitted"
PROBLEM_HEADER = "X-Compute-Problem"
# The website's own limiters: each answers before its route acts.
LIMITER_CODES = frozenset(
    {
        "account_rate_limited",
        "address_rate_limited",
        "owner_vm_rate_limited",
        "container_image_rate_limited",
        # The vms API key's per-account limiter (/api/v1), before any route acts.
        "api_key_rate_limited",
        # The hotkey signature limiter (/api/v1), before any route acts.
        "gamma_rate_limited",
    }
)

# Module names, so a test can drive the waits without sleeping.
_sleep = time.sleep
_random = random.random


def max_wait() -> float:
    """The waiting budget in seconds (``CHUTES_VMS_RETRY_WAIT``, 0-3600; default 300)."""
    value = os.environ.get(WAIT_ENV, "").strip()
    if not value:
        return float(DEFAULT_MAX_WAIT_SECONDS)
    try:
        seconds = float(value)
    except ValueError:
        return float(DEFAULT_MAX_WAIT_SECONDS)
    if not math.isfinite(seconds):
        return float(DEFAULT_MAX_WAIT_SECONDS)
    return min(max(seconds, 0.0), float(MAX_RETRY_AFTER_SECONDS))


def retry_after(response) -> Optional[int]:
    """``Retry-After`` in whole seconds (bounded), else None (a date form is not read)."""
    value = response.headers.get("Retry-After")
    if isinstance(value, str) and value.strip().isdigit() and len(value.strip()) <= 6:
        return min(int(value.strip()), MAX_RETRY_AFTER_SECONDS)
    return None


def safe_to_retry(response, *, read: bool) -> bool:
    """Whether a 429 may be sent again: always for a read; otherwise only when the website says
    the request did nothing."""
    if read:
        return True
    if str(response.headers.get(SUBMITTED_HEADER, "")).strip().lower() == "false":
        return True
    return response.headers.get(PROBLEM_HEADER) in LIMITER_CODES


def backoff(attempt: int) -> float:
    """The wait after the ``attempt``-th 429 without ``Retry-After``: 2, 4, 8, 16 ... s (at most
    60), each within 20% either way."""
    base = min(2.0 ** attempt, float(MAX_BACKOFF_SECONDS))
    return base * (0.8 + 0.4 * _random())


def send(open_response: Callable, *, read: bool, label: str, notice: Optional[Callable] = None):
    """``open_response()`` (one request; it returns a ``requests`` response), sent again after a
    429 as the module describes. Returns the last response, open (the caller reads and closes
    it)."""
    budget, waited, attempt = max_wait(), 0.0, 1
    while True:
        response = open_response()
        if (
            response.status_code != 429
            or attempt >= MAX_ATTEMPTS
            or not safe_to_retry(response, read=read)
        ):
            return response
        named = retry_after(response)
        wait = float(max(named, 1)) if named is not None else backoff(attempt)
        if waited + wait > budget:
            return response
        response.close()
        attempt += 1
        if notice is not None:
            notice(
                f"{label}: rate limited (HTTP 429); trying again in {math.ceil(wait)} s "
                f"(attempt {attempt} of {MAX_ATTEMPTS})."
            )
        _sleep(wait)
        waited += wait
