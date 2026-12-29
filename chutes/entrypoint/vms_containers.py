"""Containers from the command line, over the vms API (``/api/v1``) with the vms API key.

``vms run`` (``vms container create``) does in one command what the site's Deploy page and
``chutes trust save`` do together: it reviews the configuration, saves the review's trust file
(the signed base-image references and the launch record, checked against the keys built into this
client), launches, waits until the container runs and verifies it once (``vms_verify``). It never
asks: it accepts the reviewed price and base-image policy and names both in its result;
``--policy-sha256`` pins a Traditional Cloud offer's policy. With ``--gpu`` it runs on GPUs by the
hour (``vms_gpus``): such a container has no trust file, unless its image is encrypted or it serves an
endpoint, and is verified against the reference Chutes publishes for the machine.

``ps``, ``get``, ``wait``, ``stop``, ``start``, ``rm`` and ``verify`` manage what it made. A
container is a bare-metal pool job (runtime ``job``; its id is its job id) or a Traditional Cloud
machine (runtime ``gcp``; its id is its deployment id, and its job id is the one in its trust
file)."""

from __future__ import annotations

import contextlib
import re
import shlex
import signal
import sys
import threading
import time
import uuid
from typing import List, Optional

import requests
import typer

from chutes import cli_contract, vms_api
from chutes.entrypoint import vms_account, vms_gpus, vms_orders
from chutes.entrypoint.container_unlock import container_app
from chutes.entrypoint.website_auth import PROFILE_HELP, _inert, required_profile

ERRORS = vms_account.ERRORS
DEFAULT_TIMEOUT = 600
# A launch whose answer got lost is sent again after these many seconds each.
ORDER_DELAYS = (2, 5, 10, 20)
POLL_SECONDS = 5
MAX_POLL_SECONDS = 15
GCP_TERMINAL = frozenset({"retired", "cancelled", "refused"})
JOB_STOPPED = frozenset({"deleted", "completed", "cancelled", "stopped", "succeeded"})
JOB_FAILED = frozenset({"failed", "error", "lost"})
NAME = re.compile(r"[a-z][a-z0-9-]{0,46}")
DIGEST = re.compile(r"@sha256:[a-f0-9]{64}$")
KINDS = {"container": "Container", "vm": "VM"}
IMPORT_FAILED = frozenset({"rejected", "failed", "error", "deleted", "unknown"})
# Definition deletes refused while the machine still holds the definition: asked again.
DEFINITION_BUSY = frozenset({"definition_in_use", "definition_stopping", "definition_erasing"})
STOPPED_PHASES = frozenset({"stopped", "failed", "deleted"})
_sleep = time.sleep
_monotonic = time.monotonic

TIMEOUT_HELP = "How long to wait: seconds, or 90s, 10m, 1h (default 10m)."
CREATE_TIMEOUT_HELP = "How long to wait: seconds, or 90s, 10m, 1h (default 10m; with a GPU 30m, with eight longer)."
IDEMPOTENCY_HELP = (
    "Send the same key to retry safely: a replay returns the first result (default: a new key, "
    "printed in the result and in a failure's details). Also CHUTES_VMS_IDEMPOTENCY_KEY."
)


def duration(value) -> int:
    """``90``, ``90s``, ``10m`` or ``1h`` as seconds (1 second to 24 hours)."""
    if isinstance(value, (int, float)):
        seconds = int(value)
    else:
        match = re.fullmatch(r"\s*(\d{1,6})\s*([smh]?)\s*", str(value))
        if match is None:
            raise cli_contract.InputError("--timeout takes seconds, or a number with s, m or h.")
        seconds = int(match.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600}[match.group(2)]
    if not 1 <= seconds <= 86400:
        raise cli_contract.InputError("--timeout is 1 second to 24 hours.")
    return seconds


def _echo(text) -> None:
    typer.echo(_inert(text), err=True)


LABEL_KEY = re.compile(r"[a-z0-9](?:[a-z0-9._-]{0,61}[a-z0-9])?")
LABEL_VALUE = re.compile(r"[A-Za-z0-9._:/@+-]{0,128}")
TTL_HELP = (
    "End it after this long: 60s to 90d, e.g. 90m, 2h, 7d (the server enforces it): a container is "
    "stopped and its machine deleted (vms rm also removes its record), a VM is stopped and deleted. With GPUs "
    "1h to 24h from when they run, 24h without it, and a VM is only stopped."
)
TTL_ARGUMENT_HELP = "From now: 60s to 90d, e.g. 90m, 2h, 7d; with GPUs up to 24h after they started running."
LABEL_HELP = "A label k=v on what this makes (repeat, at most 16)."


def ttl_seconds(value) -> Optional[int]:
    """``--ttl``: seconds, or a number with s, m, h or d (60 seconds to 90 days)."""
    if value is None:
        return None
    match = re.fullmatch(r"\s*(\d{1,8})\s*([smhd]?)\s*", str(value))
    if match is None:
        raise cli_contract.InputError("--ttl takes seconds, or a number with s, m, h or d.")
    seconds = int(match.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[match.group(2)]
    if not 60 <= seconds <= 7_776_000:
        raise cli_contract.InputError("--ttl is 60 seconds to 90 days.")
    return seconds


def parse_labels(values) -> dict:
    """``--label k=v`` (repeated) as the API's ``labels`` object."""
    labels = {}
    for item in values or ():
        key, separator, value = str(item).partition("=")
        if not separator or not LABEL_KEY.fullmatch(key) or not LABEL_VALUE.fullmatch(value):
            raise cli_contract.InputError(
                "--label takes k=v: k is 1-63 lowercase letters, digits, '.', '_' or '-' (starting and "
                "ending with a letter or digit), v up to 128 of A-Z a-z 0-9 . _ : / @ + -."
            )
        labels[key] = value
    if len(labels) > 16:
        raise cli_contract.InputError("At most 16 labels.")
    return labels


def label_selectors(values) -> list:
    """``--label k=v`` or ``--label k`` (repeated) as list filters (all must match)."""
    selectors = []
    for item in values or ():
        key, separator, value = str(item).partition("=")
        if not LABEL_KEY.fullmatch(key) or (separator and not LABEL_VALUE.fullmatch(value)):
            raise cli_contract.InputError("--label takes k=v or k.")
        selectors.append((key, value if separator else None))
    if len(selectors) > 8:
        raise cli_contract.InputError("At most 8 --label filters.")
    return selectors


def labels_match(labels, selectors) -> bool:
    labels = labels if isinstance(labels, dict) else {}
    return all(key in labels and (value is None or labels[key] == value) for key, value in selectors)


def launch_body(profile: str, kind: str, ttl, labels) -> Optional[dict]:
    """The launch's optional ``ttl_seconds`` and ``labels``, each only where the site's API takes
    it (refused before anything is sent otherwise)."""
    body = {}
    seconds = ttl_seconds(ttl)
    labels = parse_labels(labels)
    if seconds is not None:
        vms_api.require_feature(profile, f"{kind}_ttl", "--ttl")
        body["ttl_seconds"] = seconds
    if labels:
        vms_api.require_feature(profile, f"{kind}_labels", "--label")
        body["labels"] = labels
    return body or None


def _lost(exc) -> bool:
    """Whether the site may have done what this request asked for, although no answer says so."""
    if isinstance(exc, vms_api.ApiError):
        if exc.code.startswith(cli_contract.START_CHARGE):
            # The site says itself that nothing was started, and sending it again would be charged again.
            return False
        return (exc.http_status or 0) >= 500 or exc.code in ("idempotency_in_progress", "idempotency_unresolved")
    return isinstance(exc, requests.RequestException)


def _own_words(error: cli_contract.CliError) -> bool:
    """Whether a failure is the site's own sentence, not a gateway's answer or none at all."""
    return isinstance(error, vms_api.ApiError) and not error.code.startswith(("http_", "idempotency_"))


def send_order(send, look, order, *, advice: Optional[str] = None):
    """The answer of a launch (``send``), which costs money once the site has taken it. ``order``
    (``vms_orders``) is kept already. When the answer gets lost, the same launch goes out again with its
    own idempotency key, which never makes a second one; without any answer ``look`` reads what came of
    it. Returns None when only that read shows it. Without any answer the refusal says what may exist, and
    what to do (``advice``). An order that the site refuses is forgotten."""
    kind, identifier = order.record["kind"], order.record["id"]
    error, refused = None, False
    for delay in (*ORDER_DELAYS, None):
        try:
            answer = send()
            order.answered()
            return answer
        except (requests.RequestException, vms_api.ApiError) as exc:
            # On its way is what was sent before, whose answer is still missing.
            before = getattr(exc, "code", None) == cli_contract.START_ON_ITS_WAY and (error is not None or order.found)
            refused = not (before or _lost(exc))
            if refused and error is None and not order.found:
                order.forget()
                raise
            error = cli_contract.classify(exc)
        if refused:
            # Refused now, after an answer that got lost: the first one may have been taken.
            break
        if delay is not None:
            _echo(f"No answer to the order ({error.code}); sending the same order again in {delay} s.")
            _sleep(delay)
    absent = False
    try:
        if look():
            order.answered()
            return None
    except vms_api.ApiError as exc:
        absent = exc.http_status == 404
    except ERRORS:
        pass
    if refused and absent:
        order.forget()
        if not error.code.startswith(cli_contract.START_CHARGE):
            error.hint = "The order before this one was never taken. Run the command again for a new one."
        raise error
    if absent and error.http_status == 503 and _own_words(error) and not error.code.startswith("upstream_"):
        # The site answers for itself, and nothing came of the order.
        raise error
    what, command = KINDS[kind], "vms vm get" if kind == "vm" else "vms get"
    if error.code == cli_contract.START_STOPPED:
        # It ended before it began, or in the meantime: the site's sentence says which, and what it cost.
        error.hint = f"{command} {identifier} shows how it is now."
        raise error
    why = f"The site answered the order with: {error.message}" if _own_words(error) else "The site's answer to the order got lost."
    if advice is None and not order.unanswered():
        advice = f"Look first: {command} {identifier}. This computer couldn't keep the order, so the same command makes one more."
    signed_out = error.http_status == 401
    raise cli_contract.CliError(
        error.code if signed_out else "order_unconfirmed",
        f"{why} {what} {identifier} may have been ordered, and costs money then. "
        + (advice or f"Run the same command again within {vms_orders.RETRY_SECONDS // 60} minutes: it goes on with this order "
           f"and makes no second one. {command} {identifier} shows whether it exists."),
        exit_code=error.exit_code if signed_out else cli_contract.EXIT_PLATFORM, http_status=error.http_status,
        retryable=advice is None and not signed_out,
        request_id=error.request_id, hint=f"{command} {identifier} shows whether it exists.",
        details={"resource": {"kind": kind, "id": identifier}, "idempotency_key": order.key, "last_answer": error.code},
    )


def go_on(order, *, look, send, over, ask) -> bool:
    """Whether to go on with the kept order of an earlier command with the same choices
    (``vms_orders.order``). After a lost answer, or with the same named key, it is that order again: what came
    of it is there (``look``), or its very launch goes out once more (``send``). Not when it is ``over``, was
    never taken, or is gone: then the command makes a new order, except after a refused start charge. Any other kept order is one of GPUs whose
    command didn't finish; while they are there nothing is ordered (``order_unfinished``). ``ask``: over MCP,
    whether the user agreed."""
    record = order.record
    what, identifier, gpus = KINDS[record["kind"]], record["id"], record["result"].get("gpu") is not None
    earlier = f"The same command ordered at {_at(record['sent_at'])} and didn't finish: {what} {identifier}."
    now, unread = None, None
    try:
        now = look()
    except ERRORS as exc:
        unread = exc
    absent = isinstance(unread, vms_api.ApiError) and unread.http_status == 404
    if (now is not None and over(now) and not order.named) or (absent and record.get("known")):
        _echo(f"{earlier} It has ended since, or is being ended, so this is a new order.")
        return False
    if not order.repeats():
        if not gpus:
            _echo(f"{earlier}" + (" It is still there." if now is not None else "") + " This is a new order.")
            return False
        if now is not None:
            raise _unfinished(record, now)
        if not absent:
            raise unread
    ask(f"{earlier} " + ("It is there." if now is not None else "Whether the site took it isn't known."))
    if now is None:
        _echo(f"{earlier} Sending that order again, not a second one.")
        try:
            launch = send_order(send, look, order)
        except ERRORS as exc:
            if order.record is not None or cli_contract.classify(exc).code.startswith(cli_contract.START_CHARGE):
                # A new order would be a new start charge: that takes a new command.
                raise
            _echo("The site never took it, so this is a new order.")
            return False
        if isinstance(launch, dict) and launch.get("state") == "failed":
            _echo(f"{_inert(launch.get('message') or 'Its launch failed.')} So this is a new order.")
            return False
        try:
            look()
        except vms_api.ApiError as exc:
            if exc.http_status == 404:
                # The site answered as it did the first time, and what came of that has been removed.
                _echo("It has ended since, so this is a new order.")
                return False
        except ERRORS:
            pass
        return True
    _echo(f"{earlier} Going on with it, not with a second one.")
    record["result"]["earlier_order"] = _at(record["sent_at"])
    return True


def by_hand(kind: str, identifier: str) -> str:
    """The commands that go on with a container or VM whose own command doesn't."""
    if kind == "vm":
        return f"vms vm wait {identifier} --for locked, then {vms_gpus.first_unlock(identifier)}, go on with it"
    return f"vms wait {identifier} --for verified goes on with it"


def _unfinished(record: dict, now: dict) -> cli_contract.CliError:
    """An earlier command with the same choices didn't finish, and its GPUs are there: they are neither
    handed over silently, nor ordered a second time."""
    kind, identifier = record["kind"], record["id"]
    hourly = vms_gpus.hourly_text(record["result"]["price"]["hourly_usd"])
    return cli_contract.CliError(
        "order_unfinished",
        f"The same command ordered at {_at(record['sent_at'])} and didn't finish. {KINDS[kind]} {identifier} is still there "
        f"({now['state']}, {hourly}), so nothing was ordered now. {by_hand(kind, identifier)}, {ends_with(kind, identifier, True)}. "
        "For another one beside it, add a --name, a --label or an --idempotency-key of its own.",
        exit_code=cli_contract.EXIT_CONFLICT,
        details={"resource": now, "idempotency_key": record["key"]},
    )


def _at(moment: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(moment))


class Stopped(BaseException):
    """The command was told to end (SIGTERM), as a shell with a time limit of its own does."""


@contextlib.contextmanager
def _told_to_end():
    """SIGTERM as :class:`Stopped` in here, so that what was ordered can be named."""
    if threading.current_thread() is not threading.main_thread() or signal.getsignal(signal.SIGTERM) is not signal.SIG_DFL:
        yield
        return

    def stop(_number, _frame):
        raise Stopped

    signal.signal(signal.SIGTERM, stop)
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_DFL)


@contextlib.contextmanager
def ordering(profile: str, kind: str, told: dict, key: Optional[str], goes_on, *, gpus: bool):
    """The order of a command (``vms_orders.order``). A command that is stopped after it ordered says what
    exists, how to go on with it and what ends it."""
    credential = vms_api.require(profile)
    seen = []

    def noted(order) -> bool:
        seen.append(order)
        return goes_on(order)

    try:
        with _told_to_end(), vms_orders.order(
            profile, credential.user_id or credential.cache_id, kind, told, key, noted, gpus=gpus
        ) as order:
            seen.append(order)
            yield order
    except (KeyboardInterrupt, Stopped) as exc:
        code = 143 if isinstance(exc, Stopped) else 130
        if seen and seen[-1].record is not None:
            raise _interrupted(seen[-1], code) from None
        if isinstance(exc, Stopped):
            raise cli_contract.CliError("interrupted", "Stopped. Nothing was ordered.", exit_code=code) from None
        raise


def _interrupted(order, exit_code: int) -> cli_contract.CliError:
    kind, identifier, result = order.record["kind"], order.record["id"], order.record["result"]
    gpus = result.get("gpu") is not None
    during = "until it ends" if gpus and result["price"].get("start_charge") else "once it runs"
    costs = f", and costs {vms_gpus.hourly_text(result['price']['hourly_usd'])} {during}" if gpus else ""
    return cli_contract.CliError(
        "interrupted",
        f"Stopped before the end. {KINDS[kind]} {identifier} {'was' if order.record['known'] else 'may have been'} ordered{costs}. "
        f"{by_hand(kind, identifier)}, {ends_with(kind, identifier, gpus)}.",
        exit_code=exit_code,
        details={"resource": {"kind": kind, "id": identifier}, "idempotency_key": order.key},
    )


def ends_with(kind: str, identifier: str, gpus: bool) -> str:
    """What ends a container or VM: a VM with GPUs keeps its disk, any other goes on costing until it is
    deleted."""
    if kind == "container":
        return f"vms rm {identifier} --yes ends it"
    return f"vms vm stop {identifier} ends it" if gpus else f"vms vm delete {identifier} --yes ends it"


@contextlib.contextmanager
def after_order(order, *, costs: Optional[str] = None):
    """What fails once something was ordered: the error names it and the key. ``costs``: GPUs, which
    go on costing until somebody ends them, so that is said too."""
    kind, identifier = order.record["kind"], order.record["id"]
    try:
        yield
    except (cli_contract.CliExit, *ERRORS) as exc:
        error = cli_contract.classify(exc)
        details = dict(error.details or {})
        found = details["resource"] = details.get("resource") or {"kind": kind, "id": identifier}
        details.setdefault("idempotency_key", order.key)
        error.details = details
        if error.exit_code in (cli_contract.EXIT_PLATFORM, cli_contract.EXIT_RATE_LIMITED, cli_contract.EXIT_FUNDS):
            # Not the order failed but what came after it. Their own hints say to run the command again, and that
            # would order another one.
            error.retryable, error.hint = False, f"It still exists: {by_hand(kind, identifier)}."
        elif error.code == "gamma_stale":
            error.retryable, error.hint = False, f"Check this computer's clock. It still exists: {by_hand(kind, identifier)}."
        ended = found.get("phase") in STOPPED_PHASES or found.get("state") in ("stopping", "stopped", "failed", "deleted")
        # A wait that timed out has a hint of its own, with what the start costs and what ending it early means.
        if costs and not ended and error.code != "wait_timeout":
            error.hint = f"{costs} {error.hint}" if error.hint else costs
            if cli_contract.json_mode():
                # A terminal shows the hint.
                _echo(costs)
        if isinstance(exc, cli_contract.CliExit) or error is exc:
            raise
        raise error from exc


def change_ttl(profile: str, path: str, length: str) -> dict:
    """End the resource at ``path`` this long from now; its new timer (``expires_at``)."""
    seconds = ttl_seconds(length)
    answer = vms_api.request(profile, "PUT", path, body={"ttl_seconds": seconds})
    timer = answer.get("ttl") if isinstance(answer, dict) else None
    if not isinstance(timer, dict) or timer.get("expires_at") is None:
        raise ValueError("The website's answer names no new end.")
    return timer


# --- reading containers ------------------------------------------------------------------------


def phase(raw: dict, runtime: str) -> str:
    """One word for a container's state: starting, running, stopping, stopped, failed or deleted."""
    definition = raw.get("definition") if isinstance(raw.get("definition"), dict) else {}
    if definition.get("state") == "deleted":
        return "deleted"
    state = str(raw.get("state") or "")
    if runtime == "gcp":
        if state in GCP_TERMINAL or state == "ended":
            return "failed" if state == "refused" or raw.get("end_reason") == "failed" else "stopped"
        if state == "failed":
            return "failed"
        if state == "stopping" or raw.get("desired_state") == "stopped":
            return "stopping"
        if state == "running" and raw.get("connect"):
            return "running"
        return "starting"
    if state == "running":
        return "running"
    if state == "deletion_pending" or raw.get("desired_state") == "stopping":
        return "stopping"
    if state in JOB_STOPPED or raw.get("desired_state") in ("stopped", "completed"):
        return "failed" if raw.get("failure_code") else "stopped"
    if state in JOB_FAILED:
        return "failed"
    return "starting"


WAITING_TEXT = {
    "volume_key": "waiting for volume key",
    "volume_approval": "waiting for volume approval",
    "image_key": "waiting for image key",
}


def _text_or_none(value, limit: int = 1024):
    return value if isinstance(value, (str, int, float)) and not isinstance(value, bool) and len(str(value)) <= limit else None


def waiting(raw: dict, runtime: str) -> Optional[dict]:
    """What a starting container waits for from its owner, as the site reports its job: its
    owner-held volume's key (``volume_key``: ``vms container unlock`` sends it), its Chutes-managed
    volume's approval (``volume_approval``) or its encrypted image's key (``image_key``); None when
    it waits for none of these."""
    job = raw.get("job") if runtime == "gcp" else raw
    job = job if isinstance(job, dict) else {}
    volume = job.get("volume_key") if isinstance(job.get("volume_key"), dict) else {}
    image = job.get("image_key") if isinstance(job.get("image_key"), dict) else {}
    if volume.get("state") == "awaiting":
        found, source = {"for": "volume_key", "key_set": volume.get("key_set") is True}, volume
    elif volume.get("state") == "awaiting_approval":
        found = {"for": "volume_approval", "command": _text_or_none(volume.get("approval_command"))}
        source = volume
    elif image.get("state") == "awaiting":
        found, source = {"for": "image_key"}, image
    else:
        return None
    return {
        **found,
        "text": WAITING_TEXT[found["for"]],
        "since": _text_or_none(source.get("since"), 64),
        "deadline": _text_or_none(source.get("deadline"), 64),
    }


def view(raw: dict, runtime: str) -> dict:
    """A container as the result object shows it (``kind`` ``container``)."""
    raw = raw if isinstance(raw, dict) else {}
    job = raw.get("job") if isinstance(raw.get("job"), dict) else {}
    offer = raw.get("offer") if isinstance(raw.get("offer"), dict) else None
    definition = raw.get("definition") if isinstance(raw.get("definition"), dict) else None
    gcp = runtime == "gcp"
    job_id = job.get("id") if gcp else raw.get("id")
    current = phase(raw, runtime)
    result = {
        "kind": "container",
        "id": raw.get("id"),
        "name": raw.get("name"),
        "runtime": runtime,
        "where": "cloud" if gcp else "bare-metal",
        "phase": current,
        "waiting": waiting(raw, runtime) if current == "starting" else None,
        "state": raw.get("state"),
        "desired_state": raw.get("desired_state"),
        "tee": raw.get("tee_type"),
        "vcpus": raw.get("vcpus"),
        "memory_mib": raw.get("memory_mib"),
        "scratch_gb": raw.get("scratch_gb"),
        "job_id": job_id,
        "chute_id": job.get("chute_id") if gcp else raw.get("chute_id"),
        "server_id": (job.get("server_id") if gcp else raw.get("server_id")),
        "failure_code": raw.get("failure_code") or job.get("failure_code"),
        "message": raw.get("message") or job.get("message"),
        "created_at": raw.get("created_at"),
        "actions": raw.get("actions") or [],
        "container_root": bool(raw.get("container_root")),
        "os_template": raw.get("os_template"),
        "offer": {key: offer.get(key) for key in ("id", "zone", "machine_type", "policy_sha256", "image_version")}
        if offer
        else None,
        "volume": raw.get("volume"),
        "definition": definition,
        "ttl": raw.get("ttl"),
        "labels": raw.get("labels") if isinstance(raw.get("labels"), dict) else {},
    }
    gpu = raw.get("gpu")
    if isinstance(gpu, dict):
        count = gpu.get("count")
        result["gpu"] = {
            "model": _text_or_none(gpu.get("model"), 128),
            "count": count if type(count) is int else None,
        }
        result["rental"] = vms_gpus.container_rental(raw)
    easy = raw.get("easy_connect")
    if isinstance(easy, dict):
        result["easy_connect"] = {
            key: _text_or_none(easy.get(key), 256) for key in ("state", "host", "ssh_user", "ssh_key_name")
        }
    if job_id:
        from chutes.entrypoint import owner_trust

        path = owner_trust.local_file(job_id)
        result["trust_file"] = str(path) if path is not None else None
    return result


def read(profile: str, identifier: str, runtime: Optional[str] = None) -> dict:
    """The container ``identifier`` (a Traditional Cloud deployment id or a bare-metal job id),
    read where it lives."""
    if canonical(identifier) is None:
        raise cli_contract.InputError("A container id is a UUID (vms ps lists them).")
    identifier = canonical(identifier)
    if runtime in (None, "gcp"):
        try:
            return view(vms_api.request(profile, "GET", f"/traditional-cloud/containers/{identifier}"), "gcp")
        except vms_api.ApiError as exc:
            if exc.http_status != 404 or runtime == "gcp":
                raise
    try:
        return view(
            vms_api.request(profile, "GET", f"/containers/{identifier}", params={"runtime": "job"}), "job"
        )
    except vms_api.ApiError as exc:
        if exc.http_status != 404 or runtime is not None or not is_vm(profile, identifier):
            raise
    raise cli_contract.CliError(
        "is_a_vm", f"{identifier} is a VM, not a container. Open a shell on it: vms vm connect {identifier}, or run one "
        f"command: vms vm connect {identifier} -- COMMAND. The other commands for VMs: vms vm --help.",
        exit_code=cli_contract.EXIT_USAGE,
    )


def is_vm(profile: str, identifier: str) -> bool:
    """Whether the id is one of the account's own VMs (False too when the site doesn't say)."""
    try:
        vms_api.request(profile, "GET", f"/vms/{identifier}")
    except ERRORS:
        return False
    return True


def canonical(value) -> Optional[str]:
    try:
        return str(uuid.UUID(str(value)))
    except ValueError:
        return None


def listed(profile: str, labels=None, *, ended: bool = False) -> tuple:
    """``(containers, notes)``: the bare-metal and Traditional Cloud containers, newest first;
    with ``labels`` (selectors) only those whose labels match, filtered by the site and again
    here.

    The site's label filter leaves out containers that have ended (a TTL's end, a Stop), though
    each stays listed, with its labels, until its definition is deleted. With ``ended`` those are
    added: the unfiltered lists, matched here."""
    notes = []
    selectors = label_selectors(labels)
    params = None
    if selectors:
        vms_api.require_feature(profile, "container_label_filter", "--label")
        vms_api.require_feature(profile, "cloud_label_filter", "--label")
        params = {"label": [key if value is None else f"{key}={value}" for key, value in selectors]}
    jobs = vms_api.request(profile, "GET", "/containers", params=params)
    cloud = vms_api.request(profile, "GET", "/traditional-cloud/containers", params=params)
    items = [view(item, "job") for item in (jobs or {}).get("items") or () if isinstance(item, dict)]
    items += [view(item, "gcp") for item in (cloud or {}).get("items") or () if isinstance(item, dict)]
    for entry in (jobs or {}).get("unavailable") or ():
        notes.append(f"Not listed: {_inert(entry)}")
    if selectors and ended:
        seen = {item["id"] for item in items}
        everything = vms_api.request(profile, "GET", "/containers")
        everything_cloud = vms_api.request(profile, "GET", "/traditional-cloud/containers")
        more = [view(item, "job") for item in (everything or {}).get("items") or () if isinstance(item, dict)]
        more += [view(item, "gcp") for item in (everything_cloud or {}).get("items") or () if isinstance(item, dict)]
        items += [
            item for item in more
            if item["id"] not in seen and item["phase"] in STOPPED_PHASES
            and labels_match(item.get("labels"), selectors)
        ]

    def created(item):
        value = item.get("created_at")
        if isinstance(value, (int, float)):
            return float(value)
        try:
            import datetime

            return datetime.datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
        except ValueError:
            return 0.0

    items.sort(key=created, reverse=True)
    if selectors:
        items = [item for item in items if labels_match(item.get("labels"), selectors)]
    return items, notes


def _failure(resource: dict, key: Optional[str] = None, orders_again: bool = False) -> cli_contract.CliError:
    code = resource.get("failure_code") or "deployment_failed"
    capacity = "capacity" in str(code)
    rental = resource.get("rental") or {}
    # The same order again can work: our machine failed before this one ran, and it cost nothing.
    again = rental.get("end_reason") == vms_gpus.MACHINE_NOT_READY
    message = resource.get("message") or rental.get("message") or f"Container {resource.get('id')} {resource.get('phase')} ({resource.get('state')})."
    return cli_contract.CliError(
        str(code) if re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", str(code)) else "deployment_failed",
        _inert(message),
        exit_code=cli_contract.EXIT_CAPACITY if capacity else cli_contract.EXIT_ERROR,
        retryable=again and orders_again,
        hint="Once vms offers --kind gpu lists the size as free, order it again (with a new idempotency key, if you name one)."
        if again else None,
        details={"resource": resource, **({"idempotency_key": key} if key else {})},
    )


def wait_for(
    profile: str,
    identifier: str,
    want: str,
    timeout: int,
    *,
    runtime: Optional[str] = None,
    key: Optional[str] = None,
    orders_again: bool = False,
    on_waiting=None,
) -> dict:
    """Read the container until it is ``want`` (running, stopped or deleted). A container that
    ends while waiting for running fails (exit 1, or 9 for capacity); the deadline is exit 8 with
    the last state in the error's details. While it starts and waits for something of its owner's
    (``waiting``), ``on_waiting(resource)`` runs at each read; its answer ``True`` ends the wait
    there, with that resource. ``orders_again``: the same command would make a new order after this one, which a wait for this
    container and a command with a named idempotency key don't."""
    deadline = _monotonic() + timeout
    delay, last, resource = POLL_SECONDS, None, None
    while True:
        try:
            resource = read(profile, identifier, runtime)
        except vms_api.ApiError as exc:
            if exc.http_status == 404 and want == "deleted":
                return {"kind": "container", "id": canonical(identifier), "phase": "deleted"}
            if not exc.retryable:
                raise
        except requests.RequestException:
            pass
        if resource is not None:
            runtime = resource["runtime"]
            waits = (resource.get("waiting") or {}).get("text")
            says = waits or ((resource.get("rental") or {}).get("step") if resource["phase"] == "starting" else None)
            if (resource["phase"], says) != last:
                _echo(f"Container {resource['id']}: {resource['phase']} ({resource['state']})"
                      + (f", {says}" if says else ""))
                last = (resource["phase"], says)
            current = resource["phase"]
            if want == "running":
                if current == "running":
                    return resource
                if current in STOPPED_PHASES:
                    raise _failure(resource, key, orders_again)
                if waits and on_waiting is not None and on_waiting(resource) is True:
                    return resource
            elif want == "stopped" and current in STOPPED_PHASES:
                return resource
            elif want == "deleted" and current == "deleted":
                return resource
        if _monotonic() + delay > deadline:
            raise cli_contract.CliError(
                "wait_timeout",
                f"Container {canonical(identifier)} is not {want} after {timeout} s"
                + (f" (it is {resource['phase']})" if resource else "")
                + "; it still exists.",
                exit_code=cli_contract.EXIT_TIMEOUT,
                hint=cli_contract._CODE_HINTS["wait_timeout"]
                + (f" {vms_gpus.early_stop(resource['rental'])}" if want == "running" and (resource or {}).get("rental") else ""),
                details={"resource": resource, **({"idempotency_key": key} if key else {})},
            )
        _sleep(delay)
        delay = min(MAX_POLL_SECONDS, delay + 2)


# --- what to run --------------------------------------------------------------------------------


def gpu_source(catalog, item: dict, value: str) -> Optional[dict]:
    """What IMAGE names with ``--gpu`` besides an image of one's own: the site's ready-made image
    (``pytorch``) or an operating system it offers on GPUs; None for anything else."""
    images = item["images"]
    if value.strip().lower() == (images["ready_made"] or {"name": vms_gpus.READY_IMAGE})["name"]:
        if images["ready_made"] is None or canonical(images["ready_made"]["id"]) is None:
            raise cli_contract.CliError(
                "os_template_not_ready", "The site offers no ready-made image for GPUs now.",
                exit_code=cli_contract.EXIT_CAPACITY,
            )
        return {"image_id": canonical(images["ready_made"]["id"]), "reference": images["ready_made"]["title"]}
    template = os_template(catalog, value)
    if template is None:
        return None
    if template.get("id") not in images["os"]:
        names = [*([images["ready_made"]["name"]] if images["ready_made"] else []), *images["os"]]
        raise cli_contract.CliError(
            "os_template_not_ready",
            f"{_inert(template.get('name'))} is not offered on GPUs now."
            + (f" Choose {_inert(', '.join(names))}." if names else ""),
            exit_code=cli_contract.EXIT_CAPACITY,
        )
    return {"os_template_id": template["id"], "reference": template.get("pinned_reference")}


def os_template(catalog, value: str) -> Optional[dict]:
    """The catalog's OS template ``value`` names (``ubuntu-24.04``, ``ubuntu-24-04``, ``Ubuntu 24.04``)."""
    wanted = re.sub(r"[^a-z0-9]+", "-", value.strip().lower()).strip("-")
    for item in (catalog or {}).get("os_templates") or ():
        if not isinstance(item, dict):
            continue
        names = {item.get("id"), re.sub(r"[^a-z0-9]+", "-", str(item.get("name") or "").lower()).strip("-")}
        if wanted in names:
            return item
    return None


def import_body(reference: str, gpu: bool) -> dict:
    return {"reference": reference, **({"compute_type": "gpu"} if gpu else {})}


def import_image(profile: str, reference: str, key: str, deadline: float, *, gpu: bool = False) -> dict:
    """The image ``reference`` imported for this account (an earlier import of the same reference
    is reused), once it is ready: ``{"image_id", "import_id", "reference"}``. An import is for one
    kind of machine: ``gpu``, for a container on GPUs."""
    current = vms_api.request(profile, "GET", "/images")
    for item in (current or {}).get("items") or ():
        if isinstance(item, dict) and (item.get("compute_type") == "gpu") is not gpu:
            continue
        if isinstance(item, dict) and item.get("reference") in (reference, _docker_reference(reference)) and item.get("image_id"):
            if item.get("state") not in IMPORT_FAILED:
                return {"image_id": item["image_id"], "import_id": item.get("import_id"), "reference": item["reference"]}
    record = vms_api.request(
        profile, "POST", "/images", body=import_body(reference, gpu),
        idempotency=vms_api.derived_uuid(key, "import"),
    )
    import_id = (record or {}).get("import_id")
    delay = POLL_SECONDS
    while True:
        if not isinstance(record, dict):
            raise ValueError("The website's image import answer is invalid.")
        state = record.get("state")
        if state in IMPORT_FAILED:
            raise cli_contract.CliError(
                "image_import_failed",
                f"The import of {_inert(reference)} ended {state}.",
                exit_code=cli_contract.EXIT_ERROR,
                details={"import": record},
            )
        if record.get("image_id") and state in ("ready", "accepted", "built and pushed"):
            return {"image_id": record["image_id"], "import_id": import_id, "reference": record.get("reference")}
        if _monotonic() + delay > deadline:
            raise cli_contract.CliError(
                "wait_timeout",
                f"The import of {_inert(reference)} is not ready yet ({state}).",
                exit_code=cli_contract.EXIT_TIMEOUT,
                details={"import": record, "idempotency_key": key},
            )
        _echo(f"Image {reference}: {state}")
        _sleep(delay)
        delay = min(MAX_POLL_SECONDS, delay + 2)
        record = vms_api.request(profile, "GET", f"/images/{import_id}")


def _docker_reference(value: str) -> str:
    """Docker shorthand as the site stores it (``ubuntu:24.04`` → ``docker.io/library/ubuntu:24.04``)."""
    if "/" not in value or ("." not in value.split("/", 1)[0] and value.split("/", 1)[0] != "localhost"):
        value = "docker.io/" + ("library/" if "/" not in value else "") + value
    if ":" not in value.split("/", 1)[1] and "@" not in value:
        value += ":latest"
    return value


def default_name(source: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", source.lower().split("@")[0].rsplit("/", 1)[-1]).strip("-")
    base = base if base and base[0].isalpha() else "vms-" + base
    return (base or "container")[:40].rstrip("-") or "container"


def choose_cloud(cloud, *, tee=None, region=None, offer_id=None, policy=None, volume=False, pricing=None):
    """The cheapest Traditional Cloud offer for the choice (with a volume: one offered with
    one), or None."""
    if not isinstance(cloud, dict) or not cloud.get("enabled"):
        return None
    source = cloud.get("volume_offers") if volume else cloud.get("offers")
    candidates = [
        offer for offer in source or ()
        if isinstance(offer, dict)
        and offer.get("tee_type") in vms_account.TEE_NAMES
        and (tee is None or offer["tee_type"] == tee)
        and (region is None or vms_account.zone_region(offer.get("zone")) == region)
        and (offer_id is None or offer.get("id") == offer_id)
        and (policy is None or offer.get("policy_sha256") == policy)
        and isinstance(offer.get("policy_sha256"), str)
    ]
    candidates.sort(
        key=lambda offer: (
            vms_account.cloud_hourly(pricing, offer) is None,
            vms_account.cloud_hourly(pricing, offer) or 0.0,
            offer.get("vcpus") or 0,
            offer.get("id") or "",
        )
    )
    return candidates[0] if candidates else None


def _endpoint(mode, port, routes, callers) -> Optional[dict]:
    if mode is None:
        if routes or callers or port is not None:
            raise cli_contract.InputError("--route, --caller and --endpoint-port go with --endpoint owner|isolated.")
        return None
    if mode not in ("owner", "isolated"):
        raise cli_contract.InputError("--endpoint takes owner or isolated.")
    if port is None or not routes:
        raise cli_contract.InputError("--endpoint needs --endpoint-port and at least one --route.")
    parsed = []
    for item in routes:
        path, _, stream = item.partition(":")
        if stream not in ("", "stream"):
            raise cli_contract.InputError("--route takes PATH or PATH:stream.")
        parsed.append({"path": path, "stream": stream == "stream"})
    return {"mode": mode, "port": port, "routes": parsed, "callers": list(callers or [])}


def _volume(value: Optional[str]) -> Optional[dict]:
    if value is None:
        return None
    volume_id, _, path = value.partition(":")
    if canonical(volume_id) is None:
        raise cli_contract.InputError("--volume takes VOLUME_ID[:PATH] (vms volume list).")
    return {"volume_id": canonical(volume_id), "path": path or "/data"}


def placement(catalog, cloud, pricing, *, where, tee, region, offer_id, policy, volume) -> dict:
    """Where the container runs: ``{"where": "bare-metal", "tee", "family"}`` or ``{"where":
    "cloud", "offer"}``. The default is the cheapest: a bare-metal pool when the site offers one
    (half the list price; the cheapest of its TEEs, since the site reviews a pool job on one
    named pool), else the cheapest Traditional Cloud machine."""
    cloud_only = volume or region is not None or policy is not None or (
        offer_id is not None and not offer_id.startswith("bare-metal-")
    )
    pool = catalog.get("pool") if isinstance(catalog, dict) and catalog.get("available") else None
    pool_tees = [item for item in (pool or {}).get("tee_types") or () if item in vms_account.TEE_NAMES]
    families = {
        item.get("family"): item for item in (pool or {}).get("tdx_families") or () if isinstance(item, dict)
    }
    if where in (None, "bare-metal") and not cloud_only:
        family = None
        if offer_id is not None:
            match = re.fullmatch(r"bare-metal-(tdx|sev-snp)(?:-([a-z0-9]+))?", offer_id)
            if match is None or match.group(1) not in pool_tees:
                raise cli_contract.CliError(
                    "offer_unavailable", f"No bare-metal offer {offer_id} now (vms offers).",
                    exit_code=cli_contract.EXIT_CAPACITY,
                )
            tee, family = match.group(1), match.group(2)
            if family is not None and family not in families:
                raise cli_contract.CliError(
                    "offer_unavailable", f"No bare-metal offer {offer_id} now (vms offers).",
                    exit_code=cli_contract.EXIT_CAPACITY,
                )
        if pool_tees and (tee is None or tee in pool_tees):
            # The site reviews a pool job on one named pool: without --tee, the cheapest.
            chosen = tee or min(
                pool_tees,
                key=lambda name: (
                    vms_account.bare_metal_hourly(pricing, name, 2, 2048, vms_account.BARE_METAL_SCRATCH_GB) is None,
                    vms_account.bare_metal_hourly(pricing, name, 2, 2048, vms_account.BARE_METAL_SCRATCH_GB) or 0.0,
                    name,
                ),
            )
            return {"where": "bare-metal", "tee": chosen, "family": family}
        if where == "bare-metal":
            raise cli_contract.CliError(
                "capacity_unavailable",
                "No bare-metal pool is offered now" + (f" for {vms_account.TEE_NAMES[tee]}" if tee else "")
                + ". Try --where cloud.",
                exit_code=cli_contract.EXIT_CAPACITY,
            )
    if where == "bare-metal":
        raise cli_contract.InputError("--volume, --region and --policy-sha256 are for Traditional Cloud machines.")
    offer = choose_cloud(
        cloud, tee=tee, region=region, offer_id=offer_id, policy=policy, volume=volume, pricing=pricing
    )
    if offer is None:
        closed = isinstance(cloud, dict) and not cloud.get("enabled") and cloud.get("reason")
        raise cli_contract.CliError(
            "capacity_unavailable",
            f"Traditional Cloud: {_inert(closed)}" if closed
            else "No Traditional Cloud offer matches this choice now (vms offers --where cloud lists them).",
            exit_code=cli_contract.EXIT_CAPACITY,
        )
    return {"where": "cloud", "offer": offer, "tee": offer["tee_type"]}


def configuration(source: dict, place: dict, *, name, vcpus, memory_gib, disk, command, ports, egress,
                  root, volume, endpoint) -> dict:
    """The review's configuration (the site's Deploy page sends the same)."""
    body = {
        "kind": "container",
        "container_mode": "standalone",
        "name": name,
        "scratch_gb": disk,
        "allow_external_egress": egress,
    }
    if source.get("os_template_id"):
        body["os_template_id"] = source["os_template_id"]
    else:
        body["image_id"] = source["image_id"]
        if command:
            body["container_command"] = shlex.split(command)
    if ports:
        body["container_ports"] = list(ports)
    if root:
        body["container_root"] = True
    if endpoint is not None:
        body["endpoint"] = endpoint
    if place.get("gpu") is not None:
        # The size is its GPUs': the request needs vcpus and memory_mib, and the site ignores them.
        body.update(
            destination="gpu_" + place["gpu"]["gpu"]["identifier"], gpu_count=place["gpu"]["gpu"]["count"],
            provider="automatic", tee_type=place["tee"], vcpus=1, memory_mib=1024,
        )
    elif place["where"] == "cloud":
        offer = place["offer"]
        body.update(
            provider="gcp",
            tee_type="automatic",
            offer_id=offer["id"],
            accepted_policy_sha256=offer["policy_sha256"],
            vcpus=offer["vcpus"],
            memory_mib=offer["memory_mib"],
        )
        if volume is not None:
            body["volume"] = volume
    else:
        body.update(provider="automatic", tee_type=place["tee"], vcpus=vcpus, memory_mib=int(memory_gib * 1024))
        if place.get("family"):
            body["tdx_family"] = place["family"]
    return body


def access(says: dict, endpoint: Optional[dict], root: Optional[bool], egress: Optional[bool]) -> dict:
    """Root inside a new container and its internet access: what its owner names, else ``says``, the place's own
    (``vms_account.defaults``). An isolated endpoint starts with neither."""
    if (endpoint or {}).get("mode") == "isolated":
        says = {"root": False, "egress": False}
    return {"root": says["root"] if root is None else root, "egress": says["egress"] if egress is None else egress}


def access_line(has: dict, root: Optional[bool], egress: Optional[bool], endpoint: Optional[dict] = None) -> str:
    """:func:`access` in a sentence each, and how to change what the owner didn't name."""
    if (endpoint or {}).get("mode") == "isolated" and not has["root"] and not has["egress"]:
        return "An isolated endpoint has no root in the container and no internet access."
    parts = []
    for name, title, named in (("root", "Root in the container", root), ("egress", "Internet access", egress)):
        turn = f"{name}: {str(not has[name]).lower()}" if vms_gpus.over_mcp() else f"--{'no-' if has[name] else ''}{name}"
        parts.append(f"{title}: {'on' if has[name] else 'off'}" + (f" ({turn} turns it {'off' if has[name] else 'on'})." if named is None else "."))
    return " ".join([*parts, "Neither can be changed later."])


def deployment_ids(owner: str, review_id: str, where: str) -> tuple:
    """``(deployment id, job id)`` of a launch keyed by its review id: a bare-metal job is its own
    deployment; a Traditional Cloud deployment is ``uuid5(review, "gcp-deploy:" + owner)``."""
    job_id = str(uuid.uuid5(uuid.UUID(owner), review_id))
    if where == "cloud":
        return str(uuid.uuid5(uuid.UUID(review_id), "gcp-deploy:" + owner)), job_id
    return job_id, job_id


# --- create ---------------------------------------------------------------------------------------


def quote_end(profile: str, container_id: str, length: str) -> Optional[dict]:
    """What a container on GPUs costs more when it ends ``length`` from now; None when it doesn't end
    later than it would, or has none."""
    resource = read(profile, container_id)
    rental = resource.get("rental")
    if not rental or rental["end_reason"] is not None:
        return None
    return vms_gpus.quote_later(rental, ttl_seconds(length), resource["id"])


def verifiable(resource: dict) -> None:
    """Refuse a container this computer has nothing to verify against: neither its trust file nor
    GPUs (a container on GPUs is verified against Chutes' published reference)."""
    if not resource.get("trust_file") and resource.get("gpu") is None:
        raise trust_file_elsewhere(resource)


def trust_file_elsewhere(resource: dict) -> cli_contract.CliError:
    """A container that was made on another computer, and what its owner can do here."""
    from chutes.entrypoint import owner_trust

    job, here = resource.get("job_id"), owner_trust.trust_dir()
    # Made here, so that it has the mode a trust file needs.
    with contextlib.suppress(OSError, ValueError):
        owner_trust.ensure_trust_dir()
    return cli_contract.CliError(
        "trust_file_required",
        f"No trust file for job {job} on this computer: it was saved where the container was made. "
        f"Copy ~/.chutes/trust/{job}.json from that computer into {here}. If you connected from there before, the container "
        "takes only that computer's SSH key: copy ~/.chutes/profiles/vms.ssh-ed25519 too (mode 0600), and name the copy with "
        "--identity. With Easy connect the SSH key you gave the container is enough, without a trust file: vms container "
        f"ssh {resource.get('id')} --via gateway --identity KEY.",
        exit_code=cli_contract.EXIT_USAGE,
    )


def _verify_running(profile: str, resource: dict, trust_path: Optional[str], deadline: float) -> dict:
    """The verification of a running container; a machine that is still starting (its evidence
    not served yet) is asked again until the deadline. A failed verification is never retried."""
    from chutes.entrypoint.vms_verify import verify_job

    delay = POLL_SECONDS
    while True:
        try:
            return verify_job(
                job=resource["job_id"], profile=profile, trust_file=trust_path,
                **({"server_id": resource.get("server_id")} if trust_path is None else {}),
            )
        except cli_contract.CliExit as exc:
            error = exc.error
            # A starting machine's evidence refusal is a 409 with Retry-After, whatever code the
            # API names it (an older vms API answers "conflict" for EVIDENCE_PLACEMENT_STARTING).
            starting = error.http_status == 409 and error.retry_after is not None
            transient = error.exit_code != cli_contract.EXIT_VERIFICATION and (
                error.retryable or starting
                or error.code in ("EVIDENCE_PLACEMENT_STARTING", "connection_refused")
            )
            if not transient or _monotonic() + delay > deadline:
                raise
            _echo(f"The machine is not ready to verify yet ({error.code}); asking again in {delay} s.")
            _sleep(delay)
            delay = min(MAX_POLL_SECONDS, delay + 2)


def easy_connect_key(profile: str, value: str) -> dict:
    """``--easy-connect KEY``: the saved SSH key it names, by id or name (``{"id", "name"}``)."""
    answer = vms_api.request(profile, "GET", "/ssh-keys")
    items = [item for item in (answer or {}).get("items") or () if isinstance(item, dict)]
    wanted = canonical(value)
    matches = [
        item for item in items
        if (wanted is not None and canonical(item.get("id")) == wanted) or item.get("name") == value
    ]
    if len(matches) != 1 or canonical(matches[0].get("id")) is None:
        raise cli_contract.CliError(
            "ssh_key_not_found",
            f"No saved SSH key is named {_inert(value)}" + (" (several are)." if matches else "."),
            exit_code=cli_contract.EXIT_NOT_FOUND,
            hint="vms ssh-key list names your saved keys; vms ssh-key add NAME --file KEY.pub saves one.",
        )
    return {"id": canonical(matches[0]["id"]), "name": matches[0].get("name")}


def _owner_volume_phrase(profile: str, volume: dict, phrase_source, *, may_wait: bool) -> Optional[str]:
    """The recovery phrase ``vms run`` sends an owner-held volume's container: from
    ``--volume-phrase-file`` or ``--volume-phrase-fd`` when given (never asked), else the one this
    computer keeps; checked against the volume's key before anything is launched. None when there
    is none and the launch may go on without it (``may_wait``: --no-wait, or Easy connect, over
    which the owner sets or sends it)."""
    from chutes.entrypoint import owner_phrase, volume_keys

    name = _inert(volume.get("name") or volume["id"])
    phrase_file, phrase_fd = phrase_source
    if volume.get("key_check") is None:
        if may_wait and phrase_file is None and phrase_fd is None:
            return None
        raise cli_contract.CliError(
            "volume_key_unset",
            f"Volume {name} has no key yet: set it before its first use.",
            exit_code=cli_contract.EXIT_CONFLICT,
            hint=f"vms volume key init {name} --phrase-out FILE (or launch with --easy-connect and set it over SSH).",
        )
    if phrase_file is not None or phrase_fd is not None:
        phrase = cli_contract.secret(
            "Recovery phrase", file=phrase_file, fd=phrase_fd,
            flag="--volume-phrase-file", fd_flag="--volume-phrase-fd",
        )
        try:
            _key, check = volume_keys.phrase_check(volume["id"], phrase)
        except owner_phrase.PhraseInvalid as exc:
            raise cli_contract.CliError(
                "volume_phrase_invalid", f"That is not a valid recovery phrase ({exc.detail}).",
                exit_code=cli_contract.EXIT_USAGE,
            ) from None
        if check != volume["key_check"]:
            raise cli_contract.CliError(
                "volume_phrase_mismatch", f"This phrase is not the key of volume {name}; nothing was launched.",
                exit_code=cli_contract.EXIT_USAGE,
            )
        return phrase
    kept = volume_keys.load(profile, volume["id"])
    if kept is None:
        if may_wait:
            return None
        raise cli_contract.CliError(
            "volume_key_not_held",
            f"This computer keeps no recovery phrase for volume {name}, so vms run cannot unlock it; "
            "nothing was launched.",
            exit_code=cli_contract.EXIT_USAGE,
            hint=f"Pass --volume-phrase-file FILE or --volume-phrase-fd N, keep it here with vms volume key add "
            f"{name}, or launch with --no-wait and unlock it where its phrase is kept (vms container unlock JOB).",
        )
    if volume_keys.phrase_check(volume["id"], kept)[1] != volume["key_check"]:
        raise cli_contract.CliError(
            "volume_phrase_mismatch",
            f"The phrase this computer keeps for volume {name} is not its key; nothing was launched.",
            exit_code=cli_contract.EXIT_CONFLICT,
        )
    return kept


class _VolumeUnlocker:
    """``wait_for``'s ``on_waiting`` of a launch on an owner-held volume: when the container waits
    for the volume's key, verify its machine and send the key (``volume_unlock``, as ``vms container
    unlock``), once it is accepted; without a phrase the wait ends there."""

    RETRY_SECONDS = 15

    def __init__(self, profile: str, job_id: str, trust_path: str, phrase: Optional[str]):
        self.profile, self.job_id, self.trust_path, self.phrase = profile, job_id, trust_path, phrase
        self.outcome, self.next_try = None, 0.0

    def __call__(self, resource: dict):
        from chutes.entrypoint import volume_broker as broker
        from chutes.entrypoint import volume_unlock

        if resource["waiting"]["for"] != "volume_key":
            return None
        if self.phrase is None:
            return True
        if self.outcome is not None or _monotonic() < self.next_try:
            return None
        items, _unread = broker.awaiting(self.profile)
        item = next(
            (entry for entry in items if entry["workload_id"] == self.job_id and not broker.approval_wait(entry)),
            None,
        )
        if item is None:
            # The site lists the wait a moment after the job reports it.
            return None
        try:
            # Everything the verification prints is for people: standard error.
            with contextlib.redirect_stdout(sys.stderr):
                outcome = volume_unlock.unlock(
                    self.profile, item, trust_file=self.trust_path, phrase=self.phrase
                )
        except volume_unlock.UnlockRefusal as exc:
            if not exc.transient:
                raise
            _echo(f"Volume {item['volume_name']}: {exc}; trying again in {self.RETRY_SECONDS} s.")
            self.next_try = _monotonic() + self.RETRY_SECONDS
            return None
        _echo(f"Volume {item['volume_name']}: {volume_unlock.OUTCOMES[outcome]}")
        if outcome != "not_awaiting":
            self.outcome = outcome
        return None


def _launch(profile: str, order, record: dict, deadline: float, *, easy: bool):
    """The launch of the review. With Easy connect it waits, until the deadline, for Chutes to save
    the review's own trust file (409 ``trust_file_not_saved`` until then; a refusal frees the
    launch's idempotency key, so the same launch is sent again)."""
    delay, told = POLL_SECONDS, False
    while True:
        order.sending(**record)
        try:
            return send_order(lambda: _send(profile, record), lambda: _look(profile, record), order)
        except vms_api.ApiError as exc:
            if not easy or exc.code != "trust_file_not_saved" or _monotonic() + delay > deadline:
                raise
            if not told:
                _echo("Waiting for Chutes to save the review's trust file for Easy connect.")
                told = True
            _sleep(delay)
            delay = min(MAX_POLL_SECONDS, delay + 2)


def _send(profile: str, record: dict):
    review_id = record["review_id"]
    return vms_api.request(
        profile, "POST", f"/containers/reviews/{review_id}/launch", body=record["options"], idempotency=review_id
    )


def _look(profile: str, record: dict) -> dict:
    return read(profile, record["id"], record["result"]["runtime"])


def create_container(
    profile: str, source_text: str, *, key: Optional[str] = None, wait=True, timeout=None, volume=None,
    volume_phrase=(None, None), easy_connect=None, gpu=None, place=None, offer_id=None, ttl=None, **given
) -> dict:
    """Run a container: order it (:func:`_order_container`), or go on with the one that the same command
    ordered before and didn't finish (``vms_orders``); wait until it runs, and verify it."""
    began, seconds = _monotonic(), ttl_seconds(ttl)
    wanted = vms_gpus.asked(gpu, offer_id, "--offer")
    place = vms_gpus.asked_place(place, wanted)
    given = {**given, "volume": volume, "easy_connect": easy_connect, "ttl": seconds, "wanted": wanted, "offer_id": offer_id}
    # What the site is told, as it is meant and not as it was typed.
    told = {
        **given, "image": source_text.strip(), "where": vms_account.where_choice(given.get("where")),
        "tee": vms_account.tee_choice(given.get("tee")), "labels": parse_labels(given.get("labels")),
        "ports": list(given.get("ports") or ()), "vcpus": given.get("vcpus") or 2,
        "memory_gib": float(given.get("memory_gib") or 2), "offer_id": None if wanted else offer_id,
        # Not named is False here, as clients before 0.7.1-vms.15 kept it: after an update the same command still
        # finds an order of GPUs that they left unfinished.
        **{name: "no" if given.get(name) is False else bool(given.get(name)) for name in ("root", "egress")},
        # Only where one is named, for the same reason: clients before 0.7.1-vms.21 knew of no places.
        **({"place": place} if place else {}),
    }

    def goes_on(order) -> bool:
        return go_on(
            order, look=lambda: _look(profile, order.record), send=lambda: _send(profile, order.record),
            over=lambda now: now["phase"] in STOPPED_PHASES or now["phase"] == "stopping",
            ask=lambda earlier: vms_gpus.ask_to_go_on("container_create", vms_gpus.order_name(wanted, place), seconds, earlier),
        )

    may_wait = not wait or easy_connect is not None
    with ordering(profile, "container", told, key, goes_on, gpus=wanted is not None) as order:
        fresh = not order.found
        if fresh:
            deadline, opening, fresh = _order_container(
                profile, source_text, order, repeat=order.named, began=began, timeout=timeout,
                volume_phrase=volume_phrase, may_wait=may_wait, gpu_place=place, **given,
            )
        else:
            deadline = began + (timeout or order.record["wait_seconds"])
            # A client before 0.7.1-vms.15 kept neither: what wasn't named was off.
            result = order.record["result"]
            has = {"root": result.setdefault("container_root", given.get("root") is True), "egress": result.setdefault("egress", given.get("egress") is True)}
            _echo(access_line(has, *has.values(), given.get("endpoint")))
            opening = _opening(profile, _volume(volume), volume_phrase, may_wait)
        return _finish_container(profile, order, wait=wait, deadline=deadline, opening=opening, fresh=fresh)


def _opening(profile: str, volume_choice: Optional[dict], volume_phrase, may_wait: bool) -> tuple:
    """``(volume, phrase)`` of an owner-held volume, which opens with the key ``vms run`` sends once its
    machine is verified; ``(None, None)`` for any other launch."""
    if volume_choice is not None:
        from chutes.entrypoint import volume_broker as broker

        attached = broker.get(profile, volume_choice["volume_id"])
        if attached.get("custody") == "owner":
            return attached, _owner_volume_phrase(profile, attached, volume_phrase, may_wait=may_wait)
    if any(item is not None for item in volume_phrase):
        raise cli_contract.InputError("--volume-phrase-file and --volume-phrase-fd are for a --volume whose key you hold.")
    return None, None


def _order_container(
    profile: str,
    source_text: str,
    order,
    *,
    repeat,
    began,
    timeout,
    wanted,
    gpu_place=None,
    name=None,
    where=None,
    tee=None,
    region=None,
    offer_id=None,
    vcpus=None,
    memory_gib=None,
    disk=None,
    command=None,
    ports=(),
    egress=None,
    root=None,
    volume=None,
    endpoint=None,
    policy=None,
    ttl=None,
    labels=None,
    easy_connect=None,
    volume_phrase=(None, None),
    may_wait=False,
) -> tuple:
    """Review the configuration, save its trust file and launch it. Returns ``(deadline, opening,
    fresh)``: ``fresh`` unless the launch may have been one sent before."""
    from chutes.entrypoint import owner_trust

    wait_seconds, key = DEFAULT_TIMEOUT, order.key
    if wanted is not None:
        _only_with_gpus(where=where, tee=tee, region=region, vcpus=vcpus, memory=memory_gib, volume=volume, policy=policy)
        where = "bare-metal"
    vcpus, memory_gib = vcpus or 2, memory_gib or 2.0
    credential = vms_api.require(profile)
    options = launch_body(profile, "container", ttl, labels)
    owner, _username = vms_api.owner_of(credential)
    where, tee = vms_account.where_choice(where), vms_account.tee_choice(tee)
    if policy is not None and not re.fullmatch(r"[a-f0-9]{64}", policy):
        raise cli_contract.InputError("--policy-sha256 is 64 lowercase hex characters.")
    if name is not None and not NAME.fullmatch(name):
        raise cli_contract.InputError("--name is 1-47 lowercase letters, digits and hyphens, starting with a letter.")
    catalog = vms_api.request(profile, "GET", "/offers")
    size = None
    if wanted is not None:
        # The site refuses these at the review and the launch: said before an image is imported.
        size = vms_gpus.choose(vms_gpus.container_offers(catalog)[0], wanted, "container", place=gpu_place, repeat=repeat)
        vms_gpus.check_seconds(ttl, size)
        disk = vms_gpus.choose_disk(disk, size, "--disk", repeat=repeat)
        vms_gpus.require_verifier()
        has = access(size["defaults"], endpoint, root, egress)
        vms_gpus.ask(profile, "container_create", vms_gpus.order_name(wanted, gpu_place), ttl, lambda: vms_gpus.quote(
            f"{vms_gpus.gpus_at(size['gpu'], size['place'])} in a container", size["hourly_usd"], ttl, size["start_seconds"] or 0,
            notice=size["notice"], access=has, access_text=access_line(has, root, egress, endpoint), start=size["start_charge"],
            place=size["place"],
        ))
        wait_seconds = vms_gpus.wait_seconds(size)
    deadline = began + (timeout or wait_seconds)
    disk = disk or 10
    pricing = vms_api.request(profile, "GET", "/pricing")
    cloud = vms_api.request(profile, "GET", "/offers/traditional-cloud") if where != "bare-metal" else None
    volume_choice = _volume(volume)
    # The phrase is found (and checked) before anything is made.
    opening = _opening(profile, volume_choice, volume_phrase, may_wait)
    easy = easy_connect_key(profile, easy_connect) if easy_connect is not None else None
    place = {"where": "bare-metal", "tee": size["tee"], "gpu": size} if size is not None else placement(
        catalog, cloud, pricing, where=where, tee=tee, region=region, offer_id=offer_id,
        policy=policy, volume=volume_choice is not None,
    )
    if size is None:
        # The place's own: the cheapest one is chosen only now.
        has = access(vms_account.defaults(cloud if place["where"] == "cloud" else catalog.get("pool")), endpoint, root, egress)
    template = os_template(catalog, source_text)
    ready = gpu_source(catalog, size, source_text) if size is not None else None
    if ready is not None:
        if command and ready.get("os_template_id"):
            raise cli_contract.InputError("An operating system runs its own command: --command is for your own image.")
        source = ready
    elif template is not None:
        destination = "gcp" if place["where"] == "cloud" else "bare_metal"
        ready = ((template.get("destinations") or {}).get(destination) or {}).get("ready")
        if not template.get("available") or not ready:
            raise cli_contract.CliError(
                "os_template_not_ready",
                f"{template.get('name')} is not offered on {'Traditional Cloud' if destination == 'gcp' else 'bare metal'} now.",
                exit_code=cli_contract.EXIT_CAPACITY,
            )
        if command:
            raise cli_contract.InputError("An operating system runs its own command: --command is for your own image.")
        source = {"os_template_id": template["id"], "reference": template.get("pinned_reference")}
    elif canonical(source_text) is not None:
        source = {"image_id": canonical(source_text), "reference": None}
    else:
        imported = import_image(profile, source_text, key, deadline, **({"gpu": True} if size is not None else {}))
        source = {"image_id": imported["image_id"], "reference": imported["reference"]}
    body = configuration(
        source, place,
        name=name or default_name(template["id"] if template else source_text),
        vcpus=vcpus, memory_gib=memory_gib, disk=disk, command=command, ports=ports, egress=has["egress"],
        root=has["root"], volume=volume_choice, endpoint=endpoint,
    )
    sent = vms_gpus.place_order(size, gpu_place, repeat=repeat) if size is not None else {}
    body.update(sent)
    if easy is not None:
        # Easy connect, as the site's Deploy page asks for it: the saved key's id; the review sets
        # the key line from it, and Chutes' SSH gateway saves its own trust file of the review.
        body["easy_connect_ssh_key_id"] = easy["id"]
    review = vms_api.request(
        profile, "POST", "/containers/reviews", body=body, idempotency=vms_api.derived_uuid(key, "review")
    )
    if not isinstance(review, dict) or canonical(review.get("review_id")) is None:
        raise ValueError("The website's review answer names no review.")
    review_id = canonical(review["review_id"])
    deployment_id, job_id = deployment_ids(owner, review_id, place["where"])
    reviewed = review.get("configuration") if isinstance(review.get("configuration"), dict) else {}
    offer = ((review.get("placement") or {}).get("offer") or {}) if place["where"] == "cloud" else {}
    if size is not None and reviewed.get("gpu_count") != size["gpu"]["count"]:
        raise vms_gpus.count_mismatch(size["gpu"], reviewed.get("gpu_count"))
    if size is not None:
        size = vms_gpus.reviewed_at(size, review, sent)
        hourly = vms_gpus._number((review.get("pricing") or {}).get("amount")) or size["hourly_usd"]
        start = vms_gpus.reviewed_start(review, size)
        vms_gpus.check_price(size, hourly, start)
    elif place["where"] == "cloud":
        hourly = vms_account.cloud_hourly(pricing, place["offer"])
    else:
        # A pool chosen at launch: the dearer of the TEEs it may land on, never less.
        tees = [reviewed.get("tee_type")] if reviewed.get("tee_type") in vms_account.TEE_NAMES else (
            [place["tee"]] if place["tee"] in vms_account.TEE_NAMES else list(vms_account.TEE_NAMES)
        )
        prices = [
            vms_account.bare_metal_hourly(pricing, tee, body["vcpus"], body["memory_mib"], body["scratch_gb"])
            for tee in tees
        ]
        prices = [price for price in prices if price is not None]
        hourly = max(prices) if prices else None
    machine = vms_gpus.gpus_at(size["gpu"], size["place"]) if size is not None else (
        "Traditional Cloud " + str(offer.get("machine_type")) if offer else "bare metal"
    )
    price = f", {vms_gpus.hourly_text(hourly)}" if size is not None else (
        f", about ${hourly:.3f}/hr" if isinstance(hourly, float) else ""
    )
    _echo(f"Reviewed {review_id}: {reviewed.get('name') or body['name']} on {machine}{price}")
    _echo(access_line(has, root, egress, endpoint))
    if size is not None:
        if size["notice"]:
            _echo(vms_gpus.notice_line(size["notice"]))
        # The site's own words on a rental: when it is charged, when it ends and what is erased then.
        for warning in review.get("warnings") or ():
            if str(warning) not in (size["notice"] or ""):
                _echo(warning)
        length = (options or {}).get("ttl_seconds") or size["seconds"]["default"]
        _echo(vms_gpus.cost_line(hourly, length, start=start))
    # A volume with a Chutes-managed key opens only for the images (and SSH keys) its approval
    # names: --volume with this image is the owner's choice of both, so the save signs that
    # approval (the reviewed digest and this client's key) before the launch, as `trust save --yes`.
    mode = (review.get("trust") or {}).get("mode")
    if size is not None and mode == vms_gpus.PUBLISHED:
        saved = {"mode": mode}
    else:
        trust, existed = owner_trust.ensure_saved(profile, review_id, approve=volume_choice is not None)
        saved = owner_trust.saved_result(trust, existed)
    if place["where"] == "cloud":
        pinned = saved.get("policy_sha256")
        expected = place["offer"]["policy_sha256"]
        if pinned != expected or (policy is not None and pinned != policy) or (
            offer.get("policy_sha256") not in (None, expected)
        ):
            raise cli_contract.CliError(
                "policy_mismatch",
                f"The reviewed policy {pinned} is not the one chosen ({policy or expected}); nothing was launched.",
                exit_code=cli_contract.EXIT_CONFLICT,
                details={"review_id": review_id, "trust_file": saved.get("path"), "idempotency_key": key},
            )
    runtime = "gcp" if place["where"] == "cloud" else "job"
    result = {
        "kind": "container",
        "id": deployment_id,
        "name": reviewed.get("name") or body["name"],
        "runtime": runtime,
        "where": place["where"],
        "tee": reviewed.get("tee_type") or place.get("tee"),
        "job_id": job_id,
        "review_id": review_id,
        "operation_id": None,
        "idempotency_key": key,
        "image": source.get("reference") or source.get("image_id"),
        "os_template": source.get("os_template_id"),
        "price": {
            "account": review.get("pricing"),
            "hourly_usd": hourly,
            "currency": "USD",
        },
        "policy": {
            "accepted": True,
            "offer_id": offer.get("id") or (place.get("offer") or {}).get("id"),
            "policy_sha256": saved.get("policy_sha256"),
            "trust_mode": saved.get("mode"),
            "base_image": saved.get("base_image"),
        },
        "trust_file": saved.get("path"),
        "trust_file_sha256": saved.get("sha256"),
        "ttl_seconds": (options or {}).get("ttl_seconds"),
        "labels": (options or {}).get("labels") or {},
        "warnings": review.get("warnings") or [],
        "container_root": has["root"],
        "egress": has["egress"],
        "phase": "starting",
        "waiting": None,
        "verified": False,
        "verification": None,
    }
    if size is not None:
        result.update(gpu=size["gpu"], place=size["place"], rental=None, ttl_seconds=length, notice=size["notice"])
        result["price"].update(
            per_gpu_hourly_usd=size["per_gpu_hourly_usd"], full_day_usd=size["full_day_usd"],
            start_charge=start, at_most_usd=vms_gpus.at_most(hourly, length, start),
        )
    if easy is not None:
        result["easy_connect"] = {"ssh_key_id": easy["id"], "ssh_key_name": easy["name"],
                                  "host": f"{job_id}.ssh.chutes.ai"}
    if opening[0] is not None:
        # Who sent the volume's key: vms run, once it has (else the owner, as the note says).
        result["volume_key"] = {"volume_id": opening[0]["id"], "sent_by": None}
    launch = _launch(profile, order, {
        "kind": "container", "id": deployment_id, "review_id": review_id, "options": options, "result": result,
        "wait_seconds": wait_seconds,
    }, deadline, easy=easy is not None)
    if isinstance(launch, dict) and launch.get("state") == "failed":
        order.forget()
        raise cli_contract.CliError(
            "launch_failed",
            _inert(launch.get("message") or "The launch failed."),
            exit_code=cli_contract.EXIT_ERROR,
            details={"operation": launch, "idempotency_key": key},
        )
    if isinstance(launch, dict):
        result["operation_id"] = launch.get("operation_id")
        if size is not None and isinstance(launch.get("deployment"), dict):
            result["rental"] = vms_gpus.container_rental(launch["deployment"])
    return deadline, opening, isinstance(launch, dict) and not repeat


def _finish_container(profile: str, order, *, wait: bool, deadline: float, opening: tuple, fresh: bool) -> dict:
    """Wait until the ordered container runs, and verify it: the command's result. ``fresh``: the launch
    has just answered; else the container may be further on than its launch says."""
    result, key = order.record["result"], order.key
    deployment_id, job_id, runtime = result["id"], result["job_id"], result["runtime"]
    gpu, easy = result.get("gpu"), result.get("easy_connect")
    owner_volume, phrase = opening
    costs = vms_gpus.goes_on(
        "container", deployment_id, result["price"]["hourly_usd"], result["price"].get("start_charge")) if gpu is not None else None
    if not wait:
        if not fresh:
            with contextlib.suppress(*ERRORS):
                now = read(profile, deployment_id, runtime)
                result.update(phase=now["phase"], state=now["state"], ttl=now.get("ttl"))
                if gpu is not None:
                    result["rental"] = now.get("rental")
        _echo(f"Launched {deployment_id}; vms wait {deployment_id} waits until it runs.")
        if owner_volume is not None:
            _echo(f"It waits for volume {owner_volume.get('name')}'s key: vms container unlock {job_id} sends it.")
        return result
    remaining = max(1, int(deadline - _monotonic()))
    unlocker = _VolumeUnlocker(profile, job_id, result["trust_file"], phrase) if owner_volume is not None else None
    with after_order(order, costs=costs):
        resource = wait_for(profile, deployment_id, "running", remaining, runtime=runtime, key=key, orders_again=not order.named,
                            on_waiting=unlocker)
    result.update(phase=resource["phase"], state=resource["state"], server_id=resource.get("server_id"),
                  ttl=resource.get("ttl"), waiting=resource.get("waiting"),
                  **({"rental": resource.get("rental")} if gpu is not None else {}))
    if unlocker is not None and unlocker.outcome is not None:
        result["volume_key"].update(sent_by="vms run", outcome=unlocker.outcome)
    if resource.get("easy_connect") and easy is not None:
        easy.update(resource["easy_connect"])
    if resource["phase"] != "running":
        # It waits for its volume's key, which this computer does not hold: the owner sends it
        # (vms container unlock where the phrase is kept, or over Easy connect).
        _echo(
            f"Container {deployment_id} waits for its volume key: send it with vms container unlock {job_id} "
            "where its phrase is kept" + (", or set it over Easy connect (ssh)." if easy is not None else ".")
        )
        return result
    if resource.get("job_id") and resource["job_id"] != job_id:
        raise cli_contract.CliError(
            "verification_failed",
            f"The website names job {resource['job_id']} for this container, not {job_id} (its trust file's).",
            exit_code=cli_contract.EXIT_VERIFICATION,
            details={"resource": resource},
        )
    with after_order(order, costs=costs):
        verification = _verify_running(profile, {**resource, "job_id": job_id}, result["trust_file"], deadline)
        if gpu is not None:
            vms_gpus.check_count(gpu, verification, resource)
    result.update(verified=True, verification=verification)
    return result


def _only_with_gpus(*, where, tee, region, vcpus, memory, volume, policy) -> None:
    """The choices a size of GPUs doesn't have: refused, never dropped."""
    given = [
        flag for flag, value in (
            ("--where cloud", vms_account.where_choice(where) == "cloud"), ("--tee snp", vms_account.tee_choice(tee) == "sev-snp"),
            ("--region", region), ("--vcpus", vcpus), ("--memory", memory), ("--volume", volume), ("--policy-sha256", policy),
        ) if value
    ]
    if given:
        raise cli_contract.InputError(
            f"With --gpu the size names the whole machine (bare metal, Intel TDX, its vCPUs and memory): leave out {', '.join(given)}."
        )


@container_app.command("create")
def create(
    image: str = typer.Argument(
        ..., metavar="IMAGE|OS",
        help="An operating system (ubuntu-24.04, ubuntu-26.04, debian-13, alpine-3.24, fedora-44), a "
        "public image (ghcr.io/acme/app@sha256:...), or an image id from vms image list. With --gpu also "
        "pytorch: Ubuntu with PyTorch and CUDA.",
    ),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
    name: Optional[str] = typer.Option(None, "--name", help="Its name (the site adds a short suffix)."),
    where: Optional[str] = typer.Option(None, "--where", help="bare-metal or cloud (default: the cheapest offered now)."),
    tee: Optional[str] = typer.Option(None, "--tee", help="tdx or snp (default: any)."),
    region: Optional[str] = typer.Option(None, "--region", help="A Traditional Cloud region, e.g. us-central1."),
    offer: Optional[str] = typer.Option(None, "--offer", help="An offer id from vms offers."),
    gpu: Optional[str] = typer.Option(None, "--gpu", help=vms_gpus.GPU_HELP),
    place: Optional[str] = typer.Option(None, "--place", metavar="ID", help=vms_gpus.PLACE_HELP),
    vcpus: Optional[int] = typer.Option(None, "--vcpus", min=1, max=64, help="Bare metal: vCPUs (default 2)."),
    memory: Optional[float] = typer.Option(None, "--memory", min=0.5, max=1024, help="Bare metal: memory in GiB (default 2)."),
    disk: Optional[int] = typer.Option(
        None, "--disk", min=1, max=1024, help="Scratch disk in GiB (default 10; with GPUs all of the size's, which its price includes)."
    ),
    command: Optional[str] = typer.Option(None, "--command", help="Your image's command (split like a shell)."),
    port: Optional[List[int]] = typer.Option(None, "--port", help="An application port to open (repeat)."),
    egress: Optional[bool] = typer.Option(
        None, "--egress/--no-egress", show_default=False,
        help="Outbound internet access: on unless --no-egress, off for an isolated endpoint. It can't be changed later.",
    ),
    root: Optional[bool] = typer.Option(
        None, "--root/--no-root", show_default=False,
        help="Root inside the container (default: as the site says for the place; printed before the order). It can't be changed later.",
    ),
    volume: Optional[str] = typer.Option(None, "--volume", help="Traditional Cloud: VOLUME_ID[:PATH] (default path /data)."),
    volume_phrase_file: Optional[str] = typer.Option(
        None, "--volume-phrase-file",
        help="A --volume whose key you hold: its recovery phrase, from this file (- for standard input), "
        "for this launch only (default: the phrase this computer keeps).",
    ),
    volume_phrase_fd: Optional[int] = typer.Option(
        None, "--volume-phrase-fd", help="A --volume whose key you hold: its recovery phrase, from this open file descriptor.",
    ),
    easy_connect: Optional[str] = typer.Option(
        None, "--easy-connect", metavar="SSH_KEY",
        help="Easy connect with this saved SSH key (its name or id, vms ssh-key list): plain ssh through "
        "Chutes' SSH gateway, which checks the machine (vms exec --via gateway).",
    ),
    endpoint: Optional[str] = typer.Option(None, "--endpoint", help="Serve it as an endpoint: owner or isolated."),
    endpoint_port: Optional[int] = typer.Option(None, "--endpoint-port", help="The endpoint's port in the container."),
    route: Optional[List[str]] = typer.Option(None, "--route", help="An endpoint route: PATH or PATH:stream (repeat)."),
    caller: Optional[List[str]] = typer.Option(None, "--caller", help="An isolated endpoint's caller (a Chutes user id; repeat)."),
    policy_sha256: Optional[str] = typer.Option(
        None, "--policy-sha256", help="Traditional Cloud: launch only on an offer with this exact base-image policy."
    ),
    ttl: Optional[str] = typer.Option(None, "--ttl", help=TTL_HELP),
    label: Optional[List[str]] = typer.Option(None, "--label", help=LABEL_HELP),
    wait: bool = typer.Option(True, "--wait/--no-wait", help="Wait until it runs and is verified (default)."),
    timeout: Optional[str] = typer.Option(None, "--timeout", help=CREATE_TIMEOUT_HELP),
    idempotency_key: Optional[str] = typer.Option(None, "--idempotency-key", help=IDEMPOTENCY_HELP),
):
    """Run a confidential container: review, save its trust file, launch, wait and verify, in one
    command (alias: vms run). It never asks; its result names the price and the base-image policy
    it accepted. Verification is always on: a container that does not verify exits 10 and is left
    for you to inspect or remove. On a volume whose key you hold it sends the key itself once the
    machine is verified (the phrase this computer keeps, or --volume-phrase-file). With --gpu it runs
    on GPUs by the hour, for --ttl (1h to 24h; 24h without it), and everything on it is erased then."""
    try:
        site = required_profile(profile)
        result = create_container(
            site, image, name=name, where=where, tee=tee, region=region, offer_id=offer,
            vcpus=vcpus, memory_gib=memory, disk=disk, command=command, ports=port or (),
            egress=egress, root=root, volume=volume,
            endpoint=_endpoint(endpoint, endpoint_port, route, caller),
            policy=policy_sha256, wait=wait, timeout=None if timeout is None else duration(timeout),
            key=idempotency_key, gpu=gpu, place=place,
            ttl=ttl, labels=label, easy_connect=easy_connect,
            volume_phrase=(volume_phrase_file, volume_phrase_fd),
        )
    except ERRORS as exc:
        cli_contract.fail(exc)
    if result["verified"]:
        typer.echo(f"Running and verified: {result['id']} ({result['name']})")
    elif result.get("waiting"):
        typer.echo(f"Launched: {result['id']} ({result['name']}), {result['waiting']['text']}")
    else:
        typer.echo(f"Launched: {result['id']} ({result['name']})")
    if result["trust_file"]:
        typer.echo(f"Trust file: {result['trust_file']}")
    for line in vms_gpus.container_lines(result):
        typer.echo(line)
    if result.get("easy_connect"):
        typer.echo(
            f"Easy connect: vms exec {result['id']} --via gateway -- COMMAND, or ssh "
            f"{_inert(result['easy_connect'].get('ssh_user') or ('root' if result.get('container_root') else 'chutes'))}@{result['easy_connect']['host']} "
            "(vms docs containers: the ssh config stanza)"
        )
    cli_contract.result(**result)


# --- manage -----------------------------------------------------------------------------------------


def _line(item: dict) -> str:
    waits = (item.get("waiting") or {}).get("text")
    rental = item.get("rental") or {}
    if item.get("gpu"):
        ends = f"  ends {vms_gpus.ends_text(rental)}" if item["phase"] == "running" and rental.get("ends_at") else ""
        return _inert(
            f"{item['id']}  {item.get('name') or '-'}  {item['where']}  {item['phase']}  {item.get('tee') or '-'}  "
            f"{vms_gpus.gpus_of(item)}{ends}" + (f"  {waits}" if waits else "")
        )
    return (
        f"{item['id']}  {item.get('name') or '-'}  {item['where']}  {item['phase']}  "
        f"{item.get('tee') or '-'}  {item.get('vcpus') or '-'} vCPU"
        + (f"  {waits}" if waits else "")
    )


@container_app.command("list")
def list_containers(
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
    all_: bool = typer.Option(False, "--all", "-a", help="Also stopped and failed ones."),
    label: Optional[List[str]] = typer.Option(None, "--label", help="Only those with this label: k=v or k (repeat)."),
):
    """Your containers, newest first (alias: vms ps); running and starting ones unless --all."""
    try:
        items, notes = listed(required_profile(profile), label, ended=all_)
    except ERRORS as exc:
        cli_contract.fail(exc)
    if not all_:
        items = [item for item in items if item["phase"] not in STOPPED_PHASES]
    for note in notes:
        _echo(note)
    for item in items:
        typer.echo(_line(item))
    if not items:
        typer.echo("No containers." if all_ else "No running containers (--all lists every one).")
    cli_contract.items("container_list", items, notes=notes)


@container_app.command("get")
def get_container(
    container_id: str = typer.Argument(..., metavar="ID"),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
):
    """One container's state, its job and its trust file on this computer (alias: vms get)."""
    try:
        resource = read(required_profile(profile), container_id)
    except ERRORS as exc:
        cli_contract.fail(exc)
    typer.echo(_line(resource))
    if resource.get("message"):
        typer.echo(_inert(resource["message"]))
    for line in vms_gpus.container_lines(resource):
        typer.echo(line)
    cli_contract.result(**resource)


@container_app.command("ttl")
def ttl_container(
    container_id: str = typer.Argument(..., metavar="ID"),
    length: str = typer.Argument(..., metavar="DURATION", help=TTL_ARGUMENT_HELP),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
):
    """End a container this long from now, instead of when it would (with GPUs at most 24 hours after
    it started running)."""
    try:
        site = required_profile(profile)
        resource = read(site, container_id)
        root = "/traditional-cloud/containers" if resource["runtime"] == "gcp" else "/containers"
        try:
            timer = change_ttl(site, f"{root}/{resource['id']}/ttl", length)
        except vms_api.ApiError as exc:
            if exc.code == "gpu_rental_too_long" and resource["phase"] == "running" and (
                (resource.get("rental") or {}).get("ends_at_estimated")
            ):
                exc.hint = "The site counts a container's time within a minute of its start: run the command again then."
            raise
    except ERRORS as exc:
        cli_contract.fail(exc)
    typer.echo(_inert(f"{resource['id']} ends at {timer['expires_at']}."))
    cli_contract.result("ttl", resource["id"], resource="container", ttl=timer)


@container_app.command("wait")
def wait_container(
    container_id: str = typer.Argument(..., metavar="ID"),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
    for_: str = typer.Option("running", "--for", help="running, verified, stopped or deleted."),
    timeout: str = typer.Option("10m", "--timeout", help=TIMEOUT_HELP),
):
    """Wait until the container is running (or verified, stopped, deleted). Exit 8 when the
    deadline passes (the container still exists)."""
    try:
        if for_ not in ("running", "verified", "stopped", "deleted"):
            raise cli_contract.InputError("--for takes running, verified, stopped or deleted.")
        site, seconds = required_profile(profile), duration(timeout)
        deadline = _monotonic() + seconds
        resource = wait_for(site, container_id, "running" if for_ == "verified" else for_, seconds)
        if for_ == "verified":
            verifiable(resource)
            resource["verification"] = _verify_running(site, resource, resource.get("trust_file"), deadline)
            vms_gpus.check_count(resource.get("gpu"), resource["verification"], resource)
            resource["verified"] = True
    except ERRORS as exc:
        cli_contract.fail(exc)
    if for_ in ("running", "verified"):
        vms_orders.settled(site, resource["id"])
    typer.echo(_line(resource))
    cli_contract.result(**resource)


def stop_container(profile: str, identifier: str, key: Optional[str]) -> dict:
    """Stop the container (nothing to do when it has ended); its state after the request."""
    resource = read(profile, identifier)
    if resource["phase"] in STOPPED_PHASES or resource["phase"] == "stopping":
        return resource
    step = vms_api.derived_uuid(vms_api.idempotency_key(key), f"stop:{resource['id']}")
    if resource["runtime"] == "gcp":
        vms_api.request(
            profile, "POST", f"/traditional-cloud/containers/{resource['id']}/stop",
            body={"now": False}, idempotency=step,
        )
    else:
        vms_api.request(
            profile, "POST", f"/containers/{resource['id']}/stop", params={"runtime": "job"},
            idempotency=step,
        )
    return read(profile, resource["id"], resource["runtime"])


@container_app.command("stop")
def stop(
    container_id: str = typer.Argument(..., metavar="ID"),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
    wait: bool = typer.Option(False, "--wait/--no-wait", help="Wait until it has stopped."),
    timeout: str = typer.Option("10m", "--timeout", help=TIMEOUT_HELP),
    idempotency_key: Optional[str] = typer.Option(None, "--idempotency-key", help=IDEMPOTENCY_HELP),
):
    """Stop a container (alias: vms stop). Its machine and scratch disk are deleted; volumes stay."""
    try:
        site = required_profile(profile)
        resource = stop_container(site, container_id, idempotency_key)
        if wait:
            resource = wait_for(site, resource["id"], "stopped", duration(timeout), runtime=resource["runtime"])
    except ERRORS as exc:
        cli_contract.fail(exc)
    typer.echo(_line(resource))
    for line in vms_gpus.container_lines(resource):
        typer.echo(line)
    cli_contract.result(**resource)


@container_app.command("start")
def start(
    container_id: str = typer.Argument(..., metavar="ID"),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
    idempotency_key: Optional[str] = typer.Option(None, "--idempotency-key", help=IDEMPOTENCY_HELP),
):
    """Start a stopped container again, where the site offers it (alias: vms start). A container
    whose machine was deleted at Stop does not start again: run it again with vms run."""
    try:
        site = required_profile(profile)
        resource = read(site, container_id)
        if "relaunch" not in resource["actions"]:
            raise cli_contract.CliError(
                "not_restartable",
                f"Container {resource['id']} does not start again ({resource['phase']}): its machine is "
                "deleted at Stop. Run it again with vms run.",
                exit_code=cli_contract.EXIT_CONFLICT,
                details={"resource": resource},
            )
        step = vms_api.derived_uuid(vms_api.idempotency_key(idempotency_key), f"start:{resource['id']}")
        vms_api.request(
            site, "POST", f"/containers/{resource['id']}/relaunch", params={"runtime": "job"}, idempotency=step
        )
        resource = read(site, resource["id"], resource["runtime"])
    except ERRORS as exc:
        cli_contract.fail(exc)
    typer.echo(_line(resource))
    cli_contract.result(**resource)


def remove_container(profile: str, identifier: str, timeout: int, key: Optional[str]) -> dict:
    """Stop the container, wait until it has stopped, then delete its definition (asked again
    while the machine still holds it)."""
    deadline = _monotonic() + timeout
    resource = stop_container(profile, identifier, key)
    if resource["phase"] not in STOPPED_PHASES:
        resource = wait_for(profile, resource["id"], "stopped", max(1, int(deadline - _monotonic())),
                            runtime=resource["runtime"])
    chute_id = resource.get("chute_id")
    answer = None
    if chute_id and resource["phase"] != "deleted":
        delay = POLL_SECONDS
        while True:
            try:
                answer = vms_api.request(profile, "DELETE", f"/container-definitions/{chute_id}")
                break
            except vms_api.ApiError as exc:
                if exc.http_status == 404:
                    break
                if exc.code not in DEFINITION_BUSY or _monotonic() + delay > deadline:
                    raise
                _echo(f"Container {resource['id']}: its machine still holds it ({exc.code}); asking again in {delay} s.")
                _sleep(delay)
                delay = min(MAX_POLL_SECONDS, delay + 2)
    return {**resource, "phase": "deleted" if chute_id else resource["phase"], "removed": True,
            "definition_delete": answer}


@container_app.command("rm")
def rm(
    container_ids: Optional[List[str]] = typer.Argument(None, metavar="[ID]..."),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
    label: Optional[List[str]] = typer.Option(None, "--label", help="Every container with this label: k=v or k (repeat)."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Do not ask (needed without a terminal)."),
    timeout: str = typer.Option("10m", "--timeout", help=TIMEOUT_HELP),
    idempotency_key: Optional[str] = typer.Option(None, "--idempotency-key", help=IDEMPOTENCY_HELP),
):
    """Remove containers (alias: vms rm): stop each, then delete its definition. Volumes stay.
    --label removes every container whose labels match, including ended ones (a TTL's end stops a
    container and deletes its machine; its definition stays until it is removed)."""
    try:
        site = required_profile(profile)
        seconds = duration(timeout)
        container_ids = list(container_ids or [])
        if not container_ids and not label:
            raise cli_contract.InputError("Name the containers to remove, or --label k=v.")
        if label:
            # Ended ones too (a TTL's end): their definitions stay until they are removed.
            matched, _notes = listed(site, label, ended=True)
            container_ids += [item["id"] for item in matched if item["phase"] != "deleted"]
            if not container_ids:
                cli_contract.items("container_removed", [])
                typer.echo("No container matches.")
                return
        if not cli_contract.confirm(
            f"Stop and remove {', '.join(container_ids)}?", yes=yes, what="Removing a container"
        ):
            raise cli_contract.CliError("declined", "Nothing was removed.")
        removed = []
        for identifier in container_ids:
            removed.append(remove_container(site, identifier, seconds, idempotency_key))
            typer.echo(f"Removed {removed[-1]['id']}")
    except ERRORS as exc:
        cli_contract.fail(exc)
    if len(removed) == 1:
        cli_contract.result(**removed[0])
    else:
        cli_contract.items("container_removed", removed)


@container_app.command("verify")
def verify(
    container_id: str = typer.Argument(..., metavar="ID"),
    profile: Optional[str] = typer.Option(None, help=PROFILE_HELP),
    details: bool = typer.Option(False, "--details", help="Show every check and measurement."),
    timeout: float = typer.Option(30.0, "--timeout", help="Per-request timeout (seconds)."),
):
    """Verify a running container again now, against the trust file saved when it was made, or on GPUs
    without one against Chutes' published reference (alias: vms verify). Exit 10 if it does not
    verify."""
    from chutes.entrypoint.vms_verify import verify_job

    try:
        site = required_profile(profile)
        resource = read(site, container_id)
        if resource["phase"] != "running":
            raise cli_contract.CliError(
                "not_running", f"Container {resource['id']} is {resource['phase']}, not running.",
                exit_code=cli_contract.EXIT_CONFLICT, details={"resource": resource},
            )
        verifiable(resource)
        verification = verify_job(
            job=resource["job_id"], profile=site, trust_file=resource["trust_file"], details=details,
            timeout=timeout,
            **({"server_id": resource.get("server_id")} if resource["trust_file"] is None else {}),
        )
        vms_gpus.check_count(resource.get("gpu"), verification, resource)
    except ERRORS as exc:
        cli_contract.fail(exc)
    vms_orders.settled(site, resource["id"])
    typer.echo(f"Verified: {resource['id']} (job {resource['job_id']})")
    cli_contract.result("verification", resource["id"], container=resource, **verification)
