"""The command line's contract for scripts and agents: ``--json``, exit codes, the error object
and input without prompts.

``--json`` (on every command, or ``CHUTES_VMS_OUTPUT=json``): standard output carries exactly one
JSON document, written when the command ends; everything the command prints for people goes to
standard error. A command that succeeds prints its result object, ``{"schema": SCHEMA, "ok":
true, "command": ..., "kind": ..., "id": ..., ...}``; a list puts its entries in ``items``. A
command that fails prints nothing on standard output and, as the last line of standard error, one
error object, ``{"schema": SCHEMA, "ok": false, "command": ..., "error": {"code", "message",
"retryable", "http_status", "exit_code", "retry_after", "hint", "request_id", "details"}}``.

The exit codes (``EXIT_*``) are the same with and without ``--json``.

A prompt never blocks a command given its input: a confirmation takes ``--yes`` (or
``CHUTES_VMS_YES=1``), a passphrase or phrase a file or file descriptor. Without a terminal on
standard input and without that input, the command stops with exit 2 and says which flag to add.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import sys
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, NoReturn, Optional

import typer
from typer.core import TyperOption

try:  # typer vendors its own click; its commands raise its exceptions
    from typer import _click as _click
except ImportError:  # pragma: no cover - a typer that uses click itself
    import click as _click

_ClickException = _click.exceptions.ClickException

SCHEMA = "chutes.cli.v1"
JSON_ENV = "CHUTES_VMS_OUTPUT"
YES_ENV = "CHUTES_VMS_YES"

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_AUTH = 3
EXIT_FORBIDDEN = 4
EXIT_NOT_FOUND = 5
EXIT_CONFLICT = 6
EXIT_FUNDS = 7
EXIT_TIMEOUT = 8
EXIT_CAPACITY = 9
EXIT_VERIFICATION = 10
EXIT_RATE_LIMITED = 11
EXIT_PLATFORM = 12

# What each exit code means, as `chutes doctor`, the docs and the tests name it.
EXIT_CODES = {
    EXIT_OK: "success",
    EXIT_ERROR: "other error: read error.code",
    EXIT_USAGE: "usage: a bad flag or value, or input a prompt would ask for (--yes, a file) missing without a terminal",
    EXIT_AUTH: "no usable credential: the vms API key is missing, invalid, expired or revoked, or the "
    "CLI session ended: run vms auth login or set CHUTES_VMS_API_KEY",
    EXIT_FORBIDDEN: "not permitted for this account",
    EXIT_NOT_FOUND: "not found",
    EXIT_CONFLICT: "conflict: the resource is in another state, or changed",
    EXIT_FUNDS: "funds: the balance is below what the action needs",
    EXIT_TIMEOUT: "a wait timed out (the resource still exists)",
    EXIT_CAPACITY: "no capacity or offer for this choice",
    EXIT_VERIFICATION: "verification failed: stop, do not retry blindly",
    EXIT_RATE_LIMITED: "rate limited, after the client's own bounded retries",
    EXIT_PLATFORM: "platform or network error: retryable",
}

_HTTP_EXITS = {
    400: EXIT_USAGE,
    401: EXIT_AUTH,
    402: EXIT_FUNDS,
    403: EXIT_FORBIDDEN,
    404: EXIT_NOT_FOUND,
    405: EXIT_USAGE,
    409: EXIT_CONFLICT,
    410: EXIT_NOT_FOUND,
    412: EXIT_CONFLICT,
    413: EXIT_USAGE,
    422: EXIT_USAGE,
    423: EXIT_CONFLICT,
    425: EXIT_CONFLICT,
    428: EXIT_CONFLICT,
    429: EXIT_RATE_LIMITED,
}
# Codes (the website's ``X-Compute-Problem`` or this client's own) with their own exit code.
_CODE_EXITS = {
    "not_signed_in": EXIT_AUTH,
    "site_unreachable": EXIT_PLATFORM,
    "broker_unavailable": EXIT_PLATFORM,
    "stage0_unreachable": EXIT_PLATFORM,
    "verifier_no_answer": EXIT_PLATFORM,
    "volume_platform_unanswered": EXIT_PLATFORM,
    "chutes_balance_required": EXIT_FUNDS,
    "cvm_capacity": EXIT_CAPACITY,
    "container_volume_provider_capacity_exceeded": EXIT_CAPACITY,
    "capacity_unavailable": EXIT_CAPACITY,
    "verification_failed": EXIT_VERIFICATION,
    "endpoint_unverified": EXIT_VERIFICATION,
    "state_missing": EXIT_NOT_FOUND,
    "volume_unknown": EXIT_NOT_FOUND,
    "wait_timeout": EXIT_TIMEOUT,
    "vm_connection_open": EXIT_CONFLICT,
    # An own VM that is there and doesn't answer over the open connection, or lets nobody in for a while: later.
    "vm_connection_busy": EXIT_TIMEOUT,
    "ssh_locked_out": EXIT_RATE_LIMITED,
    "input_required": EXIT_USAGE,
    "confirmation_required": EXIT_USAGE,
    "usage_error": EXIT_USAGE,
    "endpoint_stream_mismatch": EXIT_USAGE,
    "state_other_profile": EXIT_USAGE,
    "vm_id_invalid": EXIT_USAGE,
    "endpoint_key_invalid": EXIT_AUTH,
    # The vms API (/api/v1): its key and boundary codes.
    "key_invalid": EXIT_AUTH,
    "key_expired": EXIT_AUTH,
    "key_revoked": EXIT_AUTH,
    "key_required": EXIT_AUTH,
    "unauthenticated": EXIT_AUTH,
    "key_scope_missing": EXIT_FORBIDDEN,
    "key_chutes_models_not_allowed": EXIT_FORBIDDEN,
    "session_required": EXIT_FORBIDDEN,
    "native_only": EXIT_FORBIDDEN,
    "forbidden": EXIT_FORBIDDEN,
    "key_budget_exceeded": EXIT_FORBIDDEN,
    "key_account_not_admitted": EXIT_FORBIDDEN,
    # A hotkey's signature (btauth/1): refused, or this client can't use the hotkey.
    "gamma_malformed": EXIT_AUTH,
    "gamma_receiver": EXIT_AUTH,
    "gamma_stale": EXIT_AUTH,
    "gamma_signature_invalid": EXIT_AUTH,
    "gamma_replayed": EXIT_AUTH,
    "gamma_protected": EXIT_AUTH,
    "gamma_credential_mixed": EXIT_AUTH,
    "gamma_not_enabled": EXIT_AUTH,
    "gamma_hotkey_unsupported": EXIT_AUTH,
    "gamma_wallet_not_found": EXIT_AUTH,
    "gamma_config_invalid": EXIT_AUTH,
    "gamma_rate_limited": EXIT_RATE_LIMITED,
    "gamma_unavailable": EXIT_PLATFORM,
    "gamma_discovery_invalid": EXIT_PLATFORM,
    "insufficient_balance": EXIT_FUNDS,
    "option_unsupported": EXIT_USAGE,
    "idempotency_key_reused": EXIT_CONFLICT,
    "idempotency_in_progress": EXIT_CONFLICT,
    "idempotency_unresolved": EXIT_CONFLICT,
    "idempotency_key_required": EXIT_USAGE,
    "idempotency_key_invalid": EXIT_USAGE,
    "payment_required": EXIT_FUNDS,
    "machine_no_capacity": EXIT_CAPACITY,
    "pool_none_offered": EXIT_CAPACITY,
    "pool_tee_not_offered": EXIT_CAPACITY,
    "offer_unavailable": EXIT_CAPACITY,
    # GPUs by the hour: none free, or not offered to this account now.
    "gpu_machine_taken": EXIT_CAPACITY,
    "gpu_machine_freeing": EXIT_CAPACITY,
    "gpu_size_unavailable": EXIT_CAPACITY,
    "gpu_place_unknown": EXIT_CAPACITY,
    "gpu_closed": EXIT_CAPACITY,
    "gpu_vm_closed": EXIT_CAPACITY,
    "gpu_references_unavailable": EXIT_CAPACITY,
    "gpu_start_charge_missing": EXIT_CAPACITY,
    "gpu_availability_unknown": EXIT_PLATFORM,
    "gpu_vm_disk_out_of_range": EXIT_USAGE,
    # The answer to an order got lost: the same command goes on with that order.
    "order_unconfirmed": EXIT_PLATFORM,
    # GPUs that an earlier run of the same command ordered are still there.
    "order_unfinished": EXIT_CONFLICT,
    "deployment_failed": EXIT_ERROR,
    "platform_error": EXIT_PLATFORM,
    "upstream_unavailable": EXIT_PLATFORM,
    "upstream_timeout": EXIT_PLATFORM,
    "unavailable": EXIT_PLATFORM,
}
# The start charge of rented GPUs, refused (``gpu_start_charge_...``). A new try is a new charge: the program never makes one by
# itself, and tells no script to, whatever the answer's status.
START_CHARGE = "gpu_start_charge_"
# A start of rented GPUs that is there already: a sending of it before this one can still be on its way (after a lost answer it is
# that one), or it has ended since, and the site says what became of it.
START_ON_ITS_WAY, START_STOPPED = "gpu_start_on_its_way", "gpu_start_stopped"
# Refusals that say to try again later.
_RETRYABLE_CODES = frozenset(
    {
        "EVIDENCE_PLACEMENT_STARTING",
        "broker_unavailable",
        "owner_vm_volume_operation_pending",
        "volume_platform_unanswered",
        "vm_connection_busy",
        "stage0_unreachable",
        "idempotency_in_progress",
    }
)
_HINTS = {
    EXIT_AUTH: "Run vms auth login, or set CHUTES_VMS_API_KEY to a live vms API key.",
    EXIT_FUNDS: "Add credits to your Chutes balance, then run the command again.",
    EXIT_RATE_LIMITED: "Wait, then run the command again.",
    EXIT_PLATFORM: "Run the command again; it is safe to retry.",
    EXIT_VERIFICATION: "Do not retry blindly: check the machine and your trust file first.",
}
_CODE_HINTS = {
    "endpoint_key_invalid": "Use a live key of this endpoint (vms endpoint keys create).",
    "confirmation_required": "Add --yes, or run the command in a terminal.",
    "key_scope_missing": "Use a vms API key with the scope this command needs (vms auth login --scope).",
    "operator_cloud_owner_vm_not_stopped": "Stop the VM first: vms vm stop ID, then vms vm wait ID --for stopped.",
    "vm_not_stopped": "Stop the VM first: vms vm stop ID, then vms vm wait ID --for stopped.",
    "volume_egress_required": "A container with a volume needs outbound internet access: add --egress (vms mcp: egress true).",
    "idempotency_key_reused": "This idempotency key was used for a different request: use a new one.",
    "idempotency_unresolved": "Check the resource first; send a new idempotency key if it is still needed.",
    "wait_timeout": "The resource still exists: wait again (vms wait ID) or remove it (vms rm ID --yes).",
    "gpu_machine_taken": "vms offers --kind gpu lists the sizes: which are free, and the site's reason for the rest.",
    "gpu_machine_freeing": "Run the command again at the time in the message, or in a few minutes when it names none.",
    "gpu_availability_unknown": "Run the command again in a minute.",
    "gpu_rental_open": "End a container or VM with GPUs first: vms ps and vms vm list show yours.",
    "gpu_start_charge_missing": "Nothing was ordered. Try again later: vms offers --kind gpu lists the sizes.",
    "gpu_start_charge_changed": "Nothing was started. Run the command again: it names what a start costs now first.",
    "gpu_start_charge_unconfirmed": "If you name an idempotency key, take a new one for the next try.",
    "gpu_price_changed": "Nothing was started. Run the command again: it names the new price first.",
    "gpu_place_unknown": "vms offers --kind gpu lists the places of each size, with their prices.",
    "gpu_place_required": "Nothing was ordered. Run the command again: it names the place and its price first.",
    "vm_gpu_place_changed": "Nothing was started. Run the command again: it names the price first.",
    "key_budget_exceeded": "This key's budget does not cover this launch: raise it on the Account page, or use "
    "another key.",
    "insufficient_balance": "Fund the hotkey's Chutes account with gamma (see "
    "https://api.chutes.ai/gamma/services.json), then run the command again.",
    "gamma_stale": "Check this computer's clock, then run the command again.",
    "gamma_protected": "This hotkey has a hashed account on chain: sign with its hashed scheme "
    "(this client signs sr25519 only).",
    "gamma_receiver": "Run vms auth gamma again to read the site's receiver.",
    "gamma_credential_mixed": "Send a signed request without Authorization or cookies.",
    "gamma_not_enabled": "This site does not take hotkey signatures: use vms auth login.",
    "gamma_hotkey_unsupported": "Name an unencrypted sr25519 hotkey "
    "(vms auth gamma --wallet NAME --hotkey NAME).",
    "gamma_wallet_not_found": "Check the wallet and hotkey names (btcli wallet list) and --wallet-path.",
    "gamma_config_invalid": "Run vms auth gamma again.",
}
_CODE = re.compile(r"[A-Za-z0-9_.-]{1,64}")


@dataclass(eq=False)
class CliError(Exception):
    """One failure as the agent contract reports it. ``message`` is plain text."""

    code: str
    message: str
    exit_code: int = EXIT_ERROR
    http_status: Optional[int] = None
    retryable: bool = False
    retry_after: Optional[int] = None
    hint: Optional[str] = None
    # The website's request id (``X-Request-Id`` on /api/v1), and what the failure names beyond its
    # text: the last state of a resource a wait gave up on, the idempotency key to retry with, or
    # the API's validation details.
    request_id: Optional[str] = None
    details: Optional[dict] = None

    def __post_init__(self):
        super().__init__(self.message)

    def __str__(self):
        return self.message

    def document(self) -> dict:
        return {
            "code": self.code,
            "message": self.message,
            "retryable": self.retryable,
            "http_status": self.http_status,
            "exit_code": self.exit_code,
            "retry_after": self.retry_after,
            "hint": self.hint,
            "request_id": self.request_id,
            "details": self.details,
        }


class InputError(ValueError):
    """A value given on the command line that this client refuses (a usage error, exit 2)."""


class CliExit(typer.Exit):
    """A ``typer.Exit`` that carries its :class:`CliError` (already printed for people)."""

    def __init__(self, error: CliError):
        super().__init__(error.exit_code)
        self.error = error


def _inert(value) -> str:
    """Text a website, an API or a guest chose, with every non-printable character escaped."""
    return "".join(
        char if char.isprintable() else char.encode("unicode_escape").decode("ascii")
        for char in str(value)
    )


# --- one invocation ---------------------------------------------------------------------------


@dataclass
class _Session:
    json: bool = False
    command: str = ""
    result: Optional[dict] = None
    error: Optional[CliError] = None
    stdout: Any = None
    saved_fd: Optional[int] = None
    last_text: Optional[str] = None


_session: ContextVar[Optional[_Session]] = ContextVar("chutes_cli_session", default=None)


def _env_json() -> bool:
    return os.environ.get(JSON_ENV, "").strip().lower() == "json"


def json_mode() -> bool:
    """Whether this invocation answers in JSON (``--json`` or ``CHUTES_VMS_OUTPUT=json``)."""
    session = _session.get()
    if session is not None:
        return session.json
    return _env_json()


def _wants_json(args) -> bool:
    for arg in args:
        if arg == "--":
            break
        if arg == "--json":
            return True
    return _env_json()


def _command_path(args, group) -> str:
    """The subcommand words of ``args`` (up to the first option or ``--``), e.g. ``vm stop``."""
    words = []
    for arg in args:
        if arg == "--json":
            continue
        if arg == "--" or arg.startswith("-") or group is None:
            break
        commands = getattr(group, "commands", None)
        if not commands or arg not in commands:
            break
        words.append(arg)
        group = commands[arg]
    return " ".join(words)


def _begin(session: _Session) -> None:
    session.stdout = sys.stdout
    if not session.json:
        return
    # Everything printed for people goes to standard error; the document goes to the saved
    # standard output at the end. On a real process the descriptor moves too, so a subprocess
    # (ssh, wg-quick) never writes into the document.
    real = sys.stdout is sys.__stdout__ and sys.__stdout__ is not None
    if real:
        try:
            sys.stdout.flush()
            session.saved_fd = os.dup(1)
            os.dup2(2, 1)
        except (OSError, ValueError, AttributeError):
            session.saved_fd = None
    sys.stdout = sys.stderr


def _terminal_hint(session: _Session, code: int) -> Optional[str]:
    """What to do about the failure that ended the command, for its last line at a terminal: the hint as the error
    finally has it, since what was ordered meanwhile changes it. None when the message says it already."""
    error = session.error
    if error is None or not error.hint or code == EXIT_OK or error.exit_code != code:
        return None
    if error.hint in (_HINTS[EXIT_FUNDS], _HINTS[EXIT_RATE_LIMITED], _HINTS[EXIT_PLATFORM]):
        # To run the command again is general advice, which isn't right after every command.
        return None
    return None if re.split(r"[,.;:]", error.hint)[0].lower() in error.message.lower() else error.hint


def _finish(session: _Session, code: int) -> None:
    if not session.json:
        hint = _terminal_hint(session, code)
        if hint:
            typer.echo(hint, err=True)
        return
    try:
        sys.stderr.flush()
    except (OSError, ValueError):
        pass
    sys.stdout = session.stdout
    if session.saved_fd is not None:
        os.dup2(session.saved_fd, 1)
        os.close(session.saved_fd)
        session.saved_fd = None
    succeeded, document = _document(session, code)
    _write(sys.stdout if succeeded else sys.stderr, document)


def _document(session: _Session, code: int) -> tuple:
    """``(on standard output, document)``: the command's result document, or its error object
    (written on standard error)."""
    if session.result is not None and (code == EXIT_OK or session.error is None):
        document = {"schema": SCHEMA, "ok": code == EXIT_OK, "command": session.command}
        # The envelope's own fields are never overwritten by a result's.
        document.update(
            (key, value) for key, value in session.result.items() if key not in document
        )
        if code != EXIT_OK:
            document["exit_code"] = code
        return True, document
    if code == EXIT_OK:
        return True, {"schema": SCHEMA, "ok": True, "command": session.command,
                      "kind": session.command.replace(" ", "_") or "chutes", "id": None}
    error = session.error or CliError(
        "command_failed",
        _inert(session.last_text) if session.last_text else f"the command exited with status {code}",
        exit_code=code,
    )
    error.exit_code = code
    return False, {"schema": SCHEMA, "ok": False, "command": session.command,
                   "error": error.document()}


def _write(stream, document) -> None:
    try:
        stream.write(json.dumps(document, ensure_ascii=False, default=_jsonable, separators=(",", ":")))
        stream.write("\n")
        stream.flush()
    except BrokenPipeError:
        # The reader closed its end (`vms ps --json | head -c 100`). What is still buffered goes nowhere, or
        # Python would complain about it at its exit.
        with contextlib.suppress(OSError, ValueError):
            os.dup2(os.open(os.devnull, os.O_WRONLY), stream.fileno())


def _jsonable(value):
    if isinstance(value, (bytes, bytearray)):
        return value.decode("utf-8", "replace")
    if isinstance(value, (set, frozenset, tuple)):
        return list(value)
    return str(value)


def run(invoke, args, standalone_mode: bool, group=None):
    """Run the root command ``group`` (``invoke(args)``, click's ``main`` with
    ``standalone_mode=False``) under the contract: the exit code, and with ``--json`` the one
    document."""
    args = list(sys.argv[1:] if args is None else args)
    session = _Session(json=_wants_json(args))
    try:
        session.command = _command_path(args, group)
    except Exception:  # noqa: BLE001 - only a label
        session.command = ""
    token = _session.set(session)
    _begin(session)
    code = EXIT_OK
    try:
        result = invoke(args)
        code = result if type(result) is int else EXIT_OK
    except _ClickException as exc:
        code = exc.exit_code
        if session.json:
            session.error = CliError(
                "usage_error" if code == EXIT_USAGE else "error",
                _inert(exc.format_message()),
                exit_code=code,
            )
        else:
            _show_click_error(exc)
    except typer.Abort:
        code = EXIT_ERROR
        if session.json:
            session.error = CliError("aborted", "aborted", exit_code=code)
        else:
            _show_abort()
    except CliError as exc:
        code = exc.exit_code
        session.error = exc
        if not session.json:
            typer.echo(_inert(exc.message), err=True)
    except Exception as exc:  # noqa: BLE001 - with --json every failure is one error object
        if not session.json:
            raise
        code = EXIT_ERROR
        session.error = CliError("internal_error", _inert(str(exc) or type(exc).__name__))
    finally:
        try:
            _finish(session, code)
        finally:
            _session.reset(token)
    if standalone_mode:
        sys.exit(code)
    return code


def capture(command: str, function, /, *args, **kwargs) -> tuple:
    """Run ``function(*args, **kwargs)`` in this process as the command ``command`` with
    ``--json``: ``(exit code, document)``, the document being what ``--json`` prints (the result,
    or the error object). Standard output and its descriptor are left as they are: what the command
    prints for people goes wherever ``sys.stdout`` goes. ``vms mcp`` answers each tool call so."""
    session = _Session(json=True, command=command, stdout=sys.stdout)
    token = _session.set(session)
    code = EXIT_OK
    try:
        returned = function(*args, **kwargs)
        code = returned if type(returned) is int else EXIT_OK
    except CliExit as exc:
        code = exc.exit_code
        session.error = session.error or exc.error
    except typer.Exit as exc:
        code = exc.exit_code
    except _ClickException as exc:
        code = exc.exit_code
        session.error = CliError(
            "usage_error" if code == EXIT_USAGE else "error", _inert(exc.format_message()),
            exit_code=code,
        )
    except typer.Abort:
        code = EXIT_ERROR
        session.error = CliError("aborted", "aborted", exit_code=code)
    except CliError as exc:
        code = exc.exit_code
        session.error = exc
    except Exception as exc:  # noqa: BLE001 - every failure is one error object
        session.error = classify(exc) if _expected(exc) else CliError(
            "internal_error", _inert(str(exc) or type(exc).__name__)
        )
        code = session.error.exit_code
    finally:
        _session.reset(token)
    return code, _document(session, code)[1]


def _expected(exc: BaseException) -> bool:
    """Whether ``exc`` is a failure the commands report by kind (a refusal, a local file, the
    network) rather than a fault of this client."""
    if isinstance(exc, (ValueError, OSError)):
        return True
    try:
        import requests

        return isinstance(exc, requests.RequestException)
    except ImportError:  # pragma: no cover - requests is a dependency
        return False


def protocol_stdout() -> None:
    """For a command whose standard output carries a protocol (``vms mcp``): with ``--json`` (or
    ``CHUTES_VMS_OUTPUT=json``) standard output is the process's own again, and no document is
    written when the command ends."""
    session = _session.get()
    if session is None or not session.json:
        return
    sys.stdout = session.stdout
    if session.saved_fd is not None:
        os.dup2(session.saved_fd, 1)
        os.close(session.saved_fd)
        session.saved_fd = None
    session.json = False


def _show_abort() -> None:
    try:
        from typer import rich_utils

        rich_utils.rich_abort_error()
    except Exception:  # noqa: BLE001 - plain text without rich
        typer.echo("Aborted!", err=True)


def _show_click_error(exc) -> None:
    try:
        from typer import rich_utils

        rich_utils.rich_format_error(exc)
    except Exception:  # noqa: BLE001 - plain text without rich
        exc.show()


# --- results ----------------------------------------------------------------------------------


def result(kind: str, id: Optional[str] = None, **fields) -> None:
    """The command's result object (``--json``): ``kind``, ``id`` and its own fields."""
    session = _session.get()
    if session is None:
        return
    session.result = {"kind": kind, "id": id, **fields}


def items(kind: str, entries, **fields) -> None:
    """A list result: ``{"kind": kind, "id": null, "items": [...]}``."""
    result(kind, None, items=list(entries), **fields)


def note_text(text) -> None:
    """Remember the last refusal text printed for people (the error object's message when the
    command then exits without one)."""
    session = _session.get()
    if session is not None and text:
        session.last_text = str(text)


def recording_console(**options):
    """A rich ``Console`` (for standard error) that remembers the plain text of what it prints
    last (:func:`note_text`), so a refusal printed with markup is also the error object's
    message."""
    from rich.console import Console
    from rich.errors import MarkupError
    from rich.text import Text

    class RecordingConsole(Console):
        def print(self, *objects, **kwargs):
            texts = []
            for item in objects:
                inner = getattr(item, "renderable", None)
                if isinstance(inner, (str, Text)):
                    item = inner
                if isinstance(item, Text):
                    texts.append(item.plain)
                elif isinstance(item, str):
                    try:
                        texts.append(Text.from_markup(item).plain)
                    except MarkupError:
                        texts.append(item)
            if texts:
                note_text(" ".join(texts))
            return super().print(*objects, **kwargs)

    return RecordingConsole(**options)


# --- errors -----------------------------------------------------------------------------------


def _status_exit(status: Optional[int]) -> Optional[int]:
    if status is None:
        return None
    if status in _HTTP_EXITS:
        return _HTTP_EXITS[status]
    if 500 <= status <= 599:
        return EXIT_PLATFORM
    return EXIT_ERROR if status >= 400 else None


def _code_exit(code: Optional[str]) -> Optional[int]:
    if not code:
        return None
    if code in _CODE_EXITS:
        return _CODE_EXITS[code]
    if code.startswith(START_CHARGE):
        return EXIT_CONFLICT
    if code.endswith("_rate_limited"):
        return EXIT_RATE_LIMITED
    if code.endswith("_not_found"):
        return EXIT_NOT_FOUND
    if code.endswith("_forbidden") or code.endswith("_not_permitted"):
        return EXIT_FORBIDDEN
    return None


def _int_or_none(value) -> Optional[int]:
    return value if type(value) is int else None


def _code_or_none(value) -> Optional[str]:
    return value if isinstance(value, str) and _CODE.fullmatch(value) else None


def classify(exc: BaseException) -> CliError:
    """The :class:`CliError` of an exception: its HTTP status and code where it carries them
    (a website or API refusal), else its kind."""
    if isinstance(exc, CliError):
        return exc
    if isinstance(exc, CliExit):
        return exc.error
    message = _inert(str(exc) or type(exc).__name__)
    if isinstance(exc, _ClickException):
        return CliError("usage_error", _inert(exc.format_message()), exit_code=EXIT_USAGE)
    from chutes.entrypoint import website_auth

    if isinstance(exc, website_auth.SessionMissing):
        return CliError("not_signed_in", message, exit_code=EXIT_AUTH, hint=_HINTS[EXIT_AUTH])
    try:
        import requests
    except ImportError:  # pragma: no cover - requests is a dependency
        requests = None
    try:
        import httpx
    except ImportError:  # pragma: no cover - httpx is a dependency
        httpx = None
    if (requests is not None and isinstance(exc, (requests.ConnectionError, requests.Timeout))) or (
        httpx is not None and isinstance(exc, httpx.TransportError)
    ):
        return CliError(
            "network_error", message, exit_code=EXIT_PLATFORM, retryable=True,
            hint=_HINTS[EXIT_PLATFORM],
        )
    status = _int_or_none(getattr(exc, "status", None))
    if status is None:
        status = _int_or_none(getattr(exc, "status_code", None))
    site_code = _code_or_none(getattr(exc, "problem", None)) or _code_or_none(
        getattr(exc, "store_code", None)
    )
    code = site_code or _code_or_none(getattr(exc, "code", None))
    retry_after = _int_or_none(getattr(exc, "retry_after", None))
    exit_code = _code_exit(code) or _status_exit(status)
    names = {cls.__name__ for cls in type(exc).__mro__}
    if exit_code is None and names & _VERIFICATION_TYPES:
        exit_code, code = EXIT_VERIFICATION, code or "verification_failed"
    if exit_code is None and names & _USAGE_TYPES:
        exit_code, code = EXIT_USAGE, code or "usage_error"
    if exit_code is None:
        exit_code = EXIT_ERROR
        if isinstance(exc, FileNotFoundError):
            exit_code, code = EXIT_USAGE, code or "file_not_found"
        elif isinstance(exc, PermissionError):
            code = code or "permission_denied"
        elif isinstance(exc, OSError):
            code = code or "local_error"
    if code is None:
        code = f"http_{status}" if status else "refused"
    retryable = (
        exit_code in (EXIT_RATE_LIMITED, EXIT_PLATFORM)
        or code in _RETRYABLE_CODES
        or getattr(exc, "transient", False) is True
    )
    return CliError(
        code,
        message,
        exit_code=exit_code,
        http_status=status,
        retryable=retryable,
        retry_after=retry_after,
        hint=_CODE_HINTS.get(code) or _HINTS.get(exit_code),
    )


# Exception types that mean the machine or the endpoint did not verify.
_VERIFICATION_TYPES = frozenset({"EndpointVerificationFailed", "PlacementMismatch"})
# Refusals of what the command was given (a trust file, a profile): exit 2 unless their status or
# code says otherwise.
_USAGE_TYPES = frozenset({"TrustFileRefusal", "EndpointTrustRefusal", "ProfileError", "InputError"})


def fail(exc, *, printed: bool = False, exit_code: Optional[int] = None,
         code: Optional[str] = None) -> NoReturn:
    """Stop the command for ``exc``: print its text for people (unless ``printed``), keep its
    error object, and exit with its code. ``exit_code`` and ``code`` override the
    classification."""
    error = classify(exc) if not isinstance(exc, str) else CliError("refused", _inert(exc))
    if exit_code is not None:
        error.exit_code = exit_code
        error.retryable = error.retryable or exit_code in (EXIT_RATE_LIMITED, EXIT_PLATFORM)
        error.hint = error.hint or _HINTS.get(exit_code)
    if code is not None:
        error.code = code
    if not printed:
        typer.echo(error.message, err=True)
    session = _session.get()
    if session is not None:
        session.error = error
    raise CliExit(error)


def stop(exit_code: int, code: str, message: Optional[str] = None) -> CliExit:
    """The exit of a refusal already printed for people: its error object takes ``message``, else
    the last refusal text printed (:func:`note_text`). Raise the result."""
    session = _session.get()
    text = message if message is not None else (session.last_text if session else None)
    error = CliError(
        code,
        _inert(text) if text else code,
        exit_code=exit_code,
        retryable=exit_code in (EXIT_RATE_LIMITED, EXIT_PLATFORM),
        hint=_HINTS.get(exit_code),
    )
    if session is not None:
        session.error = error
    return CliExit(error)


# --- input without prompts --------------------------------------------------------------------


def interactive() -> bool:
    """Whether a prompt can be asked: a terminal on standard input."""
    try:
        return sys.stdin is not None and sys.stdin.isatty()
    except (ValueError, AttributeError):
        return False


def assume_yes(yes: bool = False) -> bool:
    return yes is True or os.environ.get(YES_ENV, "").strip().lower() in ("1", "true", "yes")


def require_confirmation(what: str = "This action") -> None:
    """Stop with ``confirmation_required`` (exit 2) unless a confirmation can be asked."""
    if not interactive():
        fail(CliError(
            "confirmation_required",
            f"{what} needs a confirmation and no terminal is attached to ask: add --yes "
            f"(or set {YES_ENV}=1).",
            exit_code=EXIT_USAGE,
            hint=_CODE_HINTS["confirmation_required"],
        ))


def confirm(prompt: str, *, yes: bool = False, what: str = "This action") -> bool:
    """A yes/no confirmation: True with ``--yes`` (or ``CHUTES_VMS_YES=1``), else asked on a
    terminal; without one it stops with ``confirmation_required`` (exit 2)."""
    if assume_yes(yes):
        return True
    require_confirmation(what)
    return typer.confirm(prompt, default=False)


def require_terminal(what: str, flags: str) -> None:
    """Stop with ``input_required`` (exit 2) unless a prompt can be asked."""
    if not interactive():
        fail(CliError(
            "input_required",
            f"{what} is needed and no terminal is attached to ask: give {flags}.",
            exit_code=EXIT_USAGE,
        ))


MAX_SECRET_BYTES = 64 * 1024


def _read_secret_file(path: str) -> str:
    if path == "-":
        raw = sys.stdin.buffer.read(MAX_SECRET_BYTES + 1) if hasattr(sys.stdin, "buffer") else (
            sys.stdin.read(MAX_SECRET_BYTES + 1).encode()
        )
    else:
        with open(path, "rb") as stream:
            raw = stream.read(MAX_SECRET_BYTES + 1)
    return _secret_text(raw, path)


def _read_secret_fd(descriptor: int) -> str:
    chunks, size = [], 0
    with io.FileIO(descriptor, "rb", closefd=False) as stream:
        while size <= MAX_SECRET_BYTES:
            chunk = stream.read(MAX_SECRET_BYTES + 1 - size)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
    return _secret_text(b"".join(chunks), f"file descriptor {descriptor}")


def _secret_text(raw: bytes, where: str) -> str:
    if len(raw) > MAX_SECRET_BYTES:
        raise CliError("input_invalid", f"{where} holds more than 64 KiB", exit_code=EXIT_USAGE)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise CliError("input_invalid", f"{where} is not UTF-8 text", exit_code=EXIT_USAGE) from None
    # One trailing newline (as `echo` or an editor writes) is not part of the secret.
    if text.endswith("\r\n"):
        text = text[:-2]
    elif text.endswith("\n"):
        text = text[:-1]
    if not text:
        raise CliError("input_invalid", f"{where} is empty", exit_code=EXIT_USAGE)
    return text


def secret(prompt: str, *, file: Optional[str] = None, fd: Optional[int] = None,
           confirm_prompt: bool = False, flag: str = "--passphrase-file",
           fd_flag: str = "--passphrase-fd") -> str:
    """A passphrase or phrase: from ``file`` (``-`` is standard input) or the open file
    descriptor ``fd`` when given, else asked on a terminal (hidden); without one it stops with
    ``input_required`` (exit 2)."""
    if file is not None and fd is not None:
        fail(CliError("usage_error", f"Give {flag} or {fd_flag}, not both.", exit_code=EXIT_USAGE))
    try:
        if file is not None:
            return _read_secret_file(str(file))
        if fd is not None:
            return _read_secret_fd(fd)
    except CliError as exc:
        fail(exc)
    except OSError as exc:
        fail(CliError("input_invalid", _inert(exc), exit_code=EXIT_USAGE))
    require_terminal(prompt, f"{flag} FILE (- for standard input) or {fd_flag} N")
    return typer.prompt(prompt, hide_input=True, confirmation_prompt=confirm_prompt)


MAX_CAPTURE_BYTES = 8 * 1024 * 1024


def capture_run(store: dict):
    """A ``subprocess.run`` replacement for a remote command under ``--json``: its standard output
    and error are captured (each at most 8 MiB, decoded as UTF-8 with replacement) into
    ``store["stdout"]`` and ``store["stderr"]`` for the result object."""
    import subprocess

    def run(argv, check=False, **kwargs):
        kwargs.pop("capture_output", None)
        completed = subprocess.run(  # nosec B603 - the caller's fixed argv, no shell
            argv, check=check, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, **kwargs
        )
        for name in ("stdout", "stderr"):
            data = getattr(completed, name) or b""
            store[name] = data[:MAX_CAPTURE_BYTES].decode("utf-8", "replace")
            store[f"{name}_truncated"] = len(data) > MAX_CAPTURE_BYTES
        return completed

    return run


def write_new_file(path, text: str) -> None:
    """``text`` into a new file of mode 0600 (refused if it exists)."""
    descriptor = os.open(os.fspath(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w") as stream:
        stream.write(text if text.endswith("\n") else text + "\n")


# --- the root command -------------------------------------------------------------------------

JSON_HELP = (
    "Print one JSON document on standard output (the result, or nothing and an error object as "
    "the last line of standard error); text for people goes to standard error."
)


def _json_option() -> TyperOption:
    return TyperOption(
        param_decls=["--json"], is_flag=True, default=False, expose_value=False, is_eager=True,
        help=JSON_HELP,
    )


def add_json_option(command) -> None:
    """``--json`` on ``command`` and every command under it (the flag is read before parsing,
    :func:`run`, so its value is not passed to the function)."""
    if not any("--json" in getattr(param, "opts", ()) for param in command.params):
        command.params.append(_json_option())
    for sub in getattr(command, "commands", {}).values():
        add_json_option(sub)
