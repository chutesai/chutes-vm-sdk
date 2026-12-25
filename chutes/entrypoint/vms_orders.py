"""An order is made once, also when the site's answer to it gets lost; an order of GPUs also when its
command doesn't get to its result.

``vms run`` and ``vms vm create`` keep what they order on this computer (``~/.chutes/profiles/orders``,
mode 0600) from the moment they send it: its idempotency key, what came of its review, and its launch.
Without GPUs that lasts until the site has answered. After an answer that got lost, the same command goes
on with that order for ``RETRY_SECONDS``. With GPUs an order is kept until its command has succeeded, and
while an unfinished one is there, the same command orders nothing.

An order is the same when every choice that the site is told is the same. While a command works on an
order it holds a lock on its file, so the same command started twice at once makes two, as asked. What
has ended since is over. The site knows a key for a day, and a kept one is used for less."""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import time
import uuid
from pathlib import Path
from typing import Callable, Optional

import typer

from chutes import cli_contract, vms_api

# A new one whenever the record changes: no program reads what another version kept.
SCHEMA = "chutes.vms-order.v1"
KEEP_SECONDS = 23 * 3600
# How long after a lost answer the same command is that order again, and not one more: shorter than the
# time between two runs of an hourly script.
RETRY_SECONDS = 900
MAX_BYTES = 256 * 1024


class Order:
    """One order: its idempotency key and, once it is about to be sent, its ``record``: ``kind``, ``id``,
    ``review_id``, ``options`` (the launch's), ``result`` (what the command answers), ``wait_seconds``,
    ``sent_at``, ``known`` (the site has shown that it took the order) and ``repeat_until`` (after a lost
    answer). ``found``: an earlier command sent it. ``named``: with a key that the caller chose."""

    def __init__(self, folder: Optional[Path], name: str, key: str, *, named: bool = False, gpus: bool = False,
                 descriptor: Optional[int] = None, path: Optional[Path] = None, record: Optional[dict] = None):
        self.folder, self.name, self.key, self.named, self.gpus = folder, name, key, named, gpus
        self.descriptor, self.path, self.record = descriptor, path, record
        self.found = record is not None

    def sending(self, **record) -> None:
        """Keep the order, locked, before it goes out."""
        self.record = {"schema": SCHEMA, "key": self.key, "sent_at": time.time(), "known": False, "repeat_until": None, **record}
        if self.descriptor is not None or self.folder is None:
            return
        path = self.folder / f"{self.name}-{uuid.uuid4().hex}.json"
        try:
            # It gets its name once it is locked and whole: nobody takes an order that is on its way for a lost
            # or a damaged one.
            self.path = path.with_suffix(".new")
            self.descriptor = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            fcntl.flock(self.descriptor, fcntl.LOCK_EX)
            self._write()
            self.path = self.path.rename(path)
        except OSError as exc:
            self._remove()
            _cannot_keep(exc, self.gpus)

    def _write(self) -> None:
        if self.descriptor is not None:
            data = json.dumps(self.record).encode()
            os.pwrite(self.descriptor, data, 0)
            os.ftruncate(self.descriptor, len(data))
            os.fsync(self.descriptor)

    def answered(self) -> None:
        """The site has shown that it took the order. Without GPUs nothing more is kept of it."""
        self.record.update(known=True, repeat_until=None)
        if not self.gpus:
            self._remove()
            return
        # A full disk now: the order is kept as it went out, and its command goes on.
        with contextlib.suppress(OSError):
            self._write()

    def unanswered(self) -> bool:
        """No answer says what came of it: for a while the same command is this order again. False when this
        computer doesn't keep it."""
        self.record["repeat_until"] = time.time() + RETRY_SECONDS
        try:
            self._write()
        except OSError:
            return False
        return self.descriptor is not None

    def repeats(self) -> bool:
        """Whether the same command means this order, and not one more."""
        return self.named or time.time() < (self.record.get("repeat_until") or 0)

    def forget(self) -> None:
        """Nothing is left to go on with: the command gave its result, or nothing came of the order."""
        self._remove()
        self.record = None

    def _remove(self) -> None:
        if self.path is not None:
            with contextlib.suppress(OSError):
                self.path.unlink()
        self.close()

    def close(self) -> None:
        if self.descriptor is not None:
            os.close(self.descriptor)
        self.descriptor = self.path = None


def _cannot_keep(why: Exception, gpus: bool) -> None:
    """This computer keeps no orders, e.g. in a job whose home is read-only. Without GPUs the order goes out
    all the same."""
    reason = cli_contract._inert(str(why))
    if gpus:
        raise cli_contract.CliError(
            "order_not_kept", f"An order of GPUs is kept on this computer until it is done, and that isn't possible: {reason} "
            "Nothing was ordered.",
            hint="Name a directory of your own with CHUTES_PROFILE_DIR (mode 0700).",
        ) from why
    typer.echo(f"This computer can't keep the order ({reason}): if its answer gets lost, look before you order again.", err=True)


def unkept(key: str, kind: str, identifier: str) -> Order:
    """A request that needs no memory: sent twice, the second one is refused by the state it finds."""
    order = Order(None, "", key)
    order.sending(kind=kind, id=identifier)
    return order


def _folder(profile: str) -> Path:
    """Where orders are kept. Raises OSError or ValueError when this computer can't."""
    from chutes.entrypoint import website_auth

    folder = website_auth._profile_path(profile).parent / "orders"
    folder.mkdir(mode=0o700, exist_ok=True)
    for path in (*folder.glob("*.json"), *folder.glob("*.new")):
        with contextlib.suppress(OSError):
            if path.lstat().st_mtime < time.time() - KEEP_SECONDS:
                path.unlink()
    return folder


class _Unreadable(ValueError):
    """A file that is no order of this program."""


def _checked(raw: bytes) -> dict:
    """The record in a file, with every field that a command goes on with; else :class:`_Unreadable`."""
    try:
        record = json.loads(raw)
        result, container = record["result"], record["kind"] == "container"
        whole = (
            record["schema"] == SCHEMA and record["kind"] in ("container", "vm") and result["id"] == record["id"]
            and type(record["wait_seconds"]) is int and type(record["known"]) is bool and isinstance(record["options"], (dict, type(None)))
            and isinstance(record["repeat_until"], (int, float, type(None))) and "hourly_usd" in result["price"] and "trust_file" in result
            and (not container or result["runtime"] in ("job", "gcp") and str(uuid.UUID(result["job_id"])) == result["job_id"])
        )
        record.update(
            id=str(uuid.UUID(record["id"])), review_id=str(uuid.UUID(record["review_id"])), sent_at=float(record["sent_at"]),
            key=vms_api.idempotency_key(record["key"]),
        )
    except (ValueError, KeyError, TypeError, AttributeError, cli_contract.CliError):
        whole = False
    if not whole:
        raise _Unreadable
    return record


def _kept(path: Path, folder: Path, name: str, key: Optional[str]) -> Optional[Order]:
    """The unfinished order in this file, locked; None for one that a command works on now, or that has
    another key than ``key``. Raises :class:`_Unreadable`, and removes the file then."""
    try:
        descriptor = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # Finished by its command while this one waited for the lock: its file is gone.
        if os.path.samestat(os.fstat(descriptor), os.lstat(path)):
            record = _checked(os.pread(descriptor, MAX_BYTES, 0))
            if key is None or record["key"] == key:
                return Order(folder, name, record["key"], named=key is not None, gpus=record["result"].get("gpu") is not None,
                             descriptor=descriptor, path=path, record=record)
    except _Unreadable:
        with contextlib.suppress(OSError):
            path.unlink()
        os.close(descriptor)
        raise
    except OSError:
        pass
    os.close(descriptor)
    return None


def settled(profile: str, identifier: str) -> None:
    """Somebody has gone on with this container or VM by hand, so its order isn't unfinished any more."""
    with contextlib.suppress(OSError, ValueError):
        folder = _folder(profile)
        for path in folder.glob("*.json"):
            with contextlib.suppress(_Unreadable):
                kept = _kept(path, folder, "", None)
                if kept is not None:
                    if kept.record["id"] == identifier:
                        kept.forget()
                    kept.close()


@contextlib.contextmanager
def order(profile: str, account: str, kind: str, values: dict, key: Optional[str], goes_on: Callable[[Order], bool],
          *, gpus: bool):
    """The :class:`Order` of a command: the kept one of an earlier command with the same ``values``, else
    a new one with ``key`` (or ``CHUTES_VMS_IDEMPOTENCY_KEY``, or a new key). ``goes_on``: whether to go
    on with that earlier one (it raises to order nothing); else it is forgotten. The order is forgotten
    too once the command has succeeded. ``gpus``: an order that isn't made unless it can be kept."""
    named = vms_api.idempotency_key(key) if vms_api.may_repeat(key) else None
    told = json.dumps([profile, account, kind, values], sort_keys=True, default=str)
    name, folder, current = hashlib.sha256(told.encode()).hexdigest()[:32], None, None
    try:
        folder = _folder(profile)
    except (OSError, ValueError) as exc:
        _cannot_keep(exc, gpus)
    try:
        for path in sorted(folder.glob(f"{name}-*.json")) if folder is not None else ():
            try:
                current = _kept(path, folder, name, named)
            except _Unreadable:
                typer.echo("An earlier order with the same choices could not be read. vms ps and vms vm list show what runs.", err=True)
            if current is not None:
                if goes_on(current):
                    break
                current.forget()
                current = None
        if current is None:
            current = Order(folder, name, named or vms_api.idempotency_key(), named=named is not None, gpus=gpus)
        yield current
        current.forget()
    finally:
        if current is not None:
            current.close()
