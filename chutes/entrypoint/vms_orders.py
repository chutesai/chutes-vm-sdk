"""An order that costs money is made once, also when the site's answer gets lost or the command is stopped.

``vms run`` and ``vms vm create`` keep what they order on this computer (``~/.chutes/profiles/orders``,
mode 0600), from the moment they send it until they have given their result: its idempotency key, what
came of its review, and its launch. When the command doesn't get that far, the same command finds the
order, goes on with it, and never makes a second one.

An order is the same when every choice that the site is told is the same. While a command works on an
order it holds a lock on its file, so the same command started twice at once makes two, as asked. What
has ended since is over: the same command then makes a new order. The site knows a key for a day, and a
kept one is used for less."""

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

from chutes import cli_contract, vms_api

SCHEMA = "chutes.vms-order.v1"
KEEP_SECONDS = 23 * 3600
MAX_BYTES = 256 * 1024


class Order:
    """One order: its idempotency key and, once it is about to be sent, its ``record``: ``kind``, ``id``,
    ``review_id``, ``options`` (the launch's), ``result`` (what the command answers), ``wait_seconds`` and
    ``sent_at``. ``found``: an earlier command sent it and didn't finish. ``named``: with a key that the
    caller chose. ``known``: the site has shown that it took the order."""

    def __init__(self, folder: Optional[Path], name: str, key: str, *, named: bool = False,
                 descriptor: Optional[int] = None, path: Optional[Path] = None, record: Optional[dict] = None):
        self.folder, self.name, self.key, self.named = folder, name, key, named
        self.descriptor, self.path, self.record = descriptor, path, record
        self.found, self.known = record is not None, False

    def sending(self, **record) -> None:
        """Keep the order, locked, before it goes out."""
        self.record = {"schema": SCHEMA, "key": self.key, "sent_at": time.time(), **record}
        if self.descriptor is not None or self.folder is None:
            return
        self.path = self.folder / f"{self.name}-{uuid.uuid4().hex}.json"
        self.descriptor = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        # Locked before its content is there: nobody takes an order that is on its way for a lost one.
        fcntl.flock(self.descriptor, fcntl.LOCK_EX)
        with os.fdopen(os.dup(self.descriptor), "w", encoding="utf-8") as file:
            json.dump(self.record, file)
            file.flush()
            os.fsync(file.fileno())

    def forget(self) -> None:
        """Nothing is left to go on with: the command gave its result, or nothing came of the order."""
        if self.path is not None:
            with contextlib.suppress(OSError):
                self.path.unlink()
        self.record = None
        self.close()

    def close(self) -> None:
        if self.descriptor is not None:
            os.close(self.descriptor)
        self.descriptor = self.path = None


def unkept(key: str, kind: str, identifier: str) -> Order:
    """A request that needs no memory: sent twice, the second one is refused by the state it finds."""
    order = Order(None, "", key)
    order.sending(kind=kind, id=identifier)
    return order


def _folder(profile: str) -> Path:
    from chutes.entrypoint import website_auth

    folder = website_auth._profile_path(profile).parent / "orders"
    folder.mkdir(mode=0o700, exist_ok=True)
    for path in folder.glob("*.json"):
        with contextlib.suppress(OSError):
            if path.lstat().st_mtime < time.time() - KEEP_SECONDS:
                path.unlink()
    return folder


def _kept(path: Path, folder: Path, name: str, key: Optional[str]) -> Optional[Order]:
    """The unfinished order in this file, locked; None for one that a command works on now, or that has
    another key than ``key``."""
    try:
        descriptor = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        record = json.loads(os.pread(descriptor, MAX_BYTES, 0))
        # Finished by its command while this one waited for the lock: its file is gone.
        if record["schema"] != SCHEMA or not os.path.samestat(os.fstat(descriptor), os.lstat(path)):
            raise ValueError("another file")
        if key is not None and record["key"] != key:
            raise ValueError("another key")
        record.update(id=str(uuid.UUID(record["id"])), review_id=str(uuid.UUID(record["review_id"])), sent_at=float(record["sent_at"]))
        if not isinstance(record["result"], dict) or record["result"]["id"] != record["id"]:
            raise ValueError("no result")
        return Order(folder, name, vms_api.idempotency_key(record["key"]), named=key is not None, descriptor=descriptor,
                     path=path, record=record)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, cli_contract.CliError):
        os.close(descriptor)
        return None


@contextlib.contextmanager
def order(profile: str, account: str, kind: str, values: dict, key: Optional[str], goes_on: Callable[[Order], bool]):
    """The :class:`Order` of a command: the unfinished one of an earlier command with the same
    ``values``, else a new one with ``key`` (or ``CHUTES_VMS_IDEMPOTENCY_KEY``, or a new key).
    ``goes_on``: whether that earlier one is there to go on with; else it is forgotten. The order is
    forgotten too once the command has succeeded, and kept when it fails or is stopped."""
    named = vms_api.idempotency_key(key) if vms_api.may_repeat(key) else None
    told = json.dumps([profile, account, kind, values], sort_keys=True, default=str)
    name, folder = hashlib.sha256(told.encode()).hexdigest()[:32], _folder(profile)
    current = None
    try:
        for path in sorted(folder.glob(f"{name}-*.json")):
            current = _kept(path, folder, name, named)
            if current is not None:
                if goes_on(current):
                    break
                current.forget()
                current = None
        if current is None:
            current = Order(folder, name, named or vms_api.idempotency_key(), named=named is not None)
        yield current
        current.forget()
    finally:
        if current is not None:
            current.close()
