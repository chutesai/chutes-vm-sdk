"""An order that costs money is sent once, also when the site's answer to it gets lost.

``vms run`` and ``vms vm create`` keep the idempotency key of an order on this computer
(``~/.chutes/profiles/orders``, mode 0600) from the moment they send it until they know the answer.
When none arrives, or the command is interrupted, the same command finds that key again: it sends the
same order, which the site answers as the first one, and never makes a second.

An order is the same when every value that the site is told is the same. While a command waits for its
answer it holds a lock on its file, so the same command started twice at once makes two, as asked. An
order that was taken and has ended since is over: the same command then makes a new one. The site knows
a key for a day, and a kept one is used for less."""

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


class Order:
    """One order: its idempotency key, and whether an earlier command sent it and got no answer
    (``found``, since ``sent_at``)."""

    def __init__(self, folder: Optional[Path], name: str, key: str, *, descriptor: Optional[int] = None,
                 path: Optional[Path] = None, sent_at: Optional[float] = None):
        self.folder, self.name, self.key = folder, name, key
        self.descriptor, self.path, self.sent_at = descriptor, path, sent_at
        self.found = descriptor is not None

    def sending(self, kind: str, identifier: str) -> None:
        """Keep the key, locked, before the order goes out."""
        if self.descriptor is not None or self.folder is None:
            return
        self.path = self.folder / f"{self.name}-{uuid.uuid4().hex}.json"
        self.descriptor = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        # Locked before its content is there: nobody takes an order that is on its way for a lost one.
        fcntl.flock(self.descriptor, fcntl.LOCK_EX)
        value = {"schema": SCHEMA, "key": self.key, "kind": kind, "id": identifier, "sent_at": time.time()}
        os.write(self.descriptor, json.dumps(value).encode())
        os.fsync(self.descriptor)

    def done(self) -> None:
        """The answer is known: nothing is left to find."""
        if self.path is not None:
            with contextlib.suppress(OSError):
                self.path.unlink()
        self.close()

    def close(self) -> None:
        if self.descriptor is not None:
            os.close(self.descriptor)
        self.descriptor = self.path = None


def unkept(key: str) -> Order:
    """A request that needs no memory: sent twice, the second one is refused by the state it finds."""
    return Order(None, "", key)


def _folder(profile: str) -> Path:
    from chutes.entrypoint import website_auth

    folder = website_auth._profile_path(profile).parent / "orders"
    folder.mkdir(mode=0o700, exist_ok=True)
    for path in folder.glob("*.json"):
        with contextlib.suppress(OSError):
            if path.lstat().st_mtime < time.time() - KEEP_SECONDS:
                path.unlink()
    return folder


def _kept(path: Path, key: Optional[str]) -> Optional[tuple]:
    """``(descriptor, key, sent_at, id)`` of an order without an answer, locked; None for one that is on its
    way now, or that has another key than ``key``."""
    try:
        descriptor = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        value = json.loads(os.read(descriptor, 4096))
        # Answered by its command while this one waited for the lock: its file is gone.
        if value.get("schema") != SCHEMA or not os.path.samestat(os.fstat(descriptor), os.lstat(path)):
            raise ValueError("another file")
        if key is not None and value["key"] != key:
            raise ValueError("another key")
        return descriptor, vms_api.idempotency_key(value["key"]), float(value["sent_at"]), str(uuid.UUID(value["id"]))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, cli_contract.CliError):
        os.close(descriptor)
        return None


@contextlib.contextmanager
def order(profile: str, account: str, kind: str, values: dict, key: Optional[str],
          ended: Callable[[str, float], bool] = lambda identifier, sent_at: False):
    """The :class:`Order` of a command: the one an earlier command with the same ``values`` got no
    answer to, else a new one with ``key`` (or ``CHUTES_VMS_IDEMPOTENCY_KEY``, or a new key).
    ``ended``: whether what that earlier order made has ended since. A command that names its key wants
    that order's answer, ended or not."""
    named = vms_api.idempotency_key(key) if vms_api.may_repeat(key) else None
    told = json.dumps([profile, account, kind, values], sort_keys=True, default=str)
    name, folder = hashlib.sha256(told.encode()).hexdigest()[:32], _folder(profile)
    found = None
    for path in sorted(folder.glob(f"{name}-*.json")):
        kept = _kept(path, named)
        if kept is not None:
            descriptor, kept_key, sent_at, identifier = kept
            found = Order(folder, name, kept_key, descriptor=descriptor, path=path, sent_at=sent_at)
            if named is not None or not ended(identifier, sent_at):
                break
            found.done()
            found = None
    current = found or Order(folder, name, named or vms_api.idempotency_key())
    try:
        yield current
    finally:
        current.close()
