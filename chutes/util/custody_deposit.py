"""Private, signed exact-request journal for initial custody key deposits.

Only encrypted envelopes are retained. A journal entry remains after success so
repeating a command cannot generate a second key for an existing subject.
"""

from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import uuid

from chutes.util.custody_crypto import canonical_bytes

MAX_RECORD_BYTES = 256 * 1024


class DepositStateError(ValueError):
    """Unsafe, conflicting or unavailable local deposit custody."""


def _private_file(fd):
    value = os.fstat(fd)
    if (
        not stat.S_ISREG(value.st_mode)
        or value.st_uid != os.geteuid()
        or value.st_nlink != 1
        or stat.S_IMODE(value.st_mode) != 0o600
    ):
        raise DepositStateError("Unsafe deposit resume file")


@contextmanager
def _directory(path):
    """Traverse without symlinks; never repair unsafe existing permissions."""
    path = Path(os.path.abspath(path))
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for index, part in enumerate(path.parts[1:]):
            final = index == len(path.parts) - 2
            if final:
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                    os.fsync(fd)
                except FileExistsError:
                    pass
            child = os.open(
                part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd
            )
            os.close(fd)
            fd = child
        value = os.fstat(fd)
        if value.st_uid != os.geteuid() or stat.S_IMODE(value.st_mode) != 0o700:
            raise DepositStateError("Unsafe deposit resume directory")
        yield fd
    finally:
        os.close(fd)


class DepositRecord:
    def __init__(self, directory, name):
        self.directory = directory
        self.name = name

    def read(self):
        try:
            fd = os.open(
                self.name,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                dir_fd=self.directory,
            )
        except FileNotFoundError:
            return None
        try:
            _private_file(fd)
            if os.fstat(fd).st_size > MAX_RECORD_BYTES:
                raise DepositStateError("Deposit resume file exceeds bound")
            with os.fdopen(fd, "rb", closefd=False) as stream:
                raw = stream.read(MAX_RECORD_BYTES + 1)
            if len(raw) > MAX_RECORD_BYTES:
                raise DepositStateError("Deposit resume file exceeds bound")
            value = json.loads(raw)
            if canonical_bytes(value) != raw:
                raise DepositStateError("Deposit resume file is not canonical")
            return value
        finally:
            os.close(fd)

    def save(self, value):
        raw = canonical_bytes(value)
        if len(raw) > MAX_RECORD_BYTES:
            raise DepositStateError("Deposit resume file exceeds bound")
        temporary = "." + uuid.uuid4().hex + ".tmp"
        fd = os.open(
            temporary,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
            dir_fd=self.directory,
        )
        try:
            with os.fdopen(fd, "wb", closefd=False) as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(fd)
            # Publish without replacing existing custody, then durably retain it
            # before any authority request can be sent.
            os.link(
                temporary,
                self.name,
                src_dir_fd=self.directory,
                dst_dir_fd=self.directory,
                follow_symlinks=False,
            )
        finally:
            os.close(fd)
            os.unlink(temporary, dir_fd=self.directory)
        os.fsync(self.directory)


@contextmanager
def deposit_record(policy_id, subject_kind, subject_id):
    from chutes import config

    directory = Path(config.CONFIG_PATH).absolute().parent / "custody-deposits"
    name = hashlib.sha256(
        canonical_bytes([policy_id, subject_kind, subject_id])
    ).hexdigest()
    try:
        with _directory(directory) as directory_fd:
            lock = os.open(
                name + ".lock",
                os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
                0o600,
                dir_fd=directory_fd,
            )
            try:
                _private_file(lock)
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                yield DepositRecord(directory_fd, name + ".json")
            finally:
                os.close(lock)
    except (OSError, ValueError, TypeError) as exc:
        raise DepositStateError(
            "Deposit resume state is unavailable or invalid"
        ) from exc
