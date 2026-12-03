"""Symlink-safe, crash-safe HuggingFace cache publication primitives.

All mutating operations are serialized by both a repository lock (protecting shared
content-addressed blobs) and a revision lock.  Directory traversal uses openat with
O_NOFOLLOW so cache corruption cannot redirect writes or cleanup outside the cache.
"""

from __future__ import annotations

import asyncio
import ctypes
import errno
import fcntl
import hashlib
import os
import stat
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator, Optional, TypeVar


_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
_LOCK_FLAGS = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
_RENAME_EXCHANGE = 2

try:
    _RENAMEAT2 = ctypes.CDLL(None, use_errno=True).renameat2
except AttributeError:  # pragma: no cover - exercised by the explicit fail-closed test
    _RENAMEAT2 = None
else:
    _RENAMEAT2.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    ]
    _RENAMEAT2.restype = ctypes.c_int


class CachePathError(RuntimeError):
    """A cache path contains a symlink or an unsupported filesystem object."""


_ThreadResult = TypeVar("_ThreadResult")


async def _drain_thread_task(
    worker: "asyncio.Task[_ThreadResult]",
) -> _ThreadResult:
    """Wait through repeated caller cancellation until one worker is terminal."""
    while True:
        try:
            return await asyncio.shield(worker)
        except asyncio.CancelledError:
            if worker.done():
                return worker.result()


async def run_blocking_cancellation_safe(
    function: Callable[..., _ThreadResult],
    /,
    *args: Any,
    cancel_result_cleanup: Optional[
        Callable[[_ThreadResult], Any]
    ] = None,
    **kwargs: Any,
) -> _ThreadResult:
    """Run blocking work without abandoning its thread on coroutine cancellation.

    If cancellation races a resource-producing call, the worker is drained and its
    result is synchronously cleaned in a second drained worker before cancellation
    is re-raised.
    """
    worker = asyncio.create_task(asyncio.to_thread(function, *args, **kwargs))
    try:
        return await asyncio.shield(worker)
    except asyncio.CancelledError:
        try:
            result = await _drain_thread_task(worker)
        except BaseException:
            # Retrieving the worker exception is sufficient; cancellation remains
            # the public outcome and no result resource exists to clean.
            pass
        else:
            if cancel_result_cleanup is not None:
                cleanup = asyncio.create_task(
                    asyncio.to_thread(cancel_result_cleanup, result)
                )
                await _drain_thread_task(cleanup)
        raise


@dataclass(frozen=True)
class _EntryIdentity:
    device: int
    inode: int
    mode: int
    size: int
    modified_ns: int
    changed_ns: int


def _identity(metadata: os.stat_result) -> _EntryIdentity:
    return _EntryIdentity(
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _same_identity(left: os.stat_result, right: _EntryIdentity) -> bool:
    return (
        left.st_dev == right.device
        and left.st_ino == right.inode
        and stat.S_IFMT(left.st_mode) == stat.S_IFMT(right.mode)
    )


def _same_content_identity(
    left: os.stat_result,
    right: _EntryIdentity,
) -> bool:
    return (
        _same_identity(left, right)
        and left.st_size == right.size
        and left.st_mtime_ns == right.modified_ns
        and left.st_ctime_ns == right.changed_ns
    )


def _single_name(name: str, field: str = "path component") -> str:
    if (
        not isinstance(name, str)
        or not name
        or name in {".", ".."}
        or "/" in name
        or "\\" in name
        or "\x00" in name
    ):
        raise CachePathError(f"invalid {field}")
    return name


def safe_relative_parts(value: str, field: str) -> tuple[str, ...]:
    if (
        not isinstance(value, str)
        or not value
        or value.startswith("/")
        or "\\" in value
        or "\x00" in value
    ):
        raise CachePathError(f"invalid {field}")
    parts = tuple(value.split("/"))
    if any(part in {"", ".", ".."} for part in parts):
        raise CachePathError(f"invalid {field}")
    for part in parts:
        _single_name(part, field)
    return parts


def _open_directory_path(path: Path, *, create: bool = False) -> int:
    absolute = Path(os.path.abspath(os.fspath(path)))
    descriptor = os.open("/", _DIR_FLAGS)
    try:
        for component in absolute.parts[1:]:
            component = _single_name(component)
            try:
                child = os.open(component, _DIR_FLAGS, dir_fd=descriptor)
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(component, 0o755, dir_fd=descriptor)
                os.fsync(descriptor)
                child = os.open(component, _DIR_FLAGS, dir_fd=descriptor)
            except OSError as exc:
                if exc.errno in {errno.ELOOP, errno.ENOTDIR}:
                    raise CachePathError(
                        f"cache directory component is not a real directory: {component}"
                    ) from exc
                raise
            os.close(descriptor)
            descriptor = child
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _open_child_dir(parent_fd: int, name: str, *, create: bool = False) -> int:
    name = _single_name(name)
    try:
        return os.open(name, _DIR_FLAGS, dir_fd=parent_fd)
    except FileNotFoundError:
        if not create:
            raise
        os.mkdir(name, 0o755, dir_fd=parent_fd)
        os.fsync(parent_fd)
        return os.open(name, _DIR_FLAGS, dir_fd=parent_fd)
    except OSError as exc:
        if exc.errno in {errno.ELOOP, errno.ENOTDIR}:
            raise CachePathError(
                f"cache component is not a real directory: {name}"
            ) from exc
        raise


def _open_nested_dir(
    root_fd: int,
    parts: tuple[str, ...],
    *,
    create: bool = False,
) -> int:
    descriptor = os.dup(root_fd)
    try:
        for part in parts:
            child = _open_child_dir(descriptor, part, create=create)
            os.close(descriptor)
            descriptor = child
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


@contextmanager
def _opened_repo(repo_root: Path, *, create: bool = False) -> Iterator[tuple[int, int]]:
    parent_fd = _open_directory_path(repo_root.parent, create=create)
    try:
        repo_fd = _open_child_dir(parent_fd, repo_root.name, create=create)
    except BaseException:
        os.close(parent_fd)
        raise
    try:
        yield parent_fd, repo_fd
    finally:
        os.close(repo_fd)
        os.close(parent_fd)


def _lstat(parent_fd: int, name: str) -> Optional[os.stat_result]:
    try:
        return os.stat(
            _single_name(name),
            dir_fd=parent_fd,
            follow_symlinks=False,
        )
    except FileNotFoundError:
        return None


def _write_all(descriptor: int, payload: bytes) -> None:
    offset = 0
    while offset < len(payload):
        written = os.write(descriptor, payload[offset:])
        if written <= 0:
            raise OSError("short write")
        offset += written


def _read_all(descriptor: int, chunk_size: int = 8 * 1024 * 1024) -> bytes:
    os.lseek(descriptor, 0, os.SEEK_SET)
    chunks = []
    while True:
        chunk = os.read(descriptor, chunk_size)
        if not chunk:
            return b"".join(chunks)
        chunks.append(chunk)


def _fsync_dir(descriptor: int) -> None:
    os.fsync(descriptor)


def _rename_exchange(
    source_parent_fd: int,
    source_name: str,
    target_parent_fd: int,
    target_name: str,
) -> None:
    if _RENAMEAT2 is None:
        raise OSError(
            errno.ENOSYS,
            "renameat2(RENAME_EXCHANGE) is required for atomic cache replacement",
        )
    result = _RENAMEAT2(
        source_parent_fd,
        os.fsencode(_single_name(source_name)),
        target_parent_fd,
        os.fsencode(_single_name(target_name)),
        _RENAME_EXCHANGE,
    )
    if result != 0:
        error_number = ctypes.get_errno()
        raise OSError(
            error_number,
            os.strerror(error_number),
            f"{source_name}<->{target_name}",
        )


def _remove_entry(parent_fd: int, name: str) -> bool:
    name = _single_name(name)
    metadata = _lstat(parent_fd, name)
    if metadata is None:
        return False
    if stat.S_ISDIR(metadata.st_mode):
        descriptor = _open_child_dir(parent_fd, name)
        opened = os.fstat(descriptor)
        if not _same_identity(opened, _identity(metadata)):
            os.close(descriptor)
            raise CachePathError(
                f"cache directory changed before cleanup: {name}"
            )
        try:
            for child_name in os.listdir(descriptor):
                _remove_entry(descriptor, child_name)
        finally:
            os.close(descriptor)
        current = _lstat(parent_fd, name)
        if current is None:
            return False
        if not _same_identity(current, _identity(metadata)):
            raise CachePathError(f"cache directory changed during cleanup: {name}")
        os.rmdir(name, dir_fd=parent_fd)
    else:
        current = _lstat(parent_fd, name)
        if current is None:
            return False
        if not _same_identity(current, _identity(metadata)):
            raise CachePathError(f"cache entry changed during cleanup: {name}")
        os.unlink(name, dir_fd=parent_fd)
    return True


def _remove_if_same(
    parent_fd: int,
    name: str,
    expected: _EntryIdentity,
    *,
    require_unchanged_content: bool = False,
) -> bool:
    metadata = _lstat(parent_fd, name)
    matches = (
        _same_content_identity(metadata, expected)
        if metadata is not None and require_unchanged_content
        else metadata is not None and _same_identity(metadata, expected)
    )
    if not matches:
        return False
    return _remove_entry(parent_fd, name)


def _atomic_publish_entry(
    source_parent_fd: int,
    source_name: str,
    target_parent_fd: int,
    target_name: str,
) -> None:
    """Publish source at target without a target-missing replacement window."""
    source_name = _single_name(source_name)
    target_name = _single_name(target_name)
    if _lstat(source_parent_fd, source_name) is None:
        raise FileNotFoundError(source_name)

    target = _lstat(target_parent_fd, target_name)
    if target is None:
        os.rename(
            source_name,
            target_name,
            src_dir_fd=source_parent_fd,
            dst_dir_fd=target_parent_fd,
        )
        try:
            _fsync_dir(target_parent_fd)
            if source_parent_fd != target_parent_fd:
                _fsync_dir(source_parent_fd)
        except BaseException:
            os.rename(
                target_name,
                source_name,
                src_dir_fd=target_parent_fd,
                dst_dir_fd=source_parent_fd,
            )
            for descriptor in {source_parent_fd, target_parent_fd}:
                try:
                    os.fsync(descriptor)
                except OSError:
                    pass
            raise
        return

    _rename_exchange(
        source_parent_fd,
        source_name,
        target_parent_fd,
        target_name,
    )
    try:
        _fsync_dir(target_parent_fd)
        if source_parent_fd != target_parent_fd:
            _fsync_dir(source_parent_fd)
    except BaseException:
        _rename_exchange(
            source_parent_fd,
            source_name,
            target_parent_fd,
            target_name,
        )
        for descriptor in {source_parent_fd, target_parent_fd}:
            try:
                os.fsync(descriptor)
            except OSError:
                pass
        raise

    # The displaced target now occupies the source name. It is no longer part of
    # publication and can be cleaned without ever making target disappear.
    _remove_entry(source_parent_fd, source_name)


class CacheRevisionLock:
    """Owned repo + revision flock set used by every cache mutation."""

    def __init__(
        self,
        *,
        repo_root: Path,
        commit_hash: str,
        requested_revision: str,
        owner_token: bytes,
        lock_dir_fd: int,
        lock_records: list[tuple[int, str, _EntryIdentity]],
    ):
        self.repo_root = Path(os.path.abspath(os.fspath(repo_root)))
        self.commit_hash = commit_hash
        self.requested_revision = requested_revision
        self.owner_token = owner_token
        self._lock_dir_fd = lock_dir_fd
        self._lock_records = lock_records
        self._released = False

    def assert_matches(
        self,
        repo_root: Path,
        commit_hash: str,
        requested_revision: str,
    ) -> None:
        if (
            self.repo_root != Path(os.path.abspath(os.fspath(repo_root)))
            or self.commit_hash != commit_hash
            or self.requested_revision != requested_revision
        ):
            raise RuntimeError("cache lock does not own this repository revision")
        self.assert_owner()

    def assert_owner(self) -> None:
        if self._released:
            raise RuntimeError("cache lock has already been released")
        for descriptor, name, expected in self._lock_records:
            current = _lstat(self._lock_dir_fd, name)
            if current is None or not _same_identity(current, expected):
                raise RuntimeError("cache lock inode ownership was lost")
            metadata = os.fstat(descriptor)
            if not _same_identity(metadata, expected):
                raise RuntimeError("cache lock descriptor ownership was lost")
            if os.pread(descriptor, len(self.owner_token) + 1, 0) != self.owner_token:
                raise RuntimeError("cache lock owner token was replaced")

    def release(self) -> None:
        if self._released:
            return
        self._released = True
        for descriptor, _name, _expected in reversed(self._lock_records):
            try:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
            finally:
                os.close(descriptor)
        os.close(self._lock_dir_fd)


def acquire_revision_lock(
    repo_root: Path,
    commit_hash: str,
    requested_revision: str,
) -> CacheRevisionLock:
    repo_root = Path(os.path.abspath(os.fspath(repo_root)))
    parent_fd = _open_directory_path(repo_root.parent, create=True)
    lock_dir_fd = None
    records: list[tuple[int, str, _EntryIdentity]] = []
    try:
        lock_dir_fd = _open_child_dir(
            parent_fd,
            ".chutes-cache-locks",
            create=True,
        )
        repo_key = hashlib.sha256(os.fsencode(repo_root)).hexdigest()
        revision_key = hashlib.sha256(
            (
                os.fspath(repo_root)
                + "\x00"
                + commit_hash
                + "\x00"
                + requested_revision
            ).encode()
        ).hexdigest()
        owner = uuid.uuid4().hex.encode("ascii")
        for name in (f"repo-{repo_key}.lock", f"revision-{revision_key}.lock"):
            descriptor = os.open(name, _LOCK_FLAGS, 0o600, dir_fd=lock_dir_fd)
            try:
                metadata = os.fstat(descriptor)
                if not stat.S_ISREG(metadata.st_mode):
                    raise CachePathError("cache lock is not a regular file")
                fcntl.flock(descriptor, fcntl.LOCK_EX)
                current = _lstat(lock_dir_fd, name)
                if current is None or not _same_identity(current, _identity(metadata)):
                    raise CachePathError("cache lock path changed during acquisition")
                os.ftruncate(descriptor, 0)
                os.pwrite(descriptor, owner, 0)
                os.fsync(descriptor)
                records.append((descriptor, name, _identity(metadata)))
            except BaseException:
                os.close(descriptor)
                raise
        _fsync_dir(lock_dir_fd)
        result = CacheRevisionLock(
            repo_root=repo_root,
            commit_hash=commit_hash,
            requested_revision=requested_revision,
            owner_token=owner,
            lock_dir_fd=lock_dir_fd,
            lock_records=records,
        )
        result.assert_owner()
        lock_dir_fd = None
        records = []
        return result
    except BaseException:
        for descriptor, _name, _expected in reversed(records):
            try:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
            finally:
                os.close(descriptor)
        if lock_dir_fd is not None:
            os.close(lock_dir_fd)
        raise
    finally:
        os.close(parent_fd)


def _release_acquired_lock(cache_lock: CacheRevisionLock) -> None:
    cache_lock.release()


async def acquire_revision_lock_async(
    repo_root: Path,
    commit_hash: str,
    requested_revision: str,
) -> CacheRevisionLock:
    """Acquire a lock without leaking it when the awaiting task is cancelled."""
    return await run_blocking_cancellation_safe(
        acquire_revision_lock,
        repo_root,
        commit_hash,
        requested_revision,
        cancel_result_cleanup=_release_acquired_lock,
    )


async def release_revision_lock_async(cache_lock: CacheRevisionLock) -> None:
    """Release a lock in a cancellation-drained worker."""
    await run_blocking_cancellation_safe(cache_lock.release)


def _with_lock(
    repo_root: Path,
    commit_hash: str,
    requested_revision: str,
    cache_lock: Optional[CacheRevisionLock],
) -> tuple[CacheRevisionLock, bool]:
    if cache_lock is not None:
        cache_lock.assert_matches(repo_root, commit_hash, requested_revision)
        return cache_lock, False
    return acquire_revision_lock(repo_root, commit_hash, requested_revision), True


def _revision_parts(revision: str, commit_hash: str) -> Optional[tuple[str, ...]]:
    if revision.lower() == commit_hash:
        return None
    return safe_relative_parts(revision, "revision")


def ensure_repo_layout(
    repo_root: Path,
    commit_hash: str,
    requested_revision: str,
    *,
    cache_lock: Optional[CacheRevisionLock] = None,
) -> None:
    """Create/validate all directories a cache producer may write through."""
    revision_parts = _revision_parts(requested_revision, commit_hash)
    lock, own_lock = _with_lock(
        repo_root,
        commit_hash,
        requested_revision,
        cache_lock,
    )
    try:
        lock.assert_owner()
        with _opened_repo(repo_root, create=True) as (_parent_fd, repo_fd):
            blobs_fd = _open_child_dir(repo_fd, "blobs", create=True)
            snapshots_fd = _open_child_dir(repo_fd, "snapshots", create=True)
            try:
                _fsync_dir(blobs_fd)
                _fsync_dir(snapshots_fd)
            finally:
                os.close(snapshots_fd)
                os.close(blobs_fd)
            if revision_parts is not None:
                refs_fd = _open_child_dir(repo_fd, "refs", create=True)
                try:
                    ref_parent_fd = _open_nested_dir(
                        refs_fd,
                        revision_parts[:-1],
                        create=True,
                    )
                    try:
                        _fsync_dir(ref_parent_fd)
                    finally:
                        os.close(ref_parent_fd)
                finally:
                    os.close(refs_fd)
            _fsync_dir(repo_fd)
    finally:
        if own_lock:
            lock.release()


def write_ref_atomic(
    repo_root: Path,
    revision: str,
    commit_hash: str,
    *,
    cache_lock: Optional[CacheRevisionLock] = None,
) -> None:
    parts = _revision_parts(revision, commit_hash)
    if parts is None:
        return
    lock, own_lock = _with_lock(
        repo_root,
        commit_hash,
        revision,
        cache_lock,
    )
    try:
        lock.assert_owner()
        with _opened_repo(repo_root, create=True) as (_parent_fd, repo_fd):
            refs_fd = _open_child_dir(repo_fd, "refs", create=True)
            try:
                parent_fd = _open_nested_dir(refs_fd, parts[:-1], create=True)
                try:
                    temp_name = f".{parts[-1]}.{uuid.uuid4().hex}.tmp"
                    descriptor = os.open(
                        temp_name,
                        os.O_WRONLY
                        | os.O_CREAT
                        | os.O_EXCL
                        | os.O_NOFOLLOW
                        | os.O_CLOEXEC,
                        0o644,
                        dir_fd=parent_fd,
                    )
                    try:
                        _write_all(descriptor, commit_hash.encode("ascii"))
                        os.fsync(descriptor)
                    finally:
                        os.close(descriptor)
                    try:
                        lock.assert_owner()
                        _atomic_publish_entry(
                            parent_fd,
                            temp_name,
                            parent_fd,
                            parts[-1],
                        )
                    finally:
                        _remove_entry(parent_fd, temp_name)
                    _fsync_dir(parent_fd)
                finally:
                    os.close(parent_fd)
            finally:
                os.close(refs_fd)
            _fsync_dir(repo_fd)
    finally:
        if own_lock:
            lock.release()


def create_stage_repo(stage_root: Path, commit_hash: str) -> None:
    _single_name(commit_hash, "commit hash")
    parent_fd = _open_directory_path(stage_root.parent, create=True)
    try:
        if _lstat(parent_fd, stage_root.name) is not None:
            raise FileExistsError(stage_root)
        os.mkdir(stage_root.name, 0o755, dir_fd=parent_fd)
        stage_fd = _open_child_dir(parent_fd, stage_root.name)
        try:
            blobs_fd = _open_child_dir(stage_fd, "blobs", create=True)
            snapshots_fd = _open_child_dir(stage_fd, "snapshots", create=True)
            try:
                commit_fd = _open_child_dir(
                    snapshots_fd,
                    commit_hash,
                    create=True,
                )
                os.close(commit_fd)
                _fsync_dir(blobs_fd)
                _fsync_dir(snapshots_fd)
                _fsync_dir(stage_fd)
                _fsync_dir(parent_fd)
            finally:
                os.close(snapshots_fd)
                os.close(blobs_fd)
        finally:
            os.close(stage_fd)
    finally:
        os.close(parent_fd)


def open_stage_blob(stage_root: Path, blob_name: str) -> int:
    if (
        len(blob_name) not in {40, 64}
        or any(character not in "0123456789abcdef" for character in blob_name)
    ):
        raise CachePathError("invalid content-addressed blob name")
    with _opened_repo(stage_root) as (_parent_fd, stage_fd):
        blobs_fd = _open_child_dir(stage_fd, "blobs")
        try:
            return os.open(
                blob_name,
                os.O_WRONLY
                | os.O_CREAT
                | os.O_EXCL
                | os.O_NOFOLLOW
                | os.O_CLOEXEC,
                0o644,
                dir_fd=blobs_fd,
            )
        finally:
            os.close(blobs_fd)


def link_stage_file(
    stage_root: Path,
    commit_hash: str,
    relative_path: str,
    blob_name: str,
) -> None:
    if (
        len(blob_name) not in {40, 64}
        or any(character not in "0123456789abcdef" for character in blob_name)
    ):
        raise CachePathError("invalid content-addressed blob name")
    parts = safe_relative_parts(relative_path, "manifest path")
    with _opened_repo(stage_root) as (_parent_fd, stage_fd):
        snapshots_fd = _open_child_dir(stage_fd, "snapshots")
        try:
            commit_fd = _open_child_dir(snapshots_fd, commit_hash)
            try:
                destination_fd = _open_nested_dir(
                    commit_fd,
                    parts[:-1],
                    create=True,
                )
                try:
                    target = "/".join(
                        [".."] * (2 + len(parts[:-1])) + ["blobs", blob_name]
                    )
                    os.symlink(target, parts[-1], dir_fd=destination_fd)
                    _fsync_dir(destination_fd)
                finally:
                    os.close(destination_fd)
            finally:
                os.close(commit_fd)
        finally:
            os.close(snapshots_fd)


def _fsync_tree_fd(descriptor: int) -> None:
    for name in os.listdir(descriptor):
        metadata = _lstat(descriptor, name)
        if metadata is None:
            continue
        if stat.S_ISDIR(metadata.st_mode):
            child = _open_child_dir(descriptor, name)
            try:
                _fsync_tree_fd(child)
            finally:
                os.close(child)
        elif stat.S_ISREG(metadata.st_mode):
            child = os.open(name, _READ_FLAGS, dir_fd=descriptor)
            try:
                os.fsync(child)
            finally:
                os.close(child)
    _fsync_dir(descriptor)


def fsync_stage_repo(stage_root: Path) -> None:
    with _opened_repo(stage_root) as (_parent_fd, stage_fd):
        _fsync_tree_fd(stage_fd)


def remove_stage_repo(stage_root: Path) -> bool:
    parent_fd = _open_directory_path(stage_root.parent)
    try:
        removed = _remove_entry(parent_fd, stage_root.name)
        if removed:
            _fsync_dir(parent_fd)
        return removed
    finally:
        os.close(parent_fd)


def _regular_entries_equal(
    source_parent_fd: int,
    source_name: str,
    target_parent_fd: int,
    target_name: str,
) -> bool:
    source_fd = os.open(source_name, _READ_FLAGS, dir_fd=source_parent_fd)
    try:
        target_fd = os.open(target_name, _READ_FLAGS, dir_fd=target_parent_fd)
        try:
            source_before = os.fstat(source_fd)
            target_before = os.fstat(target_fd)
            if not (
                stat.S_ISREG(source_before.st_mode)
                and stat.S_ISREG(target_before.st_mode)
                and source_before.st_size == target_before.st_size
            ):
                return False
            while True:
                source_chunk = os.read(source_fd, 8 * 1024 * 1024)
                target_chunk = os.read(target_fd, 8 * 1024 * 1024)
                if source_chunk != target_chunk:
                    return False
                if not source_chunk:
                    break
            source_after = os.fstat(source_fd)
            target_after = os.fstat(target_fd)
            return (
                source_before.st_dev,
                source_before.st_ino,
                source_before.st_size,
                source_before.st_mtime_ns,
                source_before.st_ctime_ns,
            ) == (
                source_after.st_dev,
                source_after.st_ino,
                source_after.st_size,
                source_after.st_mtime_ns,
                source_after.st_ctime_ns,
            ) and (
                target_before.st_dev,
                target_before.st_ino,
                target_before.st_size,
                target_before.st_mtime_ns,
                target_before.st_ctime_ns,
            ) == (
                target_after.st_dev,
                target_after.st_ino,
                target_after.st_size,
                target_after.st_mtime_ns,
                target_after.st_ctime_ns,
            )
        finally:
            os.close(target_fd)
    finally:
        os.close(source_fd)


def publish_staged_revision(
    stage_root: Path,
    repo_root: Path,
    commit_hash: str,
    requested_revision: str,
    *,
    cache_lock: Optional[CacheRevisionLock] = None,
) -> None:
    lock, own_lock = _with_lock(
        repo_root,
        commit_hash,
        requested_revision,
        cache_lock,
    )
    try:
        lock.assert_owner()
        revision_parts = _revision_parts(requested_revision, commit_hash)
        with _opened_repo(stage_root) as (_stage_parent_fd, stage_fd):
            stage_blobs_fd = _open_child_dir(stage_fd, "blobs")
            try:
                try:
                    stage_snapshots_fd = _open_child_dir(stage_fd, "snapshots")
                except FileNotFoundError as exc:
                    raise RuntimeError(
                        "staged model snapshot is unavailable"
                    ) from exc
                try:
                    staged_snapshot = _lstat(stage_snapshots_fd, commit_hash)
                    if staged_snapshot is None or not stat.S_ISDIR(
                        staged_snapshot.st_mode
                    ):
                        raise RuntimeError("staged model snapshot is unavailable")

                    with _opened_repo(
                        repo_root,
                        create=True,
                    ) as (repo_parent_fd, repo_fd):
                        blobs_fd = _open_child_dir(
                            repo_fd,
                            "blobs",
                            create=True,
                        )
                        snapshots_fd = _open_child_dir(
                            repo_fd,
                            "snapshots",
                            create=True,
                        )
                        try:
                            if revision_parts is not None:
                                refs_fd = _open_child_dir(
                                    repo_fd,
                                    "refs",
                                    create=True,
                                )
                                try:
                                    ref_parent_fd = _open_nested_dir(
                                        refs_fd,
                                        revision_parts[:-1],
                                        create=True,
                                    )
                                    os.close(ref_parent_fd)
                                finally:
                                    os.close(refs_fd)

                            for blob_name in os.listdir(stage_blobs_fd):
                                staged_blob = _lstat(stage_blobs_fd, blob_name)
                                if staged_blob is None or not stat.S_ISREG(
                                    staged_blob.st_mode
                                ):
                                    raise CachePathError(
                                        "staged blob is not a regular file"
                                    )
                                target_blob = _lstat(blobs_fd, blob_name)
                                if (
                                    target_blob is not None
                                    and stat.S_ISREG(target_blob.st_mode)
                                    and _regular_entries_equal(
                                        stage_blobs_fd,
                                        blob_name,
                                        blobs_fd,
                                        blob_name,
                                    )
                                ):
                                    _remove_entry(stage_blobs_fd, blob_name)
                                else:
                                    lock.assert_owner()
                                    _atomic_publish_entry(
                                        stage_blobs_fd,
                                        blob_name,
                                        blobs_fd,
                                        blob_name,
                                    )
                            _fsync_dir(blobs_fd)

                            lock.assert_owner()
                            _atomic_publish_entry(
                                stage_snapshots_fd,
                                commit_hash,
                                snapshots_fd,
                                commit_hash,
                            )
                        finally:
                            os.close(snapshots_fd)
                            os.close(blobs_fd)

                        if requested_revision != commit_hash:
                            write_ref_atomic(
                                repo_root,
                                requested_revision,
                                commit_hash,
                                cache_lock=lock,
                            )
                        _fsync_dir(repo_fd)
                        _fsync_dir(repo_parent_fd)
                finally:
                    os.close(stage_snapshots_fd)
            finally:
                os.close(stage_blobs_fd)
    finally:
        if own_lock:
            lock.release()


def _walk_snapshot(
    descriptor: int,
    prefix: tuple[str, ...] = (),
) -> dict[str, str]:
    result: dict[str, str] = {}
    for name in os.listdir(descriptor):
        metadata = _lstat(descriptor, name)
        if metadata is None:
            continue
        relative = "/".join((*prefix, name))
        if stat.S_ISDIR(metadata.st_mode):
            result[relative] = "directory"
            child = _open_child_dir(descriptor, name)
            try:
                result.update(_walk_snapshot(child, (*prefix, name)))
            finally:
                os.close(child)
        elif stat.S_ISREG(metadata.st_mode):
            result[relative] = "file"
        elif stat.S_ISLNK(metadata.st_mode):
            result[relative] = "symlink"
        else:
            result[relative] = "unsupported"
    return result


def _resolved_link_parts(
    commit_hash: str,
    parent_parts: tuple[str, ...],
    target: str,
) -> tuple[str, ...]:
    if not target or target.startswith("/") or "\\" in target or "\x00" in target:
        raise CachePathError("snapshot symlink has an unsafe target")
    result = ["snapshots", commit_hash, *parent_parts]
    for part in target.split("/"):
        if part in {"", "."}:
            continue
        if part == "..":
            if not result:
                raise CachePathError("snapshot symlink escapes the cache")
            result.pop()
            continue
        _single_name(part, "symlink component")
        result.append(part)
    return tuple(result)


def _hash_descriptor(
    descriptor: int,
    *,
    expected_size: int,
    expected_hash: str,
    is_lfs: bool,
) -> tuple[bool, str]:
    before = os.fstat(descriptor)
    if not stat.S_ISREG(before.st_mode):
        return False, "not a regular file"
    if before.st_size != expected_size:
        return False, f"size {before.st_size} != expected {expected_size}"
    hasher = (
        hashlib.sha256()
        if is_lfs
        else hashlib.sha1(usedforsecurity=False)
    )
    if not is_lfs:
        hasher.update(f"blob {before.st_size}\0".encode())
    os.lseek(descriptor, 0, os.SEEK_SET)
    while True:
        chunk = os.read(descriptor, 8 * 1024 * 1024)
        if not chunk:
            break
        hasher.update(chunk)
    after = os.fstat(descriptor)
    before_identity = (
        before.st_dev,
        before.st_ino,
        before.st_size,
        before.st_mtime_ns,
        before.st_ctime_ns,
    )
    after_identity = (
        after.st_dev,
        after.st_ino,
        after.st_size,
        after.st_mtime_ns,
        after.st_ctime_ns,
    )
    if before_identity != after_identity:
        return False, "file changed while it was hashed"
    computed = hasher.hexdigest()
    if computed != expected_hash:
        return False, f"hash {computed} != expected {expected_hash}"
    return True, computed


def _open_manifest_file(
    repo_fd: int,
    snapshot_fd: int,
    commit_hash: str,
    path_parts: tuple[str, ...],
    expected_hash: str,
) -> int:
    parent_fd = _open_nested_dir(snapshot_fd, path_parts[:-1])
    try:
        metadata = _lstat(parent_fd, path_parts[-1])
        if metadata is None:
            raise FileNotFoundError("/".join(path_parts))
        if stat.S_ISREG(metadata.st_mode):
            return os.open(path_parts[-1], _READ_FLAGS, dir_fd=parent_fd)
        if not stat.S_ISLNK(metadata.st_mode):
            raise CachePathError("manifest path is not a file or cache symlink")
        target = os.readlink(path_parts[-1], dir_fd=parent_fd)
        resolved = _resolved_link_parts(commit_hash, path_parts[:-1], target)
        if resolved != ("blobs", expected_hash):
            raise CachePathError("snapshot symlink does not target its exact blob")
        blobs_fd = _open_child_dir(repo_fd, "blobs")
        try:
            return os.open(expected_hash, _READ_FLAGS, dir_fd=blobs_fd)
        finally:
            os.close(blobs_fd)
    finally:
        os.close(parent_fd)


def inspect_snapshot(
    repo_root: Path,
    commit_hash: str,
    manifest_files: list[dict],
    manifest_directories: Optional[list[str]] = None,
) -> dict:
    expected_files: dict[str, tuple[str, int, bool]] = {}
    expected_directories: set[str] = set()
    for item in manifest_files:
        path_parts = safe_relative_parts(item["path"], "manifest path")
        path = "/".join(path_parts)
        expected_hash = item.get("sha256") if item.get("is_lfs") else item.get("blob_id")
        expected_files[path] = (
            expected_hash,
            item["size"],
            bool(item.get("is_lfs")),
        )
        for index in range(1, len(path_parts)):
            expected_directories.add("/".join(path_parts[:index]))
    if manifest_directories is not None:
        for directory in manifest_directories:
            expected_directories.add(
                "/".join(safe_relative_parts(directory, "manifest directory"))
            )

    with _opened_repo(repo_root) as (_parent_fd, repo_fd):
        snapshots_fd = _open_child_dir(repo_fd, "snapshots")
        try:
            snapshot_metadata = _lstat(snapshots_fd, commit_hash)
            if snapshot_metadata is None:
                raise FileNotFoundError(commit_hash)
            if not stat.S_ISDIR(snapshot_metadata.st_mode):
                raise CachePathError("snapshot is not a real directory")
            snapshot_fd = _open_child_dir(snapshots_fd, commit_hash)
            try:
                local_entries = _walk_snapshot(snapshot_fd)
                mismatches: list[str] = []
                missing: list[str] = []
                errors: list[str] = []
                verified = 0
                skipped = 0
                for directory in sorted(expected_directories):
                    entry_type = local_entries.get(directory)
                    if entry_type is None:
                        missing.append(directory)
                    elif entry_type != "directory":
                        errors.append(f"{directory}: expected a directory")
                    else:
                        skipped += 1

                for path, (expected_hash, expected_size, is_lfs) in expected_files.items():
                    entry_type = local_entries.get(path)
                    if entry_type is None:
                        missing.append(path)
                        continue
                    if entry_type not in {"file", "symlink"}:
                        errors.append(f"{path}: expected a regular file")
                        continue
                    try:
                        descriptor = _open_manifest_file(
                            repo_fd,
                            snapshot_fd,
                            commit_hash,
                            safe_relative_parts(path, "manifest path"),
                            expected_hash,
                        )
                        try:
                            valid, detail = _hash_descriptor(
                                descriptor,
                                expected_size=expected_size,
                                expected_hash=expected_hash,
                                is_lfs=is_lfs,
                            )
                        finally:
                            os.close(descriptor)
                    except (OSError, CachePathError) as exc:
                        errors.append(f"{path}: cannot read safely: {exc}")
                        continue
                    if valid:
                        verified += 1
                    else:
                        mismatches.append(f"{path}: {detail}")

                expected_entries = set(expected_files) | expected_directories
                extra = sorted(set(local_entries) - expected_entries)
                current_snapshot = _lstat(snapshots_fd, commit_hash)
                if (
                    current_snapshot is None
                    or not _same_identity(
                        current_snapshot,
                        _identity(snapshot_metadata),
                    )
                ):
                    errors.append("snapshot changed during verification")
                return {
                    "verified": verified,
                    "skipped": skipped,
                    "total": len(expected_entries),
                    "mismatches": mismatches,
                    "missing": missing,
                    "extra": extra,
                    "errors": errors,
                    "valid": not (mismatches or missing or extra or errors),
                }
            finally:
                os.close(snapshot_fd)
        finally:
            os.close(snapshots_fd)


def _inspect_blob_for_cleanup(
    blobs_fd: int,
    blob_name: str,
    *,
    expected_size: int,
    is_lfs: bool,
) -> tuple[bool, Optional[_EntryIdentity]]:
    metadata = _lstat(blobs_fd, blob_name)
    if metadata is None:
        return False, None
    entry_identity = _identity(metadata)
    if not stat.S_ISREG(metadata.st_mode):
        return False, entry_identity
    try:
        descriptor = os.open(blob_name, _READ_FLAGS, dir_fd=blobs_fd)
    except OSError:
        return False, entry_identity
    try:
        opened = os.fstat(descriptor)
        if not _same_identity(opened, entry_identity):
            return False, None
        valid, _detail = _hash_descriptor(
            descriptor,
            expected_size=expected_size,
            expected_hash=blob_name,
            is_lfs=is_lfs,
        )
        after = os.fstat(descriptor)
        if not _same_identity(after, entry_identity):
            return False, None
        return valid, _identity(after)
    finally:
        os.close(descriptor)


def _ref_to_remove(
    repo_fd: int,
    revision_parts: Optional[tuple[str, ...]],
    commit_hash: str,
) -> Optional[tuple[int, str, _EntryIdentity]]:
    if revision_parts is None:
        return None
    try:
        refs_fd = _open_child_dir(repo_fd, "refs")
    except FileNotFoundError:
        return None
    try:
        try:
            parent_fd = _open_nested_dir(refs_fd, revision_parts[:-1])
        except FileNotFoundError:
            return None
    finally:
        os.close(refs_fd)
    metadata = _lstat(parent_fd, revision_parts[-1])
    if metadata is None:
        os.close(parent_fd)
        return None
    if not stat.S_ISREG(metadata.st_mode):
        os.close(parent_fd)
        raise CachePathError("revision ref is not a regular file")
    descriptor = os.open(revision_parts[-1], _READ_FLAGS, dir_fd=parent_fd)
    stable = False
    try:
        opened = os.fstat(descriptor)
        if _same_identity(opened, _identity(metadata)):
            payload = os.pread(descriptor, 42, 0)
            after = os.fstat(descriptor)
            stable = _same_identity(after, _identity(metadata))
    finally:
        os.close(descriptor)
    if not stable:
        os.close(parent_fd)
        return None
    try:
        points_to_commit = payload.decode("ascii").strip() == commit_hash
    except UnicodeError:
        points_to_commit = False
    if not points_to_commit:
        os.close(parent_fd)
        return None
    return parent_fd, revision_parts[-1], _identity(after)


def purge_revision(
    repo_root: Path,
    commit_hash: str,
    requested_revision: str,
    *,
    manifest_files: list[dict],
    manifest_directories: Optional[list[str]] = None,
    cache_lock: Optional[CacheRevisionLock] = None,
) -> bool:
    lock, own_lock = _with_lock(
        repo_root,
        commit_hash,
        requested_revision,
        cache_lock,
    )
    try:
        lock.assert_owner()
        revision_parts = _revision_parts(requested_revision, commit_hash)
        try:
            inspection = inspect_snapshot(
                repo_root,
                commit_hash,
                manifest_files,
                manifest_directories,
            )
        except FileNotFoundError:
            inspection = {"valid": False}
        if inspection["valid"]:
            # A later successful publisher won the same commit/ref. A stale failure
            # must not remove its snapshot, ref, or shared blobs.
            return False

        removed = False
        with _opened_repo(repo_root) as (_parent_fd, repo_fd):
            blobs_fd = _open_child_dir(repo_fd, "blobs")
            snapshots_fd = _open_child_dir(repo_fd, "snapshots")
            try:
                # Validate/open the ref chain before making any mutation. A symlinked
                # refs component makes cleanup fail closed.
                ref = _ref_to_remove(repo_fd, revision_parts, commit_hash)
                snapshot_metadata = _lstat(snapshots_fd, commit_hash)
                snapshot_identity = (
                    _identity(snapshot_metadata)
                    if snapshot_metadata is not None
                    else None
                )
                invalid_blobs: list[tuple[str, _EntryIdentity]] = []
                for item in manifest_files:
                    is_lfs = item.get("is_lfs") is True
                    blob_name = item.get("sha256") if is_lfs else item.get("blob_id")
                    if not isinstance(blob_name, str):
                        continue
                    valid, blob_identity = _inspect_blob_for_cleanup(
                        blobs_fd,
                        blob_name,
                        expected_size=item["size"],
                        is_lfs=is_lfs,
                    )
                    if not valid and blob_identity is not None:
                        invalid_blobs.append((blob_name, blob_identity))

                lock.assert_owner()
                if ref is not None:
                    ref_parent_fd, ref_name, ref_identity = ref
                    try:
                        removed = (
                            _remove_if_same(
                                ref_parent_fd,
                                ref_name,
                                ref_identity,
                                require_unchanged_content=True,
                            )
                            or removed
                        )
                        _fsync_dir(ref_parent_fd)
                    finally:
                        os.close(ref_parent_fd)
                if snapshot_identity is not None:
                    removed = (
                        _remove_if_same(
                            snapshots_fd,
                            commit_hash,
                            snapshot_identity,
                        )
                        or removed
                    )
                    _fsync_dir(snapshots_fd)
                for blob_name, blob_identity in invalid_blobs:
                    removed = (
                        _remove_if_same(
                            blobs_fd,
                            blob_name,
                            blob_identity,
                            require_unchanged_content=True,
                        )
                        or removed
                    )
                if invalid_blobs:
                    _fsync_dir(blobs_fd)
                _fsync_dir(repo_fd)
            finally:
                os.close(snapshots_fd)
                os.close(blobs_fd)
        return removed
    finally:
        if own_lock:
            lock.release()


def purge_entire_repo(repo_root: Path) -> bool:
    lock = acquire_revision_lock(repo_root, "0" * 40, "__entire_repo__")
    try:
        lock.assert_owner()
        parent_fd = _open_directory_path(repo_root.parent)
        try:
            metadata = _lstat(parent_fd, repo_root.name)
            if metadata is None:
                return False
            if not stat.S_ISDIR(metadata.st_mode):
                raise CachePathError("model cache root is not a real directory")
            removed = _remove_if_same(
                parent_fd,
                repo_root.name,
                _identity(metadata),
            )
            if removed:
                _fsync_dir(parent_fd)
            return removed
        finally:
            os.close(parent_fd)
    finally:
        lock.release()
