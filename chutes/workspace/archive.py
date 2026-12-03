"""The ``/app/workspace`` path contract: capture, change detection, safe restore.

A checkpoint's plaintext is one zlib-compressed POSIX (pax) tar with exactly these members:
``workspace`` (the folder); ``workspace/...`` (regular files, folders, hard links within the tree
and symbolic links that stay inside it, extracted in place); ``links/...`` (every other symbolic
link, never extracted: recreated verbatim after every other member is in place).

Sockets, pipes and devices are counted, not saved. Modes are kept without setuid, setgid or sticky
bits; modification times are kept; ownership is never restored (UID 1000 owns the tree). Nothing
outside the workspace is saved. A name too long for the restore's staging folder
(``longest_name``) fails the capture, so every save is restorable. The restore never uses tarfile's
extraction: every parent must be a real folder this extraction made, regular files are created
exclusively without following links, and hard links name only files already extracted
(``tarfile.data_filter`` also checks in-place members where the interpreter has it).
"""

import copy
import errno
import hashlib
import json
import os
import posixpath
import shutil
import stat
import tarfile
from pathlib import Path

from chutes.workspace.envelope import (
    HEADER_BYTES,
    MANIFEST_MAX_BYTES,
    MAX_PARTS,
    PART_RECORDS,
    RECORD_BYTES,
    TAG_BYTES,
    RestoreFailed,
    framing,
)

ROOT = Path("/app")
UID = GID = 1000
LINKS = "links"
WORKSPACE = "workspace"
RESERVE_BYTES = 256 * 1024 * 1024
WRITE_RECORDS = 64  # records in a full written part (64 MiB held in memory)
MODE_MASK = 0o777  # no setuid, setgid or sticky bit survives a restore
COPY_BYTES = 1024 * 1024
PATH_MAX = 4096  # Linux: the bytes of a path argument, its terminating NUL included
_DATA_FILTER = getattr(tarfile, "data_filter", None)


class ArchiveFailure(Exception):
    """A fixed code (``unreadable_files`` or ``insufficient_space``)."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


class Layout:
    """The workspace paths under one root (/app in the image)."""

    def __init__(self, root=ROOT, uid=UID, gid=GID):
        root = Path(root)
        self.root = root
        self.workspace = root / WORKSPACE
        self.restore = root / ".chutes-restore"
        self.uid, self.gid = uid, gid


def longest_name(layout):
    """The longest name (bytes, relative to the workspace) that a restore can create.

    The restore creates every entry under ``<restore>/workspace/``, a longer
    prefix than the capture's ``<root>/workspace/`` (16 bytes more), and Linux
    refuses a path of PATH_MAX bytes or more. The capture refuses any longer
    name, so it never commits a head that no restore can create.
    """
    return PATH_MAX - 1 - len(os.fsencode(str(layout.restore / WORKSPACE))) - 1


def unusable(layout, environ):
    """None when the path contract holds, else ``workspace_unusable``.

    ``CHUTES_WORKSPACE`` names exactly the workspace; this process is the
    workspace's owner; the root is a real, writable directory; an existing
    workspace is a real directory owned by the owner, on the root's
    filesystem. An absent workspace is created later by a genesis run only.
    """
    if environ.get("CHUTES_WORKSPACE") != str(layout.workspace):
        return "workspace_unusable"
    try:
        if os.geteuid() != layout.uid:
            return "workspace_unusable"
        root = os.lstat(layout.root)
        if not stat.S_ISDIR(root.st_mode) or not os.access(layout.root, os.W_OK | os.X_OK):
            return "workspace_unusable"
        try:
            info = os.lstat(layout.workspace)
        except FileNotFoundError:
            return None
        if (
            not stat.S_ISDIR(info.st_mode)
            or (info.st_uid, info.st_gid) != (layout.uid, layout.gid)
            or info.st_dev != root.st_dev
        ):
            return "workspace_unusable"
    except OSError:
        return "workspace_unusable"
    return None


def ensure_workspace(layout):
    """A genesis run's workspace: the image's folder, else a new one (0700)."""
    try:
        os.mkdir(layout.workspace, 0o700)
    except FileExistsError:
        pass
    if not stat.S_ISDIR(os.lstat(layout.workspace).st_mode):
        raise OSError(errno.ENOTDIR, "workspace")
    os.chmod(layout.workspace, 0o700)


def fingerprint(layout):
    """Digest of the workspace's names, types, modes, sizes, mtimes and inodes (a link adds its
    target), so a change to metadata alone is a change. None means the walk failed, which counts
    as changed so the checkpoint reports why it cannot save.
    """
    digest = hashlib.sha256()
    base = str(layout.workspace)

    def entry(label, path):
        info = os.lstat(path)
        values = [label, stat.S_IFMT(info.st_mode), stat.S_IMODE(info.st_mode)]
        if stat.S_ISLNK(info.st_mode):
            values.append(os.readlink(path))
        values += [info.st_size, info.st_mtime_ns, info.st_ino]
        # ASCII escapes keep a name that is not UTF-8 (surrogate-escaped) encodable.
        digest.update(json.dumps(values).encode() + b"\n")

    def fail(error):
        raise error

    try:
        if not os.path.lexists(base):
            digest.update(b"absent workspace\n")
            return digest.hexdigest()
        entry(WORKSPACE, base)
        for root, folders, files in os.walk(base, onerror=fail):
            folders.sort()
            relative = os.path.relpath(root, base)
            for name in sorted([*folders, *files]):
                label = name if relative == "." else f"{relative}/{name}"
                try:
                    entry(f"{WORKSPACE}/{label}", os.path.join(root, name))
                except FileNotFoundError:
                    continue
    except OSError:
        return None
    return digest.hexdigest()


def _renamed(member, **changes):
    item = copy.copy(member)
    for name, value in changes.items():
        setattr(item, name, value)
    return item


def _inside(relative, target):
    """True when link ``relative -> target`` names a path inside the tree."""
    if not target or target.startswith("/") or "\x00" in target:
        return False
    resolved = posixpath.normpath(posixpath.join(posixpath.dirname(relative), target))
    return resolved != ".." and not resolved.startswith("../") and not resolved.startswith("/")


def _filter_accepts(member, destination):
    if _DATA_FILTER is None:
        return True
    try:
        _DATA_FILTER(member, destination)
    except tarfile.FilterError:
        return False
    return True


def place_link(workspace):
    """The tar entry of a workspace link: ``workspace/<path>`` for a link that stays inside the
    tree (extracted in place), else ``links/<path>``, which the restore recreates verbatim only
    after every other member, so no member is ever written through one.
    """

    def place(entry):
        relative = entry.name.split("/", 1)[1]
        if _inside(relative, entry.linkname) and _filter_accepts(
            _renamed(entry, name=relative), workspace
        ):
            return entry
        return _renamed(entry, name=f"{LINKS}/{relative}")

    return place


def _failure(error):
    """A full disk is a space failure; any other file error means unreadable."""
    if error.errno in {errno.ENOSPC, errno.EDQUOT}:
        return ArchiveFailure("insufficient_space")
    return ArchiveFailure("unreadable_files")


def _unreadable(error):
    # os.walk's onerror: a folder removed during the walk is simply gone.
    if not isinstance(error, FileNotFoundError):
        raise _failure(error)


def _owned(entry):
    # Ownership is never saved or restored; modes lose their high bits.
    entry.uid = entry.gid = 0
    entry.uname = entry.gname = ""
    entry.mode &= MODE_MASK
    return entry


def add_tree(archive, base, stats, link_entry=None, longest=None):
    """Add the workspace without following links; links stay links.

    A folder that cannot be listed or a file that cannot be read fails the whole checkpoint
    (``unreadable_files``), as does a name longer than ``longest`` bytes (no restore could create
    it); a file deleted during the walk is left out.
    """
    base = str(base)
    try:
        if not stat.S_ISDIR(os.lstat(base).st_mode):
            raise ArchiveFailure("unreadable_files")
        archive.addfile(_owned(archive.gettarinfo(base, arcname=WORKSPACE)))
    except OSError as error:
        raise _failure(error) from None
    for root, directories, files in os.walk(base, onerror=_unreadable, followlinks=False):
        directories.sort()
        relative = os.path.relpath(root, base)
        for name in [*directories, *sorted(files)]:
            path = os.path.join(root, name)
            label = name if relative == "." else f"{relative}/{name}"
            arcname = f"{WORKSPACE}/{label}"
            try:
                info = os.lstat(path)
            except FileNotFoundError:
                continue
            except OSError as error:
                raise _failure(error) from None
            saved = stat.S_IFMT(info.st_mode) in {stat.S_IFDIR, stat.S_IFLNK, stat.S_IFREG}
            if saved and longest is not None and len(os.fsencode(label)) > longest:
                raise ArchiveFailure("unreadable_files")  # saved, it could never be restored
            if stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
                # A folder that cannot be listed fails in os.walk's onerror.
                try:
                    entry = archive.gettarinfo(path, arcname=arcname)
                    if entry.issym() and link_entry is not None:
                        entry = link_entry(entry)
                    archive.addfile(_owned(entry))
                except FileNotFoundError:
                    continue
                except OSError as error:
                    raise _failure(error) from None
            elif stat.S_ISREG(info.st_mode):
                try:
                    # Never follow a link or block on a pipe swapped in after lstat.
                    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                    with os.fdopen(descriptor, "rb") as source:
                        entry = archive.gettarinfo(arcname=arcname, fileobj=source)
                        if entry.islnk():  # A second name for an archived file.
                            archive.addfile(_owned(entry))
                            continue
                        if not entry.isreg():
                            raise ArchiveFailure("unreadable_files")
                        # tarfile raises if the file shrinks while it is copied.
                        archive.addfile(_owned(entry), source)
                except FileNotFoundError:
                    continue
                except OSError as error:
                    raise _failure(error) from None
                stats["files"] += 1
                stats["bytes"] += entry.size
            else:
                stats["special"] += 1


# --- Sizes ---------------------------------------------------------------------


def _round(size):
    return -(-size // tarfile.BLOCKSIZE) * tarfile.BLOCKSIZE


def _member_bound(name, link, size):
    # A pax header block and its records (path, linkpath, mtime and the
    # owner's names, each at most a few times its UTF-8 length), the ustar
    # header and the padded data.
    pax = 3 * (len(os.fsencode(name)) + len(os.fsencode(link))) + 1024
    return 2 * tarfile.BLOCKSIZE + _round(pax) + _round(size)


def tar_bound(workspace):
    """An upper bound of the tar stream for a fresh walk of the workspace."""
    total = 2 * tarfile.RECORDSIZE + _member_bound(WORKSPACE, "", 0)
    for root, folders, files in os.walk(workspace):
        relative = os.path.relpath(root, workspace)
        for name in [*folders, *files]:
            path = os.path.join(root, name)
            label = f"{WORKSPACE}/{name if relative == '.' else relative + '/' + name}"
            try:
                info = os.lstat(path)
                link = os.readlink(path) if stat.S_ISLNK(info.st_mode) else ""
            except OSError:
                continue
            size = info.st_size if stat.S_ISREG(info.st_mode) else 0
            total += _member_bound(label, link, size)
    # Files may grow between this walk and the archive's own.
    return total + total // 100 + 16 * 1024 * 1024


def deflate_bound(size):
    # zlib's compressBound for one stream finished once, plus its framing.
    return size + (size >> 12) + (size >> 14) + (size >> 25) + 13 + 64


def layout_parts(plaintext, write_records=None):
    """(records per full part, declared part sizes) for ``plaintext`` bytes.

    Each declared size is the ciphertext length (``framing``) of the plaintext bytes its part
    takes, the most the part may carry. None when no layout fits the contract (``MAX_PARTS``
    parts of at most ``PART_RECORDS`` records).
    """
    records = write_records or WRITE_RECORDS
    while -(-plaintext // (records * RECORD_BYTES)) > MAX_PARTS:
        if records == PART_RECORDS:
            return records, None
        records = min(PART_RECORDS, records * 2)
    full = records * RECORD_BYTES
    count = max(1, -(-plaintext // full))
    sizes = [framing(full)] * (count - 1)
    sizes.append(framing(plaintext - full * (count - 1)))
    return records, sizes


def manifest_bound(parts):
    return min(MANIFEST_MAX_BYTES, HEADER_BYTES + TAG_BYTES + 1024 + 192 * parts)


# --- Restore -------------------------------------------------------------------


def name_ok(name):
    """A relative name of real components; any POSIX name, as the capture takes.

    A component may hold any byte but ``/`` and NUL (a backslash included:
    it is an ordinary character on Linux); only empty, ``.`` and ``..``
    components and absolute names are refused.
    """
    parts = name.split("/")
    return (
        bool(name)
        and not name.startswith("/")
        and "\x00" not in name
        and all(part not in {"", ".", ".."} for part in parts)
    )


def clear(path, strict=False):
    """Remove a path whatever it is, never following a link.

    Staging is cleared best effort; ``strict`` raises the first failure instead
    (the switch must know the image's folder is gone).
    """
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return
    if not stat.S_ISDIR(info.st_mode):
        os.unlink(path)
        return
    # A restored or image folder may be read-only; open every folder first (never via a link).
    if strict:
        os.chmod(path, 0o700)
    for root, folders, _ in os.walk(path, followlinks=False):
        for name in folders:
            folder = os.path.join(root, name)
            try:
                if stat.S_ISDIR(os.lstat(folder).st_mode):
                    os.chmod(folder, 0o700)
            except OSError:
                if strict:
                    raise
    shutil.rmtree(path, ignore_errors=not strict)


def _parent(workspace, relative):
    """The member's folder, reached through real folders only."""
    folder = workspace
    for part in relative.split("/")[:-1]:
        folder = folder / part
        try:
            if not stat.S_ISDIR(os.lstat(folder).st_mode):
                raise RestoreFailed("unsafe_archive")
        except FileNotFoundError:
            raise RestoreFailed("unsafe_archive") from None
    return folder


def _write_file(archive, member, path, mode):
    source = archive.extractfile(member)
    descriptor = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
    )
    try:
        written = 0
        while True:
            chunk = source.read(COPY_BYTES)
            if not chunk:
                break
            view = memoryview(chunk)
            while view:
                count = os.write(descriptor, view)
                view = view[count:]
            written += len(chunk)
        if written != member.size:
            raise RestoreFailed("format_invalid")
        os.fchmod(descriptor, mode)
        os.utime(descriptor, (member.mtime, member.mtime))
    finally:
        os.close(descriptor)


def extract(decoder, staging):
    """Extract exactly the mapped members into ``staging/workspace``.

    Returns the regular files' count and bytes. Anything unexpected is
    ``unsafe_archive``: a name outside the map, a repeated name, a member
    before its folder or under a link, a hard link to a file not extracted
    first, an in-place link leaving the tree, or a special file.
    """
    stats = {"files": 0, "bytes": 0}
    seen, files, links, folders = set(), set(), [], []
    workspace = Path(staging) / WORKSPACE
    root_mtime = None
    with tarfile.open(fileobj=decoder, mode="r|", errorlevel=1) as archive:
        for member in archive:
            name = member.name
            if not name_ok(name) or name in seen:
                raise RestoreFailed("unsafe_archive")
            seen.add(name)
            if name == WORKSPACE:
                if not member.isdir():
                    raise RestoreFailed("unsafe_archive")
                os.mkdir(workspace, 0o700)
                root_mtime = member.mtime
                continue
            if name.startswith(LINKS + "/"):
                target = member.linkname
                if not member.issym() or not target or "\x00" in target:
                    raise RestoreFailed("unsafe_archive")
                links.append((name[len(LINKS) + 1 :], target, member.mtime))
                continue
            if not name.startswith(WORKSPACE + "/") or root_mtime is None:
                raise RestoreFailed("unsafe_archive")
            relative = name[len(WORKSPACE) + 1 :]
            mapped = _renamed(member, name=relative)
            if member.islnk():
                target = member.linkname
                if not target.startswith(WORKSPACE + "/") or target not in files:
                    raise RestoreFailed("unsafe_archive")
                mapped.linkname = target[len(WORKSPACE) + 1 :]
            elif member.issym():
                if not _inside(relative, member.linkname):
                    raise RestoreFailed("unsafe_archive")
            elif not (member.isreg() or member.isdir()):
                raise RestoreFailed("unsafe_archive")
            if not _filter_accepts(mapped, str(workspace)):
                raise RestoreFailed("unsafe_archive")
            path = _parent(workspace, relative) / relative.rsplit("/", 1)[-1]
            mode = member.mode & MODE_MASK
            try:
                if member.isdir():
                    os.mkdir(path, 0o700)
                    folders.append((relative, mode, member.mtime))
                elif member.isreg():
                    _write_file(archive, member, path, mode)
                    files.add(name)
                    stats["files"] += 1
                    stats["bytes"] += member.size
                elif member.islnk():
                    os.link(workspace / mapped.linkname, path, follow_symlinks=False)
                else:
                    os.symlink(member.linkname, path)
                    os.utime(path, (member.mtime, member.mtime), follow_symlinks=False)
            except FileExistsError:
                raise RestoreFailed("unsafe_archive") from None
    if root_mtime is None:
        raise RestoreFailed("format_invalid")
    _place_links(workspace, links)
    # Folder modes and times last, deepest first: extraction changed them.
    for relative, mode, mtime in sorted(folders, key=lambda item: item[0].count("/"), reverse=True):
        path = workspace / relative
        os.chmod(path, mode)
        os.utime(path, (mtime, mtime))
    os.chmod(workspace, 0o700)
    os.utime(workspace, (root_mtime, root_mtime))
    return stats


def _place_links(workspace, links):
    """Recreate the links filed under links/, after every other member.

    Nothing is extracted after them, so no member is written through one.
    Each goes into a folder this extraction created, reached without passing
    through any link, and never replaces an entry; os.symlink never follows
    or opens its target. Each keeps its saved mtime (set on the link itself).
    """
    for relative, target, mtime in links:
        if not name_ok(relative):
            raise RestoreFailed("unsafe_archive")
        path = _parent(workspace, relative) / relative.rsplit("/", 1)[-1]
        try:
            os.symlink(target, path)
        except FileExistsError:
            raise RestoreFailed("unsafe_archive") from None
        os.utime(path, (mtime, mtime), follow_symlinks=False)


def switch(layout, restored):
    """Replace the image's workspace with the restored tree.

    The image's folder is removed, never renamed: in a job's container it is a lower overlayfs
    folder, and rename(2) of one fails with EXDEV without redirect_dir. The owner opens every
    folder first, so an image folder without owner write access is removed all the same; nothing
    is followed through a link, and any failure raises before the rename.
    """
    if os.path.lexists(layout.workspace):
        if not stat.S_ISDIR(os.lstat(layout.workspace).st_mode):
            raise OSError(errno.ENOTDIR, "workspace")
        clear(layout.workspace, strict=True)
    os.rename(restored, layout.workspace)
