"""The GCE image archive of a VM endpoint image, read before upload.

``chutes endpoint vm image upload`` registers an archive with its sha256, its size in bytes and
``disk_size_gb``, the real size of its one ``disk.raw`` in whole GiB, read from the tar header.
:func:`inspect` reads the file once: SHA-256 over the gzip bytes and, from the same stream, the
gunzipped tar, whose data blocks are skipped (never stored). It refuses what the validator
refuses after the upload, so a bad archive is never sent:

- the gzip holds a tar with exactly one member, ``disk.raw``, under an oldgnu header (magic
  ``"ustar  \\0"``, a valid header checksum), sparse (typeflag ``S``, the real size at offset 483,
  extension headers followed while ``isextended``) or regular (typeflag ``0``); numbers in octal
  or GNU base-256; then at least two zero blocks and only zero bytes to the end of the stream,
  whose length is a whole number of 512-byte blocks (GNU tar pads to its record size):
  ``archive_format_invalid``;
- its real size a whole number of GiB, at least 1 (``archive_disk_size_invalid``), and at most
  ``max_disk_gb`` when given (``archive_disk_too_large``).
"""

from __future__ import annotations

import gzip
import hashlib
import zlib
from pathlib import Path
from typing import Optional

GIB = 1024**3
BLOCK = 512
CHUNK = 1024 * 1024
MAGIC = b"ustar  \x00"
NAME = b"disk.raw"
# The format refusal code, then the size refusal codes.
FORMAT_INVALID = "archive_format_invalid"
SIZE_INVALID = "archive_disk_size_invalid"
TOO_LARGE = "archive_disk_too_large"
# The site validator's default per-image disk cap: it refuses a larger disk, so the client
# refuses it before uploading.
DEFAULT_MAX_DISK_GB = 32
# GNU tar's sparse map entries: 4 in the header, 21 per extension block.
HEADER_SPARSE = 4
EXTENSION_SPARSE = 21
MAX_EXTENSIONS = 65536


class ArchiveRefused(ValueError):
    """The archive is not a GCE image archive the site imports; ``code`` names why."""

    def __init__(self, code: str, text: str):
        self.code, self.text = code, text
        super().__init__(f"{text} ({code})")


def _format(text: str) -> ArchiveRefused:
    return ArchiveRefused(FORMAT_INVALID, text)


def number(field: bytes) -> int:
    """A tar number field: GNU base-256 (first byte 0x80) or octal digits ended by NUL or space."""
    if not field:
        raise _format("an empty number field")
    if field[0] & 0x80:
        if field[0] != 0x80:
            raise _format("a negative or malformed base-256 number")
        return int.from_bytes(field[1:], "big")
    text = field.rstrip(b"\x00 ").lstrip(b" ")
    if not text:
        return 0
    if any(byte not in b"01234567" for byte in text):
        raise _format("a number field is not octal")
    return int(text, 8)


def _checksum_ok(header: bytes) -> bool:
    try:
        stored = number(header[148:156])
    except ArchiveRefused:
        return False
    return stored == sum(header[:148]) + 8 * 32 + sum(header[156:])


class _Reader:
    """The tar stream, block by block, from a gzip stream whose compressed bytes are hashed."""

    def __init__(self, stream):
        self._stream = stream
        self._buffer = bytearray()
        self.total = 0

    def _fill(self, size: int) -> None:
        while len(self._buffer) < size:
            chunk = self._stream.read(CHUNK)
            if not chunk:
                return
            self._buffer.extend(chunk)

    def block(self) -> Optional[bytes]:
        """The next 512-byte block; None at the end; a partial block is a format refusal."""
        self._fill(BLOCK)
        if not self._buffer:
            return None
        if len(self._buffer) < BLOCK:
            raise _format("the tar stream ends in a partial block")
        data = bytes(self._buffer[:BLOCK])
        del self._buffer[:BLOCK]
        self.total += BLOCK
        return data

    def skip(self, count: int) -> None:
        """Skip ``count`` bytes (whole blocks of data), without keeping them."""
        while count > 0:
            self._fill(min(count, CHUNK))
            if not self._buffer:
                raise _format("the tar stream ends inside its member's data")
            take = min(count, len(self._buffer))
            del self._buffer[:take]
            count -= take
            self.total += take


class _Hashing:
    def __init__(self, raw):
        self._raw = raw
        self.hash, self.size = hashlib.sha256(), 0

    def read(self, size: int = -1) -> bytes:
        data = self._raw.read(size)
        if data:
            self.hash.update(data)
            self.size += len(data)
        return data


def _sparse_entries(block: bytes, offset: int, count: int) -> list:
    entries = []
    for index in range(count):
        start = offset + 24 * index
        field_offset, field_bytes = block[start : start + 12], block[start + 12 : start + 24]
        if not any(field_offset) and not any(field_bytes):
            continue
        entries.append((number(field_offset), number(field_bytes)))
    return entries


def _member(reader: _Reader, header: bytes) -> int:
    """One member's checks; returns its real size (data blocks skipped)."""
    if header[257:265] != MAGIC:
        raise _format('the tar header is not GNU tar\'s oldgnu format (magic "ustar  \\0")')
    if not _checksum_ok(header):
        raise _format("the tar header's checksum does not match")
    if header[:100].split(b"\x00", 1)[0] != NAME:
        raise _format("the archive's member is not named disk.raw")
    typeflag = header[156:157]
    stored = number(header[124:136])
    if typeflag == b"0":
        realsize = stored
    elif typeflag == b"S":
        realsize = number(header[483:495])
        entries = _sparse_entries(header, 386, HEADER_SPARSE)
        extended, extensions = header[482] != 0, 0
        while extended:
            extensions += 1
            if extensions > MAX_EXTENSIONS:
                raise _format("too many sparse extension headers")
            block = reader.block()
            if block is None:
                raise _format("the tar stream ends inside a sparse extension header")
            entries += _sparse_entries(block, 0, EXTENSION_SPARSE)
            extended = block[504] != 0
        if sum(size for _, size in entries) != stored or any(
            start + size > realsize for start, size in entries
        ):
            raise _format("the sparse map does not match the member's data")
    else:
        raise _format("the archive's member is neither a regular nor a sparse file")
    reader.skip(stored + (-stored % BLOCK))
    return realsize


def read_tar(stream) -> int:
    """The real size of the one ``disk.raw`` of a tar stream, the stream read to its end."""
    reader = _Reader(stream)
    header = reader.block()
    if header is None or not any(header):
        raise _format("the archive holds no member")
    realsize = _member(reader, header)
    zeros = 0
    while True:
        block = reader.block()
        if block is None:
            break
        if any(block):
            raise _format(
                "the archive holds more than one member, or bytes after its end blocks"
                if zeros < 2
                else "the archive has a non-zero byte after its end blocks"
            )
        zeros += 1
    if zeros < 2:
        raise _format("the archive does not end with two zero blocks")
    return realsize


def disk_size_gb(realsize: int, max_disk_gb: Optional[int] = DEFAULT_MAX_DISK_GB) -> int:
    if realsize <= 0 or realsize % GIB:
        raise ArchiveRefused(SIZE_INVALID, "disk.raw's size is not a whole number of GiB")
    gb = realsize // GIB
    if max_disk_gb is not None and gb > max_disk_gb:
        raise ArchiveRefused(
            TOO_LARGE, f"disk.raw is {gb} GiB; the site takes at most {max_disk_gb} GiB"
        )
    return gb


def inspect_stream(raw, max_disk_gb: Optional[int] = DEFAULT_MAX_DISK_GB) -> dict:
    """``{"archive_sha256", "archive_bytes", "disk_size_gb"}`` of a gzip'd tar read from ``raw``
    (a binary file object), or :class:`ArchiveRefused`."""
    hashing = _Hashing(raw)
    try:
        with gzip.GzipFile(fileobj=hashing, mode="rb") as plain:
            realsize = read_tar(plain)
            if plain.read(1):
                raise _format("the tar stream continues after its end")
    except (OSError, EOFError, zlib.error):
        raise _format("the archive is not a gzip stream") from None
    while hashing.read(CHUNK):
        pass
    return {
        "archive_sha256": hashing.hash.hexdigest(),
        "archive_bytes": hashing.size,
        "disk_size_gb": disk_size_gb(realsize, max_disk_gb),
    }


def inspect(path, max_disk_gb: Optional[int] = DEFAULT_MAX_DISK_GB) -> dict:
    """:func:`inspect_stream` of the file at ``path``."""
    with Path(path).open("rb") as stream:
        return inspect_stream(stream, max_disk_gb)
