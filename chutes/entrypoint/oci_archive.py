"""The OCI image-layout archive scanner of ``chutes image upload``.

It applies the Chutes image build service's rules for an uploaded archive, with no registry, to
the owner's plaintext image and, before any upload, to the client's own encrypted output.

* Accepted members: the regular files ``oci-layout``, ``index.json`` and ``blobs/sha256/<hex>``,
  and the directories ``blobs/`` and ``blobs/sha256/``. Docker's ``manifest.json`` and
  ``repositories`` are tolerated as regular files of at most 4 MiB and never interpreted. Every
  other member type, path and duplicate is refused. A POSIX ``x`` header is read (at most 64 KiB)
  for its ``path`` and ``size`` only.
* Every blob's sha256 equals its name; the archive's own sha256 is computed over every byte.
* ``index.json`` names exactly one image: a linux/amd64 image manifest, directly or through one
  nested index that names exactly one linux/amd64 image manifest.
* A Docker v1 ``docker-archive`` is refused.

Refusals are :class:`ArchiveRefusal` with the upload API's detail codes:
``unsupported_archive``, ``platform_not_amd64``, ``digest_mismatch``, ``bounds``.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator, Optional

BLOCK = 512
CHUNK = 1024 * 1024
PAX_LIMIT = 64 * 1024
MANIFEST_LIMIT = 4 * 1024 * 1024
FILE_LIMIT = MANIFEST_LIMIT  # index.json, oci-layout and docker save's compatibility files
CONFIG_LIMIT = 1024 * 1024
LAYOUT_FILES = ("oci-layout", "index.json")
COMPAT_FILES = ("manifest.json", "repositories")
DIRECTORIES = ("blobs", "blobs/sha256")
OCI_INDEX = "application/vnd.oci.image.index.v1+json"
DOCKER_LIST = "application/vnd.docker.distribution.manifest.list.v2+json"
OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
DOCKER_MANIFEST = "application/vnd.docker.distribution.manifest.v2+json"
INDEX_TYPES = (OCI_INDEX, DOCKER_LIST)
MANIFEST_TYPES = (OCI_MANIFEST, DOCKER_MANIFEST)
ACCEPTED = (
    "an OCI image-layout archive holds only the regular files oci-layout, index.json and "
    "blobs/sha256/<hex> and the directories blobs/ and blobs/sha256/; Docker's manifest.json and "
    "repositories are tolerated as regular files of at most 4 MiB and never interpreted"
)
_BLOB = re.compile(r"^blobs/sha256/([0-9a-f]{64})$")
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
# Docker v1 docker-archive members: <id>/, <id>/layer.tar, <id>/json, <id>/VERSION, <config>.json.
_DOCKER_V1 = re.compile(r"^[0-9a-f]{64}(?:\.json|/(?:layer\.tar|json|VERSION)?)?$")
_PRINTABLE = re.compile(r"^[\x21-\x7e]{1,255}$")
DOCKER_ARCHIVE = (
    f"this is a Docker v1 docker-archive, not an OCI image layout: {ACCEPTED}; save the image with "
    "Docker 25 or later (docker save) or docker buildx build --output type=oci"
)


class ArchiveRefusal(ValueError):
    """An archive refusal with the upload API's detail code (``unsupported_archive``,
    ``platform_not_amd64``, ``digest_mismatch``, ``bounds``)."""

    def __init__(self, message: str, code: str = "unsupported_archive"):
        self.code, self.text = code, message
        super().__init__(f"Archive refused ({code}): {message}")


def _refuse(message: str, code: str = "unsupported_archive") -> ArchiveRefusal:
    return ArchiveRefusal(message, code)


def _member_refused(what: str) -> ArchiveRefusal:
    """A member refusal, stating the accepted members."""
    return _refuse(f"{what}: {ACCEPTED}")


def _shown(name: str) -> str:
    """A member name for an error message: printable ASCII, at most 80 characters."""
    cleaned = "".join(ch if "\x20" <= ch <= "\x7e" else "?" for ch in name)
    return cleaned[:80]


@dataclass(frozen=True)
class Member:
    offset: int
    size: int


@dataclass
class Scan:
    """What the scan verified: each blob's place in the file, ``index.json`` and the archive's
    sha256 (hex) and size."""

    path: Path
    blobs: dict
    index: bytes
    sha256: str
    size: int

    def read(self, digest: str, *, limit: Optional[int] = None) -> bytes:
        """A whole blob (bounded), digest-checked again as it is read back."""
        member = self.member(digest)
        if limit is not None and member.size > limit:
            raise _refuse(f"the blob {_shown(digest)} exceeds its bound", "bounds")
        data = b"".join(self.chunks(digest))
        if "sha256:" + hashlib.sha256(data).hexdigest() != digest:
            raise _refuse("a blob changed while it was read", "digest_mismatch")
        return data

    def member(self, digest) -> Member:
        member = self.blobs.get(digest) if isinstance(digest, str) else None
        if member is None:
            raise _refuse(f"the archive lacks the blob {_shown(str(digest))}")
        return member

    def chunks(self, digest: str) -> Iterator[bytes]:
        """A blob's bytes by offset from the scanned file; the caller checks the digest."""
        member = self.member(digest)
        with open(self.path, "rb") as handle:
            handle.seek(member.offset)
            remaining = member.size
            while remaining:
                data = handle.read(min(CHUNK, remaining))
                if not data:
                    raise _refuse("the archive is truncated")
                remaining -= len(data)
                yield data


class _Reader:
    """Sequential reads of the file that hash every byte and count its position."""

    def __init__(self, handle, tick: Optional[Callable[[int], None]]):
        self.handle = handle
        self.tick = tick
        self.hasher = hashlib.sha256()
        self.position = 0

    def _account(self, data: bytes) -> None:
        self.hasher.update(data)
        self.position += len(data)
        if self.tick is not None:
            self.tick(len(data))

    def block(self) -> Optional[bytes]:
        data = self.handle.read(BLOCK)
        if not data:
            return None
        if len(data) != BLOCK:
            raise _refuse("the archive is truncated")
        self._account(data)
        return data

    def chunks(self, size: int) -> Iterator[bytes]:
        remaining = size
        while remaining:
            data = self.handle.read(min(CHUNK, remaining))
            if not data:
                raise _refuse("the archive is truncated")
            self._account(data)
            remaining -= len(data)
            yield data

    def skip(self, size: int) -> None:
        for _ in self.chunks(size):
            pass

    def drain(self) -> None:
        while data := self.handle.read(CHUNK):
            self._account(data)


def _octal(field_bytes: bytes, what: str) -> int:
    if field_bytes[:1] and field_bytes[0] & 0x80:
        raise _refuse(f"the archive uses an unsupported {what} encoding")
    text = field_bytes.split(b"\0", 1)[0].strip(b" ")
    if not text:
        return 0
    if not re.fullmatch(rb"[0-7]+", text):
        raise _refuse("the archive is not a tar archive")
    return int(text, 8)


def _checksum_ok(header: bytes) -> bool:
    stored = _octal(header[148:156], "checksum")
    unsigned = sum(header[:148]) + 8 * 0x20 + sum(header[156:])
    signed = sum((b - 256 if b > 127 else b) for b in header[:148] + b" " * 8 + header[156:])
    return stored in (unsigned, signed)


def _text(raw: bytes) -> str:
    try:
        return raw.split(b"\0", 1)[0].decode("ascii")
    except UnicodeDecodeError:
        raise _refuse("a member name is not ASCII") from None


def _pax(data: bytes) -> dict:
    """The records of a POSIX ``x`` header (``"<len> <key>=<value>\\n"``)."""
    records: dict = {}
    position = 0
    while position < len(data):
        space = data.find(b" ", position)
        if space < 0 or not data[position:space].isdigit():
            raise _refuse("the archive has a malformed extended header")
        length = int(data[position:space])
        record = data[position : position + length]
        if length <= space - position or len(record) != length or not record.endswith(b"\n"):
            raise _refuse("the archive has a malformed extended header")
        key, separator, value = record[space - position + 1 : -1].partition(b"=")
        if not separator:
            raise _refuse("the archive has a malformed extended header")
        try:
            records[key.decode("utf-8")] = value.decode("utf-8")
        except UnicodeDecodeError:
            raise _refuse("the archive has a malformed extended header") from None
        position += length
    return records


def _first_bytes(path: Path) -> bytes:
    with open(path, "rb") as handle:
        return handle.read(6)


def scan(path, *, tick: Optional[Callable[[int], None]] = None) -> Scan:
    """Stream the archive's members and verify them (module docstring); the ``Scan``, or
    :class:`ArchiveRefusal` (``unsupported_archive``, ``digest_mismatch``, ``bounds``)."""
    path = Path(path)
    head = _first_bytes(path)
    if head.startswith(b"\x1f\x8b") or head.startswith(b"\x28\xb5\x2f\xfd"):
        raise _refuse("the archive is compressed; use the uncompressed tar of the OCI layout")
    blobs: dict = {}
    files: dict = {}
    seen: set = set()
    with open(path, "rb") as handle:
        reader = _Reader(handle, tick)
        pending: Optional[dict] = None
        first = True
        while True:
            header = reader.block()
            if header is None:
                raise _refuse("the archive is truncated (no end-of-archive marker)")
            if header == b"\0" * BLOCK:
                if first:
                    raise _refuse("the archive is empty")
                break
            if not _checksum_ok(header):
                raise _refuse("the archive is not an uncompressed tar archive")
            first = False
            kind = header[156:157]
            size = _octal(header[124:136], "size")
            if kind == b"x":
                if pending is not None:
                    raise _refuse("the archive has two extended headers in a row")
                if size > PAX_LIMIT:
                    raise _refuse("the archive has an extended header over 64 KiB")
                data = b"".join(reader.chunks(size))
                reader.skip(-size % BLOCK)
                pending = _pax(data)
                continue
            name = _text(header[0:100])
            if header[257:263] == b"ustar\x00" and header[345:500].strip(b"\0"):
                name = _text(header[345:500]) + "/" + name
            if pending is not None:
                name = pending.get("path", name)
                if "size" in pending:
                    if not pending["size"].isdigit():
                        raise _refuse("the archive has a malformed extended header")
                    size = int(pending["size"])
                pending = None
            _member(reader, kind, name, size, seen, blobs, files)
        if pending is not None:
            raise _refuse("the archive ends after an extended header")
        reader.drain()
        archive_sha256 = reader.hasher.hexdigest()
        archive_size = reader.position
    if not all(name in files for name in LAYOUT_FILES):
        if "manifest.json" in files:
            raise _refuse(DOCKER_ARCHIVE)
        raise _member_refused(
            "the archive is not an OCI image layout: oci-layout and index.json are required"
        )
    try:
        layout = json.loads(files["oci-layout"])
    except ValueError:
        layout = None
    if not isinstance(layout, dict) or layout.get("imageLayoutVersion") != "1.0.0":
        raise _refuse("oci-layout is not an OCI image layout 1.0.0 marker")
    return Scan(path=path, blobs=blobs, index=files["index.json"], sha256=archive_sha256,
                size=archive_size)


def _member(reader: _Reader, kind: bytes, name: str, size: int, seen, blobs, files) -> None:
    """Check one member and read its bytes (bounded). One leading ``./`` is accepted (``tar -C
    LAYOUT -cf ARCHIVE .`` writes it): the name is read without it, and ``./`` itself is the
    layout's root directory. No other prefix or path form is."""
    if name.startswith("./"):
        name = name[2:]
        if name == "" and kind == b"5":
            if size:
                raise _refuse("a directory member has a size")
            _once(".", seen)
            return
    if kind in (b"1", b"2"):
        raise _member_refused(f"links are refused ({_shown(name)})")
    if kind in (b"3", b"4", b"6"):
        raise _member_refused(f"devices and FIFOs are refused ({_shown(name)})")
    if kind == b"5":
        normalized = name[:-1] if name.endswith("/") else name
        if normalized not in DIRECTORIES:
            if _DOCKER_V1.fullmatch(name):
                raise _refuse(DOCKER_ARCHIVE)
            raise _member_refused(
                f"a directory other than blobs/sha256 is refused ({_shown(name)})"
            )
        if size:
            raise _refuse("a directory member has a size")
        _once(normalized, seen)
        return
    if kind not in (b"0", b"\0"):
        raise _member_refused(f"the member type of {_shown(name)} is refused")
    if not _PRINTABLE.fullmatch(name):
        raise _member_refused(f"the member path {_shown(name)} is refused")
    _once(name, seen)
    blob = _BLOB.fullmatch(name)
    if blob:
        data_offset = reader.position
        hasher = hashlib.sha256()
        for chunk in reader.chunks(size):
            hasher.update(chunk)
        if hasher.hexdigest() != blob.group(1):
            raise _refuse(f"the blob {_shown(name)} does not match its name", "digest_mismatch")
        blobs["sha256:" + blob.group(1)] = Member(data_offset, size)
    elif name in LAYOUT_FILES or name in COMPAT_FILES:
        if size > FILE_LIMIT:
            raise _refuse(f"{name} is over 4 MiB", "bounds")
        files[name] = b"".join(reader.chunks(size))
    elif _DOCKER_V1.fullmatch(name):
        raise _refuse(DOCKER_ARCHIVE)
    else:
        raise _member_refused(f"the member path {_shown(name)} is refused")
    reader.skip(-size % BLOCK)


def _once(name: str, seen: set) -> None:
    if name in seen:
        raise _member_refused(f"the member {_shown(name)} appears twice")
    seen.add(name)


# --- the one image -------------------------------------------------------------------------------


def _amd64(platform: dict) -> bool:
    return (
        platform.get("os") == "linux"
        and platform.get("architecture") == "amd64"
        and platform.get("variant") in (None, "", "v1")
    )


@dataclass
class Image:
    """The archive's one linux/amd64 image: its manifest (exact bytes, digest, media type and
    document) and its config (exact bytes and document)."""

    manifest_bytes: bytes
    manifest_digest: str
    media_type: str
    manifest: dict
    config_bytes: bytes
    config: dict
    nested_index: Optional[str]


def _json(data: bytes, what: str) -> dict:
    try:
        document = json.loads(data)
    except (ValueError, UnicodeDecodeError):
        raise _refuse(f"{what} is not JSON") from None
    if not isinstance(document, dict):
        raise _refuse(f"{what} is not a JSON object")
    return document


def _descriptor(entry, what: str) -> str:
    if not isinstance(entry, dict) or not isinstance(entry.get("digest"), str):
        raise _refuse(f"{what} is not a descriptor")
    if not _DIGEST.fullmatch(entry["digest"]):
        raise _refuse(f"{what}'s digest is malformed", "digest_mismatch")
    if type(entry.get("size")) is not int or entry["size"] < 0:
        raise _refuse(f"{what}'s size is malformed")
    return entry["digest"]


def _sized(scanned: Scan, entry: dict, what: str) -> str:
    digest = _descriptor(entry, what)
    if scanned.member(digest).size != entry["size"]:
        raise _refuse(f"{what}'s descriptor size does not match its blob", "digest_mismatch")
    return digest


def image(scanned: Scan, *, direct_only: bool = False) -> Image:
    """The one linux/amd64 image manifest ``index.json`` names (directly, or through one nested
    index naming exactly one linux/amd64 image manifest; ``direct_only``: directly, an OCI image
    manifest, the uploaded archive's rule) and its config (at most 1 MiB, linux/amd64)."""
    index = _json(scanned.index, "index.json")
    manifests = index.get("manifests")
    if not isinstance(manifests, list) or len(manifests) != 1:
        raise _refuse("index.json must name exactly one image")
    entry = manifests[0]
    digest = _sized(scanned, entry, "index.json's entry")
    body = scanned.read(digest, limit=MANIFEST_LIMIT)
    document = _json(body, "a manifest")
    media_type = document.get("mediaType") or entry.get("mediaType")
    nested = None
    if media_type in INDEX_TYPES:
        if direct_only:
            raise _refuse("index.json must name the image manifest directly")
        children = document.get("manifests")
        if not isinstance(children, list):
            raise _refuse("the nested index has no manifests")
        for item in children:
            _descriptor(item, "a nested index entry")
            if item.get("mediaType") in INDEX_TYPES:
                raise _refuse("index.json names an index inside a nested index")
        amd64 = [item for item in children if _amd64(item.get("platform") or {})]
        if not amd64:
            raise _refuse("the index has no linux/amd64 manifest", "platform_not_amd64")
        if len(amd64) > 1:
            raise _refuse("the index names more than one linux/amd64 image manifest")
        nested, entry = digest, amd64[0]
        digest = _sized(scanned, entry, "the nested index's entry")
        body = scanned.read(digest, limit=MANIFEST_LIMIT)
        document = _json(body, "a manifest")
        media_type = document.get("mediaType") or entry.get("mediaType")
    elif isinstance(entry.get("platform"), dict) and not _amd64(entry["platform"]):
        raise _refuse("index.json's image is not linux/amd64", "platform_not_amd64")
    if media_type not in MANIFEST_TYPES or (direct_only and media_type != OCI_MANIFEST):
        raise _refuse("the image manifest has an unsupported media type")
    if document.get("schemaVersion") != 2 or not isinstance(document.get("layers"), list):
        raise _refuse("the image manifest is not a schema 2 image manifest")
    config_entry = document.get("config")
    config_digest = _sized(scanned, config_entry, "the manifest's config")
    config_bytes = scanned.read(config_digest, limit=CONFIG_LIMIT)
    config = _json(config_bytes, "the image config")
    if config.get("os") != "linux" or config.get("architecture") != "amd64":
        raise _refuse("the image is not linux/amd64", "platform_not_amd64")
    for index_number, layer in enumerate(document["layers"]):
        _sized(scanned, layer, f"layer {index_number}")
    return Image(
        manifest_bytes=body,
        manifest_digest=digest,
        media_type=media_type,
        manifest=document,
        config_bytes=config_bytes,
        config=config,
        nested_index=nested,
    )
