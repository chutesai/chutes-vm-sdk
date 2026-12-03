"""Customer images for owner VMs: local conversion and checks, the owner-key AEAD stream
``chutes-owner-vm/v1/image`` and the upload through the presigned VM artifact protocol.

``chutes vm image import <disk>`` converts the disk to raw, extracts its single ext4 root, checks
it with e2fsprogs >= 1.47 and ``debugfs`` (no binary of the image is ever executed), encrypts it
with a fresh owner image key and uploads it (``vm_upload``'s multipart protocol, through the
website when paired, else the Chutes API's ``/vm-images``).

The stream: a header ``{schema, plaintext_bytes, plaintext_sha256, chunk_bytes =
4194304 (fixed), nonce_prefix (8 bytes, hex), os}`` whose ``header_sha256`` = sha256(canonical
header) is also sent in the keys message; chunk ``i`` is AES-256-GCM under the image key with nonce
``nonce_prefix ‖ u32be(i)`` (derived, never read from the stream) and AAD ``header_sha256 (32 raw
bytes) ‖ u64be(i) ‖ u8(last)``. The container format: ``u32be(len(header)) ‖ header
(canonical JSON) ‖ { u8(last) ‖ u32be(len(ciphertext)) ‖ ciphertext }*``. Every chunk but the last
carries exactly ``chunk_bytes`` of plaintext. A reader refuses a stream that ends without
``last = 1``, continues after it, exceeds ``plaintext_bytes``, or whose plaintext length or sha256
differs from the header's.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
from pathlib import Path
import posixpath
import re
import secrets
import shutil
import struct
import subprocess  # nosec B404 - fixed argv for qemu-img and e2fsprogs; no shell
import tempfile
import time
import uuid
from typing import Callable, Optional

from chutes.entrypoint.owner_vm_state import (
    PREFIX,
    StateError,
    b64,
    canonical,
    ensure_dir,
    parse_json,
    read_private,
    shred,
    state_dir,
    unb64,
    write_atomic,
)

IMAGE_SCHEMA = PREFIX + "image"
IMAGE_RECORD_SCHEMA = PREFIX + "image-record"
CHUNK_BYTES = 4 * 1024 * 1024
TAG_BYTES = 16
MAX_HEADER_BYTES = 4096
MAX_CHUNKS = 2**32 - 1
HEADER_KEYS = frozenset(
    {"schema", "plaintext_bytes", "plaintext_sha256", "chunk_bytes", "nonce_prefix", "os"}
)
E2FSPROGS_MIN = (1, 47)
SYSTEMD_TESTED = 254
EXT4_MAGIC = 0xEF53
GIB = 1024**3
# The decrypted owner-os mapping holds the generation record and a reserve before owner-root.
VOLUME_RESERVED_BYTES = 1024 * 1024


class ImageRefusal(ValueError):
    """An image refusal with its fixed code (``image_*``)."""

    def __init__(self, code: str, text: str):
        self.code, self.text = code, text
        super().__init__(f"Image refused ({code}): {text}")


# --- the AEAD stream -----------------------------------------------------------------------------


def make_header(plaintext_bytes: int, plaintext_sha256: str, nonce_prefix: bytes, os_name: str) -> dict:
    if len(nonce_prefix) != 8:
        raise ValueError("the nonce prefix is 8 bytes")
    return {
        "schema": IMAGE_SCHEMA,
        "plaintext_bytes": plaintext_bytes,
        "plaintext_sha256": plaintext_sha256,
        "chunk_bytes": CHUNK_BYTES,
        "nonce_prefix": nonce_prefix.hex(),
        "os": os_name,
    }


def header_sha256(header: dict) -> str:
    return hashlib.sha256(canonical(header)).hexdigest()


def _nonce(prefix: bytes, index: int) -> bytes:
    return prefix + struct.pack(">I", index)


def _aad(header_digest: bytes, index: int, last: bool) -> bytes:
    return header_digest + struct.pack(">QB", index, 1 if last else 0)


def validate_header(header) -> dict:
    if not isinstance(header, dict) or set(header) != HEADER_KEYS:
        raise ImageRefusal("image_header_invalid", "the image header does not carry exactly its keys")
    if header["schema"] != IMAGE_SCHEMA or header["chunk_bytes"] != CHUNK_BYTES:
        raise ImageRefusal("image_header_invalid", "the image header's schema or chunk size differs")
    if type(header["plaintext_bytes"]) is not int or header["plaintext_bytes"] < 1:
        raise ImageRefusal("image_header_invalid", "plaintext_bytes must be a positive integer")
    if not isinstance(header["plaintext_sha256"], str) or not re.fullmatch(
        r"[0-9a-f]{64}", header["plaintext_sha256"]
    ):
        raise ImageRefusal("image_header_invalid", "plaintext_sha256 must be 64 hex digits")
    if not isinstance(header["nonce_prefix"], str) or not re.fullmatch(
        r"[0-9a-f]{16}", header["nonce_prefix"]
    ):
        raise ImageRefusal("image_header_invalid", "nonce_prefix must be 8 bytes of hex")
    if not isinstance(header["os"], str) or not 1 <= len(header["os"]) <= 64:
        raise ImageRefusal("image_header_invalid", "os must be a short label")
    if -(-header["plaintext_bytes"] // CHUNK_BYTES) > MAX_CHUNKS:
        raise ImageRefusal("image_header_invalid", "the image has too many chunks")
    return header


def _file_sha256(path: Path) -> tuple[str, int]:
    digest, total = hashlib.sha256(), 0
    with open(path, "rb") as stream:
        while block := stream.read(1024 * 1024):
            digest.update(block)
            total += len(block)
    return digest.hexdigest(), total


def encrypt_file(source: Path, destination: Path, key: bytes, os_name: str) -> dict:
    """Encrypt ``source`` into a new ``destination`` stream. Returns the header, its sha256, the
    ciphertext sha256 and size. The source is hashed first (the header carries the digest) and
    must be unchanged while it is encrypted."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    if len(key) != 32:
        raise ValueError("the image key is 32 bytes")
    plaintext_sha256, size = _file_sha256(source)
    if size < 1:
        raise ImageRefusal("image_empty", "the image root is empty")
    header = make_header(size, plaintext_sha256, secrets.token_bytes(8), os_name)
    validate_header(header)
    header_bytes = canonical(header)
    digest = hashlib.sha256(header_bytes).digest()
    prefix = bytes.fromhex(header["nonce_prefix"])
    aead = AESGCM(key)
    check = hashlib.sha256()
    out_digest = hashlib.sha256()
    descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as out, open(source, "rb") as stream:

        def emit(data):
            out.write(data)
            out_digest.update(data)

        emit(struct.pack(">I", len(header_bytes)) + header_bytes)
        index, done = 0, 0
        while done < size:
            chunk = stream.read(CHUNK_BYTES)
            if not chunk:
                raise ImageRefusal("image_changed", "the image root changed while it was encrypted")
            done += len(chunk)
            last = done >= size
            if not last and len(chunk) != CHUNK_BYTES:
                raise ImageRefusal("image_changed", "the image root changed while it was encrypted")
            check.update(chunk)
            ciphertext = aead.encrypt(_nonce(prefix, index), chunk, _aad(digest, index, last))
            emit(struct.pack(">BI", 1 if last else 0, len(ciphertext)) + ciphertext)
            index += 1
        if stream.read(1) or done != size or check.hexdigest() != plaintext_sha256:
            raise ImageRefusal("image_changed", "the image root changed while it was encrypted")
        out.flush()
        os.fsync(out.fileno())
    return {
        "header": header,
        "header_sha256": hashlib.sha256(header_bytes).hexdigest(),
        "ciphertext_sha256": out_digest.hexdigest(),
        "ciphertext_bytes": os.path.getsize(destination),
    }


def _read_exact(stream, count: int) -> bytes:
    data = stream.read(count)
    if len(data) != count:
        raise ImageRefusal("image_truncated", "the image stream ends inside a record")
    return data


def decrypt_stream(
    stream, key: bytes, *, expected_header_sha256: str, max_plaintext_bytes: int,
    write: Callable[[bytes], None],
) -> dict:
    """The reader's rules, as stage 0 applies them: the header must hash to
    ``expected_header_sha256`` before any write; each chunk must authenticate under its derived
    nonce and AAD; a stream without ``last = 1``, with data after it, longer than
    ``plaintext_bytes``, or of another length or sha256 is refused."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    (length,) = struct.unpack(">I", _read_exact(stream, 4))
    if not 1 <= length <= MAX_HEADER_BYTES:
        raise ImageRefusal("image_header_invalid", "the image header length is out of bounds")
    header_bytes = _read_exact(stream, length)
    if hashlib.sha256(header_bytes).hexdigest() != expected_header_sha256:
        raise ImageRefusal("image_header_mismatch", "the image header is not the expected one")
    try:
        header = parse_json(header_bytes)
    except (ValueError, UnicodeDecodeError):
        raise ImageRefusal("image_header_invalid", "the image header is not JSON") from None
    validate_header(header)
    if canonical(header) != header_bytes:
        raise ImageRefusal("image_header_invalid", "the image header is not canonical JSON")
    if header["plaintext_bytes"] > max_plaintext_bytes:
        raise ImageRefusal("image_too_large", "the image is larger than the volume")
    digest = bytes.fromhex(expected_header_sha256)
    prefix = bytes.fromhex(header["nonce_prefix"])
    aead = AESGCM(key)
    total, index, seen_last = 0, 0, False
    plain_digest = hashlib.sha256()
    while True:
        flag = stream.read(1)
        if not flag:
            if not seen_last:
                raise ImageRefusal("image_truncated", "the image stream ends without its last chunk")
            break
        if seen_last:
            raise ImageRefusal("image_trailing_data", "the image stream continues after its last chunk")
        if flag[0] not in (0, 1):
            raise ImageRefusal("image_chunk_invalid", "a chunk flag is not 0 or 1")
        last = flag[0] == 1
        (size,) = struct.unpack(">I", _read_exact(stream, 4))
        if not TAG_BYTES < size <= CHUNK_BYTES + TAG_BYTES:
            raise ImageRefusal("image_chunk_invalid", "a chunk length is out of bounds")
        if index > MAX_CHUNKS:
            raise ImageRefusal("image_too_long", "the image stream has too many chunks")
        ciphertext = _read_exact(stream, size)
        try:
            plain = aead.decrypt(_nonce(prefix, index), ciphertext, _aad(digest, index, last))
        except InvalidTag:
            raise ImageRefusal(
                "image_chunk_invalid", f"chunk {index} does not authenticate (key, order or flag)"
            ) from None
        if not last and len(plain) != CHUNK_BYTES:
            raise ImageRefusal("image_chunk_invalid", "a chunk before the last one is short")
        total += len(plain)
        if total > header["plaintext_bytes"]:
            raise ImageRefusal("image_too_long", "the image stream exceeds plaintext_bytes")
        plain_digest.update(plain)
        write(plain)
        index += 1
        seen_last = last
    if total != header["plaintext_bytes"]:
        raise ImageRefusal("image_length_mismatch", "the image plaintext length differs from its header")
    if plain_digest.hexdigest() != header["plaintext_sha256"]:
        raise ImageRefusal("image_digest_mismatch", "the image plaintext digest differs from its header")
    return header


# --- conversion and checks -----------------------------------------------------------------------

# Module names, so a test can drive the tools.
_run = subprocess.run
_which = shutil.which


def _tool(name: str) -> str:
    path = _which(name)
    if path:
        return path
    for directory in ("/usr/sbin", "/sbin"):
        candidate = os.path.join(directory, name)
        if os.access(candidate, os.X_OK):
            return candidate
    raise ImageRefusal(
        "image_tool_missing", f"{name} is required (install qemu-utils and e2fsprogs >= 1.47)"
    )


def _check(argv) -> subprocess.CompletedProcess:
    result = _run(argv, capture_output=True, check=False)  # nosec B603 - fixed argv
    if result.returncode != 0:
        detail = (result.stderr or b"").decode(errors="replace").strip()[-400:]
        raise ImageRefusal("image_tool_failed", f"{os.path.basename(argv[0])} failed: {detail}")
    return result


def e2fsprogs_version() -> tuple:
    result = _check([_tool("debugfs"), "-V"])
    text = (result.stdout + result.stderr).decode(errors="replace")
    match = re.search(r"debugfs (\d+)\.(\d+)", text)
    if match is None:
        raise ImageRefusal("image_tool_missing", "cannot read the e2fsprogs version")
    return int(match.group(1)), int(match.group(2))


def convert_to_raw(disk: Path, destination: Path) -> None:
    """``qemu-img convert -O raw`` (the image's own format is detected by qemu-img)."""
    _check([_tool("qemu-img"), "convert", "-O", "raw", str(disk), str(destination)])


def _read_at(path: Path, offset: int, count: int) -> bytes:
    with open(path, "rb") as stream:
        stream.seek(offset)
        return stream.read(count)


def partitions(raw: Path) -> list:
    """``(start, size)`` in bytes of every partition of a GPT or MBR disk; a disk without a
    partition table is one candidate (the whole disk)."""
    size = os.path.getsize(raw)
    sector = 512
    gpt = _read_at(raw, sector, 92)
    if gpt[:8] == b"EFI PART":
        entries_lba, count, entry_size = struct.unpack_from("<QII", gpt, 72)
        if not 128 <= entry_size <= 4096 or count > 1024:
            raise ImageRefusal("image_partition_table", "the GPT header is not plausible")
        table = _read_at(raw, entries_lba * sector, count * entry_size)
        result = []
        for index in range(count):
            entry = table[index * entry_size : (index + 1) * entry_size]
            if len(entry) < 48 or entry[:16] == b"\0" * 16:
                continue
            first, last = struct.unpack_from("<QQ", entry, 32)
            if last < first or (last + 1) * sector > size:
                raise ImageRefusal("image_partition_table", "a GPT partition lies outside the disk")
            result.append((first * sector, (last - first + 1) * sector))
        return result
    mbr = _read_at(raw, 0, 512)
    if len(mbr) == 512 and mbr[510:512] == b"\x55\xaa" and any(mbr[446 + 16 * i + 4] for i in range(4)):
        result = []
        for i in range(4):
            entry = mbr[446 + 16 * i : 462 + 16 * i]
            kind = entry[4]
            first, count = struct.unpack_from("<II", entry, 8)
            if kind in (0, 0xEE) or count == 0:
                continue
            if kind in (0x05, 0x0F, 0x85):
                continue  # extended partitions are not followed (a root is a primary partition)
            if (first + count) * sector > size:
                raise ImageRefusal("image_partition_table", "an MBR partition lies outside the disk")
            result.append((first * sector, count * sector))
        return result
    return [(0, size)]


def _superblock(path: Path, offset: int = 0) -> Optional[dict]:
    block = _read_at(path, offset + 1024, 1024)
    if len(block) < 1024 or struct.unpack_from("<H", block, 56)[0] != EXT4_MAGIC:
        return None
    blocks_lo = struct.unpack_from("<I", block, 4)[0]
    log_block = struct.unpack_from("<I", block, 24)[0]
    incompat = struct.unpack_from("<I", block, 96)[0]
    blocks_hi = struct.unpack_from("<I", block, 0x150)[0] if incompat & 0x80 else 0
    return {"blocks": blocks_lo | (blocks_hi << 32), "block_size": 1024 << log_block}


def _extract(raw: Path, start: int, size: int, destination: Path) -> None:
    with open(raw, "rb") as source, open(destination, "xb") as out:
        source.seek(start)
        remaining = size
        while remaining:
            block = source.read(min(remaining, 4 * 1024 * 1024))
            if not block:
                raise ImageRefusal("image_partition_table", "a partition is shorter than its entry")
            out.write(block)
            remaining -= len(block)


def _debugfs(fs: Path, request: str) -> subprocess.CompletedProcess:
    # -c: catastrophic mode (read-only, no bitmaps); the request names a fixed path.
    return _run(
        [_tool("debugfs"), "-c", "-R", request, str(fs)], capture_output=True, check=False
    )  # nosec B603


def _fs_stat(fs: Path, path: str) -> Optional[str]:
    result = _debugfs(fs, f"stat {path}")
    text = (result.stdout + result.stderr).decode(errors="replace")
    if result.returncode != 0 or "Inode:" not in text or "File not found" in text:
        return None
    return text


def fs_exists(fs: Path, path: str) -> bool:
    return _fs_stat(fs, path) is not None


MAX_LINKS = 8
# The link targets a debugfs request carries unchanged (no space, quote or control character).
_LINK_TARGET = re.compile(r"[A-Za-z0-9._+@~:,/-]{1,4095}")


def fs_resolve(fs: Path, path: str) -> Optional[str]:
    """``path`` inside the image with its symbolic links followed (Ubuntu's and Debian's
    ``/etc/os-release -> ../usr/lib/os-release``): the path of the regular file it names, or None
    when it is missing, of another type, more than MAX_LINKS links deep, or a target a debugfs
    request cannot carry. debugfs resolves inside the filesystem image only: an absolute target
    starts at the image's ``/`` and ``..`` at the image's ``/`` stays there, so no link names a
    file outside the image."""
    for _ in range(MAX_LINKS + 1):
        text = _fs_stat(fs, path) if len(path) <= 4096 else None
        kind = re.search(r"Type: (\w+)", text) if text is not None else None
        if kind is None:
            return None
        if kind.group(1) == "regular":
            return path
        if kind.group(1) != "symlink":
            return None
        fast = re.search(r'^Fast link dest: "(.*)"$', text, re.MULTILINE)
        target = fast.group(1) if fast else fs_cat(fs, path, 4096).decode(errors="replace")
        if not _LINK_TARGET.fullmatch(target):
            return None
        # Joined, not normalised: debugfs walks each ``..`` through the image's own directories.
        path = posixpath.join(posixpath.dirname(path), target)
    return None


def fs_cat(fs: Path, path: str, limit: int = 1024 * 1024) -> bytes:
    result = _debugfs(fs, f"cat {path}")
    if result.returncode != 0:
        raise ImageRefusal("image_tool_failed", f"debugfs cannot read {path}")
    return result.stdout[:limit]


def fs_list(fs: Path, path: str) -> list:
    result = _debugfs(fs, f"ls -p {path}")
    names = []
    for line in result.stdout.decode(errors="replace").splitlines():
        parts = line.strip().strip("/").split("/")
        if len(parts) >= 5 and parts[4] not in (".", ".."):
            names.append(parts[4])
    return names


def _os_release(text: str) -> dict:
    values = {}
    for line in text.splitlines():
        key, separator, value = line.partition("=")
        if key and separator:
            values[key.strip()] = value.strip().strip('"')
    return values


# os-release(5): /etc/os-release, else /usr/lib/os-release.
OS_RELEASE = ("/etc/os-release", "/usr/lib/os-release")
# libsystemd-shared-<version>.so: Debian and Ubuntu keep it in the multiarch directory.
SYSTEMD_LIBRARY_DIRS = ("/usr/lib/systemd", "/usr/lib/x86_64-linux-gnu/systemd")


def os_release(fs: Path) -> dict:
    """The image's os-release values, each candidate's links followed inside the image."""
    for path in OS_RELEASE:
        resolved = fs_resolve(fs, path)
        if resolved is not None:
            return _os_release(fs_cat(fs, resolved, 16384).decode(errors="replace"))
    return {}


LOGIND = "/usr/lib/systemd/systemd-logind"
# logind's own configuration: the main file (the first that exists), then drop-ins by file name,
# /etc overriding a drop-in of the same name in the vendor directories.
LOGIND_MAIN = ("/etc/systemd/logind.conf", "/usr/local/lib/systemd/logind.conf", "/usr/lib/systemd/logind.conf")
LOGIND_DROPINS = (
    "/usr/lib/systemd/logind.conf.d",
    "/usr/local/lib/systemd/logind.conf.d",
    "/etc/systemd/logind.conf.d",
)
POWER_KEY_NOTE = (
    "{reason}: Stop sends the ACPI power key, so without systemd-logind's HandlePowerKey=poweroff "
    "it falls back to SIGTERM after 120 s"
)


def _masked(fs: Path, unit: str) -> bool:
    for directory in ("/etc/systemd/system", "/usr/local/lib/systemd/system"):
        result = _debugfs(fs, f"stat {directory}/{unit}")
        text = (result.stdout + result.stderr).decode(errors="replace")
        if result.returncode == 0 and 'Fast link dest: "/dev/null"' in text:
            return True
    return False


def _handle_power_key(text: str, value: str) -> str:
    section = None
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#;":
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            continue
        key, separator, item = line.partition("=")
        if section == "Login" and separator and key.strip() == "HandlePowerKey":
            value = item.strip()
    return value


def power_key_note(fs: Path) -> Optional[str]:
    """Stop presses the ACPI power key; the owner OS powers off only with
    systemd-logind and ``HandlePowerKey=poweroff`` (systemd's default). A compatibility warning
    (never a refusal) when logind is absent or masked or the effective value is another."""
    if not fs_exists(fs, LOGIND):
        return POWER_KEY_NOTE.format(reason="systemd-logind is not installed")
    if _masked(fs, "systemd-logind.service"):
        return POWER_KEY_NOTE.format(reason="systemd-logind is masked")
    value = "poweroff"
    for path in LOGIND_MAIN:
        if fs_exists(fs, path):
            value = _handle_power_key(fs_cat(fs, path, 65536).decode(errors="replace"), value)
            break
    dropins = {}
    for directory in LOGIND_DROPINS:
        for name in fs_list(fs, directory):
            if name.endswith(".conf"):
                dropins[name] = f"{directory}/{name}"
    for name in sorted(dropins):
        value = _handle_power_key(fs_cat(fs, dropins[name], 65536).decode(errors="replace"), value)
    if value != "poweroff":
        return POWER_KEY_NOTE.format(reason=f"systemd-logind has HandlePowerKey={value}")
    return None


def check_root(fs: Path) -> dict:
    """The compatibility checks on a root filesystem image (read with debugfs only)."""
    systemd = "/usr/lib/systemd/systemd"
    if not fs_exists(fs, "/etc/os-release") or not fs_exists(fs, systemd):
        raise ImageRefusal("image_no_root", "the filesystem holds no /etc/os-release and systemd")
    elf = fs_cat(fs, systemd, 64)
    if (
        len(elf) < 20
        or elf[:4] != b"\x7fELF"
        or elf[4] != 2
        or struct.unpack_from("<H", elf, 18)[0] != 0x3E
    ):
        raise ImageRefusal("image_not_x86_64", "the image's systemd is not an x86_64 binary")
    release = os_release(fs)
    os_id = re.sub(r"[^a-z0-9.-]", "", release.get("ID", "").lower()) or "linux"
    version = re.sub(r"[^a-z0-9.-]", "", release.get("VERSION_ID", "").lower())
    versions = [
        int(match.group(1))
        for directory in SYSTEMD_LIBRARY_DIRS
        for name in fs_list(fs, directory)
        if (match := re.fullmatch(r"libsystemd-shared-(\d+)(?:[.~-][^/]*)?\.so", name))
    ]
    systemd_version = max(versions) if versions else None
    if not fs_exists(fs, "/usr/lib/systemd/systemd-networkd"):
        raise ImageRefusal("image_no_networkd", "systemd-networkd is required")
    if not fs_exists(fs, "/usr/sbin/sshd"):
        raise ImageRefusal("image_no_sshd", "openssh-server is required")
    notes = []
    if systemd_version is None or systemd_version < SYSTEMD_TESTED:
        notes.append(
            f"systemd {systemd_version or 'unknown'} is untested (tested: {SYSTEMD_TESTED} and later)"
        )
    if (os_id, version) not in {("ubuntu", "24.04"), ("ubuntu", "26.04"), ("debian", "13")}:
        notes.append(f"{os_id} {version} is untested (tested: Ubuntu 24.04/26.04, Debian 13)")
    label = f"{os_id}-{version}" if version else os_id
    if not OS_LABEL.fullmatch(label):
        label = "linux"
    note = power_key_note(fs)
    if note is not None:
        notes.append(note)
    return {"os": label, "systemd": systemd_version, "notes": notes}


def select_root(raw: Path, work: Path) -> tuple[Path, dict]:
    """Extract every ext4 partition and keep the one root: more than one candidate is
    ``image_multiple_roots``, none ``image_no_root``."""
    candidates = []
    for index, (start, size) in enumerate(partitions(raw)):
        if _superblock(raw, start) is None:
            continue
        copy = work / f"p{index}.ext4"
        _extract(raw, start, size, copy)
        if fs_exists(copy, "/etc/os-release") and fs_exists(copy, "/usr/lib/systemd/systemd"):
            candidates.append(copy)
        else:
            copy.unlink()
    if not candidates:
        raise ImageRefusal("image_no_root", "no ext4 partition holds /etc/os-release and systemd")
    if len(candidates) > 1:
        raise ImageRefusal("image_multiple_roots", f"{len(candidates)} ext4 partitions look like roots")
    return candidates[0], check_root(candidates[0])


def shrink(fs: Path) -> int:
    """``e2fsck -fn`` (must be clean), ``resize2fs -M`` on the copy, truncate it to the new size.
    Returns the size in bytes."""
    _check([_tool("e2fsck"), "-fn", str(fs)])
    # -f: the copy was just checked read-only (e2fsck -fn does not stamp the check time).
    _check([_tool("resize2fs"), "-f", "-M", str(fs)])
    _check([_tool("e2fsck"), "-fn", str(fs)])
    block = _superblock(fs)
    if block is None:
        raise ImageRefusal("image_tool_failed", "the shrunk root is not ext4")
    size = block["blocks"] * block["block_size"]
    os.truncate(fs, size)
    return size


# --- local records ---------------------------------------------------------------------------------


def images_dir() -> Path:
    return state_dir() / "images"


def _checked_id(image_id: str) -> str:
    try:
        canonical_id = str(uuid.UUID(image_id))
    except (ValueError, TypeError, AttributeError):
        canonical_id = None
    if canonical_id != image_id:
        raise ImageRefusal("image_invalid", "an image id is a lowercase hyphenated UUID")
    return image_id


def record_path(image_id: str) -> Path:
    return images_dir() / f"{_checked_id(image_id)}.json"


def checkpoint_path(image_id: str) -> Path:
    """The upload checkpoint of an import (ids, digests and part ETags; no key and no URL)."""
    return images_dir() / f"{_checked_id(image_id)}.upload.json"


def load_record(image_id: str) -> dict:
    raw = read_private(record_path(image_id), 64 * 1024, "image_key_missing")
    value = parse_json(raw)
    if (
        not isinstance(value, dict)
        or value.get("schema") != IMAGE_RECORD_SCHEMA
        or value.get("image_id") != image_id
    ):
        raise StateError("image_key_missing", f"The local record of image {image_id} is not valid.")
    unb64(value["image_key"], "image_key", 32)
    validate_header(value["header"])
    if value["header_sha256"] != header_sha256(value["header"]):
        raise StateError("image_key_missing", f"The local record of image {image_id} is not valid.")
    return value


def save_record(record: dict) -> Path:
    ensure_dir()
    ensure_dir(images_dir())
    path = record_path(record["image_id"])
    write_atomic(path, canonical(record))
    return path


def source_for(image_id: str) -> dict:
    """The owner-state ``source`` of an imported image (key and digests from the local record)."""
    record = load_record(image_id)
    return {
        "type": "image",
        "os": record["header"]["os"],
        "image_id": image_id,
        "header_sha256": record["header_sha256"],
        "ciphertext_sha256": record["ciphertext_sha256"],
        "plaintext_sha256": record["header"]["plaintext_sha256"],
        "plaintext_bytes": record["header"]["plaintext_bytes"],
        "image_key": record["image_key"],
    }


def check_api_record(source: dict, api: dict) -> None:
    """The store's record must name exactly the state's digests (an edited digest is refused)."""
    if not isinstance(api, dict) or api.get("image_id") != source["image_id"]:
        raise ImageRefusal("image_digest_mismatch", "the image store names another image")
    for name in ("header_sha256", "ciphertext_sha256", "plaintext_sha256", "plaintext_bytes"):
        if api.get(name) != source[name]:
            raise ImageRefusal("image_digest_mismatch", f"the image store's {name} differs from yours")


# --- the store: through the website or the Chutes API -------------------------------------------

RECORD_KEYS = frozenset(
    {
        "image_id",
        "name",
        "os",
        "state",
        "format",
        "plaintext_bytes",
        "plaintext_sha256",
        "ciphertext_bytes",
        "ciphertext_sha256",
        "header_sha256",
        "part_size",
        "parts",
        "created_at",
        "upload_expires_at",
        "completed_at",
        "deleted_at",
    }
)
RECORD_STATES = ("registered", "uploading", "completing", "ready", "deleting", "deleted", "aborted")
# What one encryption registers (the store must answer exactly these values back).
IDENTITY_KEYS = (
    "name",
    "os",
    "plaintext_bytes",
    "plaintext_sha256",
    "ciphertext_bytes",
    "ciphertext_sha256",
    "header_sha256",
)
GRANT_SCHEMA = PREFIX + "image-read-grant"
GRANT_KEYS = frozenset({"schema", "vm_id", "download_url", "download_expires_in", "expires_at"})
SESSION_KEYS = frozenset({"image_id", "session_id", "state", "part_size", "files"})
PARTS_KEYS = frozenset({"image_id", "session_id", "file", "part_size", "parts"})
PART_BYTES = 64 * 1024 * 1024
OS_LABEL = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_UUID_TEXT = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# Answers worth sending again unchanged: the website's store-unavailable answer, the API's
# uncertain completion and the rate limits below.
RETRYABLE = frozenset(
    {"owner_vm_image_store_unavailable", "vm_upload_completion_uncertain", "owner_vm_rate_limited",
     "vm_image_signing_rate_limited"}
)
# The rate limits, each with its longest single wait in seconds: the website's (600 calls
# per credential per 10 minutes) and the API's per-minute image signing budgets (a part page or
# an image read; nothing is signed, and its Retry-After is the end of the minute).
RATE_LIMITS = {"owner_vm_rate_limited": 300, "vm_image_signing_rate_limited": 60}
RATE_LIMIT_WAIT_SECONDS = 600


class StoreRefusal(ImageRefusal):
    """The image store (or the website relaying it) refused or did not answer; ``status`` and
    ``store_code`` are the answer's (None when unknown or unreachable)."""

    def __init__(self, status, store_code, text, *, unreachable=False, retry_after=None):
        self.status, self.store_code, self.unreachable = status, store_code, unreachable
        self.retry_after = retry_after
        named = f"HTTP {status}" if status else "no answer"
        super().__init__(
            "image_store_refused", f"{text} ({named}" + (f", {store_code}" if store_code else "") + ")"
        )


def _https(url) -> bool:
    from urllib.parse import urlsplit

    if not isinstance(url, str) or len(url) > 8192:
        return False
    parts = urlsplit(url)
    return parts.scheme == "https" and bool(parts.hostname) and not parts.username and not parts.password


def _invalid_answer(what):
    return ImageRefusal("image_store_answer_invalid", f"the image store's {what} answer is not valid")


def validate_record(value, *, image_id=None, extra=frozenset()) -> dict:
    """The store's image record (the Chutes API's image description; the website relays it with
    the same keys): closed, typed. ``extra`` names the keys one answer adds (``import_id`` at
    registration, the read grant's). Returns the record without the extra keys."""
    if not isinstance(value, dict) or set(value) != RECORD_KEYS | set(extra):
        raise _invalid_answer("image record")
    if not isinstance(value["image_id"], str) or not _UUID_TEXT.fullmatch(value["image_id"]):
        raise _invalid_answer("image record")
    if image_id is not None and value["image_id"] != image_id:
        raise ImageRefusal("image_digest_mismatch", "the image store names another image")
    name = value["name"]
    if (
        not isinstance(name, str)
        or not 1 <= len(name) <= 128
        or any(ord(char) < 32 or ord(char) == 127 for char in name)
        or not isinstance(value["os"], str)
        or not OS_LABEL.fullmatch(value["os"])
        or value["state"] not in RECORD_STATES
        or value["format"] != IMAGE_SCHEMA
        or type(value["plaintext_bytes"]) is not int
        or value["plaintext_bytes"] < 1
        or type(value["ciphertext_bytes"]) is not int
        or value["ciphertext_bytes"] < 2
        or value["part_size"] != PART_BYTES
        or type(value["parts"]) is not int
        or value["parts"] < 0
        or any(
            not isinstance(value[key], str) or not re.fullmatch(r"[0-9a-f]{64}", value[key])
            for key in ("plaintext_sha256", "ciphertext_sha256", "header_sha256")
        )
        or any(
            value[key] is not None and type(value[key]) not in (str, int, float)
            for key in ("created_at", "upload_expires_at", "completed_at", "deleted_at")
        )
    ):
        raise _invalid_answer("image record")
    return {key: value[key] for key in RECORD_KEYS}


def check_registered(record: dict, body: dict) -> None:
    """The registration answer names exactly what this client registered."""
    for key in IDENTITY_KEYS:
        if record[key] != body[key]:
            raise ImageRefusal("image_digest_mismatch", f"the image store registered another {key}")
    if record["state"] not in ("registered", "uploading", "completing", "ready"):
        raise ImageRefusal("image_upload_state", f"the registered image is {record['state']}")


def validate_session(value, image_id: str, session_id: str, size: int) -> dict:
    """An upload session, verbatim from the store: ``{image_id, session_id, state, part_size,
    files: {image: {size_bytes, parts, completed}}}``."""
    if not isinstance(value, dict) or set(value) != SESSION_KEYS:
        raise _invalid_answer("upload session")
    files = value["files"]
    if (
        value["image_id"] != image_id
        or value["session_id"] != session_id
        or value["state"] not in ("uploading", "completing", "completed")
        or value["part_size"] != PART_BYTES
        or not isinstance(files, dict)
        or set(files) != {"image"}
        or not isinstance(files["image"], dict)
        or set(files["image"]) != {"size_bytes", "parts", "completed"}
        or files["image"]["size_bytes"] != size
        or type(files["image"]["parts"]) is not int
        or files["image"]["parts"] != -(-size // PART_BYTES)
        or type(files["image"]["completed"]) is not bool
    ):
        raise _invalid_answer("upload session")
    return value


def validate_parts(value, image_id: str, session_id: str, first: int, count: int) -> list:
    """One page of presigned part URLs: consecutive part numbers from ``first``, ``https://``."""
    if not isinstance(value, dict) or set(value) != PARTS_KEYS:
        raise _invalid_answer("parts")
    parts = value["parts"]
    if (
        value["image_id"] != image_id
        or value["session_id"] != session_id
        or value["file"] != "image"
        or value["part_size"] != PART_BYTES
        or not isinstance(parts, list)
        or not 1 <= len(parts) <= count
        or any(
            not isinstance(part, dict)
            or set(part) != {"part_number", "url"}
            or part["part_number"] != first + index
            or not _https(part["url"])
            for index, part in enumerate(parts)
        )
    ):
        raise _invalid_answer("parts")
    return parts


def validate_grant(value, vm_id: str, image_id: str) -> dict:
    """The website's read grant for a first claim (``chutes-owner-vm/v1/image-read-grant``): the
    store record of this ready image, this VM, an ``https://`` download URL and its lifetime."""
    if not isinstance(value, dict) or set(value) != RECORD_KEYS | GRANT_KEYS:
        raise _invalid_answer("read grant")
    validate_record(value, image_id=image_id, extra=GRANT_KEYS)
    seconds = value["download_expires_in"]
    if (
        value["schema"] != GRANT_SCHEMA
        or value["vm_id"] != vm_id
        or value["state"] != "ready"
        or not _https(value["download_url"])
        or type(seconds) is not int
        or not 0 < seconds <= 3600
        or type(value["expires_at"]) is not int
    ):
        raise _invalid_answer("read grant")
    return value


class BrokerImageStore:
    """The image store through the website (``POST /api/compute/cli/owner-vm/images/<operation>``)
    for a client whose credential is the website pairing (``--profile``). Registration is
    idempotent by the client's ``import_id``."""

    idempotent = True

    def __init__(self, profile: str):
        self.profile = profile
        self.label = f"website:{profile}"

    async def _call(self, operation, body):
        import requests

        from chutes.entrypoint import website_auth as auth

        try:
            return await asyncio.to_thread(auth.owner_vm_image_request, self.profile, operation, body)
        except auth.BrokerRefusal as exc:
            raise StoreRefusal(exc.status, exc.code, f"the website refused images/{operation}",
                               retry_after=exc.retry_after) from None
        except requests.RequestException:
            raise StoreRefusal(None, None, f"the website did not answer images/{operation}",
                               unreachable=True) from None

    async def register(self, import_id, body):
        return await self._call("register", {"import_id": import_id, **body})

    async def upload_session(self, image_id, request_id, size):
        return await self._call(
            "upload-session", {"image_id": image_id, "request_id": request_id, "sizes": {"image": size}}
        )

    async def parts(self, image_id, session_id, first, count):
        return await self._call(
            "parts", {"image_id": image_id, "session_id": session_id, "file": "image",
                      "first": first, "count": count}
        )

    async def complete(self, image_id, session_id, parts):
        return await self._call("complete", {"image_id": image_id, "session_id": session_id, "parts": parts})

    async def list(self):
        answer = await self._call("list", {})
        if not isinstance(answer, dict) or set(answer) != {"items"} or not isinstance(answer["items"], list):
            raise _invalid_answer("list")
        return answer["items"]

    async def get(self, image_id):
        return await self._call("get", {"image_id": image_id})

    async def delete(self, image_id):
        return await self._call("delete", {"image_id": image_id})


class ApiImageStore:
    """The Chutes API's ``/vm-images`` (signed with this client's API configuration, as
    ``chutes vm upload`` is), for a client not paired with the website. It has no import id: its
    registration is sent once."""

    idempotent = False
    label = "api"

    async def _call(self, method, path, payload=None):
        from chutes.entrypoint.vm import ApiRefusal, _request_async

        try:
            return await _request_async(method, path, payload)
        except ApiRefusal as exc:
            raise StoreRefusal(exc.status, exc.code, str(exc)[:400], retry_after=exc.retry_after) from None
        except (RuntimeError, ValueError, OSError) as exc:
            raise StoreRefusal(None, None, str(exc)[:400]) from None

    async def register(self, import_id, body):
        return await self._call("POST", "/vm-images", body)

    async def upload_session(self, image_id, request_id, size):
        return await self._call(
            "POST", f"/vm-images/{image_id}/multipart-uploads",
            {"request_id": request_id, "sizes": {"image": size}},
        )

    async def parts(self, image_id, session_id, first, count):
        return await self._call(
            "POST", f"/vm-images/{image_id}/multipart-uploads/{session_id}/parts",
            {"file": "image", "first": first, "count": count},
        )

    async def complete(self, image_id, session_id, parts):
        return await self._call(
            "POST", f"/vm-images/{image_id}/multipart-uploads/{session_id}/complete", {"parts": parts}
        )

    async def list(self):
        answer = await self._call("GET", "/vm-images")
        items = answer.get("items") if isinstance(answer, dict) else answer
        if not isinstance(items, list):
            raise _invalid_answer("list")
        return items

    async def get(self, image_id):
        answer = await self._call("GET", f"/vm-images/{image_id}")
        if isinstance(answer, dict):
            # Only the website's read grant carries a download URL to this client's checks.
            answer = {k: v for k, v in answer.items() if k not in ("download_url", "download_expires_in")}
        return answer

    async def delete(self, image_id):
        return await self._call("DELETE", f"/vm-images/{image_id}")


def image_store(profile: Optional[str] = None):
    """The website for a website pairing (``--profile``); else the Chutes API."""
    return BrokerImageStore(profile) if profile else ApiImageStore()


def rate_limit_wait(code: str, retry_after, attempt: int = 0) -> int:
    """One wait for a rate limit (``code`` in RATE_LIMITS): its Retry-After, else the backoff,
    from 1 s up to the limit's longest wait."""
    wanted = retry_after if retry_after is not None else 2 ** min(attempt + 2, 8)
    return max(1, min(wanted, RATE_LIMITS[code]))


async def _again(call, *, idempotent: bool, sleep=asyncio.sleep, attempts: int = 4):
    """``call()`` sent again unchanged (up to ``attempts`` times) after an answer RETRYABLE
    names as safe to repeat, or no answer at all when the operation is idempotent. A rate limit
    (RATE_LIMITS) is waited out (``rate_limit_wait``) and does not count as an attempt, for at
    most RATE_LIMIT_WAIT_SECONDS in all; the request is not sent again before it ends."""
    attempt, limited = 0, 0
    while True:
        try:
            return await call()
        except StoreRefusal as exc:
            if exc.store_code in RATE_LIMITS:
                wait = rate_limit_wait(exc.store_code, exc.retry_after, attempt)
                if limited + wait > RATE_LIMIT_WAIT_SECONDS:
                    raise
                limited += wait
                await sleep(wait)
                continue
            repeat = exc.store_code in RETRYABLE or (exc.unreachable and idempotent)
            if not repeat or attempt == attempts - 1:
                raise
            await sleep(2**attempt)
            attempt += 1


async def register(store, import_id: str, body: dict, *, sleep=asyncio.sleep) -> dict:
    """Register one encryption; the answer must name exactly what was registered (and, at the
    website, the same ``import_id``)."""
    answer = await _again(lambda: store.register(import_id, body), idempotent=store.idempotent,
                          sleep=sleep)
    extra = {"import_id"} if store.idempotent else set()
    record = validate_record(answer, extra=extra)
    if store.idempotent and answer["import_id"] != import_id:
        raise ImageRefusal("image_upload_state", "the website registered another import")
    check_registered(record, body)
    return record


async def upload(store, image_id: str, path: Path, ciphertext_sha256: str, size: int,
                 checkpoint_path: Path, import_id: str, *, sleep=asyncio.sleep) -> dict:
    """The presigned multipart protocol (one file, ``image``, 64 MiB parts, each part URL
    requested immediately before its use, ETags checkpointed, never URLs), through ``store``.
    The part requests trust what ``vm_upload.store_session`` trusts (public CAs only)."""
    from chutes.entrypoint import vm_upload

    if checkpoint_path.exists():
        state = vm_upload.read_checkpoint(checkpoint_path)
        if (
            state.get("image_id") != image_id
            or state.get("ciphertext_sha256") != ciphertext_sha256
            or state.get("import_id") != import_id
        ):
            raise ImageRefusal("image_upload_state", "the upload resume file belongs to another image")
    else:
        state = {
            "image_id": image_id,
            "import_id": import_id,
            "ciphertext_sha256": ciphertext_sha256,
            "request_id": str(uuid.uuid4()),
            "parts": {"image": []},
        }
        vm_upload.checkpoint(checkpoint_path, state)
    session_id = state["request_id"]
    session = validate_session(
        await _again(lambda: store.upload_session(image_id, session_id, size),
                     idempotent=store.idempotent, sleep=sleep),
        image_id, session_id, size,
    )
    if session["state"] == "completed":
        return session
    if session["state"] == "uploading":
        count = -(-size // PART_BYTES)
        done = state["parts"]["image"]
        async with vm_upload.store_session() as http:
            for number in range(len(done) + 1, count + 1):
                parts = validate_parts(
                    await _again(lambda: store.parts(image_id, session_id, number, 1),
                                 idempotent=True, sleep=sleep),
                    image_id, session_id, number, 1,
                )
                offset = (number - 1) * PART_BYTES
                etag = await vm_upload.upload_part(
                    http, parts[0]["url"], path, offset, min(PART_BYTES, size - offset)
                )
                done.append({"part_number": number, "etag": etag})
                vm_upload.checkpoint(checkpoint_path, state)
    if _file_sha256(path)[0] != ciphertext_sha256:
        raise ImageRefusal("image_changed", "the encrypted image changed while uploading")
    # An identical completion is safe to send again (the store's own rule).
    session = validate_session(
        await _again(lambda: store.complete(image_id, session_id, state["parts"]), idempotent=True,
                     sleep=sleep),
        image_id, session_id, size,
    )
    if session["state"] != "completed":
        raise ImageRefusal("image_upload_state", "the image upload did not complete")
    return session


def _label(text: str) -> str:
    """A name the store takes (1-128 printable characters)."""
    kept = "".join(char for char in text if char.isprintable())[:128]
    return kept or "image"


def _discard_failed_upload(image_id: str, profile: Optional[str], exc: Exception) -> ImageRefusal:
    """After a failed upload: the store's record is deleted (as ``chutes vm image delete`` does)
    and the local key shredded, since an import cannot be resumed. The refusal says what is
    left."""
    cause = (exc.text if isinstance(exc, ImageRefusal) else str(exc)).strip().rstrip(".")[:600]
    try:
        delete_image(image_id, profile)
        deleted = True
    except Exception:
        deleted = False
    shred(record_path(image_id))
    if deleted:
        return ImageRefusal("image_upload_failed", f"{cause}. Nothing was kept; run the import again.")
    from chutes.entrypoint.website_auth import profile_flag

    # --profile only when it is not the installation's default website.
    command = f"chutes vm image delete {image_id}" + (profile_flag(profile) if profile else "")
    return ImageRefusal(
        "image_upload_failed",
        f"{cause}. The local key was removed, but the store still holds image {image_id}: "
        f"delete it with `{command}`, then run the import again.",
    )


def import_image(disk: Path, *, name: Optional[str] = None, echo=print,
                 work_dir: Optional[Path] = None, profile: Optional[str] = None) -> dict:
    """``chutes vm image import``: convert, select and check the root, shrink, encrypt, register and
    upload (through the website with ``profile``, else the Chutes API). The local record, with the
    image key, is written right after the registration (idempotent by ``import_id``); the key
    leaves this computer only to the attested stage 0. A failed upload removes the store's record,
    the key and the checkpoint (no resume)."""
    version = e2fsprogs_version()
    if version < E2FSPROGS_MIN:
        raise ImageRefusal(
            "image_tool_missing", f"e2fsprogs {version[0]}.{version[1]} is too old (1.47 needed)"
        )
    ensure_dir()
    store = image_store(profile)
    import_id = str(uuid.uuid4())
    with tempfile.TemporaryDirectory(prefix="chutes-owner-image-", dir=work_dir) as directory:
        work = Path(directory)
        raw = work / "disk.raw"
        echo(f"Converting {disk} to raw …")
        convert_to_raw(disk, raw)
        root, info = select_root(raw, work)
        raw.unlink()
        echo(f"Root: {info['os']} (systemd {info['systemd'] or 'unknown'})")
        for note in info["notes"]:
            echo(f"Note: {note}")
        size = shrink(root)
        echo(f"Root filesystem shrunk to {size} bytes; encrypting …")
        key = secrets.token_bytes(32)
        stream = work / "image.stream"
        sealed = encrypt_file(root, stream, key, info["os"])
        root.unlink()
        body = {
            "name": _label(name or disk.name),
            "os": info["os"],
            "plaintext_bytes": sealed["header"]["plaintext_bytes"],
            "plaintext_sha256": sealed["header"]["plaintext_sha256"],
            "ciphertext_bytes": sealed["ciphertext_bytes"],
            "ciphertext_sha256": sealed["ciphertext_sha256"],
            "header_sha256": sealed["header_sha256"],
        }
        created = asyncio.run(register(store, import_id, body))
        image_id = created["image_id"]
        record = {
            "schema": IMAGE_RECORD_SCHEMA,
            "image_id": image_id,
            "import_id": import_id,
            "store": store.label,
            "name": body["name"],
            "header": sealed["header"],
            "header_sha256": sealed["header_sha256"],
            "ciphertext_sha256": sealed["ciphertext_sha256"],
            "ciphertext_bytes": sealed["ciphertext_bytes"],
            "image_key": b64(key),
            "created_at": time.time(),
        }
        checkpoint = checkpoint_path(image_id)
        try:
            path = save_record(record)
            echo(f"Uploading {sealed['ciphertext_bytes']} encrypted bytes …")
            asyncio.run(upload(store, image_id, stream, sealed["ciphertext_sha256"],
                               sealed["ciphertext_bytes"], checkpoint, import_id))
        except Exception as exc:
            raise _discard_failed_upload(image_id, profile, exc) from None
        finally:
            # The stream lives in this import's temporary directory, so no later run can resume.
            checkpoint.unlink(missing_ok=True)
        # A ready image's read signs a URL, so it can meet the signing limit like a part page.
        ready = validate_record(
            asyncio.run(_again(lambda: store.get(image_id), idempotent=True)), image_id=image_id
        )
        check_registered(ready, body)
        if ready["state"] != "ready":
            raise ImageRefusal("image_upload_state", f"the uploaded image is {ready['state']}")
        echo(f"Imported image {image_id} ({info['os']}); its key is in {path}.")
        return record


def list_images(profile: Optional[str] = None) -> list:
    """The store's records (checked), newest first as the store lists them."""
    store = image_store(profile)
    return [validate_record(item) for item in asyncio.run(store.list())]


def delete_image(image_id: str, profile: Optional[str] = None) -> dict:
    """Delete one image from the store (every object version); the answer is its record."""
    record = validate_record(asyncio.run(image_store(profile).delete(image_id)), image_id=image_id)
    if record["state"] not in ("deleting", "deleted"):
        raise ImageRefusal("image_upload_state", f"the store answered the image {record['state']}")
    return record


def volume_capacity(os_volume_gb: int) -> int:
    """The largest plaintext an owner volume of ``os_volume_gb`` GiB can receive."""
    return os_volume_gb * GIB - VOLUME_RESERVED_BYTES


def describe(record: dict) -> str:
    summary = {
        key: record[key]
        for key in ("image_id", "name", "header_sha256", "ciphertext_sha256", "ciphertext_bytes")
    }
    summary["os"] = record["header"]["os"]
    summary["plaintext_bytes"] = record["header"]["plaintext_bytes"]
    return json.dumps(summary, sort_keys=True)
