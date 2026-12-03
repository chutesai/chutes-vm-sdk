#!/usr/bin/env python3
"""Compute the runtime bundle layer pin that the chutes client checks.

The Chutes validator adds the runtime bundle to a container image as one gzip layer that does not
depend on the image: the directories ``/app`` and ``/cache`` (owned by 1000:1000), the members of
``chutes-runtime.tar`` in their order with an opaque whiteout right after ``chutes`` (so nothing
the image had under ``/chutes`` stays visible), and whiteouts for ``/etc/bytecode.manifest``,
``/etc/chutesfs.index`` and ``/etc/ld.so.preload``. The layer tar is written in PAX format and
compressed with gzip level 6 and mtime 0. Its sha256 (the ``layer_diff_id``), the sha256 of the
compressed blob (the ``layer_digest``) and the blob's size are constants of the bundle, and
``chutes/entrypoint/runtime_bundle_pins.json`` pins them.

    python3 runtime-bundle/layer_pin.py chutes-runtime.tar [BUNDLE_SHA256]

prints the pin as one line of JSON. The ``layer_diff_id`` depends only on the bundle and the
tar format; the ``layer_digest`` and ``layer_size`` also depend on zlib's output, so compare them
with the same CPython and zlib versions (README.md names the ones the pins were made with).
Standard library only.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import posixpath
import re
import shutil
import stat
import sys
import tarfile
import tempfile
from pathlib import Path

BUNDLE_SCHEMA = "chutes.runtime-bundle.v1"
PIN_SCHEMA = "chutes.runtime-bundle-layer-pin.v1"
RUNTIME_UID = 1000
MAX_BUNDLE_MEMBERS = 200_000
WHITED_OUT = ("etc/bytecode.manifest", "etc/chutesfs.index", "etc/ld.so.preload")
SHA256 = re.compile(r"[0-9a-f]{64}")


class BundleError(ValueError):
    """A bundle tar that is not a well-formed runtime bundle."""


def sha256_file(path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        while chunk := stream.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def _member_name(name: str) -> str:
    parts = [part for part in name.split("/") if part not in ("", ".")]
    if ".." in parts:
        raise BundleError("member path leaves the bundle")
    return "/".join(parts)


def verify_bundle(stream, expected_sha256: str) -> dict:
    """Check an open bundle tar against its sha256, then its members; return its MANIFEST.json.

    Members must be directories, regular files or symlinks under ``chutes/``, owned 0:0, with no
    setuid, setgid, sticky or world-writable mode, and no symlink target outside ``/chutes``.
    """
    if not SHA256.fullmatch(expected_sha256 or ""):
        raise BundleError("the bundle sha256 is not 64 lowercase hex digits")
    stream.seek(0)
    digest = hashlib.sha256()
    while chunk := stream.read(1 << 20):
        digest.update(chunk)
    if digest.hexdigest() != expected_sha256:
        raise BundleError("the bundle tar does not have the expected sha256")
    stream.seek(0)
    manifest = None
    with tarfile.open(fileobj=stream, mode="r:") as archive:
        for count, member in enumerate(archive, 1):
            name = member.name
            if count > MAX_BUNDLE_MEMBERS or not (name == "chutes" or name.startswith("chutes/")):
                raise BundleError(f"member outside /chutes: {name}")
            if _member_name(name) != name or member.uid or member.gid:
                raise BundleError(f"member not canonical or not owned 0:0: {name}")
            if member.issym():
                target = posixpath.normpath(
                    posixpath.join(posixpath.dirname("/" + name), member.linkname)
                )
                if not (target == "/chutes" or target.startswith("/chutes/")):
                    raise BundleError(f"symlink leaves /chutes: {name}")
            elif not (member.isdir() or member.isreg()):
                raise BundleError(f"member is not a directory, file or symlink: {name}")
            elif member.mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX | stat.S_IWOTH):
                raise BundleError(f"member has a special or world-writable mode: {name}")
            if name == "chutes/MANIFEST.json" and member.isreg():
                manifest = json.loads(archive.extractfile(member).read())
    if not isinstance(manifest, dict) or manifest.get("schema") != BUNDLE_SCHEMA:
        raise BundleError("the bundle has no chutes/MANIFEST.json of schema " + BUNDLE_SCHEMA)
    if manifest.get("platform") != "linux/amd64":
        raise BundleError("the bundle is not linux/amd64")
    stream.seek(0)
    return manifest


def _directory(name: str, uid: int, epoch: int) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.type = tarfile.DIRTYPE
    info.mode = 0o755
    info.uid = info.gid = uid
    info.mtime = epoch
    return info


def _empty_file(name: str, epoch: int) -> tuple[tarfile.TarInfo, io.BytesIO]:
    info = tarfile.TarInfo(name)
    info.size = 0
    info.mode = 0o644
    info.mtime = epoch
    return info, io.BytesIO(b"")


def write_layer_tar(output, bundle_stream, epoch: int) -> None:
    """Write the uncompressed layer tar for an open, verified bundle tar."""
    bundle_stream.seek(0)
    with tarfile.open(fileobj=output, mode="w", format=tarfile.PAX_FORMAT) as layer:
        layer.addfile(_directory("app", RUNTIME_UID, epoch))
        layer.addfile(_directory("cache", RUNTIME_UID, epoch))
        with tarfile.open(fileobj=bundle_stream, mode="r:") as bundle:
            for member in bundle:
                if member.isreg():
                    layer.addfile(member, bundle.extractfile(member))
                else:
                    layer.addfile(member)
                if member.name == "chutes":
                    layer.addfile(*_empty_file("chutes/.wh..wh..opq", epoch))
        for name in WHITED_OUT:
            directory, _, base = name.rpartition("/")
            layer.addfile(*_empty_file(f"{directory}/.wh.{base}", epoch))


def bundle_layer_pin(bundle_tar, bundle_sha256: str | None = None, workdir=None) -> dict:
    """The pin of ``bundle_tar``: the layer's diff_id, digest and size, with the bundle's identity."""
    bundle_sha256 = bundle_sha256 or sha256_file(bundle_tar)
    with tempfile.TemporaryDirectory(dir=workdir) as directory:
        raw = Path(directory) / "layer.tar"
        compressed = Path(directory) / "layer.tar.gz"
        with open(bundle_tar, "rb") as stream:
            manifest = verify_bundle(stream, bundle_sha256)
            epoch = int(manifest.get("source_date_epoch") or 0)
            with open(raw, "wb") as output:
                write_layer_tar(output, stream, epoch)
        diff_id = "sha256:" + sha256_file(raw)
        with open(raw, "rb") as source, open(compressed, "wb") as output:
            with gzip.GzipFile(
                filename="", mode="wb", fileobj=output, mtime=0, compresslevel=6
            ) as gz:
                shutil.copyfileobj(source, gz, 1 << 20)
        return {
            "schema": PIN_SCHEMA,
            "bundle_sha256": bundle_sha256,
            "version": str(manifest.get("bundle_version", "")),
            "sdk_version": str((manifest.get("sdk") or {}).get("version", "")),
            "source_date_epoch": epoch,
            "layer_digest": "sha256:" + sha256_file(compressed),
            "layer_size": os.path.getsize(compressed),
            "layer_diff_id": diff_id,
        }


def main(argv: list[str]) -> int:
    if len(argv) not in (1, 2):
        print(__doc__.strip().splitlines()[0], file=sys.stderr)
        print("usage: layer_pin.py chutes-runtime.tar [BUNDLE_SHA256]", file=sys.stderr)
        return 2
    try:
        pin = bundle_layer_pin(argv[0], argv[1] if len(argv) == 2 else None)
    except (BundleError, OSError, tarfile.TarError) as exc:
        print(f"layer_pin.py: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(pin, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
