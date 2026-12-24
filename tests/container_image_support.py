"""Synthetic inputs for the encrypted container image tests (no network, no registry): layers
and OCI archives, a paired ``vms`` profile, the test runtime bundle and its layer pin, and
:class:`FakeBroker` (the website's ``container-images/<operation>`` requests).
"""

from __future__ import annotations

import base64
import copy
import gzip
import hashlib
import io
import json
import os
import tarfile
import time
from pathlib import Path
from uuid import NAMESPACE_OID, uuid5

PASSWD = b"root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/bin/false\n"
BUNDLE_EPOCH = 1_762_387_200
BUNDLE_MANIFEST = {
    "schema": "chutes.runtime-bundle.v1",
    "platform": "linux/amd64",
    "bundle_version": "2026.11.06-test",
    "sdk": {"version": "0.7.1-test"},
    "source_date_epoch": BUNDLE_EPOCH,
}
WHITED_OUT = ("etc/bytecode.manifest", "etc/chutesfs.index", "etc/ld.so.preload")
GROUP = b"root:x:0:\nnogroup:x:65534:\n"
OWNER = "44444444-4444-4444-8444-444444444444"


def digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def layer(entries) -> bytes:
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.mtime = 0
            if data is None:
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                archive.addfile(info)
            elif isinstance(data, tuple):
                info.type = tarfile.SYMTYPE
                info.linkname = data[1]
                archive.addfile(info)
            else:
                info.size = len(data)
                info.mode = 0o644
                archive.addfile(info, io.BytesIO(data))
    return stream.getvalue()


def base_layer() -> bytes:
    return layer(
        [
            ("etc", None),
            ("etc/passwd", PASSWD),
            ("etc/group", GROUP),
            ("bin", None),
            ("bin/sh", b"#!fake shell\n"),
        ]
    )


def app_layer(secret: bytes = b"alpha\n") -> bytes:
    return layer([("secret.txt", secret)])


def config_document(diff_ids, **config) -> dict:
    return {
        "architecture": "amd64",
        "os": "linux",
        "created": "2026-11-06T00:00:00Z",
        "config": {
            "Env": ["PATH=/usr/local/bin:/usr/bin:/bin", "PYTHONPATH=/opt/app"],
            "Cmd": ["cat", "/secret.txt"],
            "Labels": {"org.example": "demo"},
            **config,
        },
        "rootfs": {"type": "layers", "diff_ids": list(diff_ids)},
        "history": [{"created_by": "RUN echo secret > /secret.txt"}],
    }


def _gzip(data: bytes) -> bytes:
    out = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=0) as packed:
        packed.write(data)
    return out.getvalue()


def write_oci_archive(path, raw_layers, *, gzip_layers=True, config=None, config_overrides=None,
                      docker_files=False, nested=False, layer_media_types=None,
                      extra_members=(), manifest_media_type=None):
    """Write an OCI image-layout tar; returns ``{"diff_ids", "layers", "config", "manifest"}``."""
    diff_ids = [digest(raw) for raw in raw_layers]
    blobs, descriptors = {}, []
    for index, raw in enumerate(raw_layers):
        data = _gzip(raw) if gzip_layers else raw
        media_type = (
            layer_media_types[index]
            if layer_media_types
            else "application/vnd.oci.image.layer.v1.tar+gzip"
            if gzip_layers
            else "application/vnd.oci.image.layer.v1.tar"
        )
        blobs[digest(data)] = data
        descriptors.append({"mediaType": media_type, "digest": digest(data), "size": len(data)})
    document = config or config_document(diff_ids, **(config_overrides or {}))
    config_bytes = json.dumps(document).encode()
    blobs[digest(config_bytes)] = config_bytes
    manifest = {
        "schemaVersion": 2,
        "mediaType": manifest_media_type or "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": digest(config_bytes),
            "size": len(config_bytes),
        },
        "layers": descriptors,
    }
    manifest_bytes = json.dumps(manifest).encode()
    blobs[digest(manifest_bytes)] = manifest_bytes
    entry = {
        "mediaType": manifest["mediaType"],
        "digest": digest(manifest_bytes),
        "size": len(manifest_bytes),
    }
    if nested:
        entry = dict(entry, platform={"os": "linux", "architecture": "amd64"})
        index_doc = {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [entry, {**entry, "digest": digest(b"other"), "size": 5,
                                  "platform": {"os": "linux", "architecture": "arm64"}}],
        }
        blobs[digest(b"other")] = b"other"
        nested_bytes = json.dumps(index_doc).encode()
        blobs[digest(nested_bytes)] = nested_bytes
        entry = {
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "digest": digest(nested_bytes),
            "size": len(nested_bytes),
        }
    index = {"schemaVersion": 2, "manifests": [entry]}
    with tarfile.open(path, mode="w", format=tarfile.USTAR_FORMAT) as archive:

        def add(name, data=None):
            info = tarfile.TarInfo(name)
            info.mtime = 0
            if data is None:
                info.type = tarfile.DIRTYPE
                archive.addfile(info)
            elif isinstance(data, tuple):
                info.type = tarfile.SYMTYPE
                info.linkname = data[1]
                archive.addfile(info)
            else:
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))

        add("blobs")
        add("blobs/sha256")
        for name, data in sorted(blobs.items()):
            add("blobs/sha256/" + name.split(":", 1)[1], data)
        add("index.json", json.dumps(index).encode())
        add("oci-layout", b'{"imageLayoutVersion": "1.0.0"}')
        if docker_files:
            add("manifest.json", b"[]")
            add("repositories", b"{}")
        for name, data in extra_members:
            add(name, data)
    return {"diff_ids": diff_ids, "layers": descriptors, "config": document, "manifest": manifest}


def bundle_tar(manifest=None) -> bytes:
    """A test runtime bundle: ``chutes/`` members only, 0:0, its ``MANIFEST.json``."""
    data = json.dumps(manifest or BUNDLE_MANIFEST, sort_keys=True).encode()
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, body, mode in (
            ("chutes", None, 0o755),
            ("chutes/MANIFEST.json", data, 0o644),
            ("chutes/bin", None, 0o755),
            ("chutes/bin/chutes-launch", b"#!/bin/sh\nexec \"$@\"\n", 0o755),
        ):
            info = tarfile.TarInfo(name)
            info.mtime, info.mode = BUNDLE_EPOCH, mode
            if body is None:
                info.type = tarfile.DIRTYPE
                archive.addfile(info)
            else:
                info.size = len(body)
                archive.addfile(info, io.BytesIO(body))
    return stream.getvalue()


def bundle_layer(bundle: bytes, epoch: int = BUNDLE_EPOCH) -> tuple:
    """``(raw tar, gzip)`` of the bundle layer for ``bundle`` (see the module docstring)."""

    def entry(name, *, directory=False, uid=0):
        info = tarfile.TarInfo(name)
        info.mtime, info.uid, info.gid = epoch, uid, uid
        if directory:
            info.type, info.mode = tarfile.DIRTYPE, 0o755
        else:
            info.mode = 0o644
        return info

    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.PAX_FORMAT) as out:
        out.addfile(entry("app", directory=True, uid=1000))
        out.addfile(entry("cache", directory=True, uid=1000))
        with tarfile.open(fileobj=io.BytesIO(bundle), mode="r:") as source:
            for member in source:
                if member.isreg():
                    out.addfile(member, source.extractfile(member))
                else:
                    out.addfile(member)
                if member.name == "chutes":
                    out.addfile(entry("chutes/.wh..wh..opq"), io.BytesIO(b""))
        for name in WHITED_OUT:
            directory, _, base = name.rpartition("/")
            out.addfile(entry(f"{directory}/.wh.{base}"), io.BytesIO(b""))
    raw = stream.getvalue()
    packed = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=packed, mtime=0, compresslevel=6) as gz:
        gz.write(raw)
    return raw, packed.getvalue()


def bundle_pin(manifest=None) -> dict:
    """The test bundle's ``chutes.runtime-bundle-layer-pin.v1``."""
    manifest = manifest or BUNDLE_MANIFEST
    bundle = bundle_tar(manifest)
    raw, packed = bundle_layer(bundle, int(manifest.get("source_date_epoch") or 0))
    return {
        "schema": "chutes.runtime-bundle-layer-pin.v1",
        "bundle_sha256": hashlib.sha256(bundle).hexdigest(),
        "version": str(manifest.get("bundle_version", "")),
        "sdk_version": str((manifest.get("sdk") or {}).get("version", "")),
        "source_date_epoch": int(manifest.get("source_date_epoch") or 0),
        "layer_digest": digest(packed),
        "layer_size": len(packed),
        "layer_diff_id": digest(raw),
    }


def pin_table(monkeypatch, tmp_path, profiles=("vms",), pin=None, withdrawn=None) -> dict:
    """The client's pin table for the tests: ``profiles`` pinned to ``pin`` (the test bundle's),
    with ``withdrawn`` (a list, per profile) when given."""
    from chutes.entrypoint import container_image as ci

    pin = pin or bundle_pin()
    table = {"schema": "chutes.runtime-bundle-pins.v1", "profiles": {name: pin for name in profiles}}
    if withdrawn is not None:
        table["withdrawn"] = {name: list(withdrawn) for name in profiles}
    path = tmp_path / "runtime_bundle_pins.json"
    path.write_text(json.dumps(table))
    monkeypatch.setattr(ci, "PINS_PATH", path)
    return pin


def other_pin() -> dict:
    """The pin of another bundle version."""
    return bundle_pin({**BUNDLE_MANIFEST, "bundle_version": "2026.11.07-next"})


def pair(monkeypatch, tmp_path, profile="vms"):
    """A paired profile (its credential file) under ``tmp_path/profiles``."""
    from chutes.entrypoint import website_auth as auth

    directory = tmp_path / "profiles"
    directory.mkdir(mode=0o700, exist_ok=True)
    directory.chmod(0o700)
    monkeypatch.setenv("CHUTES_PROFILE_DIR", str(directory))
    auth._save(
        profile,
        {
            "profile": profile,
            "access_token": "cwc_" + "t" * 43,
            "expires_at": time.time() + 3600,
            "username": "owner",
            "owner_id": OWNER,
        },
    )
    os.chmod(directory / f"{profile}.json", 0o600)
    return directory


class FakeBroker:
    """The website's ``container-images`` requests, answered from a fake validator and image
    builder (see the module docstring)."""

    def __init__(self, tmp_path: Path):
        self.tmp = tmp_path
        self.records, self.sessions, self.parts, self.calls = {}, {}, {}, []
        self.waiting = []
        self.final_override = None  # callable(manifest, config) -> (manifest, config)
        self.final_bytes_override = None  # callable(manifest bytes, config bytes) -> (bytes, bytes)
        self.bundle_manifest = BUNDLE_MANIFEST  # the builder's runtime bundle
        self.fail_with = None  # an error_code: the builder refuses the upload
        self.refuse = {}  # operation -> BrokerRefusal to raise (once)
        self.record_override = None  # callable(record) -> record

    def __call__(self, profile, operation, body):
        self.calls.append((operation, copy.deepcopy(body)))
        if operation in self.refuse:
            raise self.refuse.pop(operation)
        answer = getattr(self, "op_" + operation.replace("-", "_"))(body)
        assert isinstance(answer, list if operation == "awaiting" else dict)
        return copy.deepcopy(answer)

    def operations(self):
        return [operation for operation, _ in self.calls]

    def _view(self, image_id):
        record = dict(self.records[image_id])
        if self.record_override is not None:
            record = self.record_override(record)
        return record

    def op_register(self, body):
        body = dict(body)
        import_id = body.pop("import_id")
        assert body["idempotency_key"] == import_id
        kind = body.get("compute_type", "cpu")
        image_id = str(uuid5(NAMESPACE_OID, f"owner/{body['name']}:{body['tag']}:{kind}"))
        if image_id not in self.records:
            self.records[image_id] = {
                "image_id": image_id,
                "import_id": import_id,
                "state": "uploading",
                "body": body,
                **{key: body[key] for key in (
                    "name", "tag", "archive_bytes", "archive_sha256", "manifest_digest",
                    "owner_config_digest", "recipient_spki_sha256",
                )},
                **({"compute_type": kind} if kind != "cpu" else {}),
            }
        record = self._view(image_id)
        record.pop("body", None)
        return record

    def op_upload_session(self, body):
        image_id = body["image_id"]
        record = self.records[image_id]
        assert body["sizes"] == {"archive": record["archive_bytes"]}
        session = self.sessions.setdefault(
            image_id, {"session_id": body["request_id"], "state": "uploading"}
        )
        assert session["session_id"] == body["request_id"]
        return self._session(image_id)

    def _session(self, image_id):
        record, session = self.records[image_id], self.sessions[image_id]
        size = record["archive_bytes"]
        return {
            "image_id": image_id,
            "session_id": session["session_id"],
            "state": session["state"],
            "part_size": 64 * 1024**2,
            "files": {
                "archive": {
                    "size_bytes": size,
                    "parts": -(-size // (64 * 1024**2)),
                    "completed": session["state"] == "completed",
                }
            },
        }

    def op_parts(self, body):
        assert body["file"] == "archive" and body["count"] == 1
        return {
            "image_id": body["image_id"],
            "session_id": body["session_id"],
            "file": "archive",
            "part_size": 64 * 1024**2,
            "parts": [{"part_number": body["first"], "url": f"https://store.invalid/{body['first']}"}],
        }

    def put(self, url, data):
        number = int(url.rsplit("/", 1)[1])
        self.parts[number] = data
        return f'"etag-{number}"'

    def op_complete(self, body):
        image_id = body["image_id"]
        record = self.records[image_id]
        listed = body["parts"]["archive"]
        assert [part["etag"] for part in listed] == [f'"etag-{n}"' for n in range(1, len(listed) + 1)]
        data = b"".join(self.parts[n] for n in sorted(self.parts))
        assert digest(data) == "sha256:" + record["archive_sha256"]
        self.sessions[image_id]["state"] = "completed"
        if self.fail_with:
            record.update(state="failed", error_code=self.fail_with)
        else:
            self._assemble(record, data)
        return self._session(image_id)

    def _assemble(self, record, data):
        """The encrypted assembly: the uploaded layers kept (the last one the
        plaintext accounts layer), the bundle layer appended, ``_write_image``'s configuration
        change applied to the uploaded config."""
        from chutes.entrypoint import oci_archive
        from chutes.entrypoint import runtime_bundle_scan as rbs

        path = self.tmp / f"assembled-{record['image_id']}.tar"
        path.write_bytes(data)
        image = oci_archive.image(oci_archive.scan(path), direct_only=True)
        assert image.manifest["layers"][-1]["mediaType"] == "application/vnd.oci.image.layer.v1.tar+gzip"
        bundle = bundle_tar(self.bundle_manifest)
        raw, plain = bundle_layer(bundle, int(self.bundle_manifest.get("source_date_epoch") or 0))
        uploaded = json.loads(image.config_bytes)
        config = rbs.bundle_config(
            uploaded,
            self.bundle_manifest,
            hashlib.sha256(bundle).hexdigest(),
            {"diff_ids": uploaded["rootfs"]["diff_ids"], "diff_id": digest(raw)},
        )
        manifest = {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {},
            "layers": [
                *image.manifest["layers"],
                {"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": digest(plain),
                 "size": len(plain)},
            ],
        }
        if self.final_override is not None:
            manifest, config = self.final_override(manifest, config)
        config_bytes = json.dumps(config, sort_keys=True).encode()
        if not manifest["config"]:
            manifest["config"] = {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": digest(config_bytes),
                "size": len(config_bytes),
            }
        manifest_bytes = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
        if self.final_bytes_override is not None:
            manifest_bytes, config_bytes = self.final_bytes_override(manifest_bytes, config_bytes)
        record.update(
            state="ready",
            final_manifest_digest=digest(manifest_bytes),
            final_manifest_b64=base64.b64encode(manifest_bytes).decode(),
            final_config_b64=base64.b64encode(config_bytes).decode(),
            encryption={
                "scheme": "ocicrypt-jwe/v1",
                "config_digest": digest(config_bytes),
                "recipient_spki_sha256": record["recipient_spki_sha256"],
            },
        )

    def op_get(self, body):
        record = self._view(body["image_id"])
        record.pop("body", None)
        return record

    def op_list(self, body):
        return {"items": [self.op_get({"image_id": image_id}) for image_id in self.records]}

    def op_delete(self, body):
        self.records[body["image_id"]]["state"] = "deleted"
        return self.op_get(body)

    def op_awaiting(self, body):
        return copy.deepcopy(self.waiting)  # the website answers a JSON array


def install(monkeypatch, broker: FakeBroker):
    """Route ``container_image_request`` and the part PUTs to ``broker``."""
    from chutes.entrypoint import container_image as ci
    from chutes.entrypoint import website_auth as auth

    monkeypatch.setattr(auth, "container_image_request", broker)

    def put(path, url, offset, size):
        with open(path, "rb") as stream:
            stream.seek(offset)
            return broker.put(url, stream.read(size))

    monkeypatch.setattr(ci, "_put", put)
